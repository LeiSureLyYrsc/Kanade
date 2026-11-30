"""Pairing domain logic for Kanade M1 (PLAN.md sections 3 and 4).

The module owns every decision the pairing API surface makes:

* device codes (issue, normalise, digest, rotate, collision retry);
* the independent "add device" password (hash only, never stored in clear);
* persistent fixed-window limiters on the ``account`` / ``install`` / ``code`` /
  ``source`` dimensions plus a per-pair notification cooldown;
* the ``pair_requests`` state machine with conditional updates, idempotency
  keys and single-use nonces;
* grant issue and revocation (including single-active-grant semantics);
* durable audit and outbox rows.

Contracts consumed from sibling lanes
-------------------------------------
``kanade.persistence.identity``
    ``User`` (``id``, ``login_norm``, ...) and ``Installation`` (``id``,
    ``owner_id``, ``role``, ``public_key``, ``key_version``, ``label``,
    ``revoked_at``, ``last_seen_at``).
``kanade.security.identity``
    ``hash_password(s)``, ``verify_password(hash, s) -> bool``,
    ``verify_signature(public_key, message: bytes, proof) -> bool``.
``kanade.settings.settings()``
    ``.secret`` (bytes) used as the device-code HMAC key.
``kanade.api.sessions.close_grant_sessions(db, grant_id)``
    Session lane callback invoked inside the revoke transaction; it must not
    commit.
``kanade.persistence.sessions`` (optional)
    ``ConnectionSession`` with ``grant_id`` / ``state`` / ``lease_until`` /
    ``closed_at``; used only for read-only connection status on ``GET /devices``.

Time is always an integer Unix second count supplied by the caller; no function
here calls the clock except :func:`now_seconds`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import sqlalchemy as sa
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from kanade.persistence.pairing import (
    PAIR_REQUEST_METHODS,
    PAIR_REQUEST_STATES,
    AuditEvent,
    Grant,
    Host,
    OutboxEvent,
    PairRequest,
    PairingCooldown,
    PairingRateLimit,
)

__all__ = [
    "AuthContext",
    "ConnectionState",
    "DEVICE_CODE_ALPHABET",
    "PairRequestDetail",
    "PairRequestOutcome",
    "PairingError",
    "PairingPolicy",
    "RateLimitResult",
    "approve_pair_request",
    "cancel_pair_request",
    "clear_add_password",
    "cooldown_remaining",
    "consume_rate_limit",
    "connection_states",
    "create_pair_request",
    "decide_pair_request",
    "decision_message",
    "describe_pair_request",
    "device_code_digest",
    "enqueue_event",
    "enforce_rate_limit",
    "expire_stale_requests",
    "format_device_code",
    "generate_device_code",
    "hash_add_password",
    "heartbeat",
    "issue_grant",
    "list_devices",
    "list_host_pair_requests",
    "load_grant",
    "load_host_for_installation",
    "lookup_host_by_code",
    "normalise_device_code",
    "now_seconds",
    "peek_rate_limit",
    "policy",
    "public_key_fingerprint",
    "record_audit",
    "register_host",
    "revoke_grant",
    "rotate_device_code",
    "set_add_password",
    "start_cooldown",
    "verify_add_password",
    "verify_decision_proof",
]

# ---------------------------------------------------------------------------
# Device codes
# ---------------------------------------------------------------------------

#: Legacy Crockford-style Base32 lookup alphabet. New codes are numeric.
DEVICE_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DEVICE_CODE_LENGTH = 12
DEVICE_CODE_GROUP_SIZE = 4
DEVICE_CODE_DIGEST_CONTEXT = "kanade.device-code.v1:"
_DEVICE_CODE_MAX_ATTEMPTS = 8

#: Input aliases accepted on the wire (ambiguous characters fold onto the
#: unambiguous alphabet).
_DEVICE_CODE_ALIASES = {"I": "1", "L": "1", "O": "0", "U": "V"}
_DEVICE_CODE_SEPARATORS = frozenset(" \t\r\n-_.")

GRANT_SCOPE_STREAM = "stream"

#: Outbox topics emitted by this lane (field names shared with the WS lane).
EVENT_PAIR_REQUESTED = "pair.requested"
EVENT_PAIR_DECIDED = "pair.decided"
EVENT_GRANT_CREATED = "grant.created"
EVENT_GRANT_REVOKED = "grant.revoked"

RATE_SCOPE_ACCOUNT = "account"
RATE_SCOPE_INSTALL = "install"
RATE_SCOPE_CODE = "code"
RATE_SCOPE_SOURCE = "source"
RATE_SCOPES = (RATE_SCOPE_ACCOUNT, RATE_SCOPE_INSTALL, RATE_SCOPE_CODE, RATE_SCOPE_SOURCE)

#: Keys whose values must never reach an audit row or an outbox payload.
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "add_password",
        "new_password",
        "pin",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "shared_secret",
        "device_code",
        "code",
        "proof",
        "signature",
        "credential",
        "turn_password",
        "candidates",
    }
)


def now_seconds() -> int:
    """Current time as integer Unix seconds (the only clock read in this lane)."""

    return int(time.time())


def _new_id() -> str:
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PairingError(Exception):
    """Domain failure carrying the HTTP mapping the API layer should use.

    ``persist_state`` tells the handler whether the transaction holds state that
    must survive the refusal.  Limiter counters, password-failure buckets and
    denial audit rows are *not* undone by a failed attempt -- rolling them back
    would make every limiter in this module useless (and would erase the record
    of a brute-force attempt).  Pure validation failures stay rollback-safe.
    """

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        http_status: int = 400,
        retry_after: int | None = None,
        detail: Mapping[str, Any] | None = None,
        persist_state: bool = False,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.http_status = http_status
        self.retry_after = retry_after
        self.detail = dict(detail or {})
        self.persist_state = persist_state

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": self.reason, "message": self.message}
        payload.update(self.detail)
        if self.retry_after is not None:
            payload["retry_after"] = self.retry_after
        return payload


def _unavailable(
    message: str = "Pairing is not available for this device.", *, persist_state: bool = True
) -> PairingError:
    """Uniform failure for unknown code / disabled host / wrong password / not allowed.

    PLAN.md section 3/4: the API must not let a caller distinguish "code does not
    exist" from "pairing not allowed".

    ``persist_state`` defaults to ``True`` because every call site in the request
    path has already spent rate-limit budget and/or written a denial audit row in
    the current transaction; discarding those would reset the limiter on every
    rejected attempt.
    """

    return PairingError(
        "pair_unavailable", message, http_status=404, persist_state=persist_state
    )


# ---------------------------------------------------------------------------
# Settings backed policy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PairingPolicy:
    """Tunable defaults from PLAN.md section 4 ("首版可调默认值")."""

    confirm_ttl_seconds: int = 120
    password_ttl_seconds: int = 120
    cooldown_seconds: int = 60
    account_limit: int = 60
    install_limit: int = 30
    code_limit: int = 20
    source_limit: int = 120
    rate_window_seconds: int = 3600
    password_fail_limit: int = 5
    password_fail_window_seconds: int = 900
    online_window_seconds: int = 180
    min_add_password_length: int = 8
    max_add_password_length: int = 128
    max_display_name_length: int = 128
    #: A grant may only be produced while the target host has proven recent
    #: presence (explicit heartbeat), on *both* pairing methods.  Kanade must
    #: not mint an authorization for a machine that is not actually there.
    require_host_online_for_password: bool = True
    require_host_online_for_decision: bool = True


def policy() -> PairingPolicy:
    """Build the effective policy, honouring optional ``settings()`` overrides."""

    defaults = PairingPolicy()
    try:
        from kanade.settings import settings

        current = settings()
    except Exception:  # pragma: no cover - settings lane missing during bring-up
        return defaults

    def value(name: str, fallback: Any) -> Any:
        raw = getattr(current, name, None)
        return fallback if raw is None else raw

    return PairingPolicy(
        confirm_ttl_seconds=int(value("pair_confirm_ttl_seconds", defaults.confirm_ttl_seconds)),
        password_ttl_seconds=int(value("pair_password_ttl_seconds", defaults.password_ttl_seconds)),
        cooldown_seconds=int(value("pair_cooldown_seconds", defaults.cooldown_seconds)),
        account_limit=int(value("pair_rate_account_limit", defaults.account_limit)),
        install_limit=int(value("pair_rate_install_limit", defaults.install_limit)),
        code_limit=int(value("pair_rate_code_limit", defaults.code_limit)),
        source_limit=int(value("pair_rate_source_limit", defaults.source_limit)),
        rate_window_seconds=int(value("pair_rate_window_seconds", defaults.rate_window_seconds)),
        password_fail_limit=int(value("pair_password_fail_limit", defaults.password_fail_limit)),
        password_fail_window_seconds=int(
            value("pair_password_fail_window_seconds", defaults.password_fail_window_seconds)
        ),
        online_window_seconds=int(
            value("heartbeat_online_window_seconds", defaults.online_window_seconds)
        ),
        min_add_password_length=int(
            value("pair_min_add_password_length", defaults.min_add_password_length)
        ),
        max_add_password_length=int(
            value("pair_max_add_password_length", defaults.max_add_password_length)
        ),
        max_display_name_length=int(
            value("pair_max_display_name_length", defaults.max_display_name_length)
        ),
        require_host_online_for_password=bool(
            value("pair_require_host_online_for_password", defaults.require_host_online_for_password)
        ),
        require_host_online_for_decision=bool(
            value("pair_require_host_online_for_decision", defaults.require_host_online_for_decision)
        ),
    )


def host_is_online(host: Any, *, now: int, current: PairingPolicy | None = None) -> bool:
    """Whether the host installation has proven presence inside the window.

    Presence is only ever written by the explicit heartbeat handler
    (``kanade.persistence.identity.mark_presence``) and by
    :func:`heartbeat` here.  Ordinary authenticated requests are *not*
    heartbeats, so this cannot be satisfied by a bearer token alone.
    """

    current = current or policy()
    last_seen_at = getattr(host, "last_seen_at", None)
    if last_seen_at is None:
        return False
    try:
        return (now - int(last_seen_at)) <= current.online_window_seconds
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return False


def _principal_problem(user: Any, installation: Any, *, expected_role: str) -> str | None:
    """Return a machine code when a user/installation pair may no longer act.

    Checked at *decision* time, not only when the request was created: a grant
    may be revoked, an installation re-keyed or an account disabled in the gap
    between "request pending" and "host clicks approve".
    """

    if user is None or installation is None:
        return "principal_missing"
    if getattr(user, "disabled_at", None) is not None:
        return "user_disabled"
    if getattr(installation, "revoked_at", None) is not None:
        return "installation_revoked"
    if getattr(installation, "owner_id", None) != getattr(user, "id", None):
        return "installation_not_owned"
    if expected_role and getattr(installation, "role", None) != expected_role:
        return "installation_role"
    return None


def revalidate_pairing_parties(
    db: Session, *, request: PairRequest, host: Host
) -> str | None:
    """Recheck every party of a pair request against the current database.

    Returns ``None`` when the request may still produce a grant, otherwise a
    machine readable reason.  Covers both pairing directions:

    * the requester (user + client installation) must still be active and owned;
    * the host installation must still exist, be active and own the host row;
    * the host owner account must still be active.

    A recent heartbeat alone never overrides a revocation or a disable.
    """

    from kanade.persistence.identity import Installation, User

    requester_user = db.get(User, request.requester_user_id)
    client_installation = db.get(Installation, request.client_installation_id)
    problem = _principal_problem(
        requester_user, client_installation, expected_role="client"
    )
    if problem:
        return f"requester_{problem}"

    host_installation = db.get(Installation, host.host_installation_id)
    host_owner = db.get(User, host.owner_id)
    problem = _principal_problem(host_owner, host_installation, expected_role="host")
    if problem:
        return f"host_{problem}"
    if host.disabled_at is not None:
        return "host_disabled"
    return None


def _service_secret() -> bytes:
    """Service secret used as the device-code HMAC key."""

    from kanade.settings import settings

    raw = getattr(settings(), "secret", None)
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not raw:
        raise RuntimeError("settings().secret is required for device-code digests")
    return bytes(raw)


# ---------------------------------------------------------------------------
# Device code helpers
# ---------------------------------------------------------------------------


def generate_device_code() -> str:
    """Return 12 cryptographically random ASCII digits, including leading zeros."""

    return "".join(secrets.choice("0123456789") for _ in range(DEVICE_CODE_LENGTH))


def format_device_code(code: str) -> str:
    """Group a code for display, e.g. ``ABCD-EFGH-JKLM``."""

    code = code.upper()
    groups = [
        code[index : index + DEVICE_CODE_GROUP_SIZE]
        for index in range(0, len(code), DEVICE_CODE_GROUP_SIZE)
    ]
    return "-".join(groups)


def normalise_device_code(raw: str) -> str:
    """Normalise user input (case, separators, ambiguous characters)."""

    if not isinstance(raw, str):
        raise PairingError("invalid_request", "device_code must be a string.", http_status=422)
    collected: list[str] = []
    for character in raw.strip().upper():
        if character in _DEVICE_CODE_SEPARATORS:
            continue
        character = _DEVICE_CODE_ALIASES.get(character, character)
        if character not in DEVICE_CODE_ALPHABET:
            raise PairingError(
                "invalid_request",
                "device_code contains characters outside the device-code alphabet.",
                http_status=422,
            )
        collected.append(character)
    code = "".join(collected)
    if len(code) != DEVICE_CODE_LENGTH:
        raise PairingError(
            "invalid_request",
            f"device_code must contain {DEVICE_CODE_LENGTH} significant characters.",
            http_status=422,
        )
    return code


def device_code_digest(code: str, *, secret: bytes | None = None) -> str:
    """Keyed digest of a device code.

    The plaintext code is never stored: lookups go through this HMAC so a
    database dump does not yield usable device codes.
    """

    normalised = normalise_device_code(code)
    key = secret if secret is not None else _service_secret()
    return hmac.new(
        key,
        (DEVICE_CODE_DIGEST_CONTEXT + normalised).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def public_key_fingerprint(public_key: str | bytes | None) -> str | None:
    """Short stable fingerprint of an installation public key (no key material).

    Delegates to ``kanade.security.identity.public_key_fingerprint`` (SHA-256 of
    the raw key, uppercase hex) and truncates to 16 characters, so the host
    confirmation window and the API show the same prefix of the same digest.
    """

    if public_key is None:
        return None
    if isinstance(public_key, str):
        try:
            from kanade.security.identity import public_key_fingerprint as canonical

            return canonical(public_key)[:16]
        except Exception:
            pass
        raw = public_key.strip().encode("utf-8")
    else:
        raw = bytes(public_key)
    return hashlib.sha256(raw).hexdigest().upper()[:16]


# ---------------------------------------------------------------------------
# Password + signature adapters
# ---------------------------------------------------------------------------


def hash_add_password(password: str) -> str:
    from kanade.security.identity import hash_password

    return hash_password(password)


def verify_add_password(stored_hash: str | None, password: str | None) -> bool:
    if not stored_hash or not password:
        return False
    from kanade.security.identity import verify_password

    try:
        return bool(verify_password(stored_hash, password))
    except Exception:
        return False


def decision_message(
    *,
    request_id: str,
    nonce: str,
    decision: str,
    installation_id: str,
    expires_at: int,
    host_id: str | None = None,
) -> bytes:
    """Canonical bytes a host installation signs for a pair-request decision.

    Delegates to ``kanade.security.identity.decision_message`` so the wire format
    cannot drift between the API, the host sidecar and the tests: canonical JSON
    with sorted keys, UTF-8 encoded.  Only the *bytes* are returned here.
    """

    from kanade.security.identity import decision_message as canonical_decision_message

    return canonical_decision_message(
        request_id=request_id,
        nonce=nonce,
        decision=decision,
        expires_at=expires_at,
        installation_id=installation_id,
        host_id=host_id,
    ).encode("utf-8")


def verify_decision_proof(*, public_key: str | None, message: bytes, proof: str | None) -> bool:
    """True when ``proof`` is a valid signature of ``message`` under ``public_key``.

    ``kanade.security.identity.verify_signature`` returns a bool per the shared
    contract; any exception is folded into ``False`` so a malformed proof can
    never escalate.
    """

    if not public_key or not proof:
        return False
    from kanade.security.identity import verify_signature

    try:
        return bool(verify_signature(public_key, message, proof))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Audit + outbox
# ---------------------------------------------------------------------------


def _sanitise(value: Any, *, depth: int = 0) -> Any:
    """Recursively drop sensitive keys from dict payloads."""

    if depth > 6:
        return None
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                continue
            cleaned[str(key)] = _sanitise(item, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitise(item, depth=depth + 1) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def record_audit(
    db: Session,
    *,
    event_type: str,
    outcome: str,
    now: int,
    subject_type: str,
    subject_id: str | None = None,
    actor_user_id: str | None = None,
    actor_installation_id: str | None = None,
    host_id: str | None = None,
    detail: Mapping[str, Any] | None = None,
    event_id: str | None = None,
) -> AuditEvent:
    """Append a durable audit row (same transaction as the state change)."""

    row = AuditEvent(
        id=event_id or _new_id(),
        occurred_at=now,
        event_type=event_type,
        outcome=outcome,
        actor_user_id=actor_user_id,
        actor_installation_id=actor_installation_id,
        subject_type=subject_type,
        subject_id=subject_id,
        host_id=host_id,
        detail=_sanitise(detail) if detail else None,
    )
    db.add(row)
    return row


#: Retention for events that have no natural expiry (decisions, grant changes).
#: The WS feed only replays rows with ``expires_at > now``, so a NULL would make
#: them permanently invisible; every notification gets a bounded catchup window
#: and REST snapshots stay authoritative afterwards.
EVENT_RETENTION_SECONDS = 300


def enqueue_event(
    db: Session,
    *,
    type: str,
    installation_id: str,
    now: int,
    object_id: str | None = None,
    host_id: str | None = None,
    payload: Mapping[str, Any] | None = None,
    expires_at: int | None = None,
    event_id: str | None = None,
) -> OutboxEvent:
    """Append a durable outbox row addressed to exactly one installation.

    ``expires_at`` defaults to ``now + EVENT_RETENTION_SECONDS`` because the WS
    delivery lane filters on ``expires_at > now``: a NULL would silently drop
    the event from both live delivery and bounded catchup.
    """

    row = OutboxEvent(
        id=event_id or _new_id(),
        installation_id=installation_id,
        type=type,
        object_id=object_id,
        host_id=host_id,
        payload=_sanitise(payload) if payload else None,
        created_at=now,
        expires_at=int(expires_at) if expires_at is not None else now + EVENT_RETENTION_SECONDS,
        attempts=0,
    )
    db.add(row)
    return row


# ---------------------------------------------------------------------------
# Persistent limiters
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RateLimitResult:
    scope: str
    subject: str
    limit: int
    count: int
    window_start: int
    window_seconds: int
    retry_after: int | None = None

    @property
    def allowed(self) -> bool:
        return self.retry_after is None

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.count)


def _window_start(now: int, window_seconds: int) -> int:
    if window_seconds <= 0:
        return now
    return now - (now % window_seconds)


def _retry_after(now: int, window_start: int, window_seconds: int) -> int:
    return max(1, window_start + max(window_seconds, 1) - now)


def _limit_row(
    db: Session, *, scope: str, subject: str, window_start: int, for_update: bool
) -> PairingRateLimit | None:
    stmt = select(PairingRateLimit).where(
        PairingRateLimit.scope == scope,
        PairingRateLimit.subject == subject,
        PairingRateLimit.window_start == window_start,
    )
    if for_update:
        stmt = stmt.with_for_update()
    return db.execute(stmt).scalar_one_or_none()


def peek_rate_limit(
    db: Session,
    *,
    scope: str,
    subject: str,
    limit: int,
    window_seconds: int,
    now: int,
) -> RateLimitResult:
    """Read the current window without consuming budget."""

    window_start = _window_start(now, window_seconds)
    row = _limit_row(db, scope=scope, subject=subject, window_start=window_start, for_update=False)
    count = 0 if row is None else int(row.count)
    retry = _retry_after(now, window_start, window_seconds) if count >= limit else None
    return RateLimitResult(
        scope=scope,
        subject=subject,
        limit=limit,
        count=count,
        window_start=window_start,
        window_seconds=window_seconds,
        retry_after=retry,
    )


def consume_rate_limit(
    db: Session,
    *,
    scope: str,
    subject: str,
    limit: int,
    window_seconds: int,
    now: int,
    amount: int = 1,
) -> RateLimitResult:
    """Atomically consume ``amount`` from the persistent fixed window.

    Returns a :class:`RateLimitResult`; ``retry_after`` is set when the caller is
    over budget (the row is not incremented in that case).
    """

    if scope not in RATE_SCOPES:
        raise ValueError(f"unknown rate-limit scope: {scope!r}")
    window_start = _window_start(now, window_seconds)
    row = _limit_row(db, scope=scope, subject=subject, window_start=window_start, for_update=True)
    created = False
    if row is None:
        row = PairingRateLimit(
            id=_new_id(),
            scope=scope,
            subject=subject[:160],
            window_start=window_start,
            count=0,
            updated_at=now,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            created = True
        except IntegrityError:
            row = _limit_row(
                db, scope=scope, subject=subject, window_start=window_start, for_update=True
            )
            if row is None:  # pragma: no cover - defensive
                raise

    if not created and int(row.count) + amount > limit:
        return RateLimitResult(
            scope=scope,
            subject=subject,
            limit=limit,
            count=int(row.count),
            window_start=window_start,
            window_seconds=window_seconds,
            retry_after=_retry_after(now, window_start, window_seconds),
        )
    if created and amount > limit:
        return RateLimitResult(
            scope=scope,
            subject=subject,
            limit=limit,
            count=int(row.count),
            window_start=window_start,
            window_seconds=window_seconds,
            retry_after=_retry_after(now, window_start, window_seconds),
        )

    row.count = int(row.count) + amount
    row.updated_at = now
    db.flush()
    return RateLimitResult(
        scope=scope,
        subject=subject,
        limit=limit,
        count=int(row.count),
        window_start=window_start,
        window_seconds=window_seconds,
        retry_after=None,
    )


def enforce_rate_limit(result: RateLimitResult) -> RateLimitResult:
    if not result.allowed:
        raise PairingError(
            "rate_limited",
            "Too many pairing attempts. Try again later.",
            http_status=429,
            retry_after=result.retry_after,
            persist_state=True,
        )
    return result


@dataclass(frozen=True)
class _Limiters:
    account: int
    install: int
    code: int
    source: int
    window: int


def _limiters(current: PairingPolicy) -> _Limiters:
    return _Limiters(
        account=current.account_limit,
        install=current.install_limit,
        code=current.code_limit,
        source=current.source_limit,
        window=current.rate_window_seconds,
    )


def enforce_pairing_attempt_limits(
    db: Session,
    *,
    current: PairingPolicy,
    now: int,
    user_id: str | None,
    installation_id: str | None,
    code_digest: str | None,
    source: str | None,
) -> None:
    """Consume the account / install / code / source budgets for one attempt."""

    limits = _limiters(current)
    if source:
        enforce_rate_limit(
            consume_rate_limit(
                db,
                scope=RATE_SCOPE_SOURCE,
                subject=f"ip:{source}",
                limit=limits.source,
                window_seconds=limits.window,
                now=now,
            )
        )
    if user_id:
        enforce_rate_limit(
            consume_rate_limit(
                db,
                scope=RATE_SCOPE_ACCOUNT,
                subject=f"user:{user_id}",
                limit=limits.account,
                window_seconds=limits.window,
                now=now,
            )
        )
    if installation_id:
        enforce_rate_limit(
            consume_rate_limit(
                db,
                scope=RATE_SCOPE_INSTALL,
                subject=f"install:{installation_id}",
                limit=limits.install,
                window_seconds=limits.window,
                now=now,
            )
        )
    if code_digest:
        enforce_rate_limit(
            consume_rate_limit(
                db,
                scope=RATE_SCOPE_CODE,
                subject=f"code:{code_digest}",
                limit=limits.code,
                window_seconds=limits.window,
                now=now,
            )
        )


def _password_fail_subject(code_digest: str) -> str:
    return f"code:{code_digest}:fail"


def password_attempts_remaining(
    db: Session, *, current: PairingPolicy, now: int, code_digest: str
) -> bool:
    """True while further add-password attempts are allowed for this code.

    The failure bucket is *keyed by the code digest*, so exhausting it would be
    an oracle for "this code exists" if it answered differently from the
    uniform denial.  Callers therefore answer with the same
    ``pair_unavailable`` error as an unknown code (PLAN.md section 3/4), while
    the source/account/install budgets still produce real ``429``s for raw
    traffic volume.
    """

    result = peek_rate_limit(
        db,
        scope=RATE_SCOPE_CODE,
        subject=_password_fail_subject(code_digest),
        limit=current.password_fail_limit,
        window_seconds=current.password_fail_window_seconds,
        now=now,
    )
    return result.allowed


def record_password_failure(
    db: Session, *, current: PairingPolicy, now: int, code_digest: str
) -> RateLimitResult:
    """Count one bad add-password attempt against the per-code failure bucket."""

    return consume_rate_limit(
        db,
        scope=RATE_SCOPE_CODE,
        subject=_password_fail_subject(code_digest),
        limit=current.password_fail_limit,
        window_seconds=current.password_fail_window_seconds,
        now=now,
    )


# ---------------------------------------------------------------------------
# Cooldown
# ---------------------------------------------------------------------------


def cooldown_remaining(db: Session, *, host_id: str, client_installation_id: str, now: int) -> int:
    """Seconds left before another confirmation notification may be raised."""

    row = db.execute(
        select(PairingCooldown).where(
            PairingCooldown.host_id == host_id,
            PairingCooldown.client_installation_id == client_installation_id,
        )
    ).scalar_one_or_none()
    if row is None or row.blocked_until <= now:
        return 0
    return int(row.blocked_until) - now


def start_cooldown(
    db: Session,
    *,
    host_id: str,
    client_installation_id: str,
    seconds: int,
    now: int,
    last_request_id: str | None = None,
) -> None:
    """Persist the notification cooldown for one (host, client installation) pair."""

    blocked_until = now + max(0, int(seconds))
    row = db.execute(
        select(PairingCooldown)
        .where(
            PairingCooldown.host_id == host_id,
            PairingCooldown.client_installation_id == client_installation_id,
        )
        .with_for_update()
    ).scalar_one_or_none()
    if row is None:
        row = PairingCooldown(
            id=_new_id(),
            host_id=host_id,
            client_installation_id=client_installation_id,
            blocked_until=blocked_until,
            last_request_id=last_request_id,
            created_at=now,
            updated_at=now,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            return
        except IntegrityError:
            row = db.execute(
                select(PairingCooldown)
                .where(
                    PairingCooldown.host_id == host_id,
                    PairingCooldown.client_installation_id == client_installation_id,
                )
                .with_for_update()
            ).scalar_one()
    row.blocked_until = max(int(row.blocked_until), blocked_until)
    row.last_request_id = last_request_id or row.last_request_id
    row.updated_at = now
    db.flush()


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------


def _validate_display_name(display_name: str, current: PairingPolicy) -> str:
    name = (display_name or "").strip()
    if not name or len(name) > current.max_display_name_length:
        raise PairingError(
            "invalid_request",
            f"display_name must be 1..{current.max_display_name_length} characters.",
            http_status=422,
        )
    return name


def register_host(
    db: Session,
    *,
    user: Any,
    installation: Any,
    display_name: str,
    now: int,
    current: PairingPolicy | None = None,
) -> tuple[Host, str]:
    """Register the host row for a host-role installation and issue its code."""

    current = current or policy()
    name = _validate_display_name(display_name, current)
    role = getattr(installation, "role", None)
    if role != "host":
        raise PairingError(
            "forbidden", "Only a host installation may register a host.", http_status=403
        )
    owner_id = getattr(installation, "owner_id", None)
    if owner_id != getattr(user, "id", None):
        raise PairingError("forbidden", "Installation does not belong to this user.", http_status=403)

    existing = db.execute(
        select(Host).where(Host.host_installation_id == installation.id)
    ).scalar_one_or_none()
    if existing is not None:
        raise PairingError(
            "host_exists",
            "This installation is already registered as a host.",
            http_status=409,
            detail={"host_id": existing.id},
        )

    code = ""
    host: Host | None = None
    for _ in range(_DEVICE_CODE_MAX_ATTEMPTS):
        code = generate_device_code()
        host = Host(
            id=_new_id(),
            host_installation_id=installation.id,
            owner_id=owner_id,
            device_code_digest=device_code_digest(code),
            display_name=name,
            add_password_hash=None,
            code_version=1,
            created_at=now,
            updated_at=now,
            code_rotated_at=None,
            password_updated_at=None,
            last_seen_at=None,
            disabled_at=None,
        )
        try:
            with db.begin_nested():
                db.add(host)
                db.flush()
            break
        except IntegrityError:
            host = None
            continue
    if host is None:
        raise PairingError(
            "code_collision",
            "Could not allocate a unique device code; please retry.",
            http_status=503,
            persist_state=True,
        )

    record_audit(
        db,
        event_type="host.registered",
        outcome="success",
        now=now,
        subject_type="host",
        subject_id=host.id,
        actor_user_id=user.id,
        actor_installation_id=installation.id,
        host_id=host.id,
        detail={"display_name": name, "code_version": host.code_version},
    )
    db.flush()
    return host, code


def rotate_device_code(
    db: Session,
    *,
    host: Host,
    actor_user_id: str | None,
    actor_installation_id: str | None,
    now: int,
    requested_code: str | None = None,
) -> str:
    """Issue a fresh device code, invalidating the previous one."""

    if requested_code is not None and (
        len(requested_code) != DEVICE_CODE_LENGTH
        or any(char not in "0123456789" for char in requested_code)
    ):
        raise PairingError("invalid_request", "Use exactly 12 ASCII digits.", http_status=422)

    host = db.execute(
        select(Host).where(Host.id == host.id).with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()
    if host.disabled_at is not None:
        raise PairingError("host_not_found", "Active host not found.", http_status=404)

    for _ in range(1 if requested_code is not None else _DEVICE_CODE_MAX_ATTEMPTS):
        code = requested_code if requested_code is not None else generate_device_code()
        digest = device_code_digest(code)
        if digest == host.device_code_digest:
            continue
        try:
            with db.begin_nested():
                host.device_code_digest = digest
                host.code_version = int(host.code_version) + 1
                host.code_rotated_at = now
                host.updated_at = now
                db.flush()
        except IntegrityError as exc:
            if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) != "uq_hosts_device_code_digest":
                raise
            continue
        break
    else:
        if requested_code is not None:
            raise PairingError("code_collision", "Choose a different device code.", http_status=409)
        raise PairingError(
            "code_collision", "Could not allocate a unique device code; please retry.",
            http_status=503,
        )

    record_audit(
        db,
        event_type="host.code_rotated",
        outcome="success",
        now=now,
        subject_type="host",
        subject_id=host.id,
        actor_user_id=actor_user_id,
        actor_installation_id=actor_installation_id,
        host_id=host.id,
        detail={"code_version": host.code_version},
    )
    return code


def set_add_password(
    db: Session,
    *,
    host: Host,
    password: str,
    actor_user_id: str | None,
    actor_installation_id: str | None,
    now: int,
    current: PairingPolicy | None = None,
) -> None:
    """Store the independent "add device" password (hash only)."""

    current = current or policy()
    if not isinstance(password, str) or not (
        current.min_add_password_length <= len(password) <= current.max_add_password_length
    ):
        raise PairingError(
            "invalid_request",
            "password must be "
            f"{current.min_add_password_length}..{current.max_add_password_length} characters.",
            http_status=422,
        )
    host.add_password_hash = hash_add_password(password)
    host.password_updated_at = now
    host.updated_at = now
    record_audit(
        db,
        event_type="host.add_password_set",
        outcome="success",
        now=now,
        subject_type="host",
        subject_id=host.id,
        actor_user_id=actor_user_id,
        actor_installation_id=actor_installation_id,
        host_id=host.id,
    )
    db.flush()


def clear_add_password(
    db: Session,
    *,
    host: Host,
    actor_user_id: str | None,
    actor_installation_id: str | None,
    now: int,
) -> None:
    host.add_password_hash = None
    host.password_updated_at = now
    host.updated_at = now
    record_audit(
        db,
        event_type="host.add_password_cleared",
        outcome="success",
        now=now,
        subject_type="host",
        subject_id=host.id,
        actor_user_id=actor_user_id,
        actor_installation_id=actor_installation_id,
        host_id=host.id,
    )
    db.flush()


def load_host_for_installation(db: Session, installation: Any) -> Host | None:
    return db.execute(
        select(Host).where(Host.host_installation_id == getattr(installation, "id", None))
    ).scalar_one_or_none()


def lookup_host_by_code(db: Session, device_code: str) -> tuple[Host | None, str]:
    """Resolve a host by plaintext code; returns ``(host, digest)``."""

    digest = device_code_digest(device_code)
    host = db.execute(
        select(Host).where(Host.device_code_digest == digest)
    ).scalar_one_or_none()
    return host, digest


def heartbeat(db: Session, *, installation: Any, now: int) -> dict[str, Any]:
    """Record liveness for an installation (and its host row, when it has one)."""

    if hasattr(installation, "last_seen_at"):
        installation.last_seen_at = now
    host = db.execute(
        select(Host).where(Host.host_installation_id == getattr(installation, "id", None))
        .with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    host_id = None
    if host is not None:
        host.last_seen_at = now
        host_id = host.id
    db.flush()
    return {
        "installation_id": getattr(installation, "id", None),
        "host_id": host_id,
        "code_version": host.code_version if host is not None and host.disabled_at is None else None,
        "last_seen_at": now,
    }


# ---------------------------------------------------------------------------
# Pair requests
# ---------------------------------------------------------------------------


@dataclass
class PairRequestOutcome:
    request: PairRequest
    created: bool
    grant: Grant | None = None


@dataclass
class PairRequestDetail:
    request: PairRequest
    host: Host | None = None
    requester: Any | None = None
    requester_installation: Any | None = None
    grant: Grant | None = None


def expire_stale_requests(db: Session, *, now: int) -> int:
    """Bulk-transition every overdue pending request to ``expired``."""

    result = db.execute(
        update(PairRequest)
        .where(PairRequest.state == "pending", PairRequest.expires_at <= now)
        .values(state="expired", decided_at=now)
    )
    return int(result.rowcount or 0)


def _pending_request(
    db: Session, *, host_id: str, client_installation_id: str, for_update: bool = False
) -> PairRequest | None:
    stmt = select(PairRequest).where(
        PairRequest.host_id == host_id,
        PairRequest.client_installation_id == client_installation_id,
        PairRequest.state == "pending",
    )
    if for_update:
        stmt = stmt.with_for_update()
    return db.execute(stmt).scalars().first()


def _request_by_idempotency_key(
    db: Session, *, client_installation_id: str, idempotency_key: str
) -> PairRequest | None:
    return db.execute(
        select(PairRequest).where(
            PairRequest.client_installation_id == client_installation_id,
            PairRequest.idempotency_key == idempotency_key,
        )
    ).scalar_one_or_none()


def _active_grant(
    db: Session,
    *,
    host_id: str,
    user_id: str,
    client_installation_id: str,
    for_update: bool = False,
) -> Grant | None:
    stmt = select(Grant).where(
        Grant.host_id == host_id,
        Grant.user_id == user_id,
        Grant.client_installation_id == client_installation_id,
        Grant.revoked_at.is_(None),
    )
    if for_update:
        stmt = stmt.with_for_update()
    return db.execute(stmt).scalars().first()


def issue_grant(
    db: Session, *, request: PairRequest, host: Host, now: int
) -> tuple[Grant, bool]:
    """Create (or reuse) the single active grant for a request's triple."""

    from kanade.persistence.sessions import lock_installations

    existing = _active_grant(
        db,
        host_id=request.host_id,
        user_id=request.requester_user_id,
        client_installation_id=request.client_installation_id,
        for_update=True,
    )
    participants = (request.client_installation_id, host.host_installation_id)
    locked = lock_installations(db, participants)
    if any(item not in locked or locked[item].is_revoked for item in participants):
        raise PairingError("installation_revoked", "A pairing participant is no longer signed in.", http_status=403)
    if existing is not None:
        return existing, False

    grant = Grant(
        id=_new_id(),
        host_id=request.host_id,
        user_id=request.requester_user_id,
        client_installation_id=request.client_installation_id,
        scope=GRANT_SCOPE_STREAM,
        source_request_id=request.id,
        issued_at=now,
        revoked_at=None,
        revoked_by_installation_id=None,
        revoke_reason=None,
    )
    try:
        with db.begin_nested():
            db.add(grant)
            db.flush()
    except IntegrityError:
        existing = _active_grant(
            db,
            host_id=request.host_id,
            user_id=request.requester_user_id,
            client_installation_id=request.client_installation_id,
        )
        if existing is None:
            # ``source_request_id`` collided: this request already produced a
            # grant that has since been revoked. Reuse it rather than minting a
            # second grant for the same approval.
            existing = db.execute(
                select(Grant).where(Grant.source_request_id == request.id)
            ).scalar_one_or_none()
        if existing is None:
            raise PairingError(
                "grant_conflict",
                "Could not create the authorization.",
                http_status=409,
            )
        return existing, False

    record_audit(
        db,
        event_type="grant.created",
        outcome="success",
        now=now,
        subject_type="grant",
        subject_id=grant.id,
        actor_user_id=grant.user_id,
        actor_installation_id=grant.client_installation_id,
        host_id=host.id,
        detail={
            "scope": grant.scope,
            "source_request_id": request.id,
            "method": request.method,
        },
    )
    enqueue_event(
        db,
        type=EVENT_GRANT_CREATED,
        installation_id=grant.client_installation_id,
        now=now,
        object_id=grant.id,
        host_id=host.id,
        payload={
            "grant_id": grant.id,
            "host_id": host.id,
            "host_display_name": host.display_name,
            "scope": grant.scope,
            "issued_at": grant.issued_at,
        },
        expires_at=None,
    )
    return grant, True


def _approve_request(
    db: Session,
    *,
    request: PairRequest,
    host: Host,
    now: int,
    method_note: str,
    actor_installation_id: str | None,
) -> tuple[PairRequest, Grant]:
    """Conditionally move ``pending -> approved`` and issue the grant.

    The conditional UPDATE is the concurrency guard: of N racing decisions exactly
    one changes the row, and the losers get a conflict instead of a second grant.

    Every party is re-validated first: a revocation, re-key, disable or ownership
    change that happened between "request created" and "approved now" must win
    over a stale queue entry.
    """

    problem = revalidate_pairing_parties(db, request=request, host=host)
    if problem is not None:
        record_audit(
            db,
            event_type="pair.approved",
            outcome="denied",
            now=now,
            subject_type="pair_request",
            subject_id=request.id,
            actor_user_id=request.requester_user_id,
            actor_installation_id=actor_installation_id,
            host_id=host.id,
            detail={"reason": problem},
        )
        raise PairingError(
            "pair_denied",
            "This pairing request can no longer be approved.",
            http_status=409,
            persist_state=True,
        )

    result = db.execute(
        update(PairRequest)
        .where(
            PairRequest.id == request.id,
            PairRequest.state == "pending",
            PairRequest.expires_at > now,
        )
        .values(
            state="approved",
            decided_at=now,
            decided_by_installation_id=actor_installation_id,
        )
    )
    if int(result.rowcount or 0) != 1:
        db.refresh(request)
        if request.state == "expired" or request.expires_at <= now:
            raise PairingError(
                "request_expired",
                "This pairing request has expired.",
                http_status=410,
                persist_state=True,
            )
        raise PairingError(
            "request_conflict",
            "This pairing request was already decided.",
            http_status=409,
            persist_state=True,
        )

    db.refresh(request)
    grant, _created = issue_grant(db, request=request, host=host, now=now)
    record_audit(
        db,
        event_type="pair.approved",
        outcome="success",
        now=now,
        subject_type="pair_request",
        subject_id=request.id,
        actor_user_id=request.requester_user_id,
        actor_installation_id=actor_installation_id,
        host_id=host.id,
        detail={"method": request.method, "via": method_note, "grant_id": grant.id},
    )
    enqueue_event(
        db,
        type=EVENT_PAIR_DECIDED,
        installation_id=request.client_installation_id,
        now=now,
        object_id=request.id,
        host_id=host.id,
        payload={
            "request_id": request.id,
            "state": request.state,
            "grant_id": grant.id,
            "host_id": host.id,
            "host_display_name": host.display_name,
            "decided_at": request.decided_at,
        },
        expires_at=None,
    )
    return request, grant


def create_pair_request(
    db: Session,
    *,
    user: Any,
    installation: Any,
    device_code: str,
    method: str,
    password: str | None = None,
    idempotency_key: str | None = None,
    source: str | None = None,
    now: int,
    current: PairingPolicy | None = None,
) -> PairRequestOutcome:
    """Create (or replay) a pairing request for the two supported methods."""

    current = current or policy()
    if method not in PAIR_REQUEST_METHODS:
        raise PairingError(
            "invalid_request",
            f"method must be one of {', '.join(PAIR_REQUEST_METHODS)}.",
            http_status=422,
        )
    if getattr(installation, "role", None) != "client":
        raise PairingError(
            "forbidden", "Pairing requests must come from a client installation.", http_status=403
        )
    if getattr(installation, "owner_id", None) != getattr(user, "id", None):
        raise PairingError("forbidden", "Installation does not belong to this user.", http_status=403)

    expire_stale_requests(db, now=now)

    # Replays must not re-run password checks: return the stored outcome.
    if idempotency_key:
        replay = _request_by_idempotency_key(
            db,
            client_installation_id=installation.id,
            idempotency_key=idempotency_key,
        )
        if replay is not None:
            grant = None
            if replay.state == "approved":
                # Only a *live* grant may be handed back.  A replay after
                # revocation reports no grant rather than resurrecting access
                # (the caller must raise a fresh request).
                grant = _active_grant(
                    db,
                    host_id=replay.host_id,
                    user_id=replay.requester_user_id,
                    client_installation_id=replay.client_installation_id,
                )
            return PairRequestOutcome(request=replay, created=False, grant=grant)

    host, digest = lookup_host_by_code(db, device_code)

    enforce_pairing_attempt_limits(
        db,
        current=current,
        now=now,
        user_id=getattr(user, "id", None),
        installation_id=getattr(installation, "id", None),
        code_digest=digest,
        source=source,
    )

    unavailable = host is None or host.disabled_at is not None
    self_pairing = host is not None and host.host_installation_id == installation.id
    if unavailable or self_pairing:
        record_audit(
            db,
            event_type="pair.requested",
            outcome="denied",
            now=now,
            subject_type="pair_request",
            subject_id=None,
            actor_user_id=getattr(user, "id", None),
            actor_installation_id=getattr(installation, "id", None),
            host_id=None if host is None else host.id,
            detail={"method": method, "reason": "unavailable"},
        )
        raise _unavailable()

    # A grant may only be minted for a host that is actually present.  The
    # password path creates the grant immediately, so an offline host must be
    # refused here with the same opaque error as an unknown code.  Presence is
    # not enough on its own: the host installation and its owner may have been
    # revoked or disabled while still heartbeatting, and must lose.
    if method == "password":
        blocked_reason = None
        if current.require_host_online_for_password and not host_is_online(
            host, now=now, current=current
        ):
            blocked_reason = "host_offline"
        else:
            from kanade.persistence.identity import Installation, User

            host_installation = db.get(Installation, host.host_installation_id)
            host_owner = db.get(User, host.owner_id)
            problem = _principal_problem(host_owner, host_installation, expected_role="host")
            if problem is not None:
                blocked_reason = f"host_{problem}"
            elif host.disabled_at is not None:
                blocked_reason = "host_disabled"
        if blocked_reason is not None:
            record_audit(
                db,
                event_type="pair.password_failed",
                outcome="denied",
                now=now,
                subject_type="host",
                subject_id=host.id,
                actor_user_id=getattr(user, "id", None),
                actor_installation_id=getattr(installation, "id", None),
                host_id=host.id,
                detail={"reason": blocked_reason},
            )
            raise _unavailable()

    existing_pending = _pending_request(
        db, host_id=host.id, client_installation_id=installation.id
    )

    if method == "password":
        if not host.add_password_hash:
            record_audit(
                db,
                event_type="pair.password_failed",
                outcome="denied",
                now=now,
                subject_type="host",
                subject_id=host.id,
                actor_user_id=user.id,
                actor_installation_id=installation.id,
                host_id=host.id,
                detail={"reason": "no_add_password"},
            )
            raise _unavailable()

        if not password_attempts_remaining(db, current=current, now=now, code_digest=digest):
            record_audit(
                db,
                event_type="pair.password_failed",
                outcome="denied",
                now=now,
                subject_type="host",
                subject_id=host.id,
                actor_user_id=user.id,
                actor_installation_id=installation.id,
                host_id=host.id,
                detail={"reason": "locked_out"},
            )
            raise _unavailable()

        if not verify_add_password(host.add_password_hash, password):
            record_password_failure(db, current=current, now=now, code_digest=digest)
            record_audit(
                db,
                event_type="pair.password_failed",
                outcome="denied",
                now=now,
                subject_type="host",
                subject_id=host.id,
                actor_user_id=user.id,
                actor_installation_id=installation.id,
                host_id=host.id,
                detail={"reason": "password_mismatch"},
            )
            raise _unavailable()

        if existing_pending is not None:
            request, grant = _approve_request(
                db,
                request=existing_pending,
                host=host,
                now=now,
                method_note="password",
                actor_installation_id=None,
            )
            return PairRequestOutcome(request=request, created=False, grant=grant)

        request = _insert_request(
            db,
            host=host,
            user=user,
            installation=installation,
            method="password",
            idempotency_key=idempotency_key,
            now=now,
            ttl_seconds=current.password_ttl_seconds,
        )
        request, grant = _approve_request(
            db,
            request=request,
            host=host,
            now=now,
            method_note="password",
            actor_installation_id=None,
        )
        return PairRequestOutcome(request=request, created=True, grant=grant)

    # method == "confirm"
    if existing_pending is not None:
        return PairRequestOutcome(request=existing_pending, created=False, grant=None)

    remaining = cooldown_remaining(
        db, host_id=host.id, client_installation_id=installation.id, now=now
    )
    if remaining > 0:
        raise PairingError(
            "cooldown",
            "A confirmation request was just raised for this host. Try again shortly.",
            http_status=429,
            retry_after=remaining,
            persist_state=True,
        )

    request = _insert_request(
        db,
        host=host,
        user=user,
        installation=installation,
        method="confirm",
        idempotency_key=idempotency_key,
        now=now,
        ttl_seconds=current.confirm_ttl_seconds,
    )
    start_cooldown(
        db,
        host_id=host.id,
        client_installation_id=installation.id,
        seconds=current.cooldown_seconds,
        now=now,
        last_request_id=request.id,
    )
    record_audit(
        db,
        event_type="pair.requested",
        outcome="success",
        now=now,
        subject_type="pair_request",
        subject_id=request.id,
        actor_user_id=user.id,
        actor_installation_id=installation.id,
        host_id=host.id,
        detail={"method": "confirm", "expires_at": request.expires_at},
    )
    enqueue_event(
        db,
        type=EVENT_PAIR_REQUESTED,
        installation_id=host.host_installation_id,
        now=now,
        object_id=request.id,
        host_id=host.id,
        payload={
            "request_id": request.id,
            "host_id": host.id,
            "nonce": request.nonce,
            "method": request.method,
            "expires_at": request.expires_at,
            "requester_login": getattr(user, "login_norm", None),
            "client_installation_id": installation.id,
            "client_label": getattr(installation, "label", None),
            "client_key_fingerprint": public_key_fingerprint(
                getattr(installation, "public_key", None)
            ),
            "client_key_version": getattr(installation, "key_version", None),
        },
        expires_at=request.expires_at,
    )
    return PairRequestOutcome(request=request, created=True, grant=None)


def _insert_request(
    db: Session,
    *,
    host: Host,
    user: Any,
    installation: Any,
    method: str,
    idempotency_key: str | None,
    now: int,
    ttl_seconds: int,
) -> PairRequest:
    request = PairRequest(
        id=_new_id(),
        host_id=host.id,
        requester_user_id=user.id,
        client_installation_id=installation.id,
        method=method,
        nonce=secrets.token_urlsafe(24),
        state="pending",
        created_at=now,
        expires_at=now + max(1, int(ttl_seconds)),
        decided_at=None,
        decided_by_installation_id=None,
        idempotency_key=idempotency_key,
    )
    try:
        with db.begin_nested():
            db.add(request)
            db.flush()
    except IntegrityError:
        # Either the idempotency key or the single-pending index fired.
        if idempotency_key:
            replay = _request_by_idempotency_key(
                db,
                client_installation_id=installation.id,
                idempotency_key=idempotency_key,
            )
            if replay is not None:
                return replay
        pending = _pending_request(
            db, host_id=host.id, client_installation_id=installation.id
        )
        if pending is not None:
            return pending
        raise PairingError(
            "request_conflict", "A conflicting pairing request already exists.", http_status=409
        )
    return request


def approve_pair_request(
    db: Session,
    *,
    request_id: str,
    host: Host,
    host_installation: Any,
    nonce: str,
    proof: str,
    actor_installation_id: str,
    now: int,
    current: PairingPolicy | None = None,
) -> tuple[PairRequest, Grant]:
    """Host-side approval: verify signature, consume nonce, create the grant."""

    current = current or policy()
    request = _load_request_for_host(db, request_id=request_id, host=host, for_update=True)
    if request.state != "pending":
        raise PairingError(
            "request_conflict", "This pairing request was already decided.", http_status=409
        )
    if request.expires_at <= now:
        db.execute(
            update(PairRequest)
            .where(PairRequest.id == request.id, PairRequest.state == "pending")
            .values(state="expired", decided_at=now)
        )
        raise PairingError(
            "request_expired",
            "This pairing request has expired.",
            http_status=410,
            persist_state=True,
        )
    if not nonce or not hmac.compare_digest(str(nonce), str(request.nonce)):
        # Stale notification or a replayed decision body: never approve.
        raise PairingError(
            "stale_request",
            "This pairing notification is no longer current.",
            http_status=409,
        )

    # Presence gate on the decision path too: a signature proves key possession,
    # not that the machine is currently there.  An approval that arrives while
    # the host installation has no fresh heartbeat must not mint a grant
    # (PLAN section 3: an offline host cannot authorize a new client).
    if current.require_host_online_for_decision and not host_is_online(
        host, now=now, current=current
    ):
        record_audit(
            db,
            event_type="pair.approved",
            outcome="denied",
            now=now,
            subject_type="pair_request",
            subject_id=request.id,
            actor_user_id=request.requester_user_id,
            actor_installation_id=actor_installation_id,
            host_id=host.id,
            detail={"reason": "host_offline"},
        )
        raise PairingError(
            "host_offline",
            "The host is offline; connect it and decide again while the request is still valid.",
            http_status=409,
            persist_state=True,
        )

    message = decision_message(
        request_id=request.id,
        nonce=request.nonce,
        decision="approve",
        installation_id=host_installation.id,
        expires_at=request.expires_at,
        host_id=host.id,
    )
    if not verify_decision_proof(
        public_key=getattr(host_installation, "public_key", None), message=message, proof=proof
    ):
        record_audit(
            db,
            event_type="pair.approved",
            outcome="denied",
            now=now,
            subject_type="pair_request",
            subject_id=request.id,
            actor_user_id=request.requester_user_id,
            actor_installation_id=actor_installation_id,
            host_id=host.id,
            detail={"reason": "invalid_proof"},
        )
        raise PairingError(
            "invalid_proof",
            "The decision proof is not valid.",
            http_status=403,
            persist_state=True,
        )

    return _approve_request(
        db,
        request=request,
        host=host,
        now=now,
        method_note="host_confirm",
        actor_installation_id=actor_installation_id,
    )


def _load_request_for_host(
    db: Session, *, request_id: str, host: Host, for_update: bool = False
) -> PairRequest:
    stmt = select(PairRequest).where(
        PairRequest.id == request_id, PairRequest.host_id == host.id
    )
    if for_update:
        stmt = stmt.with_for_update()
    request = db.execute(stmt).scalar_one_or_none()
    if request is None:
        raise PairingError("not_found", "Pairing request not found.", http_status=404)
    return request


def decide_pair_request(
    db: Session,
    *,
    request_id: str,
    host: Host,
    host_installation: Any,
    decision: str,
    nonce: str,
    proof: str,
    actor_installation_id: str,
    now: int,
    current: PairingPolicy | None = None,
) -> tuple[PairRequest, Grant | None]:
    """Apply a host decision (``approve`` or ``deny``) exactly once."""

    current = current or policy()
    if decision not in ("approve", "deny"):
        raise PairingError(
            "invalid_request", "decision must be 'approve' or 'deny'.", http_status=422
        )
    if decision == "approve":
        request, grant = approve_pair_request(
            db,
            request_id=request_id,
            host=host,
            host_installation=host_installation,
            nonce=nonce,
            proof=proof,
            actor_installation_id=actor_installation_id,
            now=now,
            current=current,
        )
        return request, grant

    request = _load_request_for_host(db, request_id=request_id, host=host, for_update=True)
    if request.state != "pending":
        raise PairingError(
            "request_conflict", "This pairing request was already decided.", http_status=409
        )
    if request.expires_at <= now:
        db.execute(
            update(PairRequest)
            .where(PairRequest.id == request.id, PairRequest.state == "pending")
            .values(state="expired", decided_at=now)
        )
        raise PairingError(
            "request_expired",
            "This pairing request has expired.",
            http_status=410,
            persist_state=True,
        )
    if not nonce or not hmac.compare_digest(str(nonce), str(request.nonce)):
        raise PairingError(
            "stale_request", "This pairing notification is no longer current.", http_status=409
        )

    message = decision_message(
        request_id=request.id,
        nonce=request.nonce,
        decision="deny",
        installation_id=host_installation.id,
        expires_at=request.expires_at,
        host_id=host.id,
    )
    if not verify_decision_proof(
        public_key=getattr(host_installation, "public_key", None), message=message, proof=proof
    ):
        record_audit(
            db,
            event_type="pair.denied",
            outcome="denied",
            now=now,
            subject_type="pair_request",
            subject_id=request.id,
            actor_user_id=request.requester_user_id,
            actor_installation_id=actor_installation_id,
            host_id=host.id,
            detail={"reason": "invalid_proof"},
        )
        raise PairingError(
            "invalid_proof",
            "The decision proof is not valid.",
            http_status=403,
            persist_state=True,
        )

    result = db.execute(
        update(PairRequest)
        .where(
            PairRequest.id == request.id,
            PairRequest.state == "pending",
            PairRequest.expires_at > now,
        )
        .values(state="denied", decided_at=now, decided_by_installation_id=actor_installation_id)
    )
    if int(result.rowcount or 0) != 1:
        raise PairingError(
            "request_conflict", "This pairing request was already decided.", http_status=409
        )
    db.refresh(request)
    record_audit(
        db,
        event_type="pair.denied",
        outcome="denied",
        now=now,
        subject_type="pair_request",
        subject_id=request.id,
        actor_user_id=request.requester_user_id,
        actor_installation_id=actor_installation_id,
        host_id=host.id,
        detail={"method": request.method},
    )
    enqueue_event(
        db,
        type=EVENT_PAIR_DECIDED,
        installation_id=request.client_installation_id,
        now=now,
        object_id=request.id,
        host_id=host.id,
        payload={
            "request_id": request.id,
            "state": request.state,
            "grant_id": None,
            "host_id": host.id,
            "decided_at": request.decided_at,
        },
        expires_at=None,
    )
    return request, None


def cancel_pair_request(
    db: Session, *, request_id: str, user: Any, installation: Any, now: int
) -> PairRequest:
    """Requester-side cancellation of a still-pending request."""

    request = db.execute(
        select(PairRequest)
        .where(
            PairRequest.id == request_id,
            PairRequest.requester_user_id == getattr(user, "id", None),
            PairRequest.client_installation_id == getattr(installation, "id", None),
        )
        .with_for_update()
    ).scalar_one_or_none()
    if request is None:
        raise PairingError("not_found", "Pairing request not found.", http_status=404)
    if request.state == "cancelled":
        return request
    if request.state != "pending":
        raise PairingError(
            "request_conflict", "This pairing request was already decided.", http_status=409
        )
    result = db.execute(
        update(PairRequest)
        .where(PairRequest.id == request.id, PairRequest.state == "pending")
        .values(state="cancelled", decided_at=now)
    )
    if int(result.rowcount or 0) != 1:
        raise PairingError(
            "request_conflict", "This pairing request was already decided.", http_status=409
        )
    db.refresh(request)
    host = db.execute(select(Host).where(Host.id == request.host_id)).scalar_one_or_none()
    record_audit(
        db,
        event_type="pair.cancelled",
        outcome="success",
        now=now,
        subject_type="pair_request",
        subject_id=request.id,
        actor_user_id=getattr(user, "id", None),
        actor_installation_id=getattr(installation, "id", None),
        host_id=request.host_id,
    )
    if host is not None:
        enqueue_event(
            db,
            type=EVENT_PAIR_DECIDED,
            installation_id=host.host_installation_id,
            now=now,
            object_id=request.id,
            host_id=host.id,
            payload={"request_id": request.id, "state": request.state, "grant_id": None},
            expires_at=None,
        )
    return request


def _load_users_and_installations(
    db: Session, requests: Sequence[PairRequest]
) -> tuple[dict[str, Any], dict[str, Any]]:
    user_ids = {request.requester_user_id for request in requests}
    installation_ids = {request.client_installation_id for request in requests}
    users: dict[str, Any] = {}
    installations: dict[str, Any] = {}
    if user_ids:
        from kanade.persistence.identity import User

        for row in db.execute(select(User).where(User.id.in_(user_ids))).scalars():
            users[row.id] = row
    if installation_ids:
        from kanade.persistence.identity import Installation

        for row in db.execute(
            select(Installation).where(Installation.id.in_(installation_ids))
        ).scalars():
            installations[row.id] = row
    return users, installations


def list_host_pair_requests(
    db: Session,
    *,
    host: Host,
    now: int,
    state: str | None = "pending",
    since: int | None = None,
) -> list[PairRequestDetail]:
    """Pending (by default) requests for a host, for offline recovery."""

    expire_stale_requests(db, now=now)
    stmt = select(PairRequest).where(PairRequest.host_id == host.id)
    if state:
        if state not in PAIR_REQUEST_STATES:
            raise PairingError(
                "invalid_request", f"state must be one of {', '.join(PAIR_REQUEST_STATES)}.",
                http_status=422,
            )
        stmt = stmt.where(PairRequest.state == state)
    if since is not None:
        stmt = stmt.where(PairRequest.created_at >= int(since))
    rows = (
        db.execute(stmt.order_by(PairRequest.created_at.asc()).limit(100)).scalars().all()
    )
    users, installations = _load_users_and_installations(db, rows)
    return [
        PairRequestDetail(
            request=row,
            host=host,
            requester=users.get(row.requester_user_id),
            requester_installation=installations.get(row.client_installation_id),
        )
        for row in rows
    ]


def get_pair_request_detail(
    db: Session, *, request: PairRequest, now: int
) -> PairRequestDetail:
    users, installations = _load_users_and_installations(db, [request])
    host = db.execute(select(Host).where(Host.id == request.host_id)).scalar_one_or_none()
    grant = None
    if request.state == "approved":
        grant = db.execute(
            select(Grant).where(Grant.source_request_id == request.id)
        ).scalar_one_or_none()
        if grant is None:
            grant = _active_grant(
                db,
                host_id=request.host_id,
                user_id=request.requester_user_id,
                client_installation_id=request.client_installation_id,
            )
        if grant is not None and grant.revoked_at is not None:
            grant = None
    return PairRequestDetail(
        request=request,
        host=host,
        requester=users.get(request.requester_user_id),
        requester_installation=installations.get(request.client_installation_id),
        grant=grant,
    )


def describe_pair_request(
    detail: PairRequestDetail, *, include_nonce: bool
) -> dict[str, Any]:
    """Shape one request for the API (never includes secrets)."""

    request = detail.request
    payload: dict[str, Any] = {
        "id": request.id,
        "host_id": request.host_id,
        "host_display_name": None if detail.host is None else detail.host.display_name,
        "method": request.method,
        "state": request.state,
        "created_at": request.created_at,
        "expires_at": request.expires_at,
        "decided_at": request.decided_at,
        "requester_user_id": request.requester_user_id,
        "client_installation_id": request.client_installation_id,
        "grant_id": None if detail.grant is None else detail.grant.id,
        "idempotency_key": request.idempotency_key,
    }
    if include_nonce:
        payload["nonce"] = request.nonce
    if detail.requester is not None:
        payload["requester_login"] = getattr(detail.requester, "login_norm", None)
    if detail.requester_installation is not None:
        payload["client_label"] = getattr(detail.requester_installation, "label", None)
        payload["client_key_fingerprint"] = public_key_fingerprint(
            getattr(detail.requester_installation, "public_key", None)
        )
        payload["client_key_version"] = getattr(
            detail.requester_installation, "key_version", None
        )
        payload["client_installation_revoked"] = (
            getattr(detail.requester_installation, "revoked_at", None) is not None
        )
    return payload


# ---------------------------------------------------------------------------
# Grants
# ---------------------------------------------------------------------------


def load_grant(db: Session, grant_id: str, *, for_update: bool = False) -> Grant:
    stmt = select(Grant).where(Grant.id == grant_id)
    if for_update:
        stmt = stmt.with_for_update()
    grant = db.execute(stmt).scalar_one_or_none()
    if grant is None:
        raise PairingError("not_found", "Authorization not found.", http_status=404)
    return grant


def _close_grant_sessions(db: Session, grant_id: str, *, now: int) -> tuple[int, str | None]:
    """Ask the session lane to tear down live sessions for a grant.

    ``kanade.domain.turn.close_grant_sessions`` (re-exported by the sessions API
    lane) closes every open session of the grant, burns its unused tickets and
    queues ``session.closed`` events.  It runs inside *this* transaction, after
    the grant row was locked and revoked, and must not commit.

    Failure policy: an *import* failure is tolerated (the lane may not be
    installed) and degrades to "lease expiry is the backstop".  An exception
    raised *inside* the callback is **not** swallowed: it may have left the
    transaction in a failed state, and committing a half-closed session set
    would be worse than failing the whole revocation.  The caller's rollback
    then leaves the grant un-revoked, so the operator can retry cleanly.
    """

    try:
        from kanade.domain.turn import close_grant_sessions
    except ImportError:
        return 0, "sessions_unavailable"
    closed = close_grant_sessions(db, grant_id, now=now)
    if isinstance(closed, int):
        return closed, None
    try:
        return int(closed or 0), None
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return 0, "sessions_bad_return"


def revoke_grant(
    db: Session,
    *,
    grant: Grant,
    actor_user_id: str | None,
    actor_installation_id: str | None,
    reason: str,
    now: int,
) -> tuple[Grant, int, bool]:
    """Revoke a grant, notify both installations and close live sessions.

    Returns ``(grant, sessions_closed, already_revoked)``. Revocation is
    idempotent: a second call reports ``already_revoked=True`` and closes no
    further sessions.
    """

    result = db.execute(
        update(Grant)
        .where(Grant.id == grant.id, Grant.revoked_at.is_(None))
        .values(
            revoked_at=now,
            revoked_by_installation_id=actor_installation_id,
            revoke_reason=reason,
        )
    )
    db.refresh(grant)
    already_revoked = int(result.rowcount or 0) == 0
    if already_revoked:
        return grant, 0, True

    host = db.execute(select(Host).where(Host.id == grant.host_id)).scalar_one_or_none()
    host_installation_id = None if host is None else host.host_installation_id
    payload = {
        "grant_id": grant.id,
        "host_id": grant.host_id,
        "user_id": grant.user_id,
        "client_installation_id": grant.client_installation_id,
        "revoked_at": grant.revoked_at,
        "reason": reason,
    }
    for target in {grant.client_installation_id, host_installation_id}:
        if not target:
            continue
        enqueue_event(
            db,
            type=EVENT_GRANT_REVOKED,
            installation_id=target,
            now=now,
            object_id=grant.id,
            host_id=grant.host_id,
            payload=payload,
            expires_at=None,
        )

    sessions_closed, session_error = _close_grant_sessions(db, grant.id, now=now)
    record_audit(
        db,
        event_type="grant.revoked",
        outcome="success",
        now=now,
        subject_type="grant",
        subject_id=grant.id,
        actor_user_id=actor_user_id,
        actor_installation_id=actor_installation_id,
        host_id=grant.host_id,
        detail={
            "reason": reason,
            "sessions_closed": sessions_closed,
            "session_close_error": session_error,
        },
    )
    return grant, sessions_closed, False


# ---------------------------------------------------------------------------
# Devices view
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConnectionState:
    state: str = "unknown"
    lease_until: int | None = None


def _connection_session_model() -> Any | None:
    try:
        from kanade.persistence import sessions as sessions_persistence

        return getattr(sessions_persistence, "ConnectionSession", None)
    except Exception:
        return None


def connection_states(
    db: Session, grant_ids: Sequence[str], *, now: int
) -> dict[str, ConnectionState]:
    """Read-only connection status per grant from the session lane's table.

    Returns ``state="unknown"`` when the session lane is not installed, so the
    devices view never fabricates a "connected" claim. Native Sunshine pairing is
    always reported as unknown by Kanade (PLAN.md section 3: the two states are
    separate and the cloud cannot observe the native one).
    """

    if not grant_ids:
        return {}
    model = _connection_session_model()
    if model is None:
        return {}
    try:
        with db.begin_nested():
            rows = (
                db.execute(select(model).where(model.grant_id.in_(list(grant_ids))))
                .scalars()
                .all()
            )
    except SQLAlchemyError:
        return {}

    result: dict[str, ConnectionState] = {}
    for row in rows:
        grant_id = getattr(row, "grant_id", None)
        if not grant_id:
            continue
        lease_until = getattr(row, "lease_until", None)
        closed_at = getattr(row, "closed_at", None)
        state = getattr(row, "state", None)
        if closed_at is not None or state in ("closed", "revoked", "declined"):
            candidate = ConnectionState(state="inactive", lease_until=lease_until)
        elif lease_until is not None and int(lease_until) > now:
            candidate = ConnectionState(state="active", lease_until=int(lease_until))
        else:
            candidate = ConnectionState(state="inactive", lease_until=lease_until)
        previous = result.get(grant_id)
        if previous is None or (candidate.state == "active" and previous.state != "active"):
            result[grant_id] = candidate
        elif candidate.state == "active" and previous.state == "active":
            result[grant_id] = ConnectionState(
                state="active",
                lease_until=max(filter(None, [previous.lease_until, candidate.lease_until]), default=None),
            )
    return result


def list_devices(
    db: Session,
    *,
    user: Any,
    installation: Any,
    now: int,
    current: PairingPolicy | None = None,
) -> dict[str, Any]:
    """``GET /devices`` payload: my hosts plus *this installation's* grants.

    Two deliberately separate views:

    * ``hosts`` -- hosts this user owns, each with the full list of clients
      authorized on it (that is the owner's own audit view, so it spans other
      users' installations);
    * ``devices`` -- authorizations usable by the **calling installation only**.
      An authorization belongs to a specific credential; a new computer must not
      see, list or inherit what another computer was granted (PLAN section 3:
      a grant binds *user + client installation + host*).

    No metadata from another account leaks through ``devices``: the query is
    keyed on ``client_installation_id``, not on ``user_id`` alone.
    """

    current = current or policy()
    from kanade.persistence.identity import Installation

    installation_id = getattr(installation, "id", None)
    user_id = getattr(user, "id", None)

    hosts = db.execute(
        select(Host).where(Host.owner_id == user_id).order_by(Host.created_at)
    ).scalars().all()
    host_ids = [host.id for host in hosts]
    from sqlalchemy.orm import aliased

    client_device = aliased(Installation)
    host_device = aliased(Installation)
    live_grants = (
        select(Grant)
        .join(Host, Host.id == Grant.host_id)
        .join(client_device, client_device.id == Grant.client_installation_id)
        .join(host_device, host_device.id == Host.host_installation_id)
        .where(Grant.revoked_at.is_(None), client_device.revoked_at.is_(None), host_device.revoked_at.is_(None))
    )

    # Owner view: every active grant on my hosts, whoever it belongs to.
    grants_for_hosts: dict[str, list[Grant]] = {host_id: [] for host_id in host_ids}
    if host_ids:
        for grant in db.execute(
            live_grants.where(Grant.host_id.in_(host_ids))
            .order_by(Grant.issued_at)
        ).scalars():
            grants_for_hosts.setdefault(grant.host_id, []).append(grant)

    # Device view: only grants bound to *this* installation.
    my_grants = (
        db.execute(
            live_grants.where(Grant.client_installation_id == installation_id)
            .order_by(Grant.issued_at)
        )
        .scalars()
        .all()
        if installation_id
        else []
    )

    # Labels/fingerprints are needed for both views: the owner's own host lists
    # *other* users' installations too, so collect ids from both sources.
    client_installation_ids = {grant.client_installation_id for grant in my_grants}
    for grants in grants_for_hosts.values():
        client_installation_ids.update(grant.client_installation_id for grant in grants)
    client_installations: dict[str, Any] = {}
    if client_installation_ids:
        for row in db.execute(
            select(Installation).where(Installation.id.in_(client_installation_ids))
        ).scalars():
            client_installations[row.id] = row

    all_grants = [grant for grants in grants_for_hosts.values() for grant in grants]
    states = connection_states(db, [grant.id for grant in all_grants + list(my_grants)], now=now)

    pending_counts: dict[str, int] = {}
    expire_stale_requests(db, now=now)
    if host_ids:
        for host_id, count in db.execute(
            select(PairRequest.host_id, sa.func.count())
            .where(PairRequest.host_id.in_(host_ids), PairRequest.state == "pending")
            .group_by(PairRequest.host_id)
        ).all():
            pending_counts[host_id] = int(count)

    def online(last_seen_at: int | None) -> bool:
        return last_seen_at is not None and (now - int(last_seen_at)) <= current.online_window_seconds

    host_payloads = []
    for host in hosts:
        host_grants = grants_for_hosts.get(host.id, [])
        host_payloads.append(
            {
                "id": host.id,
                "display_name": host.display_name,
                "code_version": host.code_version,
                "add_password_set": host.add_password_hash is not None,
                "created_at": host.created_at,
                "last_seen_at": host.last_seen_at,
                "online": online(host.last_seen_at),
                "disabled_at": host.disabled_at,
                "pending_requests": pending_counts.get(host.id, 0),
                "authorized_clients": [
                    {
                        "grant_id": grant.id,
                        "user_id": grant.user_id,
                        "client_installation_id": grant.client_installation_id,
                        "client_label": getattr(
                            client_installations.get(grant.client_installation_id), "label", None
                        ),
                        "client_key_fingerprint": public_key_fingerprint(
                            getattr(
                                client_installations.get(grant.client_installation_id),
                                "public_key",
                                None,
                            )
                        ),
                        "issued_at": grant.issued_at,
                    }
                    for grant in host_grants
                ],
                "active_grants": len(host_grants),
            }
        )

    host_names = {host.id: host.display_name for host in hosts}
    missing_host_ids = {
        grant.host_id for grant in my_grants if grant.host_id not in host_names
    }
    if missing_host_ids:
        for host in db.execute(select(Host).where(Host.id.in_(missing_host_ids))).scalars():
            host_names[host.id] = host.display_name

    device_payloads = []
    for grant in my_grants:
        state = states.get(grant.id, ConnectionState())
        device_payloads.append(
            {
                "grant_id": grant.id,
                "host_id": grant.host_id,
                "host_display_name": host_names.get(grant.host_id),
                "scope": grant.scope,
                "issued_at": grant.issued_at,
                # The caller's own installation id is always its own; kept for
                # symmetry with the session API and to make the binding explicit.
                "client_installation_id": grant.client_installation_id,
                "current_installation": True,
                "connection_state": state.state,
                "lease_until": state.lease_until,
                # Kanade cannot observe the native Sunshine trust state.
                "native_pairing": "unknown",
            }
        )

    return {
        "current_installation_id": getattr(installation, "id", None),
        "server_time": now,
        "hosts": host_payloads,
        "devices": device_payloads,
    }
