"""Session authorization glue, revocation fan-out and TURN credential signing.

This module owns the *policy* half of the sessions lane; the row locking and
state machine live in :mod:`kanade.persistence.sessions`.

Two responsibilities:

1. **Revocation fan-out.** :func:`close_grant_sessions` is the hook the pairing /
   grants lane calls inside its own transaction when a grant is revoked, a host
   is disabled or an installation is re-keyed.  It closes every open session of
   that grant and burns unused tickets, so a revoked grant can never be extended
   by a lease renewal (PLAN ④A: revocation has a bounded, enforced effect).

2. **TURN credential signing.** coturn ``use-auth-secret`` credentials::

       username   = "<expiry unix seconds>:<random alias>"
       credential = Base64(HMAC-SHA1(node shared secret, username))

   The HMAC-SHA1 is a coturn compatibility algorithm only.  It is **not** used
   for password storage or for any new device signature.

Credential lifetime and what it does *not* mean
-----------------------------------------------
* Default lifetime is 10 minutes (PLAN section 4), independent of the 90s
  session lease.  A long session fetches a fresh credential; a short lease must
  not force a mid-stream re-allocation.
* A credential expiring is **not** an allocation teardown signal, and this API
  cannot reclaim a live allocation.  Only coturn's own timers do that.  Revoking
  a *grant* is enforced separately by the sidecar lease (PLAN section 10).
* Live authorization is rechecked at issuance by the API handler; the
  credential is never a substitute for a valid grant.
* STUN-only deployments return URLs with no credential.  No credential means no
  relay, not a refused request.

Secrets by controlled reference only
------------------------------------
No database column, no API response and no error message ever carries a shared
secret.  ``ice_servers.secret_ref`` is a *name*; the value is read from the
process environment key ``KANADE_TURN_SECRET_<REF>`` with ``<REF>`` restricted
to ``[A-Z0-9_]{1,48}``.  Resolving anything else -- or reading a name the service
did not validate -- is refused, so the API can never be used to disclose an
arbitrary environment variable.

No data plane
-------------
Nothing here opens a socket, gathers a candidate, allocates a relay or touches
media.  The API only *signs a credential*; the sidecars and coturn own the data
plane (PLAN section 2).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from kanade.persistence import sessions as sessions_repo
from kanade.persistence.sessions import (
    ConnectionSession,
    ControlPlaneError,
    IceServer,
    SESSION_STATE_ACTIVE,
    SESSION_STATE_OFFERED,
    session_snapshot,
)

__all__ = [
    "TurnError",
    "TURN_SECRET_ENV_PREFIX",
    "TURN_CREDENTIAL_TTL_SECONDS",
    "SECRET_REF_PATTERN",
    "validate_secret_ref",
    "secret_env_name",
    "resolve_secret",
    "turn_username",
    "turn_credential",
    "signed_turn_credentials",
    "select_turn_server",
    "list_enabled_servers",
    "list_all_servers",
    "secret_is_configured",
    "ice_credentials_payload",
    "close_grant_sessions",
    "close_sessions_for_installation",
    "describe_session",
    "REASON_GRANT_REVOKED",
    "REASON_HOST_DISABLED",
    "REASON_INSTALLATION_REVOKED",
]

#: Prefix of the only environment namespace this service reads for TURN.
TURN_SECRET_ENV_PREFIX = "KANADE_TURN_SECRET_"

#: Preferred credential lifetime (PLAN section 4: "10 minutes").
TURN_CREDENTIAL_TTL_SECONDS = 600

#: Shared secrets come from the environment; guard the minimum useful length.
MIN_SECRET_BYTES = 16

#: A secret reference is a *name*, never a value: uppercase alnum + underscore.
SECRET_REF_PATTERN = re.compile(r"^[A-Z0-9_]{1,48}$")

REASON_GRANT_REVOKED = "grant_revoked"
REASON_HOST_DISABLED = "host_disabled"
REASON_INSTALLATION_REVOKED = "installation_revoked"

#: Refusal codes specific to TURN signing (mapped to the API error envelope).
ERR_SECRET_REF_INVALID = "secret_ref_invalid"
ERR_SECRET_UNCONFIGURED = "turn_secret_unconfigured"
ERR_ICE_SERVER_NOT_FOUND = "ice_server_not_found"
ERR_ICE_SERVER_INVALID = "ice_server_invalid"
ERR_NO_TURN_SERVER = "no_turn_server_available"
ERR_ADMIN_REQUIRED = "admin_required"


class TurnError(ControlPlaneError):
    """Refused TURN/ICE administration or signing action."""

    http_status = 400


# --------------------------------------------------------------------------- #
# Secret resolution -- controlled env references only
# --------------------------------------------------------------------------- #


def validate_secret_ref(secret_ref: str) -> str:
    """Validate a ``secret_ref`` name and return it unchanged.

    Rejects anything that is not ``[A-Z0-9_]{1,48}``: no ``=``, no ``/``, no
    path separators, no lowercase, no leading digits-only ambiguity.  This is
    what stops the API from becoming a general environment-variable reader.
    """

    if not isinstance(secret_ref, str):
        raise TurnError(ERR_SECRET_REF_INVALID, "secret_ref must be a string")
    if not SECRET_REF_PATTERN.fullmatch(secret_ref):
        raise TurnError(
            ERR_SECRET_REF_INVALID,
            "secret_ref must match [A-Z0-9_]{1,48}",
        )
    return secret_ref


def secret_env_name(secret_ref: str) -> str:
    """Environment key holding the shared secret for ``secret_ref``."""

    return TURN_SECRET_ENV_PREFIX + validate_secret_ref(secret_ref)


def resolve_secret(secret_ref: str, *, environ: Optional[Dict[str, str]] = None) -> bytes:
    """Read the node shared secret for a *validated* reference.

    Returns the secret bytes.  The raised error names only the environment
    variable (a controlled reference), never a value, and never the surrounding
    environment.
    """

    env_name = secret_env_name(secret_ref)
    source = os.environ if environ is None else environ
    raw = source.get(env_name)
    if raw is None:
        raise TurnError(
            ERR_SECRET_UNCONFIGURED,
            f"TURN shared secret {env_name} is not configured",
            http_status=503,
        )
    value = raw.encode("utf-8")
    if len(value) < MIN_SECRET_BYTES:
        raise TurnError(
            ERR_SECRET_UNCONFIGURED,
            f"TURN shared secret {env_name} is too short",
            http_status=503,
        )
    return value


# --------------------------------------------------------------------------- #
# coturn REST credentials
# --------------------------------------------------------------------------- #


def turn_username(expires_at: int, alias: Optional[str] = None) -> str:
    """``"<expiry unix seconds>:<random alias>"`` per coturn ``use-auth-secret``."""

    token = alias if alias is not None else secrets.token_hex(8)
    if ":" in token or not token:
        raise TurnError(ERR_SECRET_REF_INVALID, "TURN alias must be non-empty and colon-free")
    return f"{int(expires_at)}:{token}"


def turn_credential(secret: bytes, username: str) -> str:
    """``Base64(HMAC-SHA1(secret, username))`` -- coturn compatibility only."""

    digest = hmac.new(secret, username.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def signed_turn_credentials(
    secret: bytes,
    *,
    ttl_seconds: int = TURN_CREDENTIAL_TTL_SECONDS,
    alias: Optional[str] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Build one coturn credential triple: ``username``/``credential``/expiry."""

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    ttl = int(ttl_seconds)
    if ttl <= 0 or ttl > 24 * 60 * 60:
        raise TurnError(ERR_ICE_SERVER_INVALID, "credential lifetime out of range")
    expires_at = stamp + ttl
    username = turn_username(expires_at, alias=alias)
    return {
        "username": username,
        "credential": turn_credential(secret, username),
        "expires_at": expires_at,
    }


# --------------------------------------------------------------------------- #
# ICE node selection
# --------------------------------------------------------------------------- #


def _server_priority(server: IceServer) -> Tuple[int, str]:
    return (int(server.priority), str(server.id))


def list_enabled_servers(db: Session) -> List[IceServer]:
    """Enabled nodes, highest priority first (used for signing)."""

    stmt = (
        select(IceServer)
        .where(IceServer.enabled.is_(True))
        .order_by(IceServer.priority.asc(), IceServer.id.asc())
    )
    return list(db.execute(stmt).scalars())


def list_all_servers(db: Session) -> List[IceServer]:
    """Every node including disabled ones (administration view only)."""

    stmt = select(IceServer).order_by(IceServer.priority.asc(), IceServer.id.asc())
    return list(db.execute(stmt).scalars())


def secret_is_configured(secret_ref: Optional[str]) -> bool:
    """Whether the API process has the referenced secret available.

    Reports a *boolean* only: the presence of a controlled environment key.  The
    value is never read, compared or returned here.
    """

    if not secret_ref:
        return False
    try:
        env_name = secret_env_name(secret_ref)
    except ControlPlaneError:
        return False
    raw = os.environ.get(env_name)
    return bool(raw and len(raw.encode("utf-8")) >= MIN_SECRET_BYTES)


def select_turn_server(
    servers: Sequence[IceServer], *, preferred_region: Optional[str] = None
) -> Optional[IceServer]:
    """Pick the enabled TURN node to sign with.

    Selection order:

    1. nodes in ``preferred_region`` (a *hint* from the participant; there is no
       credible automatic region detection yet, so this is opt-in and never
       trusted for anything but ordering);
    2. every other node, by configured ``priority`` then id.

    Exactly one node is chosen because a coturn credential is bound to that
    node's realm key: credentials from different realms cannot be merged into a
    single ``username``/``credential`` pair, so merging them would hand the
    client a credential that silently fails on half its URLs.
    """

    candidates = [
        server
        for server in servers
        if str(getattr(server, "kind", "")).lower() == "turn"
        and getattr(server, "secret_ref", None)
    ]
    if not candidates:
        return None

    region = (preferred_region or "").strip().lower() or None

    def sort_key(server: IceServer) -> Tuple[int, Tuple[int, str]]:
        in_region = 0 if (region and str(server.region or "").lower() == region) else 1
        return (in_region, _server_priority(server))

    return min(candidates, key=sort_key)


def ice_credentials_payload(
    db: Session,
    *,
    session: Optional[ConnectionSession] = None,
    preferred_region: Optional[str] = None,
    ttl_seconds: int = TURN_CREDENTIAL_TTL_SECONDS,
    now: Optional[int] = None,
    environ: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Sign a coturn credential set for one live session.

    Shape matches PLAN section 4: ``{urls, username?, credential?, expires_at}``.

    Policy, per PLAN section 4:

    * The default lifetime is **10 minutes** (``TURN_CREDENTIAL_TTL_SECONDS``),
      not the 90s session lease.  Long sessions fetch a fresh credential; a
      credential expiring is *not* a signal to tear down the media path, and
      conversely this API is not what reclaims a coturn allocation -- only the
      TURN server's own timers do that.
    * The session alias is a **random** per-issuance value (coturn's
      ``<expiry>:<alias>`` shape), not a deterministic function of the session
      id.  A stable alias would leak a correlatable identifier to the TURN
      server for no benefit.
    * Live authorization *is* rechecked at issuance -- that happens in the API
      handler via ``authorize_session_participant`` before this function is
      called; nothing here re-derives rights from the token or the clock.

    STUN-only deployments are supported: if no enabled TURN node is configured
    but enabled STUN nodes exist, the response carries ``urls`` with no
    ``username``/``credential`` (STUN is unauthenticated).  Only a deployment
    with no usable node at all is an error.
    """

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    servers = list_enabled_servers(db)
    turn_server = select_turn_server(servers, preferred_region=preferred_region)

    stun_urls: List[str] = []
    for server in servers:
        if str(getattr(server, "kind", "")).lower() == "stun":
            stun_urls.extend(server.url_list())

    base: Dict[str, Any] = {
        "servers": [
            {
                "id": server.id,
                "kind": server.kind,
                "urls": server.url_list(),
                "region": server.region,
                "realm": server.realm,
            }
            for server in servers
        ],
    }

    if turn_server is None:
        if not stun_urls:
            raise TurnError(
                ERR_NO_TURN_SERVER,
                "no enabled STUN or TURN node is configured",
                http_status=503,
            )
        # STUN only: candidate discovery still works, relaying does not.
        return {
            **base,
            "urls": stun_urls,
            "username": None,
            "credential": None,
            "expires_at": None,
            "realm": None,
            "region": None,
            "key_version": None,
            "secret_ref": None,
            "turn_available": False,
        }

    secret = resolve_secret(turn_server.secret_ref, environ=environ)
    # Random alias, fresh per issuance (PLAN section 4 coturn REST format).
    credentials = signed_turn_credentials(secret, ttl_seconds=ttl_seconds, now=stamp)
    turn_urls = turn_server.url_list()

    return {
        **base,
        "urls": stun_urls + turn_urls,
        "username": credentials["username"],
        "credential": credentials["credential"],
        "expires_at": credentials["expires_at"],
        "realm": turn_server.realm,
        "region": turn_server.region,
        "key_version": turn_server.key_version,
        # Names only -- never the shared secret itself.
        "secret_ref": turn_server.secret_ref,
        "turn_available": True,
    }


# --------------------------------------------------------------------------- #
# Revocation fan-out
# --------------------------------------------------------------------------- #


def _close_rows(
    db: Session,
    rows: Iterable[ConnectionSession],
    *,
    reason: str,
    now: int,
) -> int:
    """Close the given sessions in ascending id order (socket-free bookkeeping).

    Delegates to the state machine's own terminator so closure is recorded
    exactly once per row, tickets are burned and both participants are notified
    -- identical to a user-initiated close, only with a different reason.
    """

    closed = 0
    for session in sorted(rows, key=lambda row: str(row.id)):
        if session.closed_at is not None:
            continue
        sessions_repo.terminate_session(
            db,
            session,
            now=now,
            state=sessions_repo.SESSION_STATE_CLOSED,
            reason=reason,
        )
        closed += 1
    return closed


def close_grant_sessions(
    db: Session,
    grant_id: str,
    *,
    reason: str = REASON_GRANT_REVOKED,
    now: Optional[int] = None,
) -> int:
    """Close every open session of a grant and burn its unused tickets.

    Called by the pairing/grants lane **inside the revoking transaction**, after
    it has locked the grant row (lock order: grant -> sessions).  Also safe to
    call with no grant row, no sessions, or sessions that are already closed.

    Does not commit, does not touch Sunshine's native trust list and does not
    delete any row: the closure is recorded so the sidecars can observe a
    bounded, auditable stop.
    """

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    if not grant_id:
        return 0
    rows = sessions_repo.list_open_sessions_for_grant(db, grant_id)
    return _close_rows(db, rows, reason=reason, now=stamp)


def close_sessions_for_installation(
    db: Session,
    installation_id: str,
    *,
    reason: str = REASON_INSTALLATION_REVOKED,
    now: Optional[int] = None,
) -> int:
    """Close sessions where ``installation_id`` is either party.

    Used when an installation is re-keyed or revoked outside the grant flow.
    """

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    if not installation_id:
        return 0
    rows = list(
        sessions_repo.list_open_sessions_for_client(db, installation_id)
    ) + list(sessions_repo.list_open_sessions_for_host(db, installation_id))
    unique: Dict[str, ConnectionSession] = {str(row.id): row for row in rows}
    return _close_rows(db, unique.values(), reason=reason, now=stamp)


# --------------------------------------------------------------------------- #
# Lease / state reporting helpers reused by the API layer
# --------------------------------------------------------------------------- #


def session_is_live(session: ConnectionSession, *, now: Optional[int] = None) -> bool:
    """Whether a row currently grants connection rights (active + lease)."""

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    return (
        session.closed_at is None
        and session.state == SESSION_STATE_ACTIVE
        and int(session.lease_until or 0) > stamp
    )


def session_is_pending(session: ConnectionSession, *, now: Optional[int] = None) -> bool:
    """Whether a row is an offer still waiting for host acceptance."""

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    return (
        session.closed_at is None
        and session.state == SESSION_STATE_OFFERED
        and int(session.offered_until or 0) > stamp
    )


def describe_session(session: ConnectionSession, *, now: Optional[int] = None) -> Dict[str, Any]:
    """Wire snapshot plus the derived live/pending flags."""

    stamp = sessions_repo.now_seconds() if now is None else int(now)
    payload = session_snapshot(session)
    payload["live"] = session_is_live(session, now=stamp)
    payload["pending"] = session_is_pending(session, now=stamp)
    return payload
