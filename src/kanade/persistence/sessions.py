"""Control-plane connection sessions, role-bound one-use tickets and ICE nodes.

Scope of this module (sessions / leases / tickets / TURN-signing lane)
---------------------------------------------------------------------
* ``connection_sessions`` -- offer, host acceptance, online lease, closure.
* ``session_tickets``     -- short lived, single use, role bound tickets.
* ``ice_servers``         -- STUN/TURN node catalogue used only to *sign*
  credentials with a coturn ``use-auth-secret`` shared secret.
* ``ice_services``        -- service-level ICE policy (default provider,
  independent STUN / Relay settings, Cloudflare ``credential_ref`` name,
  key/revision counters, read-only last-issue state).
* ``admin_web_sessions``  -- short-lived same-origin admin web sessions for the
  configuration surface only (SHA-256 digest only; never a device identity).

There is **no ICE transport here**: no sockets, no candidate gathering, no
allocation, no media, no data plane.  This module never sees a packet.

Cross-lane contract
-------------------
Layout names follow PLAN.md section 4 exactly.  Foreign keys point at the tables
declared by the identity and pairing lanes, so ``Base.metadata`` produces them
in one Alembic revision:

===============  =========================================================
``users``        ``User.id, login_norm, password_hash, role, disabled_at``
``installations````Installation.id, owner_id, role, public_key, key_version,
                 label, revoked_at, last_seen_at``
``hosts``        ``Host.id, host_installation_id, device_code_digest,
                 display_name, add_password_hash, code_version, disabled_at``
``grants``       ``Grant.id, host_id, user_id, client_installation_id, scope,
                 source_request_id, issued_at, revoked_at``
``outbox_events````OutboxEvent.id, installation_id, type, object_id,
                 created_at, expires_at`` (integer epoch seconds)
===============  =========================================================

* ids are ``str`` UUIDs, all times are integer Unix seconds.
* Handlers own the transaction: helpers here ``add``/``flush`` and never
  ``commit``.  A :class:`ControlPlaneError` carrying ``state_changed=True``
  means the caller must ``commit()`` (not roll back) before answering, because
  a transition such as "that offer expired" is part of the recorded truth.
* Error codes/messages never contain tokens, secrets or environment values.

Lock order -- identical in every lane or you get deadlocks
----------------------------------------------------------
::

    grant row  ->  installation rows (ascending id)  ->  session rows (id asc)

* The grant row is always locked **before** any session row.
* Installation rows are locked in ascending id order, which is what makes the
  "one open session per client installation / per host installation" invariant
  hold across *distinct grants* offered concurrently.
* Revoking a grant from the pairing lane must lock the grant, then call
  :func:`kanade.domain.turn.close_grant_sessions` (also re-exported as
  ``kanade.api.sessions.close_grant_sessions``) inside the same transaction.

Revocation and rekey rechecks
-----------------------------
Every session action re-validates: grant not revoked, host enabled, host and
client installations present and not revoked, grant owner present and enabled
(:func:`ensure_grant_usable`), and both installations still on the
``key_version`` snapshotted at offer time.  A rekey invalidates the session
instead of silently extending stale key material.

Ticket redemption (:func:`consume_session_ticket`) requires the full peer scope
(``session_id``, ``installation_id``, ``role``) as keyword-only arguments and
re-runs the same revalidation before spending the token, so a valid-but-held
ticket is useless after a revoke, a rekey, a session close or a lapsed lease.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    select,
    update,
)
from sqlalchemy.orm import Mapped, Session, mapped_column

from kanade.persistence.db import Base
from kanade.persistence.identity import Installation, User
from kanade.persistence.pairing import Grant, Host, OutboxEvent
from kanade.security import identity as sec_identity
from kanade.security import session_activation as activation_format
from kanade.settings import settings

__all__ = [
    "ControlPlaneError",
    "SessionError",
    "ConnectionSession",
    "SessionTicket",
    "SessionActivation",
    "IceService",
    "IceServer",
    "AdminWebSession",
    "now_seconds",
    "new_id",
    "ICE_SERVICE_DEFAULT_ID",
    "ICE_PROVIDER_COTURN",
    "ICE_PROVIDER_CLOUDFLARE",
    "ICE_PROVIDERS",
    "ICE_ISSUE_STATUS_NEVER_ISSUED",
    "ICE_ISSUE_STATUS_SUCCESS",
    "ICE_ISSUE_STATUS_FAILURE",
    "DEFAULT_STUN_FALLBACK_URL",
    "ADMIN_WEB_SESSION_TTL_SECONDS",
    "SESSION_STATE_OFFERED",
    "SESSION_STATE_ACTIVE",
    "SESSION_STATE_CLOSED",
    "SESSION_STATE_EXPIRED",
    "SESSION_STATES",
    "TICKET_ROLE_HOST",
    "TICKET_ROLE_CLIENT",
    "TICKET_ROLES",
    "EVENT_SESSION_OFFERED",
    "EVENT_SESSION_ACCEPTED",
    "EVENT_SESSION_CLOSED",
    "OFFER_TTL_SECONDS",
    "TICKET_TTL_SECONDS",
    "LEASE_TTL_SECONDS",
    "REASON_OFFER_EXPIRED",
    "REASON_LEASE_EXPIRED",
    "REASON_GRANT_REVOKED",
    "REASON_KEY_ROTATED",
    "REASON_ACTIVATION_CONFLICT",
    "REASON_ACTIVATION_MISMATCH",
    "lock_grant",
    "lock_installations",
    "lock_session",
    "get_session",
    "list_open_sessions_for_client",
    "list_open_sessions_for_host",
    "list_open_sessions_for_grant",
    "ensure_grant_usable",
    "emit_session_event",
    "emit_session_event_for_participants",
    "sweep_expired_sessions",
    "expire_if_needed",
    "offer_session",
    "accept_session",
    "issue_session_ticket",
    "consume_session_ticket",
    "activate_session",
    "current_session_for_installation",
    "get_session_activation",
    "session_activation_snapshot",
    "renew_session",
    "authorize_session_participant",
    "authorize_session_reader",
    "close_session",
    "terminate_session",
    "revoke_session_tickets",
    "hash_ticket_token",
    "hash_admin_web_token",
    "derive_admin_csrf_token",
    "issue_admin_web_session",
    "connection_state_for_installation",
    "session_snapshot",
    "registered_tables",
]

# --------------------------------------------------------------------------- #
# Tunables -- PLAN.md section 4 "adjustable first-version defaults"
# --------------------------------------------------------------------------- #

#: How long a client offer waits for the host to accept it.
OFFER_TTL_SECONDS = 60
#: Role-bound tickets are single use and short lived.
TICKET_TTL_SECONDS = 60
#: Online lease; sidecars renew about every 30s (PLAN 鈶: revocation bound).
LEASE_TTL_SECONDS = 90
#: How long a delivered-but-unread notification stays in the outbox.
EVENT_RETENTION_SECONDS = 300

SESSION_STATE_OFFERED = "offered"
SESSION_STATE_ACTIVE = "active"
SESSION_STATE_CLOSED = "closed"
SESSION_STATE_EXPIRED = "expired"
SESSION_STATES = (
    SESSION_STATE_OFFERED,
    SESSION_STATE_ACTIVE,
    SESSION_STATE_CLOSED,
    SESSION_STATE_EXPIRED,
)

TICKET_ROLE_HOST = "host"
TICKET_ROLE_CLIENT = "client"
TICKET_ROLES = (TICKET_ROLE_HOST, TICKET_ROLE_CLIENT)

# Outbox event types (PLAN section 4 WS event list; no media events exist).
EVENT_SESSION_OFFERED = "session.offered"
EVENT_SESSION_ACCEPTED = "session.accepted"
EVENT_SESSION_CLOSED = "session.closed"

REASON_OFFER_EXPIRED = "offer_expired"
REASON_LEASE_EXPIRED = "lease_expired"
REASON_GRANT_REVOKED = "grant_revoked"
REASON_KEY_ROTATED = "key_rotated"
REASON_CLIENT_CLOSED = "client_closed"
REASON_HOST_CLOSED = "host_closed"
#: A second, contradictory activation for the same role closed the session.
REASON_ACTIVATION_CONFLICT = "activation_conflict"
#: The two participants presented different channel bindings; fail closed.
REASON_ACTIVATION_MISMATCH = "activation_mismatch"

# --------------------------------------------------------------------------- #
# ICE service policy + admin web session (Kanade WebUI / Cloudflare TURN)
# --------------------------------------------------------------------------- #

#: One Kanade deployment manages exactly one service policy in this version.
ICE_SERVICE_DEFAULT_ID = "default"

#: Selectable signing providers.  ``coturn`` signs locally with a shared
#: secret; ``cloudflare`` asks Cloudflare Realtime TURN to issue credentials.
ICE_PROVIDER_COTURN = "coturn"
ICE_PROVIDER_CLOUDFLARE = "cloudflare"
ICE_PROVIDERS = (ICE_PROVIDER_COTURN, ICE_PROVIDER_CLOUDFLARE)

#: ``ice_services.last_issue_status`` vocabulary (read-only admin state).
ICE_ISSUE_STATUS_NEVER_ISSUED = "never_issued"
ICE_ISSUE_STATUS_SUCCESS = "issued"
ICE_ISSUE_STATUS_FAILURE = "issue_failed"

#: Independent STUN fallback used when a service enables STUN but has no
#: usable STUN node of its own.
DEFAULT_STUN_FALLBACK_URL = "stun:stun.cloudflare.com:3478"

#: Admin web sessions are short lived, server-side revocable same-origin
#: sessions for the configuration surface only (never for ``/v1/sessions/*``).
ADMIN_WEB_SESSION_TTL_SECONDS = 15 * 60

# Machine readable refusal codes (tests and sidecars switch on these).
ERR_GRANT_NOT_FOUND = "grant_not_found"
ERR_GRANT_MISSING = "grant_missing"
ERR_GRANT_REVOKED = "grant_revoked"
ERR_GRANT_NOT_OWNED = "grant_not_owned"
ERR_GRANT_NOT_BOUND_TO_INSTALLATION = "grant_not_bound_to_installation"
ERR_HOST_MISSING = "host_missing"
ERR_HOST_DISABLED = "host_disabled"
ERR_HOST_INSTALLATION_MISSING = "host_installation_missing"
ERR_HOST_INSTALLATION_REVOKED = "host_installation_revoked"
ERR_HOST_INSTALLATION_ROLE = "host_installation_role"
ERR_CLIENT_INSTALLATION_MISSING = "client_installation_missing"
ERR_CLIENT_INSTALLATION_REVOKED = "client_installation_revoked"
ERR_CLIENT_INSTALLATION_ROLE = "client_installation_role"
ERR_USER_MISSING = "user_missing"
ERR_USER_DISABLED = "user_disabled"
ERR_SESSION_NOT_FOUND = "session_not_found"
ERR_SESSION_ALREADY_OPEN = "session_already_open"
ERR_SESSION_ALREADY_ACCEPTED = "session_already_accepted"
ERR_SESSION_NOT_ACCEPTED = "session_not_accepted"
ERR_SESSION_CLOSED = "session_closed"
ERR_SESSION_EXPIRED = "session_expired"
ERR_SESSION_KEY_VERSION_STALE = "session_key_version_stale"
ERR_SESSION_GRANT_MISMATCH = "session_grant_mismatch"
ERR_NOT_SESSION_PARTICIPANT = "not_session_participant"
ERR_NOT_HOST_OWNER = "not_host_owner"
ERR_OFFER_EXPIRED = "offer_expired"
ERR_LEASE_EXPIRED = "lease_expired"
ERR_TICKET_INVALID = "ticket_invalid"
ERR_TICKET_ROLE_INVALID = "ticket_role_invalid"
ERR_CHANNEL_BINDING_INVALID = "channel_binding_invalid"
ERR_ACTIVATION_PROOF_INVALID = "activation_proof_invalid"
ERR_ACTIVATION_CONFLICT = "activation_conflict"
ERR_ACTIVATION_MISMATCH = "activation_mismatch"


def now_seconds() -> int:
    """Current time as integer Unix seconds.

    Every clock read in this lane goes through here so tests can freeze or jump
    time with ``monkeypatch.setattr(sessions_repo, "now_seconds", ...)``.
    """

    return int(time.time())


def new_id() -> str:
    """Opaque string UUID used for every primary key in this lane."""

    return str(uuid.uuid4())


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class ControlPlaneError(Exception):
    """Expected control-plane refusal, mapped onto the API error envelope.

    The API renders ``{"detail": {"code": ..., "message": ...}}``.  Neither
    field may ever carry a token, a secret or an environment value.
    """

    code: str = "control_error"
    http_status: int = 400
    state_changed: bool = False

    def __init__(
        self,
        code: str,
        message: Optional[str] = None,
        *,
        http_status: Optional[int] = None,
        state_changed: bool = False,
    ) -> None:
        self.code = code
        self.message = message or code
        if http_status is not None:
            self.http_status = http_status
        self.state_changed = state_changed
        super().__init__(self.message)

    def as_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message}


class SessionError(ControlPlaneError):
    """Refused session/ticket action (409 unless a subclass says otherwise)."""

    http_status = 409


# --------------------------------------------------------------------------- #
# ORM models
# --------------------------------------------------------------------------- #


class ConnectionSession(Base):
    """One Kanade connection attempt between one client and one host.

    Field names for the plan-mandated columns are exactly ``id, grant_id,
    host_key_version, client_key_version, state, lease_until, closed_at,
    route_class``; the remaining columns are the bookkeeping needed to enforce
    single-open-session, ordered locking and honest expiry reporting.

    ::

        offered --(host accept)--> active --(renew)--> active ...
        offered --(ttl|close)----> expired|closed
        active  --(lease|revoke|close|rekey)--> expired|closed
    """

    __tablename__ = "connection_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    grant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("grants.id", name="fk_connection_sessions_grant_id"),
        nullable=False, index=True,
    )
    host_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("hosts.id", name="fk_connection_sessions_host_id"),
        nullable=False, index=True,
    )
    host_installation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("installations.id", name="fk_connection_sessions_host_installation_id"),
        nullable=False,
        index=True,
    )
    client_installation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("installations.id", name="fk_connection_sessions_client_installation_id"),
        nullable=False,
        index=True,
    )
    host_key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    client_key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    state: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SESSION_STATE_OFFERED, index=True
    )
    lease_until: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    closed_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    route_class: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    client_transport: Mapped[Optional[dict]] = mapped_column(JSON(none_as_null=True), nullable=True)
    host_transport: Mapped[Optional[dict]] = mapped_column(JSON(none_as_null=True), nullable=True)

    created_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)
    offered_until: Mapped[int] = mapped_column(Integer, nullable=False)
    accepted_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    closed_reason: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    @property
    def is_open(self) -> bool:
        return self.closed_at is None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<ConnectionSession {self.id} state={self.state} "
            f"grant={self.grant_id} lease_until={self.lease_until}>"
        )


class SessionTicket(Base):
    """Role-bound single-use ticket for one session and one installation.

    Only the SHA-256 digest of the bearer token is stored (same policy as
    ``refresh_sessions.token_hash``); the plaintext exists once, in the issuing
    response body.  A ticket is valid for exactly one ``session_id`` +
    ``installation_id`` + ``role`` + ``key_version`` and
    :func:`consume_session_ticket` redeems it atomically.
    """

    __tablename__ = "session_tickets"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_session_tickets_token_hash"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    session_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("connection_sessions.id", name="fk_session_tickets_session_id"),
        nullable=False,
        index=True,
    )
    installation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("installations.id", name="fk_session_tickets_installation_id"),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = mapped_column(String(8), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)
    expires_at: Mapped[int] = mapped_column(Integer, nullable=False)
    used_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    revoked_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    @property
    def is_live(self) -> bool:
        return self.used_at is None and self.revoked_at is None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<SessionTicket {self.id} session={self.session_id} "
            f"role={self.role} expires_at={self.expires_at}>"
        )


class SessionActivation(Base):
    """One participant's recorded proof of an activated session binding.

    Created only by :func:`activate_session`, which (in order) rechecks the
    whole grant/session state under the standard lock order, verifies an
    Ed25519 proof of installation key possession over the
    ``session-activation-v1`` canonical message, and atomically consumes the
    participant's single-use ticket inside the same transaction.

    * At most one row exists per ``(session_id, role)`` -- ``role`` and every
      identity field are derived from the locked session row, never from the
      caller's request.
    * Both rows of one session must carry the *same* ``channel_binding`` (the
      lowercase hex of a strict 32 byte wire digest); a disagreement closes
      the session instead of recording a contradiction (fail closed).
    * The digest is not echoed by any API response, error or log.

    Note this records *that both parties agreed on one binding digest*: the
    API cannot attest which transport produced it.  Consumers must
    independently enforce the verified channel binding and their own
    monotonic lease deadlines.
    """

    __tablename__ = "session_activations"
    __table_args__ = (
        UniqueConstraint(
            "session_id", "role", name="uq_session_activations_session_role"
        ),
        UniqueConstraint("ticket_id", name="uq_session_activations_ticket_id"),
        CheckConstraint(
            "role IN ('host', 'client')", name="ck_session_activations_role"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    session_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey(
            "connection_sessions.id", name="fk_session_activations_session_id"
        ),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = mapped_column(String(8), nullable=False)
    installation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey(
            "installations.id", name="fk_session_activations_installation_id"
        ),
        nullable=False,
    )
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    ticket_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("session_tickets.id", name="fk_session_activations_ticket_id"),
        nullable=False,
    )
    channel_binding: Mapped[str] = mapped_column(String(64), nullable=False)
    activated_at: Mapped[int] = mapped_column(Integer, nullable=False)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<SessionActivation session={self.session_id} "
            f"role={self.role} key_version={self.key_version}>"
        )


class IceService(Base):
    """Service-level ICE policy, separated from the node catalogue.

    One Kanade deployment manages exactly one service policy in this version;
    its id is the constant :data:`ICE_SERVICE_DEFAULT_ID` (``"default"``).
    Service ownership is resolved from this server-side trusted record at
    issuance time -- a caller can never pick a policy by sending a
    ``service_id``.

    * ``provider`` selects the default signing lane (``coturn`` local HMAC or
      ``cloudflare`` Realtime TURN server-side issuance).
    * ``relay_enabled`` / ``stun_enabled`` are the two independent settings
      shown in the admin UI ("allow this service to use TURN Relay" and the
      independent STUN configuration).
    * ``credential_ref`` is a *name* resolving to a Cloudflare TURN key
      (key ID + bearer) in the server-side secret store -- never a secret
      value, same discipline as ``IceServer.secret_ref``.
    * ``key_version`` / ``revision`` support rotation; ``revision`` is bumped
      on every policy write so an in-flight issuance can detect a concurrent
      policy change and discard its result.
    * ``last_issue_status`` / ``last_issue_at`` carry the read-only admin
      state ("never_issued" | "issued" | "issue_failed"); they are updated by
      the signing lane, never by the caller.
    """

    __tablename__ = "ice_services"
    __table_args__ = (
        CheckConstraint(
            f"provider IN ({', '.join(repr(p) for p in ICE_PROVIDERS)})",
            name="ck_ice_services_provider",
        ),
    )

    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    relay_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    stun_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    credential_ref: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    key_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_issue_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_issue_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)
    updated_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<IceService {self.id} provider={self.provider} "
            f"relay={self.relay_enabled} stun={self.stun_enabled}>"
        )


class IceServer(Base):
    """STUN/TURN node used only to *sign* short lived coturn credentials.

    ``secret_ref`` is a *name*, never a secret.  The shared secret lives in the
    API process environment under ``KANADE_TURN_SECRET_<secret_ref>`` and is
    resolved only while signing (see ``kanade.domain.turn.resolve_secret``).
    API responses return ``secret_ref`` and never the secret value.

    ``service_id`` names the :class:`IceService` policy that owns this node.
    It defaults to :data:`ICE_SERVICE_DEFAULT_ID`; migrations backfill and
    constrain it, and nothing else about a node row ever changes on upgrade.
    """

    __tablename__ = "ice_servers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)  # stun | turn
    service_id: Mapped[str] = mapped_column(
        String(16),
        ForeignKey("ice_services.id", name="fk_ice_servers_service_id"),
        nullable=False,
        default=ICE_SERVICE_DEFAULT_ID,
        index=True,
    )
    urls: Mapped[Any] = mapped_column(JSON, nullable=False)
    region: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )
    realm: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    secret_ref: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    key_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)
    updated_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)

    def url_list(self) -> List[str]:
        """``urls`` as a plain list however the JSON column was populated."""

        value = self.urls
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple)):
            return [str(item) for item in value]
        return [str(value)]

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<IceServer {self.id} kind={self.kind} region={self.region}>"


class AdminWebSession(Base):
    """Same-origin admin web session for the configuration surface only.

    Deliberately separate from device-bound tokens: a browser login must
    never satisfy the "device binding token + admin" check of the ICE
    management API and can never reach ``/v1/sessions/*`` issuance.

    Only the SHA-256 digest of the session token is stored (same policy as
    :class:`SessionTicket`); the plaintext exists once, in the issuing
    ``Set-Cookie`` response.  The CSRF token is *derived*, not stored:
    :func:`derive_admin_csrf_token` HMACs the stored digest with the server
    secret, so no extra column is needed and the CSRF value is bound to the
    session.  ``revoked_at`` makes the session server-side revocable.
    """

    __tablename__ = "admin_web_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", name="fk_admin_web_sessions_user_id"),
        nullable=False,
        index=True,
    )
    issued_at: Mapped[int] = mapped_column(Integer, nullable=False, default=now_seconds)
    expires_at: Mapped[int] = mapped_column(Integer, nullable=False)
    revoked_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    @property
    def is_live(self) -> bool:
        return self.revoked_at is None and self.expires_at > now_seconds()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<AdminWebSession user={self.user_id} expires_at={self.expires_at}>"


def registered_tables() -> Tuple[str, ...]:
    """Table names this lane contributes (migration wiring / diagnostics)."""

    return (
        ConnectionSession.__tablename__,
        SessionTicket.__tablename__,
        SessionActivation.__tablename__,
        IceService.__tablename__,
        IceServer.__tablename__,
        AdminWebSession.__tablename__,
    )


# --------------------------------------------------------------------------- #
# Locking primitives -- must be used in the documented order
# --------------------------------------------------------------------------- #


def lock_grant(db: Session, grant_id: str) -> Optional[Grant]:
    """``SELECT ... FOR UPDATE`` on the grant row -- always the first lock."""

    if not grant_id:
        return None
    stmt = (
        select(Grant)
        .where(Grant.id == grant_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return db.execute(stmt).scalar_one_or_none()


def lock_installations(
    db: Session, installation_ids: Iterable[str]
) -> Dict[str, Installation]:
    """Lock installation rows in **ascending id order**.

    The ordered acquisition is what makes the single-open-session invariant
    safe when two different grants of the same client (or the same host) are
    used concurrently: they serialize here instead of deadlocking, because
    every caller walks the same order.
    """

    wanted = sorted({item for item in installation_ids if item})
    locked: Dict[str, Installation] = {}
    for installation_id in wanted:
        row = db.execute(
            select(Installation)
            .where(Installation.id == installation_id)
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if row is not None:
            locked[installation_id] = row
    return locked


def lock_session(db: Session, session_id: str) -> Optional[ConnectionSession]:
    """``SELECT ... FOR UPDATE`` on one session row (never before the grant)."""

    if not session_id:
        return None
    stmt = (
        select(ConnectionSession)
        .where(ConnectionSession.id == session_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return db.execute(stmt).scalar_one_or_none()


def get_session(db: Session, session_id: str) -> Optional[ConnectionSession]:
    if not session_id:
        return None
    return db.get(ConnectionSession, session_id)


def list_open_sessions_for_client(
    db: Session, client_installation_id: str
) -> List[ConnectionSession]:
    stmt = (
        select(ConnectionSession)
        .where(
            ConnectionSession.client_installation_id == client_installation_id,
            ConnectionSession.closed_at.is_(None),
        )
        .order_by(ConnectionSession.created_at.desc(), ConnectionSession.id.desc())
    )
    return list(db.execute(stmt).scalars())


def list_open_sessions_for_host(
    db: Session, host_installation_id: str
) -> List[ConnectionSession]:
    stmt = (
        select(ConnectionSession)
        .where(
            ConnectionSession.host_installation_id == host_installation_id,
            ConnectionSession.closed_at.is_(None),
        )
        .order_by(ConnectionSession.created_at.desc(), ConnectionSession.id.desc())
    )
    return list(db.execute(stmt).scalars())


def list_open_sessions_for_grant(db: Session, grant_id: str) -> List[ConnectionSession]:
    stmt = (
        select(ConnectionSession)
        .where(
            ConnectionSession.grant_id == grant_id,
            ConnectionSession.closed_at.is_(None),
        )
        .order_by(ConnectionSession.id.asc())
    )
    return list(db.execute(stmt).scalars())


# --------------------------------------------------------------------------- #
# Outbox notifications (participant specific)
# --------------------------------------------------------------------------- #


def emit_session_event(
    db: Session,
    *,
    installation_id: str,
    event_type: str,
    session: ConnectionSession,
    expires_at: int,
    now: Optional[int] = None,
) -> OutboxEvent:
    """Queue one ``session.*`` notification for exactly one participant.

    The event carries only ids -- never a ticket, never a key, never a
    candidate.  The sidecar reacts by fetching ``GET /v1/sessions/{id}``, which
    is the plan's "reconnect -> re-authenticate -> REST snapshot" pattern.
    """

    stamp = now_seconds() if now is None else int(now)
    event = OutboxEvent(
        id=new_id(),
        installation_id=installation_id,
        type=event_type,
        object_id=session.id,
        created_at=stamp,
        expires_at=int(expires_at),
    )
    db.add(event)
    db.flush()
    return event


def emit_session_event_for_participants(
    db: Session,
    *,
    session: ConnectionSession,
    event_type: str,
    expires_at: int,
    now: int,
) -> List[OutboxEvent]:
    """Queue one event per distinct participant of a session.

    Participant specific by construction: the client installation and the host
    installation each get their own row, so neither side can observe the other's
    notification.  Used by this module and by the revocation fan-out in
    :mod:`kanade.domain.turn`.
    """

    events: List[OutboxEvent] = []
    recipients = [session.client_installation_id, session.host_installation_id]
    for installation_id in dict.fromkeys(recipients):
        events.append(
            emit_session_event(
                db,
                installation_id=installation_id,
                event_type=event_type,
                session=session,
                expires_at=expires_at,
                now=now,
            )
        )
    return events


# --------------------------------------------------------------------------- #
# Grant recheck -- run on every session action
# --------------------------------------------------------------------------- #


def _key_version(installation: Installation) -> int:
    try:
        return int(getattr(installation, "key_version", 1) or 1)
    except (TypeError, ValueError):
        return 1


def ensure_grant_usable(
    db: Session, grant: Grant
) -> Tuple[Host, Installation, Installation]:
    """Recheck grant, host, both installations and the grant owner.

    Called on every session action (offer, accept, ticket, renew, ICE
    credentials) so a revoke or disable observed *after* the session was
    created still blocks the next action.  Returns
    ``(host, host_installation, client_installation)``.
    """

    if grant is None:
        raise SessionError(
            ERR_GRANT_MISSING, "grant for this session no longer exists",
            http_status=403,
        )
    if getattr(grant, "revoked_at", None) is not None:
        raise SessionError(
            ERR_GRANT_REVOKED, "grant has been revoked", http_status=403
        )

    host = db.get(Host, grant.host_id)
    if host is None:
        raise SessionError(ERR_HOST_MISSING, "host no longer exists", http_status=403)
    if getattr(host, "disabled_at", None) is not None:
        raise SessionError(ERR_HOST_DISABLED, "host is disabled", http_status=403)

    host_installation = db.get(Installation, host.host_installation_id)
    if host_installation is None:
        raise SessionError(
            ERR_HOST_INSTALLATION_MISSING,
            "host installation no longer exists",
            http_status=403,
        )
    if getattr(host_installation, "revoked_at", None) is not None:
        raise SessionError(
            ERR_HOST_INSTALLATION_REVOKED,
            "host installation has been revoked",
            http_status=403,
        )

    client_installation = db.get(Installation, grant.client_installation_id)
    if client_installation is None:
        raise SessionError(
            ERR_CLIENT_INSTALLATION_MISSING,
            "client installation no longer exists",
            http_status=403,
        )
    if getattr(client_installation, "revoked_at", None) is not None:
        raise SessionError(
            ERR_CLIENT_INSTALLATION_REVOKED,
            "client installation has been revoked",
            http_status=403,
        )

    user = db.get(User, grant.user_id)
    if user is None:
        raise SessionError(
            ERR_USER_MISSING, "grant owner no longer exists", http_status=403
        )
    if getattr(user, "disabled_at", None) is not None:
        raise SessionError(
            ERR_USER_DISABLED, "grant owner is disabled", http_status=403
        )

    owner = db.get(User, host.owner_id)
    if owner is None or owner.disabled_at is not None:
        raise SessionError(ERR_USER_DISABLED, "host owner unavailable", http_status=403)
    if host_installation.role != "host" or host_installation.owner_id != host.owner_id:
        raise SessionError(ERR_HOST_INSTALLATION_ROLE, "host binding is invalid", http_status=403)
    if client_installation.role != "client" or client_installation.owner_id != grant.user_id:
        raise SessionError(ERR_CLIENT_INSTALLATION_ROLE, "client binding is invalid", http_status=403)
    return host, host_installation, client_installation


# --------------------------------------------------------------------------- #
# Tickets
# --------------------------------------------------------------------------- #


def hash_ticket_token(token: str) -> str:
    """SHA-256 hex digest of a bearer ticket token (plaintext is never stored)."""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_admin_web_token(token: str) -> str:
    """SHA-256 hex digest of an admin web session token (plaintext never stored)."""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def derive_admin_csrf_token(token_hash: str) -> str:
    """Derive the CSRF token for a live admin web session by HMAC.

    The CSRF value is a keyed HMAC over the *stored* session digest, so it is
    bound to exactly one session, needs no dedicated column, and is never
    derivable by a cross-site attacker (they know neither the server secret
    nor the session digest).  Rotating ``KANADE_SECRET`` invalidates every
    admin web session's CSRF token together with its cookies.
    """

    return hmac.new(
        settings().secret,
        b"kanade-admin-web-csrf:" + token_hash.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def issue_admin_web_session(
    db: Session,
    *,
    user_id: str,
    now: Optional[int] = None,
    ttl_seconds: int = ADMIN_WEB_SESSION_TTL_SECONDS,
) -> Tuple[AdminWebSession, str]:
    """Mint a short-lived admin web session; returns ``(row, plaintext_token)``.

    The caller renders the plaintext once into a ``Secure``, ``HttpOnly``,
    ``SameSite`` cookie; only :attr:`AdminWebSession.token_hash` is persisted.
    This lane never commits -- the API handler owns the transaction.
    """

    stamp = now_seconds() if now is None else int(now)
    token = secrets.token_urlsafe(32)
    row = AdminWebSession(
        token_hash=hash_admin_web_token(token),
        user_id=user_id,
        issued_at=stamp,
        expires_at=stamp + int(ttl_seconds),
    )
    db.add(row)
    db.flush()
    return row, token


def revoke_session_tickets(
    db: Session, session_id: str, *, now: Optional[int] = None
) -> int:
    """Invalidate every unused ticket of one session; returns the count."""

    stamp = now_seconds() if now is None else int(now)
    result = db.execute(
        update(SessionTicket)
        .where(
            SessionTicket.session_id == session_id,
            SessionTicket.used_at.is_(None),
            SessionTicket.revoked_at.is_(None),
        )
        .values(revoked_at=stamp)
        .execution_options(synchronize_session=False)
    )
    return int(result.rowcount or 0)


def consume_session_ticket(
    db: Session,
    token: str,
    *,
    session_id: str,
    installation_id: str,
    role: str,
    now: Optional[int] = None,
) -> SessionTicket:
    """Atomically redeem a one-use, fully scoped ticket and return its row.

    Scope is **mandatory** on every dimension.  There is no unscoped overload: a
    caller that does not know which session, installation and role it is
    redeeming for has no business spending a ticket, and an optional scope would
    let one ``None`` silently widen the grant.

    Two independent checks run inside the same transaction:

    1. the atomic ``UPDATE ... WHERE token_hash = ? AND scope = ? AND unused AND
       unexpired`` -- so a ticket cannot be spent twice, spent on another
       session/installation/role, or spent after its TTL;
    2. a full revalidation of the *session* behind it -- grant still live, host
       still enabled, both installations not revoked, owner not disabled, lease
       not lapsed and the installation's current ``key_version`` still matching
       what the ticket was minted for (:func:`authorize_session_participant`).

    Step 2 is what makes a valid-TTL ticket useless after a revoke, a rekey or a
    lease expiry: possession of a live token is never sufficient on its own.

    Raises :class:`SessionError` with ``http_status`` 401 (bad/expired/used
    ticket) or the revalidation's own code (403/409).  The caller rolls back.
    """

    stamp = now_seconds() if now is None else int(now)
    if not token or not isinstance(token, str) or len(token) > 256:
        raise SessionError(ERR_TICKET_INVALID, "ticket is invalid", http_status=401)
    if role not in TICKET_ROLES:
        raise SessionError(
            ERR_TICKET_ROLE_INVALID, "ticket role is invalid", http_status=401
        )
    if not session_id or not installation_id:
        raise SessionError(
            ERR_TICKET_INVALID, "ticket scope is incomplete", http_status=401
        )

    # The session row is the authority for the key version; read it first so a
    # rekey can never be masked by a stale value the caller passed in.
    session, expected_role = authorize_session_participant(
        db, session_id=session_id, installation_id=installation_id, now=stamp
    )
    if expected_role != role:
        raise SessionError(
            ERR_TICKET_ROLE_INVALID,
            "ticket role does not match this session participant",
            http_status=401,
        )
    expected_key_version = (
        int(session.host_key_version)
        if role == TICKET_ROLE_HOST
        else int(session.client_key_version)
    )

    return _consume_bound_ticket(
        db,
        token_hash=hash_ticket_token(token),
        session_id=session.id,
        installation_id=installation_id,
        role=role,
        key_version=expected_key_version,
        stamp=stamp,
    )


def _consume_bound_ticket(
    db: Session,
    *,
    token_hash: str,
    session_id: str,
    installation_id: str,
    role: str,
    key_version: int,
    stamp: int,
) -> SessionTicket:
    """Atomic conditional ticket redemption shared by every spending path.

    One single-row ``UPDATE ... WHERE token_hash AND full scope AND unused
    AND unexpired``; exactly one row must change.  The caller must already
    hold the grant, installation and session locks and have run the full
    session rechecks *in this same transaction* -- this helper only spends
    the token, it never re-validates or re-locks, so the security predicates
    exist exactly once and cannot drift between callers.
    """

    result = db.execute(
        update(SessionTicket)
        .where(
            SessionTicket.token_hash == token_hash,
            SessionTicket.session_id == session_id,
            SessionTicket.installation_id == installation_id,
            SessionTicket.role == role,
            SessionTicket.key_version == key_version,
            SessionTicket.used_at.is_(None),
            SessionTicket.revoked_at.is_(None),
            SessionTicket.expires_at > stamp,
        )
        .values(used_at=stamp)
        .execution_options(synchronize_session=False)
    )
    if int(result.rowcount or 0) != 1:
        raise SessionError(
            ERR_TICKET_INVALID,
            "ticket is invalid, expired, already used or scoped elsewhere",
            http_status=401,
        )

    ticket = db.execute(
        select(SessionTicket)
        .where(SessionTicket.token_hash == token_hash)
        .execution_options(populate_existing=True)
    ).scalar_one()
    db.flush()
    return ticket


# --------------------------------------------------------------------------- #
# Session activation (contract session-activation-v1)
# --------------------------------------------------------------------------- #


def get_session_activation(
    db: Session, session_id: str, role: str
) -> Optional[SessionActivation]:
    """The recorded activation for one ``(session_id, role)``, if any."""

    if not session_id or role not in TICKET_ROLES:
        return None
    stmt = select(SessionActivation).where(
        SessionActivation.session_id == session_id,
        SessionActivation.role == role,
    )
    return db.execute(stmt).scalar_one_or_none()


def activate_session(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    ticket: str,
    channel_binding: str,
    proof: str,
    now: Optional[int] = None,
) -> Tuple[SessionActivation, ConnectionSession, str]:
    """Activate one participant's side of a session; returns the record.

    ``channel_binding`` is the strict, unpadded base64url wire encoding of a
    32 byte (SHA-256-sized) transport exporter digest -- never a
    client-selected address or label.  ``proof`` is a base64 Ed25519
    signature over the ``session-activation-v1`` canonical message.

    Security properties, in the order they are enforced (all inside the
    caller's transaction, under the standard lock order):

    1. the wire binding must strict-decode to exactly 32 bytes
       (:data:`ERR_CHANNEL_BINDING_INVALID`, 400) before any state is read;
    2. the full grant/host/installation/owner/rekey rechecks run under the
       grant -> installations -> session lock order, and the session must be
       ``active`` with a live lease;
    3. role, both installation ids, both key versions and the verifying
       public key are derived from the locked rows -- a bearer token or a
       ticket alone is never treated as key possession;
    4. the proof must already be the canonical Ed25519 wire spelling
       (standard base64, padded, 64 raw bytes) before it is even verified
       (:data:`ERR_ACTIVATION_PROOF_INVALID`, 401), and the Ed25519
       signature must verify over the canonical message that binds session,
       both installations, both key versions, this participant's role, the
       ticket digest and the binding digest;
    5. an exact replay -- same installation, same recorded ticket digest,
       same key version and same binding -- is a *nonextending* receipt: it
       returns the recorded row untouched, spends no second ticket and
       never moves ``lease_until``.  The replay is still only accepted for a
       session that is open and whose lease is live, so a receipt can never
       be used to revive a lapsed session; any other pre-existing row for
       this role closes the session and fails closed
       (:data:`ERR_ACTIVATION_CONFLICT`, 409, ``state_changed``);
    6. a recorded peer activation with a *different* binding closes the
       session and fails closed (:data:`ERR_ACTIVATION_MISMATCH`, 409,
       ``state_changed``) -- both participants must agree on the exact same
       binding;
    7. the participant's ticket is consumed through
       :func:`_consume_bound_ticket`, the same atomic single-row
       ``UPDATE ... WHERE scope AND unused AND unexpired`` that
       :func:`consume_session_ticket` uses.  The helper is re-entered here
       *after* this transaction has locked everything and run the full
       grant/installation/owner/rekey/lease rechecks, so a replayed,
       expired, revoked or mis-scoped ticket can never activate and the
       security predicates still live in exactly one place.

    The clock is read **twice** on purpose: a provisional reading selects
    the rows to lock, and a fresh reading is taken *after* the grant,
    installation and session locks are held and before any expiry decision
    or ticket spend.  A request that waited on a lock therefore cannot
    activate on a lease that lapsed, or spend a ticket that expired, while
    the locks were queued.

    Refusal codes and messages never contain the ticket, the proof or the
    binding.  This function never commits; the API handler owns the
    transaction (and commits ``state_changed`` refusals).
    """

    try:
        binding_hex = activation_format.channel_binding_hex(channel_binding)
    except (ValueError, TypeError) as exc:
        raise SessionError(
            ERR_CHANNEL_BINDING_INVALID,
            "channel binding is not a valid transport digest",
            http_status=400,
        ) from exc

    # The proof must be the canonical Ed25519 wire spelling before it is
    # even fed to the verifier -- lenient spellings (url-safe alphabet,
    # missing padding, ignored tail bits) never reach signature checking.
    try:
        proof = activation_format.canonical_proof(proof)
    except (ValueError, TypeError) as exc:
        raise SessionError(
            ERR_ACTIVATION_PROOF_INVALID,
            "activation proof is not a canonical signature",
            http_status=401,
        ) from exc

    # Provisional reading only selects and orders the rows to lock.  It is
    # never used for an expiry decision or a ticket spend: those must observe
    # the clock *after* the locks below are held.
    provisional = now_seconds() if now is None else int(now)
    session, role, _grant = _load_session_action(
        db, session_id=session_id, installation_id=installation_id, now=provisional
    )

    # Locks are held (grant -> installations -> session).  Re-read the clock so
    # time that passed while this request queued on those locks can only make
    # the refusals stricter, never let a lapsed lease activate.
    stamp = now_seconds() if now is None else int(now)
    _require_active(db, session, now=stamp)

    # ``_load_session_action`` already locked this row in ascending id order;
    # ``db.get`` returns the locked row from the identity map.
    installation = db.get(Installation, installation_id)
    if installation is None or installation.revoked_at is not None:
        raise SessionError(
            ERR_NOT_SESSION_PARTICIPANT,
            "installation is not a party to this session",
            http_status=403,
        )

    key_version = (
        int(session.host_key_version)
        if role == TICKET_ROLE_HOST
        else int(session.client_key_version)
    )
    if not isinstance(ticket, str) or not ticket or len(ticket) > 256:
        raise SessionError(ERR_TICKET_INVALID, "ticket is invalid", http_status=401)
    ticket_sha256 = hash_ticket_token(ticket)
    message = activation_format.activation_message(
        session_id=session.id,
        role=role,
        client_installation_id=session.client_installation_id,
        host_installation_id=session.host_installation_id,
        client_key_version=int(session.client_key_version),
        host_key_version=int(session.host_key_version),
        ticket_sha256=ticket_sha256,
        channel_binding=binding_hex,
    )
    if not sec_identity.verify_signature(
        str(installation.public_key), sec_identity.message_bytes(message), proof
    ):
        raise SessionError(
            ERR_ACTIVATION_PROOF_INVALID,
            "activation proof does not match the installation key",
            http_status=401,
        )

    existing = get_session_activation(db, session.id, role)
    if existing is not None:
        if (
            existing.installation_id == installation_id
            and existing.channel_binding == binding_hex
            and int(existing.key_version) == key_version
            and existing.ticket_id
            and ticket_sha256
            and _ticket_matches(db, existing.ticket_id, ticket_sha256)
        ):
            # Idempotent retry: identical scope, binding and ticket.  The
            # recorded row is returned; no second ticket is spent.
            return existing, session, role
        _terminate_session(
            db,
            session,
            now=stamp,
            state=SESSION_STATE_CLOSED,
            reason=REASON_ACTIVATION_CONFLICT,
        )
        raise SessionError(
            ERR_ACTIVATION_CONFLICT,
            "a different activation is already recorded for this role",
            state_changed=True,
        )

    peer_role = (
        TICKET_ROLE_CLIENT if role == TICKET_ROLE_HOST else TICKET_ROLE_HOST
    )
    peer = get_session_activation(db, session.id, peer_role)
    if peer is not None and peer.channel_binding != binding_hex:
        _terminate_session(
            db,
            session,
            now=stamp,
            state=SESSION_STATE_CLOSED,
            reason=REASON_ACTIVATION_MISMATCH,
        )
        raise SessionError(
            ERR_ACTIVATION_MISMATCH,
            "session participants presented different channel bindings",
            state_changed=True,
        )

    # Shared atomic redemption: exactly the same single-row UPDATE as
    # ``consume_session_ticket``.  The helper only spends the token -- it
    # never re-locks or re-validates -- which is correct here because this
    # transaction already holds the grant, both installations and the session
    # row and has already run every recheck above.  The security predicate
    # therefore exists once, in one place, for both callers.
    ticket_row = _consume_bound_ticket(
        db,
        token_hash=ticket_sha256,
        session_id=session.id,
        installation_id=installation_id,
        role=role,
        key_version=key_version,
        stamp=stamp,
    )

    activation = SessionActivation(
        id=new_id(),
        session_id=session.id,
        role=role,
        installation_id=installation_id,
        key_version=key_version,
        ticket_id=ticket_row.id,
        channel_binding=binding_hex,
        activated_at=stamp,
    )
    db.add(activation)
    db.flush()
    return activation, session, role


def _ticket_matches(db: Session, ticket_id: str, token_hash: str) -> bool:
    """True when the stored ticket row hashes to the presented digest."""

    row = db.get(SessionTicket, ticket_id)
    return row is not None and hmac.compare_digest(
        str(row.token_hash), str(token_hash)
    )


def current_session_for_installation(
    db: Session, *, installation_id: str, now: Optional[int] = None
) -> Tuple[Optional[ConnectionSession], Optional[str]]:
    """The authenticated installation's own open session, or ``(None, None)``.

    Recovery read for a sidecar that lost the offer/accept response or was
    told to reload its snapshot: it is scoped strictly to the caller's own
    client *or* host installation -- never a listing, and never another
    installation's session.  The row passes through the same reader rechecks
    as ``GET /sessions/{id}`` (grant still live, participant check, honest
    expiry bookkeeping); a session that no longer passes is reported as "no
    current session" instead of leaking through the recovery path.

    Unlike the *read* endpoint, recovery is an authorization path: a session
    whose participant key has been rotated is **not** recoverable.  The
    reader deliberately skips the rekey recheck so a participant can still
    read why its session died; here the check runs again and records the
    ``key_rotated`` closure (rather than raising, so the caller's transaction
    commits the truth) before reporting "no current session".
    """

    # No clock reading is taken here: every authorization and expiry decision
    # happens inside ``authorize_session_reader``, which samples the clock
    # again *after* taking the locks.  Passing ``now`` through keeps a test
    # override authoritative without freezing time before the locks.
    if not installation_id:
        return None, None

    rows = list_open_sessions_for_client(db, installation_id)
    if not rows:
        rows = list_open_sessions_for_host(db, installation_id)
    if not rows:
        return None, None

    try:
        session, role = authorize_session_reader(
            db,
            session_id=rows[0].id,
            installation_id=installation_id,
            now=now,
        )
    except SessionError:
        # Fail closed: no state change is lost (the reader's raising paths
        # never carry ``state_changed``) and nothing is disclosed.
        return None, None
    if session.closed_at is not None:
        return None, None

    # Rekey recheck the read path skips.  A rotated key means this session can
    # never be activated or renewed again, so recovery must report nothing.
    host_installation = db.get(Installation, session.host_installation_id)
    client_installation = db.get(Installation, session.client_installation_id)
    if host_installation is None or client_installation is None:
        return None, None
    if int(session.host_key_version) != _key_version(host_installation) or int(
        session.client_key_version
    ) != _key_version(client_installation):
        _terminate_session(
            db,
            session,
            now=now_seconds() if now is None else int(now),
            state=SESSION_STATE_CLOSED,
            reason=REASON_KEY_ROTATED,
        )
        return None, None
    return session, role


def session_activation_snapshot(db: Session, session_id: str) -> Dict[str, Any]:
    """Minimal *common* activation state for session reads.

    Booleans and activation timestamps only -- never a channel binding, a
    ticket id, a digest or any per-side value.  ``both_activated`` records
    only that both parties' proofs agreed on one binding digest at write
    time; it is **not** an attestation of the chosen transport, which
    consumers must verify themselves.
    """

    rows = db.execute(
        select(SessionActivation).where(SessionActivation.session_id == session_id)
    ).scalars()
    by_role = {row.role: row for row in rows}

    def side(role: str) -> Dict[str, Any]:
        row = by_role.get(role)
        return {
            "activated": row is not None,
            "activated_at": int(row.activated_at) if row is not None else None,
        }

    host = side(TICKET_ROLE_HOST)
    client = side(TICKET_ROLE_CLIENT)
    return {
        "host": host,
        "client": client,
        "both_activated": bool(host["activated"] and client["activated"]),
    }


# --------------------------------------------------------------------------- #
# State machine internals
# --------------------------------------------------------------------------- #


def _terminate_session(
    db: Session,
    session: ConnectionSession,
    *,
    now: int,
    state: str,
    reason: str,
) -> ConnectionSession:
    """Close a row exactly once.

    Idempotent: re-closing an already closed row is a no-op, so a revoke racing a
    lease expiry (or two callers sweeping the same row) produces exactly one
    ``session.closed`` event pair and one ``closed_at`` stamp.
    """

    if session.closed_at is not None:
        return session
    session.state = state
    session.closed_at = int(now)
    session.client_transport = session.host_transport = None
    session.closed_reason = reason[:64]
    revoke_session_tickets(db, session.id, now=now)
    db.flush()
    emit_session_event_for_participants(
        db,
        session=session,
        event_type=EVENT_SESSION_CLOSED,
        expires_at=int(now) + EVENT_RETENTION_SECONDS,
        now=now,
    )
    return session


def terminate_session(
    db: Session,
    session: ConnectionSession,
    *,
    now: int,
    state: str,
    reason: str,
) -> ConnectionSession:
    """Public alias of the one closure path (used by the revocation fan-out)."""

    return _terminate_session(db, session, now=now, state=state, reason=reason)


def _is_stale(session: ConnectionSession, *, now: int) -> bool:
    if session.closed_at is not None:
        return True
    if session.state == SESSION_STATE_ACTIVE:
        return int(session.lease_until or 0) <= now
    if session.state == SESSION_STATE_OFFERED:
        return int(session.offered_until or 0) <= now
    return False


def expire_if_needed(
    db: Session, session: ConnectionSession, *, now: Optional[int] = None
) -> bool:
    """Record the expiry of a stale offer/lease. ``True`` means it is not open.

    This is the honest bookkeeping path: a sidecar that renews after its lease
    lapsed leaves a row marked ``expired`` rather than a "still open" row that
    silently grants nothing.  Callers translate the ``True`` into their own
    refusal.
    """

    stamp = now_seconds() if now is None else int(now)
    if session.closed_at is not None:
        return True
    if not _is_stale(session, now=stamp):
        return False
    reason = (
        REASON_LEASE_EXPIRED
        if session.state == SESSION_STATE_ACTIVE
        else REASON_OFFER_EXPIRED
    )
    _terminate_session(
        db,
        session,
        now=stamp,
        state=SESSION_STATE_EXPIRED,
        reason=reason,
    )
    return True


def sweep_expired_sessions(
    db: Session, sessions: Sequence[ConnectionSession], *, now: Optional[int] = None
) -> int:
    """Close stale offers/leases in a caller-provided row set.

    Used before enforcing the single-open-session invariant so a dead offer
    never blocks a legitimate new one.  Returns how many rows were swept.
    """

    stamp = now_seconds() if now is None else int(now)
    swept = 0
    for session in sessions:
        if not _is_stale(session, now=stamp) or session.closed_at is not None:
            continue
        reason = (
            REASON_LEASE_EXPIRED
            if session.state == SESSION_STATE_ACTIVE
            else REASON_OFFER_EXPIRED
        )
        _terminate_session(
            db,
            session,
            now=stamp,
            state=SESSION_STATE_EXPIRED,
            reason=reason,
        )
        swept += 1
    return swept


def _check_key_versions(
    db: Session,
    session: ConnectionSession,
    host_installation: Installation,
    client_installation: Installation,
    *,
    now: int,
) -> None:
    """Rekey recheck: a rotated installation key invalidates the session.

    Only applies to a session that is still open; closed/expired rows keep the
    reason they closed with instead of being reclassified.
    """

    if session.closed_at is not None:
        return
    if int(session.host_key_version) != _key_version(host_installation) or int(
        session.client_key_version
    ) != _key_version(client_installation):
        _terminate_session(
            db,
            session,
            now=now,
            state=SESSION_STATE_CLOSED,
            reason=REASON_KEY_ROTATED,
        )
        raise SessionError(
            ERR_SESSION_KEY_VERSION_STALE,
            "installation key rotated; session closed, re-offer required",
            http_status=409,
            state_changed=True,
        )


def _require_active(
    db: Session, session: ConnectionSession, *, now: int
) -> None:
    """Refuse anything that is not a live, accepted session.

    A lapsed lease is *recorded* as expired before refusing, so the caller's
    next snapshot shows the truth instead of an open row that grants nothing.
    """

    if session.state == SESSION_STATE_CLOSED:
        raise SessionError(ERR_SESSION_CLOSED, "session is closed")
    if session.state == SESSION_STATE_EXPIRED:
        raise SessionError(ERR_SESSION_EXPIRED, "session has expired")
    if session.state == SESSION_STATE_OFFERED:
        if expire_if_needed(db, session, now=now):
            raise SessionError(
                ERR_OFFER_EXPIRED, "offer expired before host acceptance",
                state_changed=True,
            )
        raise SessionError(
            ERR_SESSION_NOT_ACCEPTED, "host has not accepted this session yet"
        )
    if expire_if_needed(db, session, now=now):
        raise SessionError(
            ERR_LEASE_EXPIRED, "session lease expired", state_changed=True
        )


def _load_session_action(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    now: int,
    recheck_grant: bool = True,
    recheck_key_versions: bool = True,
) -> Tuple[ConnectionSession, str, Optional[Grant]]:
    """Common prelude for every session action.

    Order: read ids -> lock grant -> lock both installations (ascending id) ->
    recheck grant + rekey -> lock the session row.  The participant *role* is
    derived from the grant, never from anything the caller sent.
    """

    existing = get_session(db, session_id)
    if existing is None:
        raise SessionError(ERR_SESSION_NOT_FOUND, "session not found", http_status=404)

    grant = lock_grant(db, existing.grant_id)

    host_installation: Optional[Installation] = None
    client_installation: Optional[Installation] = None

    if recheck_grant:
        if grant is None:
            raise SessionError(
                ERR_GRANT_MISSING, "grant for this session no longer exists",
                http_status=403,
            )
        lock_installations(
            db, (existing.host_installation_id, existing.client_installation_id)
        )
        _host, host_installation, client_installation = ensure_grant_usable(db, grant)
        host_installation_id = host_installation.id
        client_installation_id = client_installation.id
    else:
        # Closing/reading must stay possible after a revoke or a rekey, so fall
        # back to the snapshot stored on the session row.
        host_installation_id = existing.host_installation_id
        client_installation_id = existing.client_installation_id
        lock_installations(db, (host_installation_id, client_installation_id))
        host_installation = db.get(Installation, host_installation_id)
        client_installation = db.get(Installation, client_installation_id)

    if installation_id == client_installation_id:
        role = TICKET_ROLE_CLIENT
    elif installation_id == host_installation_id:
        role = TICKET_ROLE_HOST
    else:
        raise SessionError(
            ERR_NOT_SESSION_PARTICIPANT,
            "installation is not a party to this session",
            http_status=403,
        )

    session = lock_session(db, session_id)
    if session is None:
        raise SessionError(ERR_SESSION_NOT_FOUND, "session not found", http_status=404)
    if grant is not None and session.grant_id != grant.id:
        raise SessionError(
            ERR_SESSION_GRANT_MISMATCH, "session is bound to a different grant"
        )
    if (
        recheck_key_versions
        and host_installation is not None
        and client_installation is not None
    ):
        _check_key_versions(
            db, session, host_installation, client_installation, now=now
        )
    return session, role, grant


# --------------------------------------------------------------------------- #
# Client: offer
# --------------------------------------------------------------------------- #


def offer_session(
    db: Session,
    *,
    grant_id: str,
    client_installation_id: str,
    user_id: str,
    route_class: Optional[str] = None,
    now: Optional[int] = None,
) -> ConnectionSession:
    """Client side: create an ``offered`` session awaiting host acceptance.

    Locks the grant first, then both installations in ascending id order, then
    sweeps stale rows and enforces "at most one open session per client
    installation and per host installation" (PLAN: single active host per
    client, single session per host for the first version).
    """

    stamp = now_seconds() if now is None else int(now)

    grant = lock_grant(db, grant_id)
    if grant is None:
        raise SessionError(ERR_GRANT_NOT_FOUND, "grant not found", http_status=404)
    if grant.user_id != user_id:
        raise SessionError(
            ERR_GRANT_NOT_OWNED,
            "grant does not belong to the authenticated user",
            http_status=403,
        )
    if grant.client_installation_id != client_installation_id:
        raise SessionError(
            ERR_GRANT_NOT_BOUND_TO_INSTALLATION,
            "grant is bound to a different client installation",
            http_status=403,
        )

    host = db.get(Host, grant.host_id)
    host_installation_id = getattr(host, "host_installation_id", None) if host else None
    lock_installations(db, (client_installation_id, host_installation_id))

    host, host_installation, client_installation = ensure_grant_usable(db, grant)

    if getattr(host_installation, "role", TICKET_ROLE_HOST) != TICKET_ROLE_HOST:
        raise SessionError(
            ERR_HOST_INSTALLATION_ROLE,
            "grant host installation is not a host installation",
            http_status=403,
        )
    if getattr(client_installation, "role", TICKET_ROLE_CLIENT) != TICKET_ROLE_CLIENT:
        raise SessionError(
            ERR_CLIENT_INSTALLATION_ROLE,
            "grant client installation is not a client installation",
            http_status=403,
        )

    # Stale rows must not block a legitimate new offer.
    sweep_expired_sessions(
        db, list_open_sessions_for_client(db, client_installation.id), now=stamp
    )
    sweep_expired_sessions(
        db, list_open_sessions_for_host(db, host_installation.id), now=stamp
    )

    busy = list_open_sessions_for_client(db, client_installation.id)
    if busy:
        raise SessionError(
            ERR_SESSION_ALREADY_OPEN,
            f"client installation already has open session {busy[0].id}",
            http_status=409,
        )
    busy_host = list_open_sessions_for_host(db, host_installation.id)
    if busy_host:
        raise SessionError(
            ERR_SESSION_ALREADY_OPEN,
            f"host installation already has open session {busy_host[0].id}",
            http_status=409,
        )

    session = ConnectionSession(
        id=new_id(),
        grant_id=grant.id,
        host_id=host.id,
        host_installation_id=host_installation.id,
        client_installation_id=client_installation.id,
        host_key_version=_key_version(host_installation),
        client_key_version=_key_version(client_installation),
        state=SESSION_STATE_OFFERED,
        lease_until=None,
        closed_at=None,
        route_class=route_class,
        created_at=stamp,
        offered_until=stamp + OFFER_TTL_SECONDS,
    )
    db.add(session)
    db.flush()

    # Host gets "somebody wants to connect"; the client just made the call.
    emit_session_event(
        db,
        installation_id=session.host_installation_id,
        event_type=EVENT_SESSION_OFFERED,
        session=session,
        expires_at=session.offered_until,
        now=stamp,
    )
    return session


# --------------------------------------------------------------------------- #
# Host: accept
# --------------------------------------------------------------------------- #


def accept_session(
    db: Session,
    *,
    session_id: str,
    host_installation_id: str,
    now: Optional[int] = None,
) -> ConnectionSession:
    """Host side: accept an ``offered`` session and open its lease.

    Acceptance is only valid for the host installation the grant points at,
    only once, and only before ``offered_until``.  Grant revocation, host
    disable, installation revoke and a rekey are all rechecked first.
    """

    existing = get_session(db, session_id)
    if existing is None:
        raise SessionError(ERR_SESSION_NOT_FOUND, "session not found", http_status=404)

    grant = lock_grant(db, existing.grant_id)
    if grant is None:
        raise SessionError(
            ERR_GRANT_MISSING, "grant for this session no longer exists", http_status=403
        )
    lock_installations(
        db, (existing.host_installation_id, existing.client_installation_id)
    )
    host, host_installation, client_installation = ensure_grant_usable(db, grant)

    if host.host_installation_id != host_installation_id:
        raise SessionError(
            ERR_NOT_HOST_OWNER,
            "authenticated installation is not the host of this session",
            http_status=403,
        )

    session = lock_session(db, session_id)
    if session is None:
        raise SessionError(ERR_SESSION_NOT_FOUND, "session not found", http_status=404)
    if session.grant_id != grant.id:
        raise SessionError(
            ERR_SESSION_GRANT_MISMATCH, "session is bound to a different grant"
        )
    # A request queued on these locks must not accept an offer that expired
    # while it was waiting.
    stamp = now_seconds() if now is None else int(now)
    _check_key_versions(db, session, host_installation, client_installation, now=stamp)

    if session.state == SESSION_STATE_ACTIVE:
        raise SessionError(ERR_SESSION_ALREADY_ACCEPTED, "session already accepted")
    if session.state == SESSION_STATE_CLOSED:
        raise SessionError(ERR_SESSION_CLOSED, "session is closed")
    if session.state == SESSION_STATE_EXPIRED:
        raise SessionError(ERR_SESSION_EXPIRED, "session has expired")
    if int(session.offered_until or 0) <= stamp:
        _terminate_session(
            db,
            session,
            now=stamp,
            state=SESSION_STATE_EXPIRED,
            reason=REASON_OFFER_EXPIRED,
        )
        raise SessionError(
            ERR_OFFER_EXPIRED,
            "host acceptance arrived after the offer expired",
            state_changed=True,
        )

    session.state = SESSION_STATE_ACTIVE
    session.accepted_at = stamp
    session.lease_until = stamp + LEASE_TTL_SECONDS
    db.flush()

    # The waiting side learns it may now start the tunnel.
    emit_session_event(
        db,
        installation_id=session.client_installation_id,
        event_type=EVENT_SESSION_ACCEPTED,
        session=session,
        expires_at=int(session.lease_until),
        now=stamp,
    )
    return session


# --------------------------------------------------------------------------- #
# Tickets, lease renewal, authorization
# --------------------------------------------------------------------------- #


def issue_session_ticket(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    now: Optional[int] = None,
) -> Tuple[SessionTicket, str]:
    """Mint a role-bound one-use ticket for the calling installation.

    Role comes from the grant, so a client can never obtain a host ticket.  Any
    older unused ticket for the same session+installation is revoked first:
    exactly one live ticket per side.  The ticket never outlives the lease.
    """

    stamp = now_seconds() if now is None else int(now)

    session, role, _grant = _load_session_action(
        db, session_id=session_id, installation_id=installation_id, now=stamp
    )
    stamp = now_seconds() if now is None else int(now)
    _require_active(db, session, now=stamp)

    db.execute(
        update(SessionTicket)
        .where(
            SessionTicket.session_id == session.id,
            SessionTicket.installation_id == installation_id,
            SessionTicket.used_at.is_(None),
            SessionTicket.revoked_at.is_(None),
        )
        .values(revoked_at=stamp)
        .execution_options(synchronize_session=False)
    )

    token = secrets.token_urlsafe(32)
    key_version = (
        int(session.host_key_version)
        if role == TICKET_ROLE_HOST
        else int(session.client_key_version)
    )
    # A ticket can never outlive the lease that justifies it.  ``lease_until`` is
    # guaranteed by ``_require_active`` above, but stay defensive about None.
    lease_until = int(session.lease_until or (stamp + TICKET_TTL_SECONDS))
    expires_at = min(stamp + TICKET_TTL_SECONDS, lease_until)
    ticket = SessionTicket(
        id=new_id(),
        session_id=session.id,
        installation_id=installation_id,
        role=role,
        key_version=key_version,
        token_hash=hash_ticket_token(token),
        issued_at=stamp,
        expires_at=expires_at,
    )
    db.add(ticket)
    db.flush()
    return ticket, token


def renew_session(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    now: Optional[int] = None,
) -> ConnectionSession:
    """Either side: extend the online lease, but only after a full recheck."""

    stamp = now_seconds() if now is None else int(now)

    session, _role, _grant = _load_session_action(
        db, session_id=session_id, installation_id=installation_id, now=stamp
    )
    # Recheck at the authorization point, not at the start of the lock wait.
    # Otherwise a queued renewal could reopen a lease which had already elapsed.
    stamp = now_seconds() if now is None else int(now)
    _require_active(db, session, now=stamp)
    session.lease_until = stamp + LEASE_TTL_SECONDS
    db.flush()
    return session


def authorize_session_participant(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    now: Optional[int] = None,
) -> Tuple[ConnectionSession, str]:
    """Participant + grant + lease recheck used by read-only actions.

    Returns ``(session, role)``.  ``POST /sessions/{id}/ice-credentials`` calls
    this before signing anything, so only the two parties of a *live* session
    can obtain TURN credentials.
    """

    stamp = now_seconds() if now is None else int(now)
    session, role, _grant = _load_session_action(
        db, session_id=session_id, installation_id=installation_id, now=stamp
    )
    _require_active(db, session, now=stamp)
    return session, role


def exchange_transport_endpoint(db: Session, *, session_id: str, installation_id: str,
                                candidate: Optional[dict] = None) -> dict:
    """Rendezvous only: no dial, activation, ticket issuance or lease extension.

    Authorization, peer identity and writes share the normal grant → installations
    → session locks. A side may replay its first candidate, never replace it.
    """
    row, role, _ = _load_session_action(db, session_id=session_id,
                                        installation_id=installation_id, now=now_seconds())
    if expire_if_needed(db, row, now=now_seconds()) or row.state != SESSION_STATE_ACTIVE:
        raise SessionError("transport_session_inactive", "An accepted live session is required.",
                           http_status=409, state_changed=row.closed_at is not None)
    host = role == TICKET_ROLE_HOST
    mine, theirs = ('host_transport', 'client_transport') if host else ('client_transport', 'host_transport')
    if candidate is not None:
        if host != (candidate['host_app_version'] is not None):
            raise SessionError("transport_role_invalid", "Only the host supplies its native app version.", http_status=422)
        previous = getattr(row, mine)
        if previous is not None and previous != candidate:
            raise SessionError("transport_endpoint_conflict", "Start a new session to change an endpoint.", http_status=409)
        if previous is None:
            setattr(row, mine, candidate)
    peer = getattr(row, theirs)
    if peer is None:
        return {"peer": None}
    other = db.get(Installation, row.client_installation_id if host else row.host_installation_id)
    return {"peer": {**peer, "installation_id": other.id, "public_key": other.public_key,
                     "key_version": other.key_version}}


def authorize_session_reader(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    now: Optional[int] = None,
) -> Tuple[ConnectionSession, str]:
    """Participant check for read-only snapshots.

    Rechecks the grant (a revoked grant denies), but deliberately does **not**
    require a live lease and does not terminate on a rekey: a participant must
    still be able to read why its session closed.

    The clock is sampled twice: once provisionally to order the locks, and
    again *after* the grant/installation/session locks are held, so the expiry
    bookkeeping cannot report an offer or lease that lapsed while this request
    queued on a lock as still open.
    """

    provisional = now_seconds() if now is None else int(now)
    session, role, _grant = _load_session_action(
        db,
        session_id=session_id,
        installation_id=installation_id,
        now=provisional,
        recheck_key_versions=False,
    )
    stamp = now_seconds() if now is None else int(now)
    expire_if_needed(db, session, now=stamp)
    return session, role


def close_session(
    db: Session,
    *,
    session_id: str,
    installation_id: str,
    reason: str = REASON_CLIENT_CLOSED,
    now: Optional[int] = None,
) -> ConnectionSession:
    """Either side: close the session. Idempotent, and valid after a revoke."""

    stamp = now_seconds() if now is None else int(now)

    session, _role, _grant = _load_session_action(
        db,
        session_id=session_id,
        installation_id=installation_id,
        now=stamp,
        recheck_grant=False,
        # Closing must never be blocked by anything, including a rekey.
        recheck_key_versions=False,
    )
    if session.closed_at is not None:
        return session

    _terminate_session(
        db, session, now=stamp, state=SESSION_STATE_CLOSED, reason=reason
    )
    return session


# --------------------------------------------------------------------------- #
# Read helpers for other lanes
# --------------------------------------------------------------------------- #


def _idle(installation_id: Optional[str] = None) -> Dict[str, Any]:
    return {
        "installation_id": installation_id,
        "state": "idle",
        "session_id": None,
        "host_id": None,
        "lease_until": None,
        "expires_at": None,
    }


def _connection_state(row: ConnectionSession, *, now: int) -> Dict[str, Any]:
    if row.closed_at is not None:
        return _idle(row.client_installation_id)
    if row.state == SESSION_STATE_ACTIVE:
        lease_until = row.lease_until
        if lease_until is None or int(lease_until) <= now:
            return _idle(row.client_installation_id)
        state = "active"
        expires_at = int(lease_until)
    elif row.state == SESSION_STATE_OFFERED:
        offered_until = row.offered_until
        if offered_until is None or int(offered_until) <= now:
            return _idle(row.client_installation_id)
        state = "offered"
        expires_at = int(offered_until)
    else:
        return _idle(row.client_installation_id)

    return {
        "installation_id": row.client_installation_id,
        "state": state,
        "session_id": row.id,
        "host_id": row.host_id,
        "lease_until": row.lease_until,
        "expires_at": expires_at,
    }


def connection_state_for_installation(
    db: Session, installation_id: str, *, now: Optional[int] = None
) -> Dict[str, Any]:
    """Current *connection* state of an installation, for the pairing lane.

    This is the third product state from PLAN section 3 ("current connection
    authorized"), kept separate from "added to Kanade" and "paired with
    Sunshine".  Read-only: a stale row is reported as ``idle`` but not mutated,
    so it is safe inside a GET handler.
    """

    stamp = now_seconds() if now is None else int(now)
    rows = list_open_sessions_for_client(db, installation_id)
    if rows:
        return _connection_state(rows[0], now=stamp)

    host_rows = list_open_sessions_for_host(db, installation_id)
    if host_rows:
        return _connection_state(host_rows[0], now=stamp)
    return _idle(installation_id)


def session_snapshot(session: ConnectionSession) -> Dict[str, Any]:
    """Wire representation shared by every session response."""

    return {
        "id": session.id,
        "grant_id": session.grant_id,
        "host_id": session.host_id,
        "host_installation_id": session.host_installation_id,
        "client_installation_id": session.client_installation_id,
        "host_key_version": int(session.host_key_version),
        "client_key_version": int(session.client_key_version),
        "state": session.state,
        "lease_until": session.lease_until,
        "closed_at": session.closed_at,
        "route_class": session.route_class,
        "created_at": int(session.created_at),
        "offered_until": int(session.offered_until),
        "accepted_at": session.accepted_at,
        "closed_reason": session.closed_reason,
        "is_open": session.is_open,
    }
