"""SQLAlchemy models for the Kanade M1 pairing surface.

Scope (PLAN.md sections 3 and 4):

* ``hosts`` — a registered streaming host, its rotatable device code and the
  optional "add device" password.
* ``pair_requests`` — the state machine ``pending -> approved / denied /
  expired / cancelled`` for both pairing methods.
* ``grants`` — the authorization bound to *user + client installation + host*.
* ``pairing_rate_limits`` — persistent fixed-window counters for the
  account / install / device-code / source dimensions.
* ``pairing_cooldowns`` — persistent per-pair cooldown that stops the host
  companion window from being popped repeatedly.
* ``audit_events`` / ``outbox_events`` — durable audit trail and the outbox the
  host/client sidecars and notification workers drain.

Conventions shared with the rest of the service:

* every identifier is a stringified UUID4 (``String(36)``);
* every timestamp is an integer Unix second count in UTC (``BigInteger``);
* unique/check constraints are named explicitly so Alembic revisions stay
  reviewable;
* no secret material is stored: the device code is only kept as an HMAC digest
  of the service secret, add-passwords only as their password hash.
"""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from sqlalchemy import BigInteger, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from kanade.persistence.db import Base

__all__ = [
    "AuditEvent",
    "Grant",
    "Host",
    "OutboxEvent",
    "PairRequest",
    "PairingCooldown",
    "PairingRateLimit",
    "PAIR_REQUEST_STATES",
    "PAIR_REQUEST_METHODS",
    "OUTCOME_VALUES",
]

#: Allowed values of :attr:`PairRequest.state` (PLAN.md section 4).
PAIR_REQUEST_STATES = ("pending", "approved", "denied", "expired", "cancelled")

#: Allowed pairing methods.
PAIR_REQUEST_METHODS = ("password", "confirm")

#: Allowed outcomes recorded on audit rows.
OUTCOME_VALUES = ("success", "denied", "error", "noop")


def _state_check() -> str:
    values = ", ".join(f"'{state}'" for state in PAIR_REQUEST_STATES)
    return f"state IN ({values})"


def _method_check() -> str:
    values = ", ".join(f"'{method}'" for method in PAIR_REQUEST_METHODS)
    return f"method IN ({values})"


def _outcome_check() -> str:
    values = ", ".join(f"'{outcome}'" for outcome in OUTCOME_VALUES)
    return f"outcome IN ({values})"


class Host(Base):
    """A registered streaming host (PLAN.md ``hosts`` table)."""

    __tablename__ = "hosts"
    __table_args__ = (
        sa.UniqueConstraint("host_installation_id", name="uq_hosts_host_installation_id"),
        sa.UniqueConstraint("device_code_digest", name="uq_hosts_device_code_digest"),
        sa.CheckConstraint("code_version >= 1", name="ck_hosts_code_version_positive"),
        sa.CheckConstraint("display_name <> ''", name="ck_hosts_display_name_not_empty"),
        Index("ix_hosts_owner_id", "owner_id"),
        Index("ix_hosts_host_installation_id", "host_installation_id"),
        Index("ix_hosts_last_seen_at", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    host_installation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("installations.id", ondelete="CASCADE"),
        nullable=False,
    )
    #: Denormalised owner so ownership checks never need a join. Always taken
    #: from ``installation.owner_id`` at registration time.
    owner_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    #: ``hmac_sha256(service_secret, "kanade.device-code.v1:" + code)`` in hex.
    #: The plaintext code is only ever returned once, at issue/rotate time.
    device_code_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    #: Password hash of the independent "add device" password (never the account
    #: password and never the Sunshine PIN).
    add_password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    code_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=sa.text("1")
    )
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    code_rotated_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    password_updated_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_seen_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    disabled_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Host id={self.id!r} display_name={self.display_name!r}>"


class PairRequest(Base):
    """One pairing attempt, in either method (PLAN.md ``pair_requests``)."""

    __tablename__ = "pair_requests"
    __table_args__ = (
        sa.CheckConstraint(_state_check(), name="ck_pair_requests_state"),
        sa.CheckConstraint(_method_check(), name="ck_pair_requests_method"),
        sa.CheckConstraint(
            "requester_user_id <> '' AND client_installation_id <> ''",
            name="ck_pair_requests_identities",
        ),
        sa.UniqueConstraint("nonce", name="uq_pair_requests_nonce"),
        # An idempotency key is scoped per client installation; NULL keys are
        # distinct in both PostgreSQL and SQLite, so requests without a key are
        # unaffected.
        sa.UniqueConstraint(
            "client_installation_id",
            "idempotency_key",
            name="uq_pair_requests_idempotency",
        ),
        # At most one *pending* request per (host, client installation). This is
        # the durable guard that keeps an offline host from accumulating a stack
        # of duplicate notifications.
        Index(
            "uq_pair_requests_single_pending",
            "host_id",
            "client_installation_id",
            unique=True,
            sqlite_where=sa.text("state = 'pending'"),
            postgresql_where=sa.text("state = 'pending'"),
        ),
        Index("ix_pair_requests_host_state", "host_id", "state"),
        Index("ix_pair_requests_client_created", "client_installation_id", "created_at"),
        Index("ix_pair_requests_state_expires", "state", "expires_at"),
        Index("ix_pair_requests_requester_user_id", "requester_user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    requester_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    client_installation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="CASCADE"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    #: Single-use challenge the host must echo (and sign) inside its decision.
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default=sa.text("'pending'")
    )
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    decided_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    decided_by_installation_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="SET NULL"), nullable=True
    )
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<PairRequest id={self.id!r} state={self.state!r} method={self.method!r}>"


class Grant(Base):
    """Authorization bound to user + client installation + host."""

    __tablename__ = "grants"
    __table_args__ = (
        # One grant per approved request, ever: a replayed approval can never
        # mint a second grant.
        sa.UniqueConstraint("source_request_id", name="uq_grants_source_request_id"),
        # At most one *active* grant per (host, user, client installation).
        Index(
            "uq_grants_active",
            "host_id",
            "user_id",
            "client_installation_id",
            unique=True,
            sqlite_where=sa.text("revoked_at IS NULL"),
            postgresql_where=sa.text("revoked_at IS NULL"),
        ),
        sa.CheckConstraint("scope <> ''", name="ck_grants_scope_not_empty"),
        Index("ix_grants_host_id", "host_id"),
        Index("ix_grants_user_id", "user_id"),
        Index("ix_grants_client_installation_id", "client_installation_id"),
        Index("ix_grants_revoked_at", "revoked_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    client_installation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="CASCADE"), nullable=False
    )
    scope: Mapped[str] = mapped_column(
        String(32), nullable=False, default="stream", server_default=sa.text("'stream'")
    )
    source_request_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("pair_requests.id", ondelete="SET NULL"), nullable=True
    )
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    revoked_by_installation_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="SET NULL"), nullable=True
    )
    revoke_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Grant id={self.id!r} host_id={self.host_id!r} revoked_at={self.revoked_at!r}>"


class PairingRateLimit(Base):
    """Persistent fixed-window counter.

    ``scope`` is one of ``account`` / ``install`` / ``code`` / ``source``;
    ``subject`` is the opaque key for that scope (user id, installation id, the
    device-code digest, or the request source address). The digest means brute
    force attempts are counted per code without ever storing the code.
    """

    __tablename__ = "pairing_rate_limits"
    __table_args__ = (
        sa.UniqueConstraint(
            "scope", "subject", "window_start", name="uq_pairing_rate_limits_bucket"
        ),
        sa.CheckConstraint("count >= 0", name="ck_pairing_rate_limits_count"),
        sa.CheckConstraint("scope <> '' AND subject <> ''", name="ck_pairing_rate_limits_keys"),
        Index("ix_pairing_rate_limits_updated_at", "updated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    subject: Mapped[str] = mapped_column(String(160), nullable=False)
    window_start: Mapped[int] = mapped_column(BigInteger, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=sa.text("0"))
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class PairingCooldown(Base):
    """Per-(host, client installation) notification cooldown."""

    __tablename__ = "pairing_cooldowns"
    __table_args__ = (
        sa.UniqueConstraint(
            "host_id", "client_installation_id", name="uq_pairing_cooldowns_pair"
        ),
        Index("ix_pairing_cooldowns_blocked_until", "blocked_until"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    client_installation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="CASCADE"), nullable=False
    )
    blocked_until: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class AuditEvent(Base):
    """Durable business audit trail.

    ``detail`` must never contain passwords, PINs, tokens, device codes or TURN
    credentials; :func:`kanade.domain.pairing.record_audit` filters the known
    sensitive keys before the row is written.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        sa.CheckConstraint(_outcome_check(), name="ck_audit_events_outcome"),
        Index("ix_audit_events_occurred_at", "occurred_at"),
        Index("ix_audit_events_event_type", "event_type", "occurred_at"),
        Index("ix_audit_events_subject", "subject_type", "subject_id"),
        Index("ix_audit_events_host_id", "host_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_installation_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="SET NULL"), nullable=True
    )
    subject_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    host_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    detail: Mapped[dict[str, Any] | None] = mapped_column(sa.JSON, nullable=True)


class OutboxEvent(Base):
    """Durable outbox row, drained by the WebSocket/notification workers.

    Field names are the cross-lane contract shared with the WS delivery lane and
    the session lane (``id``, ``installation_id``, ``type``, ``object_id``,
    ``created_at``, ``expires_at`` plus the delivery bookkeeping).  Every row is
    written in the same transaction as the state change it describes and is
    addressed to exactly one installation; there is no broadcast row and no
    secret material in ``payload``.  WS delivery provides bounded catchup on top
    of this table, while REST snapshots stay authoritative for current state.

    ``topic`` / ``target_installation_id`` remain available as read-only Python
    aliases for ``type`` / ``installation_id``.
    """

    __tablename__ = "outbox_events"
    __table_args__ = (
        sa.CheckConstraint("attempts >= 0", name="ck_outbox_events_attempts"),
        sa.CheckConstraint("type <> ''", name="ck_outbox_events_type"),
        sa.CheckConstraint(
            "installation_id IS NOT NULL", name="ck_outbox_events_targeted"
        ),
        Index("ix_outbox_events_pending", "delivered_at", "created_at"),
        Index("ix_outbox_events_installation", "installation_id", "created_at"),
        Index("ix_outbox_events_type", "type", "created_at"),
        Index("ix_outbox_events_object", "object_id"),
        Index("ix_outbox_events_expires_at", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    #: Target installation. Every event is addressed to exactly one installation.
    installation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("installations.id", ondelete="CASCADE"), nullable=False
    )
    #: Event type, e.g. ``pair.requested`` / ``pair.decided`` / ``grant.revoked``.
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Id of the business object the event is about (pair request, grant, ...).
    object_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    host_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    payload: Mapped[dict[str, Any] | None] = mapped_column(sa.JSON, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    #: Last second at which the event may still be delivered during catchup.
    expires_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    delivered_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=sa.text("0"))
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)

    #: Read-only compatibility aliases for sibling lanes written against the
    #: earlier draft names.
    @property
    def topic(self) -> str:
        return self.type

    @property
    def target_installation_id(self) -> str:
        return self.installation_id