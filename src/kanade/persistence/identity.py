"""Kanade identity persistence (M1).

Tables owned by this module (see PLAN section 4):

    users                    account records, Argon2id password hashes
    installations            host/client installation keys per user
    access_tokens            opaque access tokens (sha256 digest only)
    refresh_sessions         opaque refresh tokens, rotation families
    installation_challenges  single-use signed enrollment / device-login nonces
    auth_throttles           persistent login / challenge rate limits

Conventions used everywhere in Kanade identity code:

* primary keys are ``str(uuid.uuid4())``
* every timestamp is an integer Unix second in UTC
* secrets (tokens, nonces) are stored only as SHA-256 digests where the raw
  value never has to be shown again

Transaction ownership: this layer only ``flush()``-es.  The API/CLI caller
commits.  The one exception is helper functions documented as "caller must
commit": see :func:`rotate_refresh_token`, which revokes a token family on
replay and leaves the commit to the caller so the revocation cannot be lost.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    case,
    delete,
    func,
    select,
    text,
    update,
)
from sqlalchemy.orm import Mapped, Session, mapped_column

from kanade.persistence.db import Base
from kanade.security import identity as sec

__all__ = [
    "AccessResolution",
    "AccessToken",
    "AuthThrottle",
    "ChallengeError",
    "DevicePrincipal",
    "IdentityError",
    "Installation",
    "InstallationChallenge",
    "IssuedTokens",
    "RefreshError",
    "RefreshSession",
    "RoleError",
    "User",
    "UserPrincipal",
    "ROLE_ADMIN",
    "ROLE_OWNER",
    "ROLE_USER",
    "USER_ROLES",
    "challenge_canonical_message",
    "check_throttle",
    "clear_throttle",
    "consume_challenge",
    "create_challenge",
    "create_installation",
    "create_user",
    "find_active_installation",
    "get_challenge",
    "get_installation",
    "get_user",
    "get_user_by_login",
    "issue_tokens",
    "list_installations",
    "mark_presence",
    "purge_throttles",
    "register_challenge_failure",
    "register_issuance",
    "register_throttle_failure",
    "resolve_access_token",
    "revoke_family",
    "revoke_installation",
    "revoke_user_families",
    "rotate_refresh_token",
    "set_password",
    "set_user_role",
    "set_user_disabled",
    "claim_owner",
    "revoke_user_web_sessions",
    "throttle_key",
]


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class IdentityError(Exception):
    """Base class for identity failures carrying a stable machine code."""

    code: str = "identity_error"
    status_code: int = 400

    def __init__(self, code: str | None = None, message: str | None = None) -> None:
        if code is not None:
            self.code = code
        self.message = message or self.code
        super().__init__(self.message)


class ChallengeError(IdentityError):
    """Challenge could not be consumed (invalid / expired / already used)."""

    code = "challenge_invalid"
    status_code = 400


class RefreshError(IdentityError):
    """Refresh token could not be rotated."""

    code = "refresh_invalid"
    status_code = 401


class RoleError(IdentityError):
    """A protected account-role transition could not be performed."""

    code = "role_change_rejected"
    status_code = 409


# --------------------------------------------------------------------------- #
# ORM models
# --------------------------------------------------------------------------- #

ROLE_USER = "user"
ROLE_ADMIN = "admin"
ROLE_OWNER = "owner"
USER_ROLES: tuple[str, ...] = (ROLE_USER, ROLE_ADMIN, ROLE_OWNER)

SUBJECT_USER = "user"
SUBJECT_DEVICE = "device"

PURPOSE_ENROLLMENT = "enrollment"
PURPOSE_DEVICE_LOGIN = "device_login"
CHALLENGE_PURPOSES: tuple[str, ...] = (PURPOSE_ENROLLMENT, PURPOSE_DEVICE_LOGIN)

MAX_CHALLENGE_ATTEMPTS = 5
MAX_INSTALLATION_LABEL_LEN = 64
MAX_LOGIN_LEN = 320


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin', 'owner')", name="ck_users_role"),
        Index(
            "uq_users_single_owner",
            "role",
            unique=True,
            postgresql_where=text("role = 'owner'"),
            sqlite_where=text("role = 'owner'"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    login: Mapped[str] = mapped_column(String(MAX_LOGIN_LEN), nullable=False)
    login_norm: Mapped[str] = mapped_column(String(MAX_LOGIN_LEN), nullable=False, unique=True, index=True)
    display_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default=ROLE_USER)
    disabled_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=sec.utc_now_ts)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=sec.utc_now_ts)

    @property
    def is_disabled(self) -> bool:
        return self.disabled_at is not None


class Installation(Base):
    __tablename__ = "installations"
    __table_args__ = (
        Index(
            "uq_installations_owner_key_active",
            "owner_id",
            "public_key",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
        Index("ix_installations_owner_role", "owner_id", "role"),
        Index("ix_installations_public_key", "public_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    public_key: Mapped[str] = mapped_column(String(88), nullable=False)
    key_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    label: Mapped[str | None] = mapped_column(String(MAX_INSTALLATION_LABEL_LEN), nullable=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_seen_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=sec.utc_now_ts)

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None


class AccessToken(Base):
    __tablename__ = "access_tokens"
    __table_args__ = (Index("ix_access_tokens_family", "family_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    installation_id: Mapped[str | None] = mapped_column(
        ForeignKey("installations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    family_id: Mapped[str] = mapped_column(String(36), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    subject: Mapped[str] = mapped_column(String(16), nullable=False, default=SUBJECT_USER)
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class RefreshSession(Base):
    __tablename__ = "refresh_sessions"
    __table_args__ = (Index("ix_refresh_sessions_family", "family_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    installation_id: Mapped[str | None] = mapped_column(
        ForeignKey("installations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    family_id: Mapped[str] = mapped_column(String(36), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    parent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    replaced_by_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class InstallationChallenge(Base):
    __tablename__ = "installation_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    installation_id: Mapped[str | None] = mapped_column(
        ForeignKey("installations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    role: Mapped[str | None] = mapped_column(String(16), nullable=True)
    public_key: Mapped[str | None] = mapped_column(String(88), nullable=True)
    key_version: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    label: Mapped[str | None] = mapped_column(String(MAX_INSTALLATION_LABEL_LEN), nullable=True)
    nonce: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    attempt_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    consumed_installation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=sec.utc_now_ts)


class AuthThrottle(Base):
    __tablename__ = "auth_throttles"

    key: Mapped[str] = mapped_column(String(255), primary_key=True)
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    window_started_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    locked_until: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


# --------------------------------------------------------------------------- #
# Value objects
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class IssuedTokens:
    """A freshly minted access + refresh token pair (plaintext, show once)."""

    access_token: str
    access_expires_at: int
    refresh_token: str
    refresh_expires_at: int
    family_id: str
    refresh_session_id: str
    access_token_id: str
    user_id: str
    installation_id: str | None


@dataclass(slots=True)
class AccessResolution:
    """Result of resolving a bearer token without raising."""

    code: str | None = None
    access: AccessToken | None = None
    user: User | None = None
    installation: Installation | None = None
    token: str | None = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return self.code is None and self.user is not None


@dataclass(slots=True)
class UserPrincipal:
    """Authenticated user (no installation proven)."""

    user: User
    access: AccessToken
    token: str = field(default="", repr=False)

    @property
    def user_id(self) -> str:
        return self.user.id

    @property
    def installation_id(self) -> str | None:
        return self.access.installation_id

    @property
    def installation(self) -> None:
        return None

    @property
    def access_token(self) -> AccessToken:
        return self.access

    @property
    def family_id(self) -> str:
        return self.access.family_id

    @property
    def expires_at(self) -> int:
        return self.access.expires_at

    @property
    def role(self) -> str:
        return self.user.role


@dataclass(slots=True)
class DevicePrincipal(UserPrincipal):
    """Authenticated installation (device) principal.

    Attributes required by other M1/M2 lanes: ``.user`` and ``.installation``.
    Reading presence is *not* a side effect: pass the installation to
    :func:`mark_presence` when an explicit heartbeat arrives.
    """

    device: Installation | None = None

    @property
    def installation(self) -> Installation | None:  # type: ignore[override]
        return self.device

    @property
    def installation_id(self) -> str | None:  # type: ignore[override]
        return self.device.id if self.device is not None else None

    @property
    def role(self) -> str:  # type: ignore[override]
        return self.device.role if self.device is not None else self.user.role


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #


def _clean_login(login: str) -> tuple[str, str]:
    if not isinstance(login, str):
        raise ValueError("login must be a string")
    display = login.strip()
    if not display:
        raise ValueError("login must not be empty")
    if len(display) > MAX_LOGIN_LEN:
        raise ValueError(f"login must be at most {MAX_LOGIN_LEN} characters")
    norm = sec.normalize_login(display)
    # Casefolding can lengthen a string (e.g. "ß" -> "ss"); keep the stored
    # lookup form inside the column bound instead of failing at INSERT time.
    if len(norm) > MAX_LOGIN_LEN:
        raise ValueError(f"login must be at most {MAX_LOGIN_LEN} characters after normalisation")
    return display, norm


def get_user(db: Session, user_id: str) -> User | None:
    if not user_id:
        return None
    return db.get(User, user_id)


def get_user_by_login(db: Session, login: str) -> User | None:
    if not isinstance(login, str) or not login.strip():
        return None
    norm = sec.normalize_login(login)
    return db.execute(select(User).where(User.login_norm == norm)).scalar_one_or_none()


def create_user(
    db: Session,
    *,
    login: str,
    password: str,
    display_name: str | None = None,
    role: str = ROLE_USER,
    now: int | None = None,
) -> User:
    """Provision a user account (invite-only: this is the admin/CLI path)."""
    if role not in USER_ROLES:
        raise ValueError(f"role must be one of {USER_ROLES}")
    display, norm = _clean_login(login)
    if get_user_by_login(db, display) is not None:
        raise ValueError("login already exists")
    ts = sec.utc_now_ts() if now is None else int(now)
    user = User(
        id=sec.new_id(),
        login=display,
        login_norm=norm,
        display_name=(display_name or None),
        password_hash=sec.hash_password(password),
        role=role,
        created_at=ts,
        updated_at=ts,
    )
    db.add(user)
    db.flush()
    return user


def set_password(db: Session, user: User, password: str, *, now: int | None = None) -> int:
    user.password_hash = sec.hash_password(password)
    user.updated_at = sec.utc_now_ts() if now is None else int(now)
    revoked = revoke_user_families(db, user.id, now=user.updated_at)
    revoke_user_web_sessions(db, user.id, now=user.updated_at)
    db.flush()
    return revoked


def set_user_disabled(db: Session, user: User, disabled: bool, *, now: int | None = None) -> None:
    _lock_user_registry(db, user.id)
    user = _reload_user_for_update(db, user.id)
    if user is None:
        raise RoleError("user_not_found", "account no longer exists")
    ts = sec.utc_now_ts() if now is None else int(now)
    if disabled and user.role == ROLE_OWNER and user.disabled_at is None:
        active_owners = _active_owner_count(db)
        if active_owners <= 1:
            raise RoleError("last_owner", "the last active owner cannot be disabled")
    user.disabled_at = ts if disabled else None
    user.updated_at = ts
    # Re-enable is also a credential boundary: a bearer or browser session
    # issued before disable must never become live again.
    revoke_user_families(db, user.id, now=ts)
    revoke_user_web_sessions(db, user.id, now=ts)
    db.flush()


def _lock_user_registry(db: Session, user_id: str) -> None:
    """Serialize owner/role/disable transitions across all CLI processes.

    PostgreSQL's table lock also serializes the no-owner case, where there is
    no owner row to lock. SQLite's first write takes its database write lock;
    the production PostgreSQL path uses the explicit table lock.
    """
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        db.execute(text("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE"))
    elif dialect == "sqlite":
        # Force SQLite's deferred transaction to acquire its writer lock before
        # reading the current owner state. This is a no-op value update.
        db.execute(
            update(User)
            .where(User.id == user_id)
            .values(updated_at=User.updated_at)
        )


def _reload_user_for_update(db: Session, user_id: str) -> User | None:
    stmt = select(User).where(User.id == user_id).execution_options(populate_existing=True)
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    return db.execute(stmt).scalar_one_or_none()


def _active_owner_count(db: Session) -> int:
    return len(
        db.execute(
            select(User.id).where(
                User.role == ROLE_OWNER,
                User.disabled_at.is_(None),
            )
        ).scalars().all()
    )


def revoke_user_web_sessions(db: Session, user_id: str, *, now: int | None = None) -> int:
    """Revoke every same-origin admin browser session for one account."""
    if not user_id:
        return 0
    # Import lazily: sessions imports the identity models at module import time.
    from kanade.persistence.sessions import AdminWebSession

    ts = sec.utc_now_ts() if now is None else int(now)
    result = db.execute(
        update(AdminWebSession)
        .where(
            AdminWebSession.user_id == user_id,
            AdminWebSession.revoked_at.is_(None),
        )
        .values(revoked_at=ts)
    )
    db.flush()
    return int(result.rowcount or 0)


def set_user_role(db: Session, user: User, role: str, *, now: int | None = None) -> None:
    """Change a non-owner role; owner promotions/transfers use :func:`claim_owner`."""
    if role not in (ROLE_USER, ROLE_ADMIN):
        if role == ROLE_OWNER:
            raise RoleError("owner_claim_required", "use the local owner claim command")
        raise ValueError(f"role must be one of {(ROLE_USER, ROLE_ADMIN)}")
    _lock_user_registry(db, user.id)
    current = _reload_user_for_update(db, user.id)
    if current is None:
        raise RoleError("user_not_found", "account no longer exists")
    if current.role == ROLE_OWNER:
        raise RoleError("owner_transfer_required", "an owner can only be demoted by an owner transfer")
    if current.role == role:
        return
    ts = sec.utc_now_ts() if now is None else int(now)
    current.role = role
    current.updated_at = ts
    revoke_user_families(db, current.id, now=ts)
    revoke_user_web_sessions(db, current.id, now=ts)
    db.flush()


def claim_owner(
    db: Session,
    user: User,
    *,
    transfer: bool = False,
    now: int | None = None,
) -> User:
    """Promote a specifically selected active admin to owner.

    This is intended for a trusted local operator command, never a public API.
    Existing owner state is not inferred from the number of legacy admins.
    ``transfer=True`` is required to replace a current (possibly disabled)
    owner; the old owner is retained as an admin, and both accounts' sessions
    are revoked in the same transaction.
    """
    _lock_user_registry(db, user.id)
    target = _reload_user_for_update(db, user.id)
    if target is None:
        raise RoleError("user_not_found", "account no longer exists")
    if target.role == ROLE_OWNER:
        if target.disabled_at is not None:
            raise RoleError("owner_disabled", "enable the owner account before claiming it")
        return target
    if target.role != ROLE_ADMIN:
        raise RoleError("active_admin_required", "owner claim requires an active admin account")
    if target.disabled_at is not None:
        raise RoleError("active_admin_required", "owner claim requires an active admin account")

    owners = list(
        db.execute(
            select(User)
            .where(User.role == ROLE_OWNER)
            .order_by(User.id)
            .execution_options(populate_existing=True)
        ).scalars()
    )
    if len(owners) > 1:  # defensive check; the unique index makes this unreachable
        raise RoleError("owner_state_ambiguous", "multiple owner records require database recovery")
    previous = owners[0] if owners else None
    if previous is not None and not transfer:
        raise RoleError("owner_exists", "an owner already exists; pass --transfer to transfer ownership")

    ts = sec.utc_now_ts() if now is None else int(now)
    if previous is not None:
        previous.role = ROLE_ADMIN
        previous.updated_at = ts
        # Ensure the partial unique index is satisfied within the transaction
        # regardless of ORM update ordering. The new owner is promoted only
        # after the incumbent's owner bit has been released.
        db.flush()
    target.role = ROLE_OWNER
    target.updated_at = ts
    # Role changes revoke every credential that could otherwise be reused after
    # promotion/transfer, including the target's pre-existing admin session.
    if previous is not None:
        revoke_user_families(db, previous.id, now=ts)
        revoke_user_web_sessions(db, previous.id, now=ts)
    revoke_user_families(db, target.id, now=ts)
    revoke_user_web_sessions(db, target.id, now=ts)
    db.flush()
    return target


# --------------------------------------------------------------------------- #
# Installations
# --------------------------------------------------------------------------- #


def get_installation(db: Session, installation_id: str) -> Installation | None:
    if not installation_id:
        return None
    return db.get(Installation, installation_id)


def lock_installation(db: Session, installation_id: str) -> Installation | None:
    # NO KEY UPDATE conflicts with writers while remaining compatible with FK
    # checks on the other participant's outbox events during concurrent closes.
    return db.scalar(select(Installation).where(Installation.id == installation_id)
                     .with_for_update(key_share=True).execution_options(populate_existing=True))


def lock_installation_key(db: Session, public_key: str) -> None:
    """Serialize key ownership changes even before there is an installation row."""
    if db.get_bind().dialect.name == "postgresql":
        digest = hashlib.sha256(b"kanade.installation.key:" + public_key.encode("ascii")).digest()
        db.execute(select(func.pg_advisory_xact_lock(int.from_bytes(digest[:8], "big", signed=True))))


def check_enrollment_key(db: Session, owner_id: str, role: str, public_key: str) -> Installation | None:
    """Call under the canonical key lock; revoked keys are permanent tombstones."""
    rows = db.scalars(select(Installation).where(Installation.public_key == public_key)
                      .execution_options(populate_existing=True)).all()
    if any(row.is_revoked or row.owner_id != owner_id or row.role != role for row in rows):
        raise RoleError("installation_key_in_use", "installation key is unavailable; use a new key")
    return rows[0] if rows else None


def find_active_installation(db: Session, owner_id: str, public_key: str) -> Installation | None:
    """Find the owner's active installation for a key, comparing canonically.

    The argument is canonicalised before the comparison so a client that submits
    a different-but-equivalent spelling still finds the existing row.
    """
    try:
        canonical_key = sec.canonicalize_public_key(public_key)
    except (ValueError, TypeError):
        return None
    return db.execute(
        select(Installation).where(
            Installation.owner_id == owner_id,
            Installation.public_key == canonical_key,
            Installation.revoked_at.is_(None),
        )
    ).scalar_one_or_none()


def list_installations(db: Session, owner_id: str) -> list[Installation]:
    rows = db.execute(
        select(Installation)
        .where(Installation.owner_id == owner_id)
        .order_by(Installation.created_at, Installation.id)
    ).scalars()
    return list(rows)


def create_installation(
    db: Session,
    *,
    owner_id: str,
    role: str,
    public_key: str,
    key_version: int = 1,
    label: str | None = None,
    now: int | None = None,
) -> Installation:
    """Persist an installation, canonicalising the key first.

    The stored ``public_key`` is always ``encode(decode(key))``: lenient base64
    input must never let two spellings of the same Ed25519 key become two active
    installations (see :func:`kanade.security.identity.canonicalize_public_key`).
    """
    if role not in sec.INSTALLATION_ROLES:
        raise ValueError(f"role must be one of {sec.INSTALLATION_ROLES}")
    canonical_key = sec.canonicalize_public_key(public_key)  # raises on malformed input
    ts = sec.utc_now_ts() if now is None else int(now)
    installation = Installation(
        id=sec.new_id(),
        owner_id=owner_id,
        role=role,
        public_key=canonical_key,
        key_version=int(key_version),
        label=label,
        created_at=ts,
    )
    db.add(installation)
    db.flush()
    return installation


def revoke_installation(db: Session, installation: Installation, *, now: int | None = None) -> int:
    """Mark an installation revoked and kill every token bound to it.

    Returns the number of refresh-session rows revoked.  Does not touch
    Sunshine's native trust: Kanade revocation is not a certificate removal.
    """
    from kanade.domain.turn import close_sessions_for_installation
    from kanade.persistence.device_grants import DeviceGrant

    lock_installation_key(db, installation.public_key)
    installation = lock_installation(db, installation.id)
    if installation is None:
        return 0
    ts = sec.utc_now_ts() if now is None else int(now)
    if installation.revoked_at is None:
        installation.revoked_at = ts
    # Match family and account logout: lock refresh rows before access rows.
    result = db.execute(
        update(RefreshSession)
        .where(RefreshSession.installation_id == installation.id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    db.execute(
        update(AccessToken)
        .where(AccessToken.installation_id == installation.id, AccessToken.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    db.execute(update(DeviceGrant).where(
        DeviceGrant.public_key == installation.public_key,
        DeviceGrant.status.in_(("pending", "approved")),
    ).values(status="revoked"))
    # Session-creation and renewal check the same installation row lock. Pairing
    # grants cannot authorize a revoked installation (ensure_grant_usable).
    close_sessions_for_installation(db, installation.id, now=ts)
    db.flush()
    return int(result.rowcount or 0)


def mark_presence(db: Session, installation: Installation, *, now: int | None = None) -> Installation:
    """Explicit presence update (heartbeat / authenticated request).

    ``authenticate_device`` deliberately does **not** call this: passive token
    checks (for example WS reconnect loops) must not look like heartbeats.
    """
    ts = sec.utc_now_ts() if now is None else int(now)
    installation.last_seen_at = ts
    db.flush()
    return installation


# --------------------------------------------------------------------------- #
# Challenges
# --------------------------------------------------------------------------- #


def create_challenge(
    db: Session,
    *,
    purpose: str,
    user_id: str,
    role: str | None = None,
    public_key: str | None = None,
    key_version: int | None = None,
    label: str | None = None,
    installation_id: str | None = None,
    ttl_seconds: int | None = None,
    now: int | None = None,
) -> InstallationChallenge:
    if purpose not in CHALLENGE_PURPOSES:
        raise ValueError(f"purpose must be one of {CHALLENGE_PURPOSES}")
    ts = sec.utc_now_ts() if now is None else int(now)
    ttl = sec.CHALLENGE_TTL_SECONDS if ttl_seconds is None else int(ttl_seconds)
    challenge = InstallationChallenge(
        id=sec.new_id(),
        purpose=purpose,
        user_id=user_id,
        installation_id=installation_id,
        role=role,
        public_key=public_key,
        key_version=key_version,
        label=label,
        nonce=sec.generate_nonce(),
        expires_at=ts + ttl,
        attempt_count=0,
        created_at=ts,
    )
    db.add(challenge)
    db.flush()
    return challenge


def get_challenge(db: Session, challenge_id: str, *, purpose: str | None = None) -> InstallationChallenge | None:
    if not challenge_id:
        return None
    challenge = db.get(InstallationChallenge, challenge_id)
    if challenge is None:
        return None
    if purpose is not None and challenge.purpose != purpose:
        return None
    return challenge


def challenge_canonical_message(challenge: InstallationChallenge) -> str:
    """Exact UTF-8 string the installation must sign for this challenge."""
    if challenge.purpose == PURPOSE_ENROLLMENT:
        if not challenge.role or not challenge.public_key:
            raise ChallengeError("challenge_invalid", "enrollment challenge is incomplete")
        return sec.enrollment_message(
            challenge_id=challenge.id,
            nonce=challenge.nonce,
            expires_at=challenge.expires_at,
            user_id=challenge.user_id,
            role=challenge.role,
            public_key=challenge.public_key,
            key_version=int(challenge.key_version or 1),
            label=challenge.label,
        )
    if challenge.purpose == PURPOSE_DEVICE_LOGIN:
        if not challenge.installation_id or not challenge.role:
            raise ChallengeError("challenge_invalid", "device-login challenge is incomplete")
        return sec.device_login_message(
            challenge_id=challenge.id,
            nonce=challenge.nonce,
            expires_at=challenge.expires_at,
            installation_id=challenge.installation_id,
            user_id=challenge.user_id,
            role=challenge.role,
        )
    raise ChallengeError("challenge_invalid", "unknown challenge purpose")


def consume_challenge(
    db: Session,
    challenge_id: str,
    *,
    purpose: str,
    user_id: str | None = None,
    now: int | None = None,
) -> InstallationChallenge:
    """Atomically burn a challenge (single use, replay and race safe).

    Raises :class:`ChallengeError` with ``challenge_invalid`` /
    ``challenge_expired`` / ``challenge_used``.  Callers must not ``commit()``
    before verifying the proof, otherwise a failed proof burns nothing.
    """
    ts = sec.utc_now_ts() if now is None else int(now)
    challenge = get_challenge(db, challenge_id, purpose=purpose)
    if challenge is None:
        raise ChallengeError("challenge_invalid", "challenge not found")
    if user_id is not None and challenge.user_id != user_id:
        raise ChallengeError("challenge_invalid", "challenge belongs to another account")
    if challenge.used_at is not None:
        raise ChallengeError("challenge_used", "challenge already used")
    if challenge.expires_at <= ts:
        raise ChallengeError("challenge_expired", "challenge expired")
    if challenge.attempt_count >= MAX_CHALLENGE_ATTEMPTS:
        raise ChallengeError("challenge_used", "too many failed proofs for this challenge")
    result = db.execute(
        update(InstallationChallenge)
        .where(
            InstallationChallenge.id == challenge.id,
            InstallationChallenge.used_at.is_(None),
            InstallationChallenge.expires_at > ts,
            InstallationChallenge.attempt_count < MAX_CHALLENGE_ATTEMPTS,
        )
        .values(used_at=ts)
    )
    if result.rowcount != 1:
        raise ChallengeError("challenge_used", "challenge already used")
    db.refresh(challenge)
    return challenge


def register_challenge_failure(db: Session, challenge: InstallationChallenge, *, now: int | None = None) -> int:
    """Count a failed proof attempt; returns the new attempt count."""
    db.execute(
        update(InstallationChallenge)
        .where(InstallationChallenge.id == challenge.id)
        .values(attempt_count=InstallationChallenge.attempt_count + 1)
    )
    db.refresh(challenge)
    return int(challenge.attempt_count)


# --------------------------------------------------------------------------- #
# Rate limits (persistent)
# --------------------------------------------------------------------------- #

# scope -> (max_attempts, window_seconds, lock_seconds)
#
# Two families of scopes:
#   *failure* scopes (login, device_login, enrollment, ...) count rejected
#   attempts and lock after the limit; a successful attempt clears them.
#   *issuance* scopes (*_issue) budget how many objects may be created
#   (challenges, token pairs) regardless of outcome, so a caller that always
#   succeeds still cannot generate unbounded rows.
THROTTLE_POLICIES: dict[str, tuple[int, int, int]] = {
    "login": (5, 900, 900),
    "login_ip": (30, 900, 900),
    "enrollment": (20, 900, 900),
    "enrollment_ip": (60, 900, 900),
    "device_login": (10, 60, 120),
    "device_login_issue": (30, 60, 60),
    "device_login_issue_ip": (120, 60, 60),
    "enrollment_issue": (60, 3600, 600),
    "enrollment_issue_ip": (120, 3600, 600),
    "refresh_issue": (120, 3600, 300),
    "refresh_issue_ip": (240, 3600, 300),
    "host_binding_issue": (10, 300, 300),
    "host_binding_issue_ip": (60, 300, 300),
    "device_grant_issue_ip": (40, 600, 600),
    "device_grant_issue_global": (3000, 600, 600),
    "device_grant_poll_ip": (480, 60, 60),
    "host_binding_issue_global": (240, 300, 300),
    "host_binding_redeem_ip": (120, 60, 60),
    # Either participant may refresh a 600s credential. Bound both a noisy
    # session and the deployment's total issuance load independently.
    "ice_issue": (10, 60, 60),
    "ice_issue_service": (120, 60, 60),
}


def throttle_key(scope: str, subject: str) -> str:
    """Stable throttle key; the subject is hashed so long logins fit the column."""
    digest = hashlib.sha256(subject.encode("utf-8")).hexdigest()[:40]
    return f"{scope}:{digest}"


def _throttle_policy(scope: str) -> tuple[int, int, int]:
    return THROTTLE_POLICIES.get(scope, (10, 900, 900))


def _read_throttle(db: Session, key: str) -> AuthThrottle | None:
    """Read a counter row, bypassing any stale identity-map copy."""
    return db.execute(
        select(AuthThrottle)
        .where(AuthThrottle.key == key)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def check_throttle(db: Session, key: str, *, scope: str | None = None, now: int | None = None) -> int:
    """Return remaining lock seconds (0 when the attempt may proceed).

    Read-only and inside the caller's transaction, so it sees uncommitted
    increments from the same request.  ``scope`` is accepted for symmetry with
    the writers.
    """
    del scope
    ts = sec.utc_now_ts() if now is None else int(now)
    row = _read_throttle(db, key)
    if row is None:
        return 0
    if row.locked_until is not None and row.locked_until > ts:
        return row.locked_until - ts
    return 0


def _dialect_insert(table: Any, bind: Any) -> Any:
    """Dialect aware INSERT so one upsert statement works on PG and SQLite."""
    name = bind.dialect.name
    if name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as pg_insert

        return pg_insert(table)
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    return sqlite_insert(table)


def _bump_counter(
    db: Session,
    key: str,
    *,
    scope: str,
    now: int,
    max_attempts: int,
    window: int,
    lock_seconds: int,
    lock_at_or_above: bool,
) -> None:
    """Atomically bump one counter row, resetting an expired window in place.

    Implemented as ``INSERT ... ON CONFLICT (key) DO UPDATE`` with all
    arithmetic in SQL, inside the caller's transaction.  Two concurrent requests
    therefore cannot both observe "no row" and race to insert (losing a count or
    raising a duplicate key), and neither can overwrite the other's increment; a
    plain ``db.get`` + attribute write could lose updates.

    ``lock_at_or_above`` selects the threshold rule, because the two counter
    families mean different things:

    * failure counters (``lock_at_or_above=True``) -- the ``max_attempts``-th
      *failed* attempt must already lock, so the next request is refused before
      the password/signature is even checked.  Locking only at ``max + 1`` would
      hand an attacker one extra online guess per window.
    * issuance budgets (``lock_at_or_above=False``) -- exactly ``max_attempts``
      objects may be created; only the ``max + 1``-th call is over budget.
    """
    table = AuthThrottle
    insert_stmt = _dialect_insert(table, db.get_bind()).values(
        key=key,
        scope=scope,
        attempt_count=1,
        window_started_at=now,
        locked_until=None,
        updated_at=now,
    )
    excluded = insert_stmt.excluded
    lock_is_active = table.locked_until.is_not(None) & (table.locked_until > now)
    # Restart the count when the previous window elapsed or a lock just expired.
    reset = (table.window_started_at + window <= now) | (
        table.locked_until.is_not(None) & (table.locked_until <= now)
    )
    new_count = case((reset, 1), else_=table.attempt_count + 1)
    threshold_reached = (
        new_count >= max_attempts if lock_at_or_above else new_count > max_attempts
    )
    new_locked_until = case(
        (lock_is_active, table.locked_until),
        (threshold_reached, now + lock_seconds),
        else_=None,
    )
    db.execute(
        insert_stmt.on_conflict_do_update(
            index_elements=[table.key],
            set_={
                "scope": excluded.scope,
                "attempt_count": new_count,
                "window_started_at": case((reset, now), else_=table.window_started_at),
                "locked_until": new_locked_until,
                "updated_at": now,
            },
        )
    )
    db.flush()


def register_throttle_failure(
    db: Session,
    key: str,
    *,
    scope: str,
    now: int | None = None,
) -> int:
    """Record a rejected attempt; returns remaining lock seconds.

    The ``max_attempts``-th failure locks the counter, so the following request
    is refused before any password or signature verification happens.

    Written in the caller's transaction.  Every caller of this function answers
    with a refusal (401/403) and commits before raising, so the increment is
    persisted; ``kanade.api.auth`` always commits on those paths.
    """
    ts = sec.utc_now_ts() if now is None else int(now)
    max_attempts, window, lock_seconds = _throttle_policy(scope)
    _bump_counter(
        db,
        key,
        scope=scope,
        now=ts,
        max_attempts=max_attempts,
        window=window,
        lock_seconds=lock_seconds,
        lock_at_or_above=True,
    )
    return check_throttle(db, key, now=ts)


def register_issuance(
    db: Session,
    key: str,
    *,
    scope: str,
    now: int | None = None,
) -> int:
    """Charge one issued object against a budget; returns lock seconds left.

    Call *before* creating the challenge/token.  Exactly ``max_attempts``
    issuances are allowed; from the ``max_attempts + 1``-th call this returns a
    positive value and the caller must answer ``429`` without creating anything.

    Written in the caller's transaction: the API commits before raising on the
    refusal path, so the over-budget charge that proves the limit is persisted.
    """
    ts = sec.utc_now_ts() if now is None else int(now)
    max_attempts, window, lock_seconds = _throttle_policy(scope)
    _bump_counter(
        db,
        key,
        scope=scope,
        now=ts,
        max_attempts=max_attempts,
        window=window,
        lock_seconds=lock_seconds,
        lock_at_or_above=False,
    )
    return check_throttle(db, key, now=ts)


def clear_throttle(db: Session, key: str) -> None:
    """Reset a counter after a successful attempt (in the caller's transaction)."""
    db.execute(delete(AuthThrottle).where(AuthThrottle.key == key))
    db.flush()


def purge_throttles(db: Session) -> int:
    """Delete every rate-limit row (test isolation and operator recovery)."""
    result = db.execute(delete(AuthThrottle))
    db.flush()
    return int(result.rowcount or 0)


# --------------------------------------------------------------------------- #
# Tokens
# --------------------------------------------------------------------------- #


def _insert_access_token(
    db: Session,
    *,
    user_id: str,
    installation_id: str | None,
    family_id: str,
    now: int,
) -> tuple[AccessToken, str]:
    raw = sec.make_access_token()
    row = AccessToken(
        id=sec.new_id(),
        user_id=user_id,
        installation_id=installation_id,
        family_id=family_id,
        token_hash=sec.token_hash(raw),
        subject=SUBJECT_DEVICE if installation_id else SUBJECT_USER,
        issued_at=now,
        expires_at=now + sec.ACCESS_TOKEN_TTL_SECONDS,
    )
    db.add(row)
    db.flush()
    return row, raw


def _insert_refresh_session(
    db: Session,
    *,
    user_id: str,
    installation_id: str | None,
    family_id: str,
    now: int,
    parent_id: str | None = None,
) -> tuple[RefreshSession, str]:
    raw = sec.make_refresh_token()
    row = RefreshSession(
        id=sec.new_id(),
        user_id=user_id,
        installation_id=installation_id,
        family_id=family_id,
        token_hash=sec.token_hash(raw),
        issued_at=now,
        expires_at=now + sec.REFRESH_TOKEN_TTL_SECONDS,
        parent_id=parent_id,
    )
    db.add(row)
    db.flush()
    return row, raw


def issue_tokens(
    db: Session,
    *,
    user_id: str,
    installation_id: str | None = None,
    family_id: str | None = None,
    now: int | None = None,
) -> IssuedTokens:
    """Mint a new access token and the first refresh token of a family."""
    ts = sec.utc_now_ts() if now is None else int(now)
    new_family = family_id or sec.new_id()
    access, access_raw = _insert_access_token(
        db, user_id=user_id, installation_id=installation_id, family_id=new_family, now=ts
    )
    refresh, refresh_raw = _insert_refresh_session(
        db, user_id=user_id, installation_id=installation_id, family_id=new_family, now=ts
    )
    db.flush()
    return IssuedTokens(
        access_token=access_raw,
        access_expires_at=access.expires_at,
        refresh_token=refresh_raw,
        refresh_expires_at=refresh.expires_at,
        family_id=new_family,
        refresh_session_id=refresh.id,
        access_token_id=access.id,
        user_id=user_id,
        installation_id=installation_id,
    )


def revoke_family(db: Session, family_id: str, *, now: int | None = None) -> int:
    """Revoke every refresh session and access token of one family."""
    if not family_id:
        return 0
    ts = sec.utc_now_ts() if now is None else int(now)
    refreshes = db.execute(
        update(RefreshSession)
        .where(RefreshSession.family_id == family_id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    db.execute(
        update(AccessToken)
        .where(AccessToken.family_id == family_id, AccessToken.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    db.flush()
    return int(refreshes.rowcount or 0)


def revoke_user_families(db: Session, user_id: str, *, now: int | None = None) -> int:
    """Revoke every token family belonging to a user (logout everywhere)."""
    if not user_id:
        return 0
    ts = sec.utc_now_ts() if now is None else int(now)
    refreshes = db.execute(
        update(RefreshSession)
        .where(RefreshSession.user_id == user_id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    db.execute(
        update(AccessToken)
        .where(AccessToken.user_id == user_id, AccessToken.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    db.flush()
    return int(refreshes.rowcount or 0)


def rotate_refresh_token(db: Session, refresh_token: str, *, now: int | None = None) -> IssuedTokens:
    """Single-use refresh rotation with family revocation on replay.

    Raises :class:`RefreshError` with ``refresh_invalid`` / ``refresh_expired``
    / ``refresh_reused`` / ``user_disabled`` / ``installation_revoked``.

    **Caller must commit** even when this raises: on replay the whole family has
    already been revoked and that write must be persisted before the error is
    reported to the client.
    """
    ts = sec.utc_now_ts() if now is None else int(now)
    if not isinstance(refresh_token, str) or not refresh_token:
        raise RefreshError("refresh_invalid", "refresh token missing")
    if refresh_token.startswith(sec.ACCESS_TOKEN_PREFIX):
        raise RefreshError(
            "token_type_mismatch",
            "an access token cannot be used to refresh",
        )
    if not refresh_token.startswith(sec.REFRESH_TOKEN_PREFIX):
        raise RefreshError("refresh_invalid", "refresh token is not recognised")

    digest = sec.token_hash(refresh_token)
    # The lookup and refresh below are plain reads. Take the installation
    # lock before any refresh-row write, matching installation revocation.
    row = db.execute(select(RefreshSession).where(RefreshSession.token_hash == digest)).scalar_one_or_none()
    if row is None:
        raise RefreshError("refresh_invalid", "refresh token is not recognised")
    # Read the *database* state, not a possibly stale identity-map copy: another
    # request may have rotated or revoked this row since it was cached.
    db.refresh(row)

    # Installation revocation also stamps ``revoked_at`` on its token rows, so
    # this must be reported before the generic "token was revoked" branch --
    # otherwise a deliberately revoked installation looks like a bad token and
    # clients cannot distinguish "re-enrol" from "log in again".
    installation: Installation | None = None
    if row.installation_id:
        installation = lock_installation(db, row.installation_id)
        if installation is None or installation.revoked_at is not None:
            revoke_family(db, row.family_id, now=ts)
            raise RefreshError("installation_revoked", "installation was revoked")
        db.refresh(row)

    if row.revoked_at is not None:
        raise RefreshError("refresh_invalid", "refresh token was revoked")
    if row.used_at is not None:
        revoke_family(db, row.family_id, now=ts)
        raise RefreshError("refresh_reused", "refresh token replay detected; family revoked")
    if row.expires_at <= ts:
        raise RefreshError("refresh_expired", "refresh token expired")

    burned = db.execute(
        update(RefreshSession)
        .where(
            RefreshSession.id == row.id,
            RefreshSession.used_at.is_(None),
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > ts,
        )
        .values(used_at=ts)
    )
    if burned.rowcount != 1:
        db.expire_all()
        revoke_family(db, row.family_id, now=ts)
        raise RefreshError("refresh_reused", "refresh token replay detected; family revoked")

    user = db.get(User, row.user_id)
    if user is None:
        revoke_family(db, row.family_id, now=ts)
        raise RefreshError("refresh_invalid", "refresh token owner no longer exists")
    if user.disabled_at is not None:
        revoke_family(db, row.family_id, now=ts)
        raise RefreshError("user_disabled", "account is disabled")

    access, access_raw = _insert_access_token(
        db,
        user_id=user.id,
        installation_id=row.installation_id,
        family_id=row.family_id,
        now=ts,
    )
    refresh, refresh_raw = _insert_refresh_session(
        db,
        user_id=user.id,
        installation_id=row.installation_id,
        family_id=row.family_id,
        now=ts,
        parent_id=row.id,
    )
    rotated = db.get(RefreshSession, row.id)
    if rotated is not None:
        rotated.replaced_by_id = refresh.id
    db.flush()
    return IssuedTokens(
        access_token=access_raw,
        access_expires_at=access.expires_at,
        refresh_token=refresh_raw,
        refresh_expires_at=refresh.expires_at,
        family_id=row.family_id,
        refresh_session_id=refresh.id,
        access_token_id=access.id,
        user_id=user.id,
        installation_id=row.installation_id,
    )


def resolve_access_token(db: Session, token: str | None, *, now: int | None = None) -> AccessResolution:
    """Resolve a bearer token to a user (and installation, when device bound).

    Never raises; returns a resolution carrying a stable ``code`` on failure.
    Codes: ``token_missing``, ``token_invalid``, ``token_expired``,
    ``token_type_mismatch``, ``installation_revoked``, ``user_disabled``.

    Deliberately free of side effects: presence (``last_seen_at``) is updated
    only by :func:`mark_presence` on an explicit heartbeat.
    """
    ts = sec.utc_now_ts() if now is None else int(now)
    if not isinstance(token, str) or not token.strip():
        return AccessResolution(code="token_missing")
    candidate = token.strip()
    if candidate.startswith(sec.REFRESH_TOKEN_PREFIX):
        return AccessResolution(code="token_type_mismatch", token=candidate)
    if not candidate.startswith(sec.ACCESS_TOKEN_PREFIX):
        return AccessResolution(code="token_invalid", token=candidate)

    row = db.execute(
        select(AccessToken).where(AccessToken.token_hash == sec.token_hash(candidate))
    ).scalar_one_or_none()
    if row is None:
        return AccessResolution(code="token_invalid", token=candidate)
    if row.expires_at <= ts:
        return AccessResolution(code="token_expired", token=candidate)

    user = db.get(User, row.user_id)
    if user is None:
        return AccessResolution(code="token_invalid", token=candidate)
    if user.disabled_at is not None:
        return AccessResolution(code="user_disabled", token=candidate)

    # Check the installation *before* the token's own revocation flag:
    # revoke_installation() also marks its tokens revoked, and callers (and the
    # user) must learn "installation was revoked" rather than "bad token".
    installation: Installation | None = None
    if row.installation_id:
        installation = db.get(Installation, row.installation_id)
        if installation is None or installation.revoked_at is not None:
            return AccessResolution(code="installation_revoked", token=candidate)

    if row.revoked_at is not None:
        return AccessResolution(code="token_invalid", token=candidate)

    return AccessResolution(code=None, access=row, user=user, installation=installation, token=candidate)


def iter_user_installations(db: Session, user_id: str) -> Iterable[Installation]:
    return iter(list_installations(db, user_id))


def revoke_installation_by_id(db: Session, installation_id: str, *, now: int | None = None) -> bool:
    installation = get_installation(db, installation_id)
    if installation is None:
        return False
    revoke_installation(db, installation, now=now)
    return True


def refresh_token_owner(db: Session, refresh_token: str) -> tuple[RefreshSession, User] | None:
    """Look up a refresh token's row and owner (used by logout)."""
    if not isinstance(refresh_token, str) or not refresh_token:
        return None
    row = db.execute(
        select(RefreshSession).where(RefreshSession.token_hash == sec.token_hash(refresh_token))
    ).scalar_one_or_none()
    if row is None:
        return None
    user = db.get(User, row.user_id)
    if user is None:
        return None
    return row, user


def dump_tables() -> Sequence[str]:
    """Table names owned by the identity lane (used by tests and migrations)."""
    return (
        User.__tablename__,
        Installation.__tablename__,
        AccessToken.__tablename__,
        RefreshSession.__tablename__,
        InstallationChallenge.__tablename__,
        AuthThrottle.__tablename__,
    )
