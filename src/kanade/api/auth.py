"""M1 authentication, installation enrollment and device-token API.

Mounted by the application as ``/v1`` + this router (the router itself declares
no prefix so the parent stays in control of versioning).

Wire contract -- request bodies
--------------------------------
POST /auth/login
    ``{"login": str, "password": str}``                        -> 200 TokenPair

POST /auth/refresh
    ``{"refresh_token": str}``                                  -> 200 TokenPair

POST /auth/logout
    ``{"refresh_token"?: str, "access_token"?: str, "all_families"?: bool=false}``
                                                                -> 204 (idempotent)

GET /auth/me                       (Authorization: Bearer <access>)
    -> 200 ``{"user": UserOut, "installation": InstallationOut|null,
              "token": {"type": "access", "expires_at": int, "family_id": str}}``

POST /auth/device-challenge
    ``{"installation_id": str}``                                -> 200 Challenge

POST /auth/device-token
    ``{"challenge_id": str, "proof": str}``                     -> 200 TokenPair

POST /installations/challenge      (Bearer: user or device access token)
    ``{"role": "host"|"client", "public_key": b64, "key_version"?: int=1,
       "label"?: str}``                                         -> 200 Challenge

POST /installations
    ``{"challenge_id": str, "proof": str}``
    -> 201 ``{"installation": InstallationOut, "created": true, "tokens": TokenPair}``
    -> 200 ``{"installation": InstallationOut, "created": false, "tokens": null}``
       (same active public key already registered for this user -- idempotent)

GET    /installations              -> 200 ``{"installations": [InstallationOut, ...]}``
GET    /installations/{id}         -> 200 InstallationOut            (404 otherwise)
DELETE /installations/{id}         -> 204                            (404 otherwise)

TokenPair
    ``{"token_type": "Bearer", "access_token": str, "access_expires_at": int,
       "refresh_token": str, "refresh_expires_at": int, "family_id": str,
       "user": UserOut, "installation": InstallationOut|null}``

UserOut
    ``{"id", "login", "display_name"|null, "role", "disabled_at"|null, "created_at"}``

InstallationOut
    ``{"id", "owner_id", "role", "public_key", "key_version", "label"|null,
       "revoked_at"|null, "last_seen_at"|null, "created_at"}``

Challenge
    ``{"challenge_id", "nonce", "expires_at", "canonical_message",
       "purpose": "enrollment"|"device_login", "role"|null, "public_key"|null}``

Errors are ``HTTPException(detail={"code": ..., "message": ...})`` -> body
``{"detail": {"code": ..., "message": ...}}``; 401 responses carry
``WWW-Authenticate: Bearer``.

Security properties enforced here:

* strict token types -- a refresh token is never accepted as a bearer
  credential and an access token is never accepted by ``/auth/refresh``;
* refresh rotation is single use, and any replay/lost race revokes the entire
  family before the error is returned;
* enrollment challenges are single use and bound to the calling user;
* installations are only visible to their owner (other users get 404, so the
  endpoint is not an existence oracle);
* login and challenge issuance are throttled through persistent counters;
* ``authenticate_device`` is side-effect free (no ``last_seen_at`` writes).
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from kanade.persistence import identity as store
from kanade.persistence.db import get_db
from kanade.security import identity as sec

__all__ = [
    "ChallengeOut",
    "InstallationOut",
    "TokenPair",
    "UserOut",
    "authenticate_device",
    "authenticate_user",
    "current_device",
    "current_user",
    "router",
    "verify_password_credentials",
]

router = APIRouter(tags=["auth"])

_MAX_LABEL_LEN = store.MAX_INSTALLATION_LABEL_LEN


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


def _error(status_code: int, code: str, message: str, *, headers: dict[str, str] | None = None) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"code": code, "message": message},
        headers=headers,
    )


def _unauthorized(code: str, message: str) -> HTTPException:
    return _error(
        status.HTTP_401_UNAUTHORIZED,
        code,
        message,
        headers={"WWW-Authenticate": "Bearer"},
    )


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    """A real Argon2id hash of a throwaway value.

    Verified when a login name does not exist so that "no such account" and
    "wrong password" spend the same CPU time and cannot be told apart by an
    attacker timing the endpoint.  Computed at most once per process.
    """
    return sec.hash_password("kanade-dummy-password-for-timing-equalisation")


# code -> (http status, message)
_ERROR_MAP: dict[str, tuple[int, str]] = {
    "token_missing": (status.HTTP_401_UNAUTHORIZED, "missing bearer credential"),
    "token_invalid": (status.HTTP_401_UNAUTHORIZED, "access token is not valid"),
    "token_expired": (status.HTTP_401_UNAUTHORIZED, "access token expired"),
    "token_type_mismatch": (status.HTTP_401_UNAUTHORIZED, "wrong token type for this operation"),
    "user_disabled": (status.HTTP_403_FORBIDDEN, "account is disabled"),
    "installation_revoked": (status.HTTP_401_UNAUTHORIZED, "installation was revoked"),
}


def _raise_for_code(code: str) -> None:
    http_status, message = _ERROR_MAP.get(code, (status.HTTP_401_UNAUTHORIZED, "authentication failed"))
    if http_status == status.HTTP_401_UNAUTHORIZED:
        raise _unauthorized(code, message)
    raise _error(http_status, code, message)


def _raise_identity(exc: store.IdentityError) -> None:
    if isinstance(exc, store.ChallengeError):
        raise _error(status.HTTP_400_BAD_REQUEST, exc.code, exc.message)
    if isinstance(exc, store.RefreshError):
        if exc.code == "user_disabled":
            raise _error(status.HTTP_403_FORBIDDEN, exc.code, exc.message)
        if exc.code == "installation_revoked":
            raise _error(
                status.HTTP_401_UNAUTHORIZED,
                exc.code,
                exc.message,
                headers={"WWW-Authenticate": "Bearer"},
            )
        raise _unauthorized(exc.code, exc.message)
    raise _error(exc.status_code, exc.code, exc.message)


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #

Role = Literal["host", "client"]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    login: str
    display_name: str | None = None
    role: str
    disabled_at: int | None = None
    created_at: int


class InstallationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    owner_id: str
    role: str
    public_key: str
    key_version: int
    label: str | None = None
    revoked_at: int | None = None
    last_seen_at: int | None = None
    created_at: int


class TokenPair(BaseModel):
    token_type: Literal["Bearer"] = "Bearer"
    access_token: str
    access_expires_at: int
    refresh_token: str
    refresh_expires_at: int
    family_id: str
    user: UserOut
    installation: InstallationOut | None = None


class ChallengeOut(BaseModel):
    challenge_id: str
    nonce: str
    expires_at: int
    canonical_message: str
    purpose: Literal["enrollment", "device_login"]
    role: str | None = None
    public_key: str | None = None


class LoginIn(BaseModel):
    login: str = Field(min_length=1, max_length=store.MAX_LOGIN_LEN)
    password: str = Field(min_length=1, max_length=1024)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=512)


class LogoutIn(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=512)
    access_token: str | None = Field(default=None, max_length=512)
    all_families: bool = False


class DeviceChallengeIn(BaseModel):
    installation_id: str = Field(min_length=1, max_length=64)


class DeviceTokenIn(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=64)
    proof: str = Field(min_length=1, max_length=512)


class InstallationChallengeIn(BaseModel):
    role: Role
    # No min_length here: an empty or malformed key must reach the handler so it
    # answers a stable ``invalid_public_key`` instead of a schema-level
    # ``invalid_input`` that reveals nothing useful.
    public_key: str = Field(max_length=256)
    key_version: int = Field(default=1, ge=1, le=2_147_483_647)
    label: str | None = Field(default=None, max_length=_MAX_LABEL_LEN)


class InstallationCreateIn(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=64)
    proof: str = Field(min_length=1, max_length=512)


class InstallationListOut(BaseModel):
    installations: list[InstallationOut]


class MeOut(BaseModel):
    user: UserOut
    installation: InstallationOut | None
    token: dict[str, Any]


class InstallationCreatedOut(BaseModel):
    installation: InstallationOut
    created: bool
    tokens: TokenPair | None = None


# --------------------------------------------------------------------------- #
# Dependencies
# --------------------------------------------------------------------------- #

_bearer_optional = HTTPBearer(auto_error=False, description="Kanade opaque access token")


def _bearer_value(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_optional)],
    authorization: Annotated[str | None, Header()] = None,
) -> str | None:
    """Extract the bearer token as a plain string (HTTP deps and WS share this)."""
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return credentials.credentials
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    return None


def authenticate_user(
    db: Session,
    token: str | None,
    *,
    now: int | None = None,
) -> store.UserPrincipal | None:
    """Resolve an access token to a user principal.

    Never raises and never mutates presence -- safe to call from WebSocket
    handshakes and polling loops.  Returns ``None`` for any invalid, expired,
    wrong-type or revoked credential.
    """
    resolution = store.resolve_access_token(db, token, now=now)
    if not resolution.ok or resolution.user is None or resolution.access is None:
        return None
    installation = resolution.installation
    if installation is not None:
        return store.DevicePrincipal(
            user=resolution.user,
            access=resolution.access,
            token=resolution.token or "",
            device=installation,
        )
    return store.UserPrincipal(
        user=resolution.user,
        access=resolution.access,
        token=resolution.token or "",
    )


def authenticate_device(
    db: Session,
    token: str | None,
    *,
    now: int | None = None,
) -> store.DevicePrincipal | None:
    """Resolve a device-bound access token, for ``WS /events`` bearer auth.

    Returns a principal with ``.user`` and ``.installation`` set, or ``None``
    when the token is missing, of the wrong type, expired, revoked, belongs to
    a revoked installation or a disabled user.

    This helper intentionally does **not** touch ``installation.last_seen_at``:
    passive WS (re)connects must not look like heartbeats.  Call
    ``kanade.persistence.identity.mark_presence(db, principal.installation)``
    from the explicit heartbeat handler instead.
    """
    principal = authenticate_user(db, token, now=now)
    if not isinstance(principal, store.DevicePrincipal):
        return None
    if principal.installation is None:
        return None
    return principal


def _principal_from_token(db: Session, token: str | None) -> store.UserPrincipal:
    resolution = store.resolve_access_token(db, token)
    if not resolution.ok or resolution.user is None or resolution.access is None:
        _raise_for_code(resolution.code or "token_invalid")
        raise  # pragma: no cover - _raise_for_code always raises
    installation = resolution.installation
    if installation is not None:
        return store.DevicePrincipal(
            user=resolution.user,
            access=resolution.access,
            token=resolution.token or "",
            device=installation,
        )
    return store.UserPrincipal(
        user=resolution.user,
        access=resolution.access,
        token=resolution.token or "",
    )


def current_user(
    db: Annotated[Session, Depends(get_db)],
    token: Annotated[str | None, Depends(_bearer_value)],
) -> store.UserPrincipal:
    """HTTP dependency: any valid user access token (device-bound or not)."""
    return _principal_from_token(db, token)


def current_device(
    db: Annotated[Session, Depends(get_db)],
    token: Annotated[str | None, Depends(_bearer_value)],
) -> store.DevicePrincipal:
    """HTTP dependency: a device-bound access token.

    The returned object exposes ``.user`` and ``.installation``.
    """
    principal = _principal_from_token(db, token)
    if not isinstance(principal, store.DevicePrincipal) or principal.installation is None:
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "device_required",
            "this endpoint requires a device-bound access token",
        )
    return principal


CurrentUser = Annotated[store.UserPrincipal, Depends(current_user)]
CurrentDevice = Annotated[store.DevicePrincipal, Depends(current_device)]
AnonymousBearer = Annotated[str | None, Depends(_bearer_value)]


def current_account(principal: CurrentUser) -> store.UserPrincipal:
    if principal.installation is not None:
        raise _error(403, "account_required", "this endpoint requires an account access token")
    return principal


CurrentAccount = Annotated[store.UserPrincipal, Depends(current_account)]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _token_pair(db: Session, issued: store.IssuedTokens) -> TokenPair:
    user = store.get_user(db, issued.user_id)
    if user is None:  # pragma: no cover - cannot happen for a just-issued token
        raise _unauthorized("token_invalid", "token owner no longer exists")
    installation = (
        store.get_installation(db, issued.installation_id) if issued.installation_id else None
    )
    return TokenPair(
        access_token=issued.access_token,
        access_expires_at=issued.access_expires_at,
        refresh_token=issued.refresh_token,
        refresh_expires_at=issued.refresh_expires_at,
        family_id=issued.family_id,
        user=UserOut.model_validate(user),
        installation=InstallationOut.model_validate(installation) if installation else None,
    )


def _client_ip(request: Request | None) -> str:
    if request is None or request.client is None:
        return "unknown"
    return request.client.host or "unknown"


def _validate_label(label: str | None) -> str | None:
    if label is None:
        return None
    cleaned = label.strip()
    if not cleaned:
        return None
    if len(cleaned) > _MAX_LABEL_LEN:
        raise _error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_label",
            f"label must be at most {_MAX_LABEL_LEN} characters",
        )
    return cleaned


def _validate_public_key(public_key: str) -> str:
    """Validate a submitted key and return its canonical stored spelling.

    ``sec.b64decode`` is lenient (whitespace, URL-safe alphabet, missing
    padding, non-canonical pad bits), so the same Ed25519 key has many textual
    spellings.  Returning the decoded-then-re-encoded form means the database
    uniqueness constraint and all later signature checks see exactly one
    representation, and an alternate spelling cannot register a second
    installation for an existing key.
    """
    try:
        return sec.canonicalize_public_key(public_key)
    except (ValueError, TypeError):
        raise _error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_public_key",
            "public_key must be the base64 encoding of a raw 32 byte Ed25519 key",
        ) from None


def _challenge_out(challenge: store.InstallationChallenge) -> ChallengeOut:
    return ChallengeOut(
        challenge_id=challenge.id,
        nonce=challenge.nonce,
        expires_at=challenge.expires_at,
        canonical_message=store.challenge_canonical_message(challenge),
        purpose=challenge.purpose,  # type: ignore[arg-type]
        role=challenge.role,
        public_key=challenge.public_key,
    )


def _throttle_or_429(db: Session, key: str, scope: str) -> None:
    remaining = store.check_throttle(db, key, scope=scope)
    if remaining > 0:
        # Commit before refusing: the counter lives in this request's
        # transaction, so raising without committing would discard it.
        db.commit()
        raise _error(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too_many_attempts",
            "too many attempts; retry later",
            headers={"Retry-After": str(remaining)},
        )


def _issuance_or_429(db: Session, key: str, scope: str) -> None:
    """Charge one issuance against a budget; 429 if the budget is exhausted.

    Exactly ``max_attempts`` issuances per window are permitted.  The charge is
    committed before the refusal (and on the allowed path by the handler's own
    commit) so an over-budget attempt is never lost to a rollback.
    """
    remaining = store.register_issuance(db, key, scope=scope)
    if remaining > 0:
        db.commit()
        raise _error(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too_many_requests",
            "issuance rate limit exceeded; retry later",
            headers={"Retry-After": str(remaining)},
        )


# --------------------------------------------------------------------------- #
# Auth endpoints
# --------------------------------------------------------------------------- #


def verify_password_credentials(
    db: Session,
    request: Request | None,
    *,
    login: str,
    password: str,
) -> store.User:
    """Verify a login/password pair against the throttled account/IP counters.

    Shared by ``POST /auth/login`` and the admin web session login so both
    surfaces enforce the identical account lockout and password-spraying
    budgets.  "Unknown login" and "wrong password" run exactly one Argon2id
    verification (a dummy hash equalises the timing), register failures on
    both counters, and raise the same ``invalid_credentials`` 401.  A
    disabled account raises ``user_disabled`` 403.

    This helper never issues a token of any kind -- callers own whatever
    credential (token pair or admin web session) they mint afterwards.
    """
    login_norm = sec.normalize_login(login)
    account_key = store.throttle_key("login", login_norm)
    ip_key = store.throttle_key("login_ip", _client_ip(request))
    _throttle_or_429(db, account_key, "login")
    _throttle_or_429(db, ip_key, "login")

    user = store.get_user_by_login(db, login)
    # Always run exactly one Argon2id verification so "unknown login" and
    # "wrong password" cost the same wall-clock time.
    password_hash = user.password_hash if user is not None else _dummy_password_hash()
    password_ok = sec.verify_password(password_hash, password)
    if user is None or not password_ok:
        store.register_throttle_failure(db, account_key, scope="login")
        store.register_throttle_failure(db, ip_key, scope="login_ip")
        db.commit()
        raise _unauthorized("invalid_credentials", "login or password is incorrect")

    if user.disabled_at is not None:
        db.commit()
        raise _error(status.HTTP_403_FORBIDDEN, "user_disabled", "account is disabled")

    store.clear_throttle(db, account_key)
    return user


@router.post("/auth/login", response_model=TokenPair, summary="Exchange credentials for tokens")
def login(
    payload: LoginIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenPair:
    """Password login for an account provisioned through the invite-only CLI.

    Two independent persistent limits apply: per normalized login (account
    lockout) and per source address (bounds password spraying across accounts).
    """
    user = verify_password_credentials(
        db, request, login=payload.login, password=payload.password
    )
    issued = store.issue_tokens(db, user_id=user.id)
    db.commit()
    return _token_pair(db, issued)


@router.post("/auth/refresh", response_model=TokenPair, summary="Rotate a refresh token")
def refresh(
    payload: RefreshIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenPair:
    """Single-use refresh rotation; replay revokes the whole family.

    Rotation mints a new access token *and* a new refresh row, so it is budgeted
    per source address to bound token-table growth from a client that rotates in
    a tight loop.
    """
    _issuance_or_429(
        db, store.throttle_key("refresh_issue_ip", _client_ip(request)), "refresh_issue_ip"
    )
    try:
        issued = store.rotate_refresh_token(db, payload.refresh_token)
    except store.IdentityError as exc:
        # Replay/lost race already revoked the family; persist that before raising.
        db.commit()
        _raise_identity(exc)
        raise  # pragma: no cover - _raise_identity always raises
    db.commit()
    return _token_pair(db, issued)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke a token family")
def logout(
    payload: LogoutIn,
    db: Annotated[Session, Depends(get_db)],
    token: AnonymousBearer,
) -> Response:
    """Idempotent logout that revokes exactly the families the caller proved.

    A family is only revoked when the caller presents a credential of that
    family (refresh token of the family, or its bearer access token).  Merely
    knowing someone else's refresh token is not enough to use this endpoint as
    a denial-of-service tool on another account's session: the presented token
    must belong to the same account as the caller's own credential.

    With no credential at all the call is a no-op ``204``.  ``all_families``
    requires an account bearer and revokes every family of that account.
    """
    principal: store.UserPrincipal | None = None
    if token:
        try:
            principal = _principal_from_token(db, token)
        except HTTPException:
            principal = None

    families: dict[str, str] = {}  # family_id -> user_id that proved it

    def _note(family_id: str, user_id: str) -> None:
        families.setdefault(family_id, user_id)

    if principal is not None:
        _note(principal.family_id, principal.user_id)

    if payload.access_token:
        try:
            access_principal = _principal_from_token(db, payload.access_token)
        except HTTPException:
            access_principal = None
        if access_principal is not None:
            _note(access_principal.family_id, access_principal.user_id)

    if payload.refresh_token:
        owner = store.refresh_token_owner(db, payload.refresh_token)
        if owner is not None:
            row, owner_user = owner
            _note(row.family_id, owner_user.id)

    if payload.all_families:
        if principal is None:
            raise _unauthorized("token_missing", "all_families requires a valid credential")
        current_account(principal)
        store.revoke_user_families(db, principal.user_id)
        families = {fid: uid for fid, uid in families.items() if uid == principal.user_id}

    # Every entry was admitted only by presenting a live credential of that
    # family, so revoking them is always possession-authorized.  When a bearer
    # credential is present, restrict to that account so a leaked refresh token
    # for *another* user cannot be used to end that user's sessions.
    allowed_user_ids = {principal.user_id} if principal is not None else set(families.values())
    for family_id, owner_user_id in families.items():
        if owner_user_id in allowed_user_ids:
            store.revoke_family(db, family_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/auth/me", response_model=MeOut, summary="Describe the current credential")
def me(principal: CurrentUser, db: Annotated[Session, Depends(get_db)]) -> MeOut:
    installation = principal.installation
    return MeOut(
        user=UserOut.model_validate(principal.user),
        installation=InstallationOut.model_validate(installation) if installation else None,
        token={
            "type": principal.access.subject,
            "expires_at": principal.access.expires_at,
            "family_id": principal.access.family_id,
        },
    )


# --------------------------------------------------------------------------- #
# Device bootstrap
# --------------------------------------------------------------------------- #


@router.post(
    "/auth/device-challenge",
    response_model=ChallengeOut,
    summary="Start proof-of-possession login for a registered installation",
)
def device_challenge(
    payload: DeviceChallengeIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> ChallengeOut:
    """Unauthenticated: returns a nonce the installation signs with its key.

    Issuance is budgeted per source address *before* the installation lookup,
    so requests for unknown or revoked IDs consume the same budget as real ones
    and cannot be used to probe IDs or to generate unbounded rows.
    """
    ip_key = store.throttle_key("device_login_issue_ip", _client_ip(request))
    _issuance_or_429(db, ip_key, "device_login_issue_ip")

    installation = store.lock_installation(db, payload.installation_id)
    if installation is None or installation.revoked_at is not None:
        db.commit()
        raise _error(
            status.HTTP_404_NOT_FOUND,
            "installation_not_found",
            "installation not found",
        )
    throttle_id = store.throttle_key("device_login", installation.id)
    _throttle_or_429(db, throttle_id, "device_login")

    user = store.get_user(db, installation.owner_id)
    if user is None or user.disabled_at is not None:
        db.commit()
        raise _error(status.HTTP_404_NOT_FOUND, "installation_not_found", "installation not found")

    issue_key = store.throttle_key("device_login_issue", installation.id)
    _issuance_or_429(db, issue_key, "device_login_issue")

    challenge = store.create_challenge(
        db,
        purpose=store.PURPOSE_DEVICE_LOGIN,
        user_id=user.id,
        role=installation.role,
        installation_id=installation.id,
    )
    db.commit()
    return _challenge_out(challenge)


@router.post(
    "/auth/device-token",
    response_model=TokenPair,
    summary="Redeem a signed device-login challenge for tokens",
)
def device_token(
    payload: DeviceTokenIn,
    db: Annotated[Session, Depends(get_db)],
) -> TokenPair:
    """Verify the Ed25519 proof and issue device-bound tokens."""
    challenge = store.get_challenge(db, payload.challenge_id, purpose=store.PURPOSE_DEVICE_LOGIN)
    if challenge is None or challenge.installation_id is None:
        raise _error(status.HTTP_400_BAD_REQUEST, "challenge_invalid", "challenge not found")

    throttle_id = store.throttle_key("device_login", challenge.installation_id)
    _throttle_or_429(db, throttle_id, "device_login")

    installation = store.lock_installation(db, challenge.installation_id)
    if installation is None or installation.revoked_at is not None:
        raise _error(
            status.HTTP_401_UNAUTHORIZED,
            "installation_revoked",
            "installation was revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        message = store.challenge_canonical_message(challenge)
    except store.IdentityError as exc:
        _raise_identity(exc)
        raise  # pragma: no cover

    if not sec.verify_signature(installation.public_key, message.encode("utf-8"), payload.proof):
        store.register_challenge_failure(db, challenge)
        store.register_throttle_failure(db, throttle_id, scope="device_login")
        db.commit()
        raise _unauthorized("proof_invalid", "signature does not verify")

    try:
        store.consume_challenge(
            db, challenge.id, purpose=store.PURPOSE_DEVICE_LOGIN, user_id=challenge.user_id
        )
    except store.IdentityError as exc:
        db.rollback()
        _raise_identity(exc)
        raise  # pragma: no cover

    store.clear_throttle(db, throttle_id)
    _issuance_or_429(db, store.throttle_key("device_login_issue", installation.id), "device_login_issue")
    issued = store.issue_tokens(
        db,
        user_id=challenge.user_id,
        installation_id=installation.id,
    )
    db.commit()
    return _token_pair(db, issued)


# --------------------------------------------------------------------------- #
# Installation enrollment
# --------------------------------------------------------------------------- #


@router.post(
    "/installations/challenge",
    response_model=ChallengeOut,
    summary="Request a challenge to enroll an installation public key",
)
def installation_challenge(
    payload: InstallationChallengeIn,
    principal: CurrentAccount,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> ChallengeOut:
    """Bind a new host/client public key to the authenticated account."""
    public_key = _validate_public_key(payload.public_key)
    label = _validate_label(payload.label)

    account_key = store.throttle_key("enrollment", principal.user_id)
    ip_key = store.throttle_key("enrollment_ip", _client_ip(request))
    _throttle_or_429(db, account_key, "enrollment")
    _throttle_or_429(db, ip_key, "enrollment_ip")

    store.lock_installation_key(db, public_key)
    _check_enrollment_key(db, principal.user_id, payload.role, public_key, legacy=True)

    # Budget successful challenge creation too, otherwise a always-succeeding
    # caller could create unbounded challenge rows.
    _issuance_or_429(
        db, store.throttle_key("enrollment_issue", principal.user_id), "enrollment_issue"
    )
    _issuance_or_429(
        db, store.throttle_key("enrollment_issue_ip", _client_ip(request)), "enrollment_issue_ip"
    )

    challenge = store.create_challenge(
        db,
        purpose=store.PURPOSE_ENROLLMENT,
        user_id=principal.user_id,
        role=payload.role,
        public_key=public_key,
        key_version=payload.key_version,
        label=label,
    )
    db.commit()
    return _challenge_out(challenge)


@router.post(
    "/installations",
    response_model=InstallationCreatedOut,
    status_code=status.HTTP_201_CREATED,
    summary="Enroll an installation by proving possession of its key",
)
def create_installation(
    payload: InstallationCreateIn,
    principal: CurrentAccount,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> InstallationCreatedOut:
    """Consume an enrollment challenge and register the key.

    Re-posting the same active key for the same account returns ``200`` with
    ``created: false`` and no new tokens, so a lost response cannot mint a
    second installation.
    """
    challenge = store.get_challenge(db, payload.challenge_id, purpose=store.PURPOSE_ENROLLMENT)
    if challenge is None or challenge.user_id != principal.user_id:
        raise _error(status.HTTP_400_BAD_REQUEST, "challenge_invalid", "challenge not found")

    public_key = challenge.public_key
    if not public_key or not challenge.role:
        raise _error(status.HTTP_400_BAD_REQUEST, "challenge_invalid", "challenge is incomplete")

    try:
        message = store.challenge_canonical_message(challenge)
    except store.IdentityError as exc:
        _raise_identity(exc)
        raise  # pragma: no cover

    if not sec.verify_signature(public_key, message.encode("utf-8"), payload.proof):
        store.register_challenge_failure(db, challenge)
        db.commit()
        raise _error(
            status.HTTP_400_BAD_REQUEST,
            "proof_invalid",
            "signature does not verify for the submitted public key",
        )

    store.lock_installation_key(db, public_key)
    existing = _check_enrollment_key(db, principal.user_id, challenge.role, public_key, legacy=True)
    try:
        store.consume_challenge(
            db, challenge.id, purpose=store.PURPOSE_ENROLLMENT, user_id=principal.user_id
        )
    except store.IdentityError as exc:
        db.rollback()
        _raise_identity(exc)
        raise  # pragma: no cover

    if existing is not None:
        response.status_code = status.HTTP_200_OK
        db.commit()
        return InstallationCreatedOut(
            installation=InstallationOut.model_validate(existing),
            created=False,
            tokens=None,
        )

    installation = store.create_installation(
        db, owner_id=principal.user_id, role=challenge.role, public_key=public_key,
        key_version=int(challenge.key_version or 1), label=challenge.label,
    )
    issued = store.issue_tokens(
        db,
        user_id=principal.user_id,
        installation_id=installation.id,
    )
    db.commit()
    return InstallationCreatedOut(
        installation=InstallationOut.model_validate(installation),
        created=True,
        tokens=_token_pair(db, issued),
    )


@router.get(
    "/installations",
    response_model=InstallationListOut,
    summary="List the caller's installations",
)
def list_installations(
    principal: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> InstallationListOut:
    rows = store.list_installations(db, principal.user_id)
    return InstallationListOut(
        installations=[InstallationOut.model_validate(row) for row in rows]
    )


@router.get(
    "/installations/{installation_id}",
    response_model=InstallationOut,
    summary="Read one of the caller's installations",
)
def read_installation(
    installation_id: str,
    principal: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> InstallationOut:
    installation = store.get_installation(db, installation_id)
    if installation is None or installation.owner_id != principal.user_id:
        raise _error(status.HTTP_404_NOT_FOUND, "installation_not_found", "installation not found")
    return InstallationOut.model_validate(installation)


def _check_enrollment_key(db: Session, owner_id: str, role: str, key: str, *, legacy: bool = False) -> store.Installation | None:
    try:
        return store.check_enrollment_key(db, owner_id, role, key)
    except store.RoleError as exc:
        if legacy:
            existing = store.find_active_installation(db, owner_id, key)
            if existing is not None and existing.role != role:
                raise _error(409, "installation_role_conflict", "this key is already registered with a different role") from exc
        raise _error(409, exc.code, exc.message) from exc


@router.delete("/installations/self", status_code=204, summary="Sign out and revoke this device")
def delete_self_installation(principal: CurrentDevice, db: Annotated[Session, Depends(get_db)]) -> Response:
    return delete_installation(principal.installation.id, principal, db)


@router.delete(
    "/installations/{installation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke one of the caller's installations",
)
def delete_installation(
    installation_id: str,
    principal: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Revoke an installation and every token bound to it.

    This stops Kanade grants from being usable; it does not remove Sunshine's
    native certificate trust (see PLAN section 3).
    """
    if principal.installation is not None and principal.installation.id != installation_id:
        raise _error(403, "account_required", "only an account access token can remove another device")
    installation = store.get_installation(db, installation_id)
    if installation is None or installation.owner_id != principal.user_id:
        raise _error(status.HTTP_404_NOT_FOUND, "installation_not_found", "installation not found")
    store.revoke_installation(db, installation)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
