"""Same-origin browser sessions for account and administrator surfaces.

Mounted by the application as ``/v1`` + this router.  This is the browser
login for the WebUI (KANADE-WEBUI.md section 1): a short-lived, server-side
revocable portal session carried in a host-only cookie -- never a bearer or
refresh token, and never a device identity.  A web session can administer
service/node configuration but can never satisfy the device-bound checks of
``/v1/sessions/*`` and can never mint device or session credentials.

Wire contract::

    POST /account/web/login   {"login": str, "password": str}      -> 204
        (HTTPS: __Host-kanade_account; HTTP: kanade_lan_account)
    GET  /account/web/session                                      -> 200
        {"login": str, "role": str, "csrf_token": str}
    POST /account/web/logout                                       -> 204
        (revokes the session server side and clears the cookie)

Security properties:

* Login and every browser write require exactly one matching Origin header.
  HTTP does not protect credentials against network interception.
  Writes authenticated by the cookie
  additionally require the ``X-CSRF-Token`` header to match the
  session-bound derived CSRF token (HMAC over the stored session digest, so
  no extra column and no server-side secret material in the browser beyond
  the derived value).
* Login reuses ``kanade.api.auth.verify_password_credentials``: the account
  lockout and per-source-address password-spraying counters are shared with
  ``POST /auth/login``; a successful web login issues **no** token pair.
* Only origin-bound portal tokens are accepted. Authorization uses the user's
  current role on every request, and a change from the issued role requires login.
* The stored row is keyed by the SHA-256 digest of the session token; the
  plaintext exists once in the issuing ``Set-Cookie`` header.  Logout revokes
  the row; expiry and revocation are enforced on every read.
* A disabled account invalidates every live web session of that account on
  the next request.

Helpers exported for the other configuration lanes:

* :func:`get_web_admin` -- resolve the cookie to an admin user, else raise;
  usable by server-guarded pages such as ``/admin/ice``.
* :func:`resolve_config_admin` / :func:`require_config_admin` -- accept
  **either** the web session cookie **or** the historical
  device-bound-token-plus-admin check, so existing sidecars keep working.
* :func:`require_config_admin_write` -- as above, plus same-origin and
  session-bound CSRF enforcement for cookie-authenticated writes.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from dataclasses import dataclass
from typing import Annotated, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from kanade.api import auth as auth_api
from kanade.api.pairing import CodeRotatedOut
from kanade.domain import pairing as pairing_domain
from kanade.persistence import identity as identity_store
from kanade.persistence.db import get_db
from kanade.persistence.pairing import Host
from kanade.persistence.sessions import (
    ADMIN_WEB_SESSION_TTL_SECONDS,
    AdminWebSession,
    derive_admin_csrf_token,
    hash_admin_web_token,
    now_seconds,
)

__all__ = [
    "COOKIE_NAME",
    "ACCOUNT_COOKIE_NAME",
    "ConfigAdminPrincipal",
    "AccountAdminPrincipal",
    "WebSessionPrincipal",
    "get_web_admin",
    "get_web_account",
    "require_config_admin",
    "require_config_admin_write",
    "resolve_config_admin",
    "router",
]

router = APIRouter(tags=["admin-web"])

#: The ``__Host-`` prefix forces Secure + Path=/ + no Domain in conforming
#: agents; the cookie is only ever set or cleared with those attributes.
ACCOUNT_COOKIE_NAME = "__Host-kanade_account"
COOKIE_NAME = ACCOUNT_COOKIE_NAME  # Compatibility export, not a separate credential.
LAN_COOKIE_NAME = "kanade_lan_account"



def _error(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


def _unauthorized(code: str, message: str) -> HTTPException:
    return _error(status.HTTP_401_UNAUTHORIZED, code, message)


def _is_admin_role(role: str) -> bool:
    return role in (identity_store.ROLE_ADMIN, identity_store.ROLE_OWNER)


# --------------------------------------------------------------------------- #
# Secure-context / same-origin enforcement
# --------------------------------------------------------------------------- #


def _request_origin(request: Request) -> str | None:
    """Serialize a browser origin from the direct ASGI scheme and one Host."""
    scheme = request.scope["scheme"]
    hosts = request.headers.getlist("host")
    if scheme not in ("http", "https") or len(hosts) != 1:
        return None
    match = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", hosts[0])
    if not match:
        return None
    host, port_text = match.groups()
    try:
        if host.startswith("["):
            host = f"[{ipaddress.IPv6Address(host[1:-1])}]"
        else:
            labels = host.removesuffix(".").split(".")
            if len(host.removesuffix(".")) > 253 or not all(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in labels
            ):
                return None
            if re.fullmatch(r"(?:[0-9]+|0[xX][0-9A-Fa-f]*)", labels[-1]):
                host = str(ipaddress.IPv4Address(host.removesuffix(".")))
            host = host.lower()
    except ValueError:
        return None
    port = int(port_text) if port_text else None
    if port is not None and port > 65535:
        return None
    if port is not None and port != (443 if scheme == "https" else 80):
        host += f":{port}"
    return f"{scheme}://{host}"


def _cookie_name(request: Request) -> str:
    return ACCOUNT_COOKIE_NAME if request.scope["scheme"] == "https" else LAN_COOKIE_NAME


def _portal_prefix(origin: str) -> str:
    return "kanade_portal_" + hashlib.sha256(origin.encode()).hexdigest() + "_"


def _require_same_origin(request: Request) -> str:
    expected = _request_origin(request)
    if not expected or request.headers.getlist("origin") != [expected]:
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "origin_mismatch",
            "request origin does not match the administrative origin",
        )
    return expected


# --------------------------------------------------------------------------- #
# Web session resolution
# --------------------------------------------------------------------------- #


@dataclass
class WebSessionPrincipal:
    """A live portal session plus its owning user and stored row."""

    user: identity_store.User
    session: AdminWebSession

    @property
    def csrf_token(self) -> str:
        return derive_admin_csrf_token(self.session.token_hash)


@dataclass
class ConfigAdminPrincipal:
    """Who is administering configuration, and via which credential kind."""

    user: identity_store.User
    via: str  # "web" | "device"
    web: Optional[WebSessionPrincipal] = None


@dataclass
class AccountAdminPrincipal:
    """Privileged human identity authenticated by the account browser cookie."""

    user: identity_store.User
    web: WebSessionPrincipal


def _resolve_web_session(
    request: Request,
    db: Session,
) -> Optional[WebSessionPrincipal]:
    """Resolve a valid origin-bound portal cookie for any enabled account."""

    origin = _request_origin(request)
    if not origin or (request.method in ("GET", "HEAD") and request.headers.getlist("origin") not in ([], [origin])):
        return None
    token = request.cookies.get(_cookie_name(request))
    prefix = _portal_prefix(origin)
    if not token or not token.startswith(prefix):
        return None
    row = db.get(AdminWebSession, hash_admin_web_token(token))
    if row is None or row.revoked_at is not None or row.expires_at <= now_seconds():
        return None
    user = db.get(identity_store.User, row.user_id)
    if user is None or user.disabled_at is not None:
        return None
    if not token.startswith(prefix + user.role + "_"):
        return None
    if user.role not in (
        identity_store.ROLE_USER,
        identity_store.ROLE_ADMIN,
        identity_store.ROLE_OWNER,
    ):
        return None
    return WebSessionPrincipal(user=user, session=row)


def get_web_admin(request: Request, db: Session) -> identity_store.User:
    """Resolve an administrator's portal session (401 absent, 403 ordinary user).

    Exported for server-guarded configuration pages (``/admin/ice``) so the
    page layer and the JSON API share exactly one session interpretation.
    """

    user = get_web_account(request, db)
    _require_admin_role(user)
    return user


def _require_admin_role(user: identity_store.User) -> None:
    if not _is_admin_role(user.role):
        raise _error(403, "admin_required", "administrator role required")


def get_web_account(request: Request, db: Session) -> identity_store.User:
    """Resolve an account web cookie to its current, enabled user."""

    principal = _resolve_web_session(request, db)
    if principal is None:
        raise _unauthorized("web_session_invalid", "account web session is not valid")
    return principal.user


def _resolve_bearer_device(
    request: Request, db: Session
) -> Optional[identity_store.DevicePrincipal]:
    """Resolve an ``Authorization: Bearer`` device token, if one was supplied."""

    header = request.headers.get("authorization")
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return auth_api.authenticate_device(db, value.strip())


def resolve_config_admin(request: Request, db: Session) -> ConfigAdminPrincipal:
    """Accept the web session cookie or the historical admin device token.

    The cookie takes precedence when present and valid; the device path keeps
    existing sidecar tooling working unchanged.  Ordinary users and anonymous
    callers are refused without leaking which accounts exist.
    """

    web = _resolve_web_session(request, db)
    if web is not None:
        _require_admin_role(web.user)
        return ConfigAdminPrincipal(user=web.user, via="web", web=web)

    device = _resolve_bearer_device(request, db)
    if device is not None:
        if not _is_admin_role(device.user.role):
            raise _error(
                status.HTTP_403_FORBIDDEN,
                "admin_required",
                "administrator role required",
            )
        return ConfigAdminPrincipal(user=device.user, via="device")

    if request.cookies.get(_cookie_name(request)):
        # A cookie was presented but did not resolve: say so, safely.
        raise _unauthorized("web_session_invalid", "admin web session is not valid")
    raise _unauthorized(
        "authentication_required", "admin web session or admin device token required"
    )


def _config_admin_dependency(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> ConfigAdminPrincipal:
    return resolve_config_admin(request, db)


def require_config_admin(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> ConfigAdminPrincipal:
    """Read dependency: web cookie or admin device token (see module docstring)."""

    return _config_admin_dependency(request, db)


def require_config_admin_write(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    x_csrf_token: Annotated[Optional[str], Header(alias="X-CSRF-Token")] = None,
) -> ConfigAdminPrincipal:
    """Write dependency: identity plus CSRF and exact same-origin enforcement.

    Cookie-authenticated writes require the exact request ``Origin`` and
    a matching ``X-CSRF-Token`` header on HTTP or HTTPS. Device-token writes
    keep the historical behavior (the bearer alone authorizes them).
    """

    principal = _config_admin_dependency(request, db)
    if principal.via != "web":
        return principal
    _require_same_origin(request)
    expected = principal.web.csrf_token if principal.web else ""
    candidate = x_csrf_token or ""
    if not hmac.compare_digest(candidate.encode("utf-8"), expected.encode("ascii")):
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "csrf_token_invalid",
            "X-CSRF-Token header is missing or does not match this session",
        )
    return principal


def _require_account_admin(
    request: Request, db: Session
) -> AccountAdminPrincipal:
    """Resolve only the account-web identity; never fall through to another credential.

    In particular, a low-privilege account cookie wins over any administrator
    cookie or device bearer on the same request. Account-management pages are
    human-account operations and do not accept machine identity.
    """

    if request.headers.get("authorization"):
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "human_account_session_required",
            "account management does not accept bearer credentials",
        )
    web = _resolve_web_session(request, db)
    if web is None:
        raise _unauthorized("web_session_invalid", "account web session is not valid")
    if not _is_admin_role(web.user.role):
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "admin_required",
            "administrator role required",
        )
    return AccountAdminPrincipal(user=web.user, web=web)


def require_account_admin(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AccountAdminPrincipal:
    return _require_account_admin(request, db)


def require_account_admin_write(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    x_csrf_token: Annotated[Optional[str], Header(alias="X-CSRF-Token")] = None,
) -> AccountAdminPrincipal:
    principal = _require_account_admin(request, db)
    _require_same_origin(request)
    candidate = x_csrf_token or ""
    if not hmac.compare_digest(
        candidate.encode("utf-8"), principal.web.csrf_token.encode("ascii")
    ):
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "csrf_token_invalid",
            "X-CSRF-Token header is missing or does not match this session",
        )
    return principal


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #


class WebLoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login: str = Field(min_length=1, max_length=identity_store.MAX_LOGIN_LEN)
    password: str = Field(min_length=1, max_length=1024)


class WebSessionOut(BaseModel):
    csrf_token: str


class AccountWebSessionOut(BaseModel):
    login: str
    role: str
    csrf_token: str


class AccountInstallationOut(BaseModel):
    id: str
    label: Optional[str]
    role: str
    key_version: int
    last_seen_at: Optional[int]
    created_at: int


class AccountInstallationListOut(BaseModel):
    installations: list[AccountInstallationOut]


class AdminAccountOut(BaseModel):
    id: str
    login: str
    display_name: Optional[str]
    role: str
    disabled_at: Optional[int]
    created_at: int


class AdminAccountListOut(BaseModel):
    accounts: list[AdminAccountOut]


class AdminAccountCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login: str = Field(min_length=1, max_length=identity_store.MAX_LOGIN_LEN)
    password: str = Field(min_length=1, max_length=1024)
    role: Literal["user", "admin"]


@router.post("/admin/web/login", status_code=status.HTTP_204_NO_CONTENT, summary="Start a portal session (administrator compatibility endpoint)")
def web_login(
    payload: WebLoginIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Role-limited alias for account login; accepts administrator or owner credentials.

    Requires an exact same-origin request on HTTP or HTTPS. Issues the same
    portal cookie as account login, not a second administrative credential:
    Secure `__Host-kanade_account` on HTTPS, `kanade_lan_account` on HTTP.
    Both are host-only, HttpOnly and SameSite=Strict. Returns no bearer token.
    """

    return _login(payload, request, db, admin_only=True)


def _login(payload: WebLoginIn, request: Request, db: Session, *, admin_only: bool) -> Response:
    origin = _require_same_origin(request)

    user = auth_api.verify_password_credentials(
        db, request, login=payload.login, password=payload.password
    )
    if user.role not in (
        identity_store.ROLE_USER,
        identity_store.ROLE_ADMIN,
        identity_store.ROLE_OWNER,
    ):
        db.commit()
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "account_role_invalid",
            "account role is not supported",
        )
    if admin_only and not _is_admin_role(user.role):
        db.commit()
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "admin_required",
            "administrator role required",
        )

    # Opportunistic sweep of expired rows keeps the table bounded without a
    # background job; correctness never depends on it.
    db.query(AdminWebSession).filter(AdminWebSession.expires_at <= now_seconds()).delete()
    token = _issue_web_session(db, user=user, origin=origin)
    db.commit()

    reply = Response(status_code=status.HTTP_204_NO_CONTENT)
    reply.set_cookie(
        _cookie_name(request),
        token,
        max_age=ADMIN_WEB_SESSION_TTL_SECONDS,
        secure=request.scope["scheme"] == "https",
        httponly=True,
        samesite="strict",
        path="/",
    )
    return reply


def _issue_web_session(
    db: Session, *, user: identity_store.User, origin: str
) -> str:
    """Issue a purpose-namespaced cookie using the shared session table."""

    token = _portal_prefix(origin) + user.role + "_" + secrets.token_urlsafe(32)
    issued_at = now_seconds()
    row = AdminWebSession(
        token_hash=hash_admin_web_token(token),
        user_id=user.id,
        issued_at=issued_at,
        expires_at=issued_at + ADMIN_WEB_SESSION_TTL_SECONDS,
    )
    db.add(row)
    db.flush()
    return token


@router.get("/admin/web/session", response_model=WebSessionOut, summary="Describe the current admin web session")
def web_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> WebSessionOut:
    """Return the shared portal CSRF token for an administrator or owner.

    Returns 401 without a valid session and 403 for a signed-in ordinary user.
    """

    principal = _resolve_web_session(request, db)
    if principal is None:
        raise _unauthorized("web_session_invalid", "admin web session is not valid")
    _require_admin_role(principal.user)
    return WebSessionOut(csrf_token=principal.csrf_token)


@router.post(
    "/account/web/login",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Start an account web session",
)
def account_web_login(
    payload: WebLoginIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Sign in any supported role on HTTP or HTTPS with an exact matching Origin.

    Success sets a host-only, HttpOnly, SameSite=Strict portal cookie for `/`:
    Secure `__Host-kanade_account` on HTTPS or `kanade_lan_account` on HTTP.
    This session also authorizes role-permitted administrative operations; it
    cannot be used at another origin or as a native bearer token.
    """

    return _login(payload, request, db, admin_only=False)


@router.get(
    "/account/web/session",
    response_model=AccountWebSessionOut,
    summary="Describe the current account web session",
)
def account_web_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AccountWebSessionOut:
    """Return the signed-in login, current role and CSRF token for portal writes."""
    principal = _resolve_web_session(request, db)
    if principal is None:
        raise _unauthorized("web_session_invalid", "account web session is not valid")
    return AccountWebSessionOut(
        login=principal.user.login,
        role=principal.user.role,
        csrf_token=principal.csrf_token,
    )


@router.post("/admin/web/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke the shared portal session (compatibility endpoint)")
@router.post(
    "/account/web/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the current account web session",
)
def account_web_logout(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    x_csrf_token: Annotated[Optional[str], Header(alias="X-CSRF-Token")] = None,
) -> Response:
    """Sign out of both account and administrative surfaces and clear the portal cookie.

    Both logout paths require an exact matching Origin on HTTP or HTTPS. A live
    session additionally requires its X-CSRF-Token; success revokes it server-side.
    """
    _require_same_origin(request)
    principal = _resolve_web_session(request, db)
    if principal is not None:
        candidate = x_csrf_token or ""
        if not hmac.compare_digest(
            candidate.encode("utf-8"), principal.csrf_token.encode("ascii")
        ):
            raise _error(
                status.HTTP_403_FORBIDDEN,
                "csrf_token_invalid",
                "X-CSRF-Token header is missing or does not match this session",
            )
        principal.session.revoked_at = now_seconds()
        db.commit()

    reply = Response(status_code=status.HTTP_204_NO_CONTENT)
    reply.delete_cookie(
        _cookie_name(request), path="/", secure=request.scope["scheme"] == "https",
        httponly=True, samesite="strict"
    )
    return reply


@router.get(
    "/account/web/installations",
    response_model=AccountInstallationListOut,
    summary="List the current account's live installations",
)
def account_web_installations(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AccountInstallationListOut:
    user = get_web_account(request, db)
    rows = db.execute(
        select(identity_store.Installation)
        .where(
            identity_store.Installation.owner_id == user.id,
            identity_store.Installation.revoked_at.is_(None),
        )
        .order_by(identity_store.Installation.created_at, identity_store.Installation.id)
    ).scalars()
    return AccountInstallationListOut(
        installations=[
            AccountInstallationOut(
                id=row.id,
                label=row.label,
                role=row.role,
                key_version=int(row.key_version),
                last_seen_at=row.last_seen_at,
                created_at=int(row.created_at),
            )
            for row in rows
        ]
    )


class AdminHostSummary(BaseModel):
    id: str
    display_name: str
    owner_login: str


class AdminHostListOut(BaseModel):
    hosts: list[AdminHostSummary]


class AdminHostCodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_code: Annotated[str, Field(strict=True, pattern=r"^[0-9]{12}$")] | None = None


def _active_hosts():
    return (
        select(Host, identity_store.User.login)
        .join(identity_store.Installation, Host.host_installation_id == identity_store.Installation.id)
        .join(identity_store.User, Host.owner_id == identity_store.User.id)
        .where(
            Host.disabled_at.is_(None),
            identity_store.Installation.role == "host",
            identity_store.Installation.revoked_at.is_(None),
            identity_store.User.disabled_at.is_(None),
        )
    )


@router.get("/admin/hosts", response_model=AdminHostListOut, summary="List active Sunshine hosts")
def list_admin_hosts(
    _principal: Annotated[AccountAdminPrincipal, Depends(require_account_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> AdminHostListOut:
    rows = db.execute(_active_hosts().order_by(Host.display_name, Host.id))
    return AdminHostListOut(hosts=[
        AdminHostSummary(id=host.id, display_name=host.display_name, owner_login=owner_login)
        for host, owner_login in rows
    ])


@router.post("/admin/hosts/{host_id}/code:rotate", response_model=CodeRotatedOut,
             summary="Replace an active Sunshine host code and return it once")
def rotate_admin_host_code(
    host_id: str,
    payload: AdminHostCodeIn,
    principal: Annotated[AccountAdminPrincipal, Depends(require_account_admin_write)],
    db: Annotated[Session, Depends(get_db)],
) -> CodeRotatedOut:
    row = db.execute(
        _active_hosts().where(Host.id == host_id).with_for_update(of=Host)
    ).one_or_none()
    if row is None:
        raise _error(404, "host_not_found", "Active host not found.")
    host = row[0]
    now = now_seconds()
    try:
        code = pairing_domain.rotate_device_code(
            db, host=host, actor_user_id=principal.user.id, actor_installation_id=None,
            now=now, requested_code=payload.device_code,
        )
    except pairing_domain.PairingError as exc:
        db.rollback()
        raise _error(exc.http_status, exc.reason, exc.message) from exc
    result = CodeRotatedOut(
        id=host.id, device_code=code, device_code_formatted=pairing_domain.format_device_code(code),
        code_version=host.code_version, code_rotated_at=now,
    )
    db.commit()
    return result


@router.get(
    "/admin/accounts",
    response_model=AdminAccountListOut,
    summary="List account summaries",
)
def list_admin_accounts(
    _principal: Annotated[AccountAdminPrincipal, Depends(require_account_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> AdminAccountListOut:
    rows = db.execute(
        select(identity_store.User).order_by(
            identity_store.User.login_norm, identity_store.User.id
        )
    ).scalars()
    return AdminAccountListOut(
        accounts=[
            AdminAccountOut(
                id=row.id,
                login=row.login,
                display_name=row.display_name,
                role=row.role,
                disabled_at=row.disabled_at,
                created_at=int(row.created_at),
            )
            for row in rows
        ]
    )


@router.post(
    "/admin/accounts",
    response_model=AdminAccountOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a user or administrator account",
)
def create_admin_account(
    payload: AdminAccountCreateIn,
    principal: Annotated[AccountAdminPrincipal, Depends(require_account_admin_write)],
    db: Annotated[Session, Depends(get_db)],
) -> AdminAccountOut:
    """Create users as admin or owner; only owners may create admins."""

    if (
        payload.role == identity_store.ROLE_ADMIN
        and principal.user.role != identity_store.ROLE_OWNER
    ):
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "owner_required",
            "only an owner may create an administrator account",
        )
    if identity_store.get_user_by_login(db, payload.login) is not None:
        raise _error(status.HTTP_409_CONFLICT, "login_exists", "login is already in use")

    try:
        user = identity_store.create_user(
            db, login=payload.login, password=payload.password, role=payload.role
        )
        db.commit()
    except ValueError as exc:
        db.rollback()
        if str(exc) == "login already exists":
            raise _error(
                status.HTTP_409_CONFLICT,
                "login_exists",
                "login is already in use",
            ) from exc
        raise _error(
            status.HTTP_400_BAD_REQUEST,
            "account_invalid",
            "account details are invalid",
        ) from exc
    except IntegrityError as exc:
        db.rollback()
        if identity_store.get_user_by_login(db, payload.login) is not None:
            raise _error(
                status.HTTP_409_CONFLICT,
                "login_exists",
                "login is already in use",
            ) from exc
        raise

    return AdminAccountOut(
        id=user.id,
        login=user.login,
        display_name=user.display_name,
        role=user.role,
        disabled_at=user.disabled_at,
        created_at=int(user.created_at),
    )
