"""Same-origin browser sessions for account and administrator surfaces.

Mounted by the application as ``/v1`` + this router.  This is the browser
login for the WebUI (KANADE-WEBUI.md section 1): a short-lived, server-side
revocable admin session carried in a ``__Host-`` cookie -- never a bearer or
refresh token, and never a device identity.  A web session can administer
service/node configuration but can never satisfy the device-bound checks of
``/v1/sessions/*`` and can never mint device or session credentials.

Wire contract::

    POST /admin/web/login     {"login": str, "password": str}      -> 204
        (sets ``__Host-kanade_admin``; Secure, HttpOnly, SameSite=strict)
    GET  /admin/web/session                                        -> 200
        {"csrf_token": str}
    POST /admin/web/logout                                         -> 204
        (revokes the session server side and clears the cookie)

Security properties:

* Login and every write are refused unless the request is HTTPS **and**
  carries an ``Origin`` header exactly equal to the request origin (plain
  HTTP is refused except for account login/logout on an instance with
  ``KANADE_ALLOW_HTTP_ACCOUNT_LOGIN=1``). LAN sessions cannot administer the service.
  Writes authenticated by the cookie
  additionally require the ``X-CSRF-Token`` header to match the
  session-bound derived CSRF token (HMAC over the stored session digest, so
  no extra column and no server-side secret material in the browser beyond
  the derived value).
* Login reuses ``kanade.api.auth.verify_password_credentials``: the account
  lockout and per-source-address password-spraying counters are shared with
  ``POST /auth/login``; a successful web login issues **no** token pair.
* Account and administrator browser sessions use distinct cookie namespaces
  and token-purpose markers. Administrator sessions are checked against the
  user's current role on every request.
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
* :func:`require_config_admin_write` -- as above, plus secure-origin, CSRF and
  ``X-CSRF-Token`` enforcement for cookie-authenticated writes.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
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
from kanade.persistence import identity as identity_store
from kanade.persistence.db import get_db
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
COOKIE_NAME = "__Host-kanade_admin"
ACCOUNT_COOKIE_NAME = "__Host-kanade_account"
LAN_COOKIE_NAME = "kanade_lan_account"

_ADMIN_TOKEN_PREFIX = "kanade_admin_"
_ACCOUNT_TOKEN_PREFIX = "kanade_account_"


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


def _lan_origin(request: Request) -> str | None:
    if request.scope["scheme"] != "http" or os.environ.get("KANADE_ALLOW_HTTP_ACCOUNT_LOGIN") != "1":
        return None
    return _request_origin(request)


def _lan_prefix(origin: str) -> str:
    return "kanade_lan_" + hashlib.sha256(origin.encode()).hexdigest() + "_"


def _require_secure_same_origin(request: Request, *, account: bool = False) -> None:
    """Require an exact Origin and HTTPS (or explicit account-only LAN mode).

    Browsers attach ``Origin`` to every cross-site POST and every same-site
    fetch, so an absent or divergent header means either a non-browser client
    (which must use the historical device-token path) or a cross-site attempt.
    Localhost is never implicitly trusted.
    """

    lan = _lan_origin(request) if account else None
    if request.scope["scheme"] != "https" and not lan:
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "insecure_origin",
            "administrative writes require HTTPS",
        )
    expected = lan or _request_origin(request)
    if request.headers.getlist("origin") != [expected]:
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "origin_mismatch",
            "request origin does not match the administrative origin",
        )


# --------------------------------------------------------------------------- #
# Web session resolution
# --------------------------------------------------------------------------- #


@dataclass
class WebSessionPrincipal:
    """A live admin web session plus its owning user and stored row."""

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
    *,
    cookie_name: str = COOKIE_NAME,
    purpose: Literal["admin", "account"] = "admin",
) -> Optional[WebSessionPrincipal]:
    """Resolve the cookie to a live admin session, or ``None``.

    A disabled or non-admin owner, an expired row and a revoked row all
    resolve to ``None`` without revealing which case applied.
    """

    prefix = _ACCOUNT_TOKEN_PREFIX
    origin = _request_origin(request)
    if not origin or (request.method in ("GET", "HEAD") and request.headers.getlist("origin") not in ([], [origin])):
        return None
    if request.scope["scheme"] != "https":
        lan = _lan_origin(request) if purpose == "account" else None
        if not lan:
            return None
        cookie_name, prefix = LAN_COOKIE_NAME, _lan_prefix(lan)
    token = request.cookies.get(cookie_name)
    if not token:
        return None
    # Cookie names are not an authorization boundary: ensure the bearer itself
    # carries the intended purpose and issuance role.
    if purpose == "account":
        if not token.startswith(prefix):
            return None
        issued_role = token[len(prefix) :].partition("_")[0]
    elif token.startswith(_ACCOUNT_TOKEN_PREFIX):
        return None
    elif token.startswith(_ADMIN_TOKEN_PREFIX):
        issued_role = token[len(_ADMIN_TOKEN_PREFIX) :].partition("_")[0]
    elif token.startswith("kanade_"):
        return None
    else:
        # Compatibility with admin cookies minted before token purposes were
        # added. Legacy cookies are admin-only and cannot be promoted to owner.
        issued_role = None
    row = db.get(AdminWebSession, hash_admin_web_token(token))
    if row is None or row.revoked_at is not None or row.expires_at <= now_seconds():
        return None
    user = db.get(identity_store.User, row.user_id)
    if user is None or user.disabled_at is not None:
        return None
    if purpose == "admin" and not _is_admin_role(user.role):
        return None
    if purpose == "account" and user.role not in (
        identity_store.ROLE_USER,
        identity_store.ROLE_ADMIN,
        identity_store.ROLE_OWNER,
    ):
        return None
    if issued_role is not None and issued_role != user.role:
        return None
    if purpose == "admin" and issued_role is None and user.role != identity_store.ROLE_ADMIN:
        return None
    return WebSessionPrincipal(user=user, session=row)


def get_web_admin(request: Request, db: Session) -> identity_store.User:
    """Resolve the admin web session cookie to the admin user, else raise 401.

    Exported for server-guarded configuration pages (``/admin/ice``) so the
    page layer and the JSON API share exactly one session interpretation.
    """

    principal = _resolve_web_session(request, db)
    if principal is None:
        raise _unauthorized("web_session_invalid", "admin web session is not valid")
    return principal.user


def get_web_account(request: Request, db: Session) -> identity_store.User:
    """Resolve an account web cookie to its current, enabled user."""

    principal = _resolve_web_session(
        request, db, cookie_name=ACCOUNT_COOKIE_NAME, purpose="account"
    )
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

    if request.cookies.get(COOKIE_NAME):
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

    Cookie-authenticated writes must come from a secure context with an exact
    ``Origin`` and a matching ``X-CSRF-Token`` header.  Device-token writes
    keep the historical behavior (the bearer alone authorizes them).
    """

    principal = _config_admin_dependency(request, db)
    if principal.via != "web":
        return principal
    _require_secure_same_origin(request)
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

    if request.scope["scheme"] != "https":
        raise _error(403, "insecure_origin", "account management requires HTTPS")
    if request.headers.get("authorization"):
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "human_account_session_required",
            "account management does not accept bearer credentials",
        )
    web = _resolve_web_session(
        request, db, cookie_name=ACCOUNT_COOKIE_NAME, purpose="account"
    )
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
    _require_secure_same_origin(request)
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


@router.post("/admin/web/login", status_code=status.HTTP_204_NO_CONTENT, summary="Start an admin web session")
def web_login(
    payload: WebLoginIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Password login for the configuration surface; issues **no** bearer tokens.

    Shares the account/IP throttles with ``POST /auth/login`` and reuses the
    same constant-time credential verification. Only ``admin`` and ``owner``
    accounts get a session; success is a ``Secure``/``HttpOnly``/``SameSite=strict``
    ``__Host-`` cookie plus an empty body.
    """

    _require_secure_same_origin(request)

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
    if not _is_admin_role(user.role):
        db.commit()
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "admin_required",
            "administrator role required",
        )

    # Opportunistic sweep of expired rows keeps the table bounded without a
    # background job; correctness never depends on it.
    db.query(AdminWebSession).filter(AdminWebSession.expires_at <= now_seconds()).delete()
    _row, token = _issue_web_session(db, user_id=user.id, purpose="admin")
    db.commit()

    reply = Response(status_code=status.HTTP_204_NO_CONTENT)
    reply.set_cookie(
        COOKIE_NAME,
        token,
        max_age=ADMIN_WEB_SESSION_TTL_SECONDS,
        secure=True,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return reply


def _issue_web_session(
    db: Session, *, user_id: str, purpose: Literal["admin", "account"], lan: str | None = None
) -> tuple[AdminWebSession, str]:
    """Issue a purpose-namespaced cookie using the shared session table."""

    prefix = _ADMIN_TOKEN_PREFIX if purpose == "admin" else _ACCOUNT_TOKEN_PREFIX
    if lan:
        prefix = _lan_prefix(lan)
    user = db.get(identity_store.User, user_id)
    if user is None:
        raise ValueError("web session user no longer exists")
    token = prefix + user.role + "_" + secrets.token_urlsafe(32)
    issued_at = now_seconds()
    row = AdminWebSession(
        token_hash=hash_admin_web_token(token),
        user_id=user_id,
        issued_at=issued_at,
        expires_at=issued_at + ADMIN_WEB_SESSION_TTL_SECONDS,
    )
    db.add(row)
    db.flush()
    return row, token


@router.get("/admin/web/session", response_model=WebSessionOut, summary="Describe the current admin web session")
def web_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> WebSessionOut:
    """Return the session-bound CSRF token; 401 when the session is not live."""

    principal = _resolve_web_session(request, db)
    if principal is None:
        raise _unauthorized("web_session_invalid", "admin web session is not valid")
    return WebSessionOut(csrf_token=principal.csrf_token)


@router.post("/admin/web/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke the current admin web session")
def web_logout(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    x_csrf_token: Annotated[Optional[str], Header(alias="X-CSRF-Token")] = None,
) -> Response:
    """Idempotent logout: revoke the stored session row and clear the cookie.

    A *live* session must prove same-origin intent exactly like any other
    write (HTTPS, exact ``Origin``, matching ``X-CSRF-Token``); without those
    the session is left untouched.  With no live session the call is a no-op
    ``204`` and still instructs the agent to drop any stale cookie.  The
    clearing ``Set-Cookie`` repeats every ``__Host-`` attribute so conforming
    agents actually match and delete the cookie.
    """

    principal = _resolve_web_session(request, db)
    if principal is not None:
        _require_secure_same_origin(request)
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
        COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict"
    )
    return reply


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
    """Start a same-origin browser session without issuing access tokens."""

    _require_secure_same_origin(request, account=True)
    lan = _lan_origin(request)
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

    db.query(AdminWebSession).filter(AdminWebSession.expires_at <= now_seconds()).delete()
    _row, token = _issue_web_session(db, user_id=user.id, purpose="account", lan=lan)
    db.commit()

    reply = Response(status_code=status.HTTP_204_NO_CONTENT)
    reply.set_cookie(
        LAN_COOKIE_NAME if lan else ACCOUNT_COOKIE_NAME,
        token,
        max_age=ADMIN_WEB_SESSION_TTL_SECONDS,
        secure=not lan,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return reply


@router.get(
    "/account/web/session",
    response_model=AccountWebSessionOut,
    summary="Describe the current account web session",
)
def account_web_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AccountWebSessionOut:
    principal = _resolve_web_session(
        request, db, cookie_name=ACCOUNT_COOKIE_NAME, purpose="account"
    )
    if principal is None:
        raise _unauthorized("web_session_invalid", "account web session is not valid")
    return AccountWebSessionOut(
        login=principal.user.login,
        role=principal.user.role,
        csrf_token=principal.csrf_token,
    )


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
    _require_secure_same_origin(request, account=True)
    lan = _lan_origin(request)
    principal = _resolve_web_session(
        request, db, cookie_name=ACCOUNT_COOKIE_NAME, purpose="account"
    )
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
        LAN_COOKIE_NAME if lan else ACCOUNT_COOKIE_NAME, path="/", secure=not lan,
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
