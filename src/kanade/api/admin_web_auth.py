"""Same-origin administrator web session for the configuration surface only.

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
  HTTP is refused unconditionally -- a spoofable ``Host`` must never
  downgrade the transport requirement).  Writes authenticated by the cookie
  additionally require the ``X-CSRF-Token`` header to match the
  session-bound derived CSRF token (HMAC over the stored session digest, so
  no extra column and no server-side secret material in the browser beyond
  the derived value).
* Login reuses ``kanade.api.auth.verify_password_credentials``: the account
  lockout and per-source-address password-spraying counters are shared with
  ``POST /auth/login``; a successful web login issues **no** token pair.
* Only accounts with the ``admin`` role obtain a web session; ordinary
  accounts are refused at login with ``admin_required``.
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

import hmac
from dataclasses import dataclass
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from kanade.api import auth as auth_api
from kanade.persistence import identity as identity_store
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.db import get_db
from kanade.persistence.identity import ROLE_ADMIN
from kanade.persistence.sessions import (
    ADMIN_WEB_SESSION_TTL_SECONDS,
    AdminWebSession,
    derive_admin_csrf_token,
    hash_admin_web_token,
    issue_admin_web_session,
    now_seconds,
)

__all__ = [
    "COOKIE_NAME",
    "ConfigAdminPrincipal",
    "WebSessionPrincipal",
    "get_web_admin",
    "require_config_admin",
    "require_config_admin_write",
    "resolve_config_admin",
    "router",
]

router = APIRouter(tags=["admin-web"])

#: The ``__Host-`` prefix forces Secure + Path=/ + no Domain in conforming
#: agents; the cookie is only ever set or cleared with those attributes.
COOKIE_NAME = "__Host-kanade_admin"


def _error(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


def _unauthorized(code: str, message: str) -> HTTPException:
    return _error(status.HTTP_401_UNAUTHORIZED, code, message)


# --------------------------------------------------------------------------- #
# Secure-context / same-origin enforcement
# --------------------------------------------------------------------------- #


def _request_origin(request: Request) -> str:
    port = request.url.port
    default = 443 if request.url.scheme == "https" else 80
    netloc = request.url.hostname or ""
    if port and port != default:
        netloc = f"{netloc}:{port}"
    return f"{request.url.scheme}://{netloc}"


def _require_secure_same_origin(request: Request) -> None:
    """Writes require HTTPS **and** an exact matching ``Origin`` header.

    Browsers attach ``Origin`` to every cross-site POST and every same-site
    fetch, so an absent or divergent header means either a non-browser client
    (which must use the historical device-token path) or a cross-site attempt.
    Plain HTTP is refused unconditionally: a ``Host`` of ``localhost`` is
    trivially spoofable by a non-browser client and must never downgrade the
    transport requirement.
    """

    if request.url.scheme != "https":
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "insecure_origin",
            "administrative writes require HTTPS",
        )
    origin = request.headers.get("origin")
    expected = _request_origin(request)
    if origin is None or not hmac.compare_digest(
        origin.encode("utf-8"), expected.encode("utf-8")
    ):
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


def _resolve_web_session(request: Request, db: Session) -> Optional[WebSessionPrincipal]:
    """Resolve the cookie to a live admin session, or ``None``.

    A disabled or non-admin owner, an expired row and a revoked row all
    resolve to ``None`` without revealing which case applied.
    """

    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    row = db.get(AdminWebSession, hash_admin_web_token(token))
    if row is None or row.revoked_at is not None or row.expires_at <= now_seconds():
        return None
    user = db.get(identity_store.User, row.user_id)
    if user is None or user.disabled_at is not None or user.role != ROLE_ADMIN:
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
        if device.user.role != ROLE_ADMIN:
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


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #


class WebLoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login: str = Field(min_length=1, max_length=identity_store.MAX_LOGIN_LEN)
    password: str = Field(min_length=1, max_length=1024)


class WebSessionOut(BaseModel):
    csrf_token: str


@router.post("/admin/web/login", status_code=status.HTTP_204_NO_CONTENT, summary="Start an admin web session")
def web_login(
    payload: WebLoginIn,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Password login for the configuration surface; issues **no** bearer tokens.

    Shares the account/IP throttles with ``POST /auth/login`` and reuses the
    same constant-time credential verification.  Only ``admin`` accounts get a
    session; success is a ``Secure``/``HttpOnly``/``SameSite=strict``
    ``__Host-`` cookie plus an empty body.
    """

    _require_secure_same_origin(request)

    user = auth_api.verify_password_credentials(
        db, request, login=payload.login, password=payload.password
    )
    if user.role != ROLE_ADMIN:
        db.commit()
        raise _error(
            status.HTTP_403_FORBIDDEN,
            "admin_required",
            "administrator role required",
        )

    # Opportunistic sweep of expired rows keeps the table bounded without a
    # background job; correctness never depends on it.
    db.query(AdminWebSession).filter(AdminWebSession.expires_at <= now_seconds()).delete()
    row, token = issue_admin_web_session(db, user_id=user.id)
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
