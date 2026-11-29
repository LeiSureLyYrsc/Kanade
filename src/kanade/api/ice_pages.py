"""Same-origin admin WebUI pages for Kanade ICE operations (stage 5).

Mounted by ``kanade.main`` at the **application root** (``prefix=""``) -- this
module declares full paths of its own.  The parent owns ``main.py`` wiring;
this lane only exposes :data:`router`.

Pages (static HTML with external same-origin CSS/JS only; no inline script,
no inline event handlers, no external fonts/CDN; every page response carries
``Content-Security-Policy: default-src 'self'`` + ``frame-ancestors 'none'``
and ``Cache-Control: no-store``)::

    GET /            -> 303 /admin/ice when the admin web cookie is authorized,
                        otherwise 303 /login
    GET /login       -> login form (303 -> /admin/ice when already authorized)
    GET /account/login -> shared user/admin/owner account login
    GET /account     -> account center, guarded by ``get_web_account``
    GET /admin/ice   -> the ICE admin console; authorized server-side via
                        ``kanade.api.admin_web_auth.get_web_admin(request,
                        db)`` (raises ``HTTPException`` when unauthorized;
                        the page layer redirects to /login instead of
                        shipping the console shell to a stranger)
    GET /web/<file>  -> static assets (whitelist, no traversal)

The JSON surface the console talks to lives in other lanes and is deliberately
*not* re-declared here (duplicate routes would shadow each other):

* ``kanade.api.admin_web_auth`` -- ``/v1/admin/web/{login,session,logout}``,
  CSRF handshake, ``get_web_admin``; the account-web session endpoints and
  ``get_web_account`` also live there.
* ``kanade.api.ice_admin`` -- ``/v1/admin/ice-services/{id}`` and
  ``/v1/admin/ice-servers`` (web session or admin device token).

Security invariants of this module:

* nothing here issues sessions, device credentials or TURN credentials, and
  nothing calls ``/v1/sessions/{id}/ice-credentials`` -- opening a page never
  triggers issuance and no TURN username/password is ever rendered;
* all dynamic data in the browser reaches the DOM via ``textContent`` /
  ``createElement`` (see ``web/admin.js`` and ``web/account.js``); no
  ``innerHTML`` with data;
* each page's CSRF token lives only in page memory, never in
  ``localStorage``/``sessionStorage``.
"""

from __future__ import annotations

from pathlib import Path as FsPath
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response, status
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy.orm import Session

from kanade.api import admin_web_auth
from kanade.api.admin_web_auth import get_web_admin
from kanade.persistence.db import get_db

__all__ = ["router", "WEB_DIR"]

router = APIRouter(tags=["admin-web"])

#: Static WebUI assets live beside the Python package: src/kanade/web/.
#: ``FsPath`` is aliased because ``fastapi.Path`` (the path-parameter tool)
#: shadows ``pathlib.Path`` in this module's namespace.
WEB_DIR = FsPath(__file__).resolve().parent.parent / "web"

#: Publicly servable assets: CSS/JS only.  The HTML shells are never served
#: through this route -- they go exclusively through the guarded page routes
#: (``/login`` is unauthenticated but still server-rendered through its own
#: route so the guard decision stays in one place).
_PUBLIC_ASSETS = frozenset(
    {"admin.css", "admin.js", "login.js", "account.css", "account.js"}
)

#: HTML shells served only after their route's authorization decision.
_PAGE_SHELLS = frozenset({"admin.html", "login.html", "account.html", "account-login.html"})

_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def _security_headers() -> dict[str, str]:
    return {"Content-Security-Policy": _CSP, "Cache-Control": "no-store"}


def _not_found() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail={"code": "not_found", "message": "asset not found"},
    )


def _public_asset(name: str) -> FileResponse:
    """CSS/JS for the page shells; no HTML, no traversal."""

    if name not in _PUBLIC_ASSETS:
        raise _not_found()
    path = WEB_DIR / name
    if not path.is_file():  # pragma: no cover - packaging invariant
        raise _not_found()
    media = "text/css" if name.endswith(".css") else "application/javascript"
    return FileResponse(path, media_type=media, headers=_security_headers())


def _page_shell(name: str) -> FileResponse:
    """An HTML shell; callable only from a route that made the auth decision."""

    if name not in _PAGE_SHELLS:
        raise _not_found()
    path = WEB_DIR / name
    if not path.is_file():  # pragma: no cover - packaging invariant
        raise _not_found()
    return FileResponse(path, media_type="text/html; charset=utf-8", headers=_security_headers())


def _has_web_admin(request: Request, db: Session) -> bool:
    """True when the admin web session cookie resolves to an admin user.

    The check itself is ``kanade.api.admin_web_auth.get_web_admin(request,
    db)`` -- exactly what ``/admin/ice`` uses; a raised ``HTTPException``
    simply means "not authorized" for routing purposes.
    """

    try:
        get_web_admin(request, db)
    except HTTPException:
        return False
    return True


@router.get("/", include_in_schema=False)
def root(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    """Former 404: route admins into the console, everyone else to login."""

    target = "/admin/ice" if _has_web_admin(request, db) else "/login"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/login", include_in_schema=False)
def login_page(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    if _has_web_admin(request, db):
        return RedirectResponse("/admin/ice", status_code=status.HTTP_303_SEE_OTHER)
    return _page_shell("login.html")


@router.get("/account/login", include_in_schema=False)
def account_login_page(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    """Shared account sign-in for user, admin and owner roles."""

    try:
        admin_web_auth.get_web_account(request, db)
    except HTTPException:
        return _page_shell("account-login.html")
    else:
        return RedirectResponse("/account", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/account", include_in_schema=False)
def account_page(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    """Serve the account center only after resolving a live account session."""

    try:
        admin_web_auth.get_web_account(request, db)
    except HTTPException:
        return RedirectResponse("/account/login", status_code=status.HTTP_303_SEE_OTHER)
    return _page_shell("account.html")


@router.get("/admin/ice", include_in_schema=False)
def admin_console(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    """The ICE admin console shell.

    Authorization is enforced server-side through ``get_web_admin`` before a
    single byte of the console is served; an unauthorized browser is sent back
    to /login rather than receiving the page.
    """

    try:
        get_web_admin(request, db)
    except HTTPException:
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    return _page_shell("admin.html")


@router.get("/web/{name}", include_in_schema=False)
def web_asset(name: str = Path(min_length=1, max_length=32)) -> FileResponse:
    """Public static assets (CSS/JS only; HTML shells are never reachable
    here, so the console markup cannot be fetched past the page guard)."""

    return _public_asset(name)
