"""Unified account portal and guarded ICE settings, with same-origin assets."""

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
#: so the page guard decision stays in one place.
_PUBLIC_ASSETS = frozenset(
    {"admin.css", "admin.js", "account.css", "account.js"}
)

#: HTML shells served only after their route's authorization decision.
_PAGE_SHELLS = frozenset({
    "admin.html", "admin-home.html", "admin-accounts.html", "admin-hosts.html", "account.html",
    "account-login.html", "devices.html", "authorize.html",
})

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
    return {"Content-Security-Policy": _CSP, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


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


@router.get("/", include_in_schema=False)
@router.get("/devices", include_in_schema=False)
@router.get("/authorize", include_in_schema=False)
def account_page(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    try:
        admin_web_auth.get_web_account(request, db)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        return _page_shell("account-login.html")
    return _page_shell({"/devices": "devices.html", "/authorize": "authorize.html"}.get(request.url.path, "account.html"))


@router.get("/login", include_in_schema=False)
@router.get("/account/login", include_in_schema=False)
@router.get("/account", include_in_schema=False)
def legacy_entry() -> Response:
    return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/admin/ice", include_in_schema=False)
@router.get("/admin/accounts", include_in_schema=False)
@router.get("/admin/hosts", include_in_schema=False)
@router.get("/admin", include_in_schema=False)
def admin_console(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    try:
        get_web_admin(request, db)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    return _page_shell({
        "/admin/ice": "admin.html", "/admin/accounts": "admin-accounts.html",
        "/admin/hosts": "admin-hosts.html", "/admin": "admin-home.html",
    }[request.url.path])


@router.get("/web/{name}", include_in_schema=False)
def web_asset(name: str = Path(min_length=1, max_length=32)) -> FileResponse:
    """Public static assets (CSS/JS only; HTML shells are never reachable
    here, so the console markup cannot be fetched past the page guard)."""

    return _public_asset(name)
