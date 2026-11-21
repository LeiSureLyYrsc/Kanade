"""Real-browser acceptance tests for the Kanade admin WebUI (opt-in).

All tests drive the landed UI (``src/kanade/web/login.html`` + ``admin.html``)
against the real local app served over HTTPS on an ephemeral loopback port:

* ``/`` and ``/admin/ice`` lead to the login form when unauthenticated, and the
  console shell is never usable without a live session;
* an ordinary account is refused at login (``admin_required`` banner) and its
  (absent) cookie is rejected by the config API;
* an administrator saves the service policy (specific PATCH observed, DB
  effect verified) and adds / edits / deletes custom ICE nodes through the UI,
  including the last-STUN-node guard (delete the last STUN only after adding a
  replacement or turning STUN off);
* the admin page never calls session-credential ("mint") endpoints;
* a cross-origin page cannot perform admin writes;
* the ``__Host-kanade_admin`` cookie is ``Secure``/``HttpOnly``/
  ``SameSite=strict`` and is NOT accepted by the device API
  (``/v1/sessions/...``), nor replayable as a bearer token;
* logout through the actual UI button revokes the session server-side.

Secrets are only ever checked through boolean assertions; nothing that could
contain a credential is printed or dumped on failure.  Screenshots (config
page only) land in ``build/kanade/webui-check``.
"""
from __future__ import annotations

import json
import re
import time
from uuid import uuid4

import pytest

from . import netlog, ui
from .conftest import api_get

# Opt-in / availability guard: tests/browser/conftest.py (autouse fixture).

MARKER_TURN = "turn:browser-test-%s.invalid:3478?transport=tcp"


# --------------------------------------------------------------------------- #
# Shared flows
# --------------------------------------------------------------------------- #


def sign_in(page, base: str, login: str, password: str) -> None:
    """Drive the real login form; succeeds only when the console loads."""
    page.navigate(base + "/login")
    page.wait_for("!!document.querySelector('#login-pass')")
    assert ui.fill(page, "login_name", login), "login name field not found"
    assert ui.fill(page, "login_password", password), "password field not found"
    assert ui.click(page, "login_submit"), "login submit control not found"
    # Success navigates to /admin/ice; failure stays on /login with a banner.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        path = page.eval("location.pathname") or ""
        banner_shown = page.eval(
            "var b=document.getElementById('login-banner');"
            " !!(b && !b.hidden && b.textContent.trim().length)"
        )
        if path.rstrip("/").endswith("admin/ice"):
            return
        if banner_shown:
            raise AssertionError("login was refused (banner shown)")
        time.sleep(0.25)
    raise AssertionError("login did not reach the admin console in time")


def attempt_sign_in(page, base: str, login: str, password: str) -> str:
    """Attempt a login expected to be refused; return the banner text."""
    page.navigate(base + "/login")
    page.wait_for("!!document.querySelector('#login-pass')")
    assert ui.fill(page, "login_name", login)
    assert ui.fill(page, "login_password", password)
    assert ui.click(page, "login_submit")
    page.wait_for(
        "(function(){var b=document.getElementById('login-banner');"
        " return !!(b && !b.hidden && b.textContent.trim().length);})()",
        timeout=15,
    )
    return page.eval("document.getElementById('login-banner').textContent") or ""


def wait_policy_settled(page) -> None:
    """Wait until a policy save has fully landed in the UI.

    ``submitService`` disables its button for the whole PATCH and re-enables
    it in ``finally`` -- after ``renderService`` has re-applied server state
    to the form.  Interacting with the form before that risks the server
    response clobbering the field values the test just wrote.
    """
    page.wait_for(
        "(function(){var b=document.querySelector('#svc-form button[type=submit]');"
        " return !!(b && !b.disabled);})()",
        timeout=15,
    )


def no_mint_calls(page) -> None:
    """The admin page must never mint device/session credentials."""
    hits = [
        url
        for url in netlog.request_urls(page)
        if re.search(r"/v1/sessions/[^/]+/(ice-credentials|tickets)", url)
    ]
    assert not hits, "admin page called a session-credential endpoint"


def assert_no_leakage(page, guard: list[str]) -> None:
    leaked = netlog.leaked_secret_indexes(page, guard)
    assert not leaked, "secret material leaked into browser-observable output"


# --------------------------------------------------------------------------- #
# Database state (through the real ORM models, never printed)
# --------------------------------------------------------------------------- #


def db_nodes(marker: str):
    """IceServer rows whose URL list contains ``marker``."""
    from sqlalchemy.orm import Session

    from kanade.persistence.db import engine
    from kanade.persistence.sessions import IceServer

    with Session(engine()) as session:
        rows = session.query(IceServer).all()
    return [row for row in rows if marker in row.url_list()]


def db_service():
    from sqlalchemy.orm import Session

    from kanade.persistence.db import engine
    from kanade.persistence.sessions import ICE_SERVICE_DEFAULT_ID, IceService

    with Session(engine()) as session:
        return session.get(IceService, ICE_SERVICE_DEFAULT_ID)


def wait_db(predicate, what: str, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError(f"database state did not converge: {what}")


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #


def test_root_leads_to_login(page, webapp, screenshot_dir):
    page.navigate(webapp + "/")
    page.wait_for("!!document.querySelector('#login-pass')")
    assert (page.eval("location.pathname") or "").rstrip("/").endswith("login")
    page.screenshot(screenshot_dir / "01-login.png")


def test_console_shell_requires_session(page, webapp):
    """The console shell and its APIs are unusable without a web session."""
    import httpx

    # Server-side: /admin/ice never ships the console to a stranger.
    response = httpx.get(webapp + "/admin/ice", verify=False, timeout=15)
    assert response.status_code in (303, 307, 401, 403), (
        "unauthenticated /admin/ice was not refused"
    )
    if response.status_code in (303, 307):
        assert "login" in response.headers.get("location", "")

    # Hardened asset route: HTML shells must NOT be fetchable past the page
    # guard; only CSS/JS ship through /web/* (with the CSP).
    shell = httpx.get(webapp + "/web/admin.html", verify=False, timeout=15)
    assert shell.status_code == 404, "console HTML shell leaked through /web/*"
    asset = httpx.get(webapp + "/web/admin.js", verify=False, timeout=15)
    assert asset.status_code == 200, "public console asset not served"
    assert "Content-Security-Policy" in asset.headers, "console asset lacks CSP"

    # Browser-level: visiting the guarded console route anonymously lands on
    # the login form, never on the console.
    page.navigate(webapp + "/admin/ice")
    page.wait_for(
        "location.pathname.indexOf('login') !== -1 && !!document.querySelector('#login-pass')",
        timeout=15,
    )


def test_ordinary_user_rejected(page, webapp, accounts):
    banner = attempt_sign_in(page, webapp, accounts.user_login, accounts.user_password)
    assert "管理权限" in banner or "admin" in banner.lower(), (
        "ordinary account was not refused with an admin-required message"
    )
    # Refusal issued no session cookie and stayed on /login.
    cookies = page.cookies_for(webapp)
    assert all("kanade_admin" not in c["name"] for c in cookies), (
        "a session cookie was set for a non-admin account"
    )
    assert (page.eval("location.pathname") or "").rstrip("/").endswith("login")
    # And the config API agrees: no usable credential -> not 200.
    response = api_get(webapp, "/v1/admin/ice-servers", cookies)
    assert response.status_code in (401, 403), (
        "config API accepted an ordinary/rejected browser session"
    )


def test_admin_saves_policy_and_manages_nodes(page, webapp, accounts, screenshot_dir):
    sign_in(page, webapp, accounts.admin_login, accounts.admin_password)
    page.wait_for("!!document.querySelector('#svc-form')")
    service_before = db_service()
    revision_before = service_before.revision

    # -- 1. save service policy: flip STUN off and back on ------------------
    assert ui.fill(page, "svc_stun", False), "STUN toggle not found"
    assert ui.click(page, "save_policy"), "save-policy control not found"
    status = netlog.wait_for_exchange(page, "PATCH", "/v1/admin/ice-services/")
    assert status == 200, f"policy PATCH was not accepted (HTTP {status})"
    bodies = netlog.request_bodies(page, "PATCH", "/v1/admin/ice-services/")
    assert bodies and '"stun_enabled":false' in bodies[-1].replace(" ", ""), (
        "policy PATCH did not carry stun_enabled=false"
    )
    wait_db(lambda: db_service().stun_enabled is False, "stun_enabled=False")
    assert db_service().revision == revision_before + 1, "policy revision did not bump"
    wait_policy_settled(page)  # let renderService land before touching the form

    assert ui.fill(page, "svc_stun", True)
    assert ui.click(page, "save_policy")
    status = netlog.wait_for_exchange(page, "PATCH", "/v1/admin/ice-services/")
    assert status == 200, f"policy re-enable PATCH not accepted (HTTP {status})"
    bodies = netlog.request_bodies(page, "PATCH", "/v1/admin/ice-services/")
    assert bodies and '"stun_enabled":true' in bodies[-1].replace(" ", ""), (
        "policy re-enable PATCH did not carry stun_enabled=true"
    )
    wait_db(lambda: db_service().stun_enabled is True, "stun_enabled=True")
    assert db_service().revision == revision_before + 2, "policy revision did not bump twice"
    wait_policy_settled(page)

    # -- 2. add a custom TURN node ------------------------------------------
    marker_add = MARKER_TURN % uuid4().hex
    assert ui.click(page, "add_node"), "add-node control not found"
    page.wait_for("!document.getElementById('node-form').hidden")
    assert ui.fill(page, "node_kind", "turn")
    assert ui.fill(page, "node_urls", marker_add), "node urls field not found"
    assert ui.fill(page, "node_region", "browser-test-region")
    assert ui.fill(page, "node_priority", "77")
    assert ui.fill(page, "node_enabled", True)
    assert ui.click(page, "save_node"), "node save control not found"
    status = netlog.wait_for_exchange(page, "POST", "/v1/admin/ice-servers")
    assert status in (200, 201), f"node POST was not accepted (HTTP {status})"
    wait_db(lambda: len(db_nodes(marker_add)) == 1, "added node persisted")
    assert db_nodes(marker_add)[0].priority == 77, "node priority not persisted"
    page.wait_for("document.body.innerText.indexOf(%s) !== -1" % json.dumps(marker_add))

    # -- 3. edit the node ----------------------------------------------------
    assert ui.row_click(page, marker_add, ui.TEXT["edit"]), "edit control not found"
    page.wait_for("!document.getElementById('node-form').hidden")
    assert ui.fill(page, "node_priority", "78"), "edit form priority field not found"
    assert ui.click(page, "save_node")
    status = netlog.wait_for_exchange(page, "PATCH", "/v1/admin/ice-servers/")
    assert status in (200, 204), f"node PATCH was not accepted (HTTP {status})"
    wait_db(lambda: db_nodes(marker_add) and db_nodes(marker_add)[0].priority == 78,
            "edited priority=78")

    # -- 4. last-STUN guard: a lone STUN node cannot be removed while STUN on
    marker_stun = f"stun:browser-test-{uuid4().hex}.invalid:3478"
    assert ui.click(page, "add_node")
    page.wait_for("!document.getElementById('node-form').hidden")
    assert ui.fill(page, "node_kind", "stun")
    assert ui.fill(page, "node_urls", marker_stun)
    assert ui.fill(page, "node_priority", "55")
    assert ui.click(page, "save_node")
    netlog.wait_for_exchange(page, "POST", "/v1/admin/ice-servers")
    wait_db(lambda: len(db_nodes(marker_stun)) == 1, "guard STUN node persisted")

    assert ui.row_click(page, marker_stun, ui.TEXT["delete"]), "delete control not found"
    status = netlog.wait_for_exchange(page, "DELETE", "/v1/admin/ice-servers/")
    assert status == 409, f"deleting the last STUN node must be refused, got HTTP {status}"
    assert len(db_nodes(marker_stun)) == 1, "last STUN node was removed despite the guard"
    assert ui.body_has(page, ui.TEXT["last_stun_guard"]), "guard message not shown in UI"

    # -- 5. replacement STUN first, then the guarded delete succeeds --------
    marker_replacement = f"stun:browser-test-{uuid4().hex}.invalid:3478"
    assert ui.click(page, "add_node")
    page.wait_for("!document.getElementById('node-form').hidden")
    assert ui.fill(page, "node_kind", "stun")
    assert ui.fill(page, "node_urls", marker_replacement)
    assert ui.fill(page, "node_priority", "56")
    assert ui.click(page, "save_node")
    netlog.wait_for_exchange(page, "POST", "/v1/admin/ice-servers")
    wait_db(lambda: len(db_nodes(marker_replacement)) == 1, "replacement STUN persisted")

    assert ui.row_click(page, marker_stun, ui.TEXT["delete"])
    status = netlog.wait_for_exchange(page, "DELETE", "/v1/admin/ice-servers/")
    assert status in (200, 204), f"guarded delete with replacement failed (HTTP {status})"
    wait_db(lambda: not db_nodes(marker_stun), "guarded node deleted")
    assert len(db_nodes(marker_replacement)) == 1, "replacement STUN must survive"

    # -- 6. the admin console never mints session credentials ---------------
    no_mint_calls(page)

    # -- 7. screenshot (config page only) + leakage sweep --------------------
    page.screenshot(screenshot_dir / "02-admin-console.png")
    assert_no_leakage(page, accounts.guard)


def test_cross_origin_write_denied(page, webapp, accounts, attacker_origin):
    sign_in(page, webapp, accounts.admin_login, accounts.admin_password)
    cookies = page.cookies_for(webapp)
    assert any("kanade_admin" in c["name"] for c in cookies), "no admin session cookie"

    page.navigate(attacker_origin)
    page.wait_for("!!window.__result", timeout=15)
    result = page.eval("window.__result") or "{}"
    try:
        status = json.loads(result).get("status")
    except (ValueError, AttributeError):
        status = None
    assert not (isinstance(status, int) and 200 <= status < 300), (
        "cross-origin admin write was accepted"
    )

    # Server-side state must be unchanged.
    marker = "stun:attacker-origin.invalid:3478"
    assert not db_nodes(marker), "cross-origin write changed server state"


def test_web_session_cookie_scope(page, webapp, accounts):
    sign_in(page, webapp, accounts.admin_login, accounts.admin_password)
    cookies = page.cookies_for(webapp)
    session = next((c for c in cookies if "kanade_admin" in c["name"]), None)
    assert session is not None, "admin session cookie not found"

    assert session.get("secure") is True, "session cookie is not Secure"
    assert session.get("httpOnly") is True, "session cookie is not HttpOnly"
    assert str(session.get("sameSite", "")).lower() == "strict", (
        "session cookie is not SameSite=strict"
    )
    for cookie in cookies:
        assert cookie.get("secure") is True, "a cookie was set without Secure"
        assert str(cookie.get("sameSite", "")).lower() in {"lax", "strict"}, (
            "a cookie was set without a protective SameSite attribute"
        )

    # The web session cookie must not authenticate device/session APIs.
    response = api_get(
        webapp, "/v1/sessions/00000000-0000-0000-0000-000000000000", cookies
    )
    assert response.status_code in (401, 403, 404), (
        "web session cookie was accepted by the device session API"
    )

    # Nor is the cookie value replayable as a bearer token.
    import httpx

    bearer = httpx.get(
        webapp + "/v1/sessions/00000000-0000-0000-0000-000000000000",
        verify=False,
        timeout=15,
        headers={"Authorization": f"Bearer {session['value']}"},
    )
    assert bearer.status_code in (401, 403, 404), (
        "session cookie value was accepted as a bearer token"
    )


def test_logout_invalidates_session(page, webapp, accounts):
    sign_in(page, webapp, accounts.admin_login, accounts.admin_password)
    page.wait_for("!!document.querySelector('#logout')")
    cookies_before = page.cookies_for(webapp)

    assert ui.click(page, "logout"), "logout control not found"
    page.wait_for("location.pathname.indexOf('login') !== -1", timeout=15)

    response = api_get(webapp, "/v1/admin/ice-servers", cookies_before)
    assert response.status_code in (401, 403), (
        "admin API still accepted the session after logout"
    )


def test_no_secret_leakage_in_browser_output(page, webapp, accounts, screenshot_dir):
    """End-to-end sweep: login + policy save, then scan everything observed."""
    sign_in(page, webapp, accounts.admin_login, accounts.admin_password)
    page.wait_for("!!document.querySelector('#svc-form')")
    assert ui.click(page, "save_policy")
    time.sleep(1.0)  # allow console/network traffic to settle
    page.screenshot(screenshot_dir / "03-admin-console-no-leak.png")
    no_mint_calls(page)
    assert_no_leakage(page, accounts.guard)
