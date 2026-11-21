"""Shared harness for the opt-in real-browser admin console tests.

Run explicitly (never by default)::

    # from Kanade/  -- a disposable PostgreSQL database is required, and the
    # browser suite only runs when opted in:
    set KANADE_TEST_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/kanade_test
    set KANADE_BROWSER_TEST=1
    uv run pytest tests/browser -v          # or: .venv\\Scripts\\pytest.exe tests\\browser -v

    # optional overrides:
    set KANADE_BROWSER_EDGE=C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe

All disposable state (Edge profile, disk cache, TEMP, the self-signed test cert)
is a unique ``mkdtemp`` run directory under ``build/kanade/browser-test`` on D:;
only that exact directory is removed, in a ``finally``, after the session.
Nothing else on disk is touched: shared directories are never cleaned, and
screenshots simply overwrite their own fixed names in
``build/kanade/webui-check``.

Once opted in, Edge and server problems are test *failures*, never skips.
"""
from __future__ import annotations

import http.server
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

_BROWSER_OPT_IN = os.environ.get("KANADE_BROWSER_TEST", "").strip().lower() in {
    "1", "true", "yes", "on",
}
_EDGE_CANDIDATES = [
    os.environ.get("KANADE_BROWSER_EDGE", ""),
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]
_WORKSPACE = Path(__file__).resolve().parents[2].parent  # the RemoteAPP checkout (D:)
_WORK_ROOT = _WORKSPACE / "build" / "kanade" / "browser-test"
_SCREENSHOT_DIR = _WORKSPACE / "build" / "kanade" / "webui-check"


def _ensure_loopback_no_proxy() -> None:
    """Guarantee loopback bypasses any system/env proxy for HTTP clients."""
    for var in ("NO_PROXY", "no_proxy"):
        parts = [p.strip() for p in os.environ.get(var, "").split(",") if p.strip()]
        for host in ("127.0.0.1", "localhost"):
            if host not in parts:
                parts.append(host)
        os.environ[var] = ",".join(parts)


_ensure_loopback_no_proxy()


def _edge_path() -> str | None:
    for candidate in _EDGE_CANDIDATES:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


@pytest.fixture(autouse=True)
def _browser_opt_in_guard():
    """Every test in this directory is skipped unless explicitly opted in."""
    if not _BROWSER_OPT_IN:
        pytest.skip("real-browser tests are opt-in: set KANADE_BROWSER_TEST=1")
    if _edge_path() is None:
        pytest.skip("Microsoft Edge binary not found; set KANADE_BROWSER_EDGE")
    pytest.importorskip("websockets")
    pytest.importorskip("httpx")


# --------------------------------------------------------------------------- #
# Disposable on-D filesystem locations
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="session")
def browser_workspace():
    """A unique disposable run tree (profiles / cache / tmp / cert) on D:.

    Only this exact directory is removed afterwards -- shared locations are
    never cleaned.
    """
    _WORK_ROOT.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="run-", dir=_WORK_ROOT))
    try:
        yield run_dir
    finally:
        # Profiles, caches and certs are throwaway; remove only our own run.
        shutil.rmtree(run_dir, ignore_errors=True)


@pytest.fixture(scope="session")
def screenshot_dir():
    # Shared output location: only ever append/overwrite our own fixed file
    # names; never delete anything here.
    _SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    return _SCREENSHOT_DIR


# --------------------------------------------------------------------------- #
# Browser process (preinstalled Edge, D-only profile/cache/TEMP)
# --------------------------------------------------------------------------- #


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_devtools(port: int, proc: subprocess.Popen, timeout: float = 30.0) -> str:
    """Return the browser-level DevTools websocket URL; hard-fail on trouble.

    Opted-in runs treat any launch problem as a failure, never a skip, and
    never wait unbounded.
    """
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/json/version"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Edge exited (code {proc.returncode}) before DevTools came up")
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                return json.loads(response.read().decode("utf-8"))["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("Edge DevTools endpoint did not come up in time")


@pytest.fixture
def browser(browser_workspace):
    """Launch one headless Edge with a disposable D: profile; yield the CDP connection."""
    from .cdp import Connection

    exe = _edge_path()
    port = _free_port()
    profile = browser_workspace / "profiles" / uuid4().hex
    cache = browser_workspace / "cache" / uuid4().hex
    tmpdir = browser_workspace / "tmp" / uuid4().hex
    tmpdir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["TMP"] = str(tmpdir)  # keep every temp file on D:
    env["TEMP"] = str(tmpdir)
    args = [
        exe,
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile}",
        f"--disk-cache-dir={cache}",
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--ignore-certificate-errors",  # test-only self-signed cert
        "--test-type",
        "--disable-component-update",
        "--disable-background-networking",
        "--no-proxy-server",  # CDP and the test HTTP stay off any system proxy
    ]
    proc = subprocess.Popen(
        args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    conn = None
    try:
        conn = Connection(_wait_devtools(port, proc))
        yield conn
    finally:
        if conn is not None:
            conn.close()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture
def page(browser):
    """A fresh tab with helpers injected."""
    from .cdp import Page
    from . import ui

    tab = Page.create(browser)
    ui.inject_helpers(tab)
    yield tab
    tab.close()


# --------------------------------------------------------------------------- #
# Real HTTPS server + accounts
# --------------------------------------------------------------------------- #


def _serves_webui(base: str) -> bool:
    """True when ``/`` (after redirects) serves the WebUI instead of the old 404."""
    import httpx

    try:
        response = httpx.get(base + "/", verify=False, follow_redirects=True, timeout=10)
    except httpx.HTTPError:
        return False
    if response.status_code != 200:
        return False
    return "text/html" in response.headers.get("content-type", "")


@pytest.fixture
def webapp(browser_workspace, isolated_database):
    """The real FastAPI app under uvicorn+TLS on an ephemeral loopback port."""
    from kanade.main import app

    from .server import serve_https

    with serve_https(app, browser_workspace) as base:
        if not _serves_webui(base):
            pytest.fail("kanade WebUI is not served at / (server misconfiguration)")
        yield base


@pytest.fixture
def accounts(isolated_database):
    """Ephemeral admin + ordinary accounts; ``guard`` lists secret strings that
    must never appear in anything the browser can observe."""
    from sqlalchemy.orm import Session

    from kanade.persistence import identity as store
    from kanade.persistence.db import engine

    admin_password = secrets.token_urlsafe(18)
    user_password = secrets.token_urlsafe(18)
    with Session(engine()) as db:
        store.create_user(
            db, login="browser-admin", password=admin_password,
            display_name="Browser Admin", role=store.ROLE_ADMIN,
        )
        store.create_user(
            db, login="browser-user", password=user_password,
            display_name="Browser User", role=store.ROLE_USER,
        )
        db.commit()
    guard = [admin_password, user_password, os.environ.get("KANADE_SECRET", "")]
    return SimpleNamespace(
        admin_login="browser-admin",
        admin_password=admin_password,
        user_login="browser-user",
        user_password=user_password,
        guard=[value for value in guard if value],
    )


# --------------------------------------------------------------------------- #
# Cross-origin helper: a second loopback origin serving an "attacker" page
# --------------------------------------------------------------------------- #

_ATTACKER_PAGE = """<!doctype html><meta charset="utf-8"><title>attacker</title>
<script>
(async () => {
  const out = {status: null, error: null};
  try {
    const response = await fetch(%s, {
      method: "POST",
      credentials: "include",
      headers: {"Content-Type": "text/plain"},
      body: JSON.stringify({kind: "stun", urls: ["stun:attacker-origin.invalid:3478"]}),
    });
    out.status = response.status;
  } catch (error) {
    out.error = String(error);
  }
  window.__result = JSON.stringify(out);
})();
</script>
<body>cross-origin write probe
"""


@pytest.fixture
def attacker_origin(webapp):
    """Serve the cross-origin probe page from a different loopback origin."""
    payload = _ATTACKER_PAGE % json.dumps(webapp + "/v1/admin/ice-servers")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = payload.encode("utf-8") if self.path == "/" else b"not found"
            self.send_response(200 if self.path == "/" else 404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):  # keep the console clean
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        thread.join(timeout=5)


# --------------------------------------------------------------------------- #
# Small shared utilities for tests
# --------------------------------------------------------------------------- #


def api_get(base: str, path: str, cookies: list[dict]):
    """Same-origin API read carrying only the browser's cookies."""
    import httpx

    header = "; ".join(f"{c['name']}={c['value']}" for c in cookies)
    return httpx.get(
        base + path,
        verify=False,
        timeout=15,
        headers={"Cookie": header} if header else {},
    )
