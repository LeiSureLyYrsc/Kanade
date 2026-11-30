"""Optional Chromium UX checks with modeled APIs (requires Playwright).

Set KANADE_PLAYWRIGHT_TEST=1 and install Playwright separately. Set
KANADE_BROWSER_EXECUTABLE to a local Chromium/Edge binary, or install
Playwright's Chromium. The standard Edge/CDP suite does not need Playwright.
"""
from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException, Request, Response

from kanade.api import admin_web_auth, ice_pages
from kanade.persistence.db import get_db

pytestmark = pytest.mark.skipif(os.getenv("KANADE_PLAYWRIGHT_TEST") != "1", reason="set KANADE_PLAYWRIGHT_TEST=1 for optional Playwright UX checks")
CODE = "0123456789ABCDEF"


@pytest.fixture
def portal(monkeypatch):
    import uvicorn

    app = FastAPI()
    app.include_router(ice_pages.router)
    app.dependency_overrides[get_db] = lambda: object()
    decisions, removals, policy_updates = [], [], []
    devices = [dict(id="moon", role="client", label="游戏掌机"), dict(id="sun", role="host", label="客厅主机")]
    policy = dict(provider="cloudflare", stun_enabled=True, relay_enabled=True, credential_ref="KEEP_ME", key_version=3, revision=1, status="ready")

    def account(request, _db):
        if request.cookies.get("test_session") != "yes":
            raise HTTPException(401)
        return SimpleNamespace(login="tester", role=request.cookies.get("test_role", "user"))

    monkeypatch.setattr(admin_web_auth, "get_web_account", account)
    monkeypatch.setattr(ice_pages, "get_web_admin", lambda request, db: account(request, db))

    @app.post("/v1/account/web/login")
    async def login(response: Response):
        response.set_cookie("test_session", "yes", httponly=True)
        return {"ok": True}

    @app.get("/v1/account/web/session")
    async def session(request: Request):
        user = account(request, None)
        return dict(login=user.login, role=user.role, csrf_token="test-csrf")

    @app.get("/v1/account/web/device-grants/{code}")
    async def inspect(request: Request, code: str):
        account(request, None)
        assert code == CODE
        return dict(role="host", label="客厅主机", status="pending", expires_at=4_000_000_000)

    @app.post("/v1/account/web/device-grants/{code}", status_code=204)
    async def decide(request: Request, code: str):
        account(request, None)
        assert code == CODE and request.headers["x-csrf-token"] == "test-csrf"
        decisions.append(await request.json())

    @app.get("/v1/account/web/installations")
    async def installations(request: Request):
        account(request, None)
        return {"installations": [d for d in devices if d["id"] not in removals]}

    @app.delete("/v1/account/web/installations/{device}", status_code=204)
    async def remove(request: Request, device: str):
        account(request, None)
        assert request.headers["x-csrf-token"] == "test-csrf"
        removals.append(device)

    @app.get("/v1/admin/ice-services/default")
    async def get_policy():
        return policy

    @app.patch("/v1/admin/ice-services/default")
    async def save_policy(request: Request):
        assert request.headers["x-csrf-token"] == "test-csrf"
        updates = await request.json()
        policy_updates.append(updates)
        policy.update(updates)
        return policy

    @app.get("/v1/admin/ice-servers")
    async def nodes():
        return {"ice_servers": []}

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.025)
        assert server.started
        try:
            yield f"http://127.0.0.1:{listener.getsockname()[1]}", decisions, removals, policy_updates
        finally:
            server.should_exit = True
            thread.join(timeout=5)


def screenshot(page, name):
    if target := os.getenv("KANADE_BROWSER_SCREENSHOTS"):
        folder = Path(target)
        folder.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=folder / f"{name}.png", full_page=True, animations="disabled")


@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_consent_requires_deliberate_confirmation_and_keeps_code_across_login(portal, decision):
    from playwright.sync_api import expect, sync_playwright

    origin, decisions, _, _ = portal
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("KANADE_BROWSER_EXECUTABLE"))
        page = browser.new_page(viewport={"width": 390, "height": 844}, reduced_motion="reduce")
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(f"{origin}/authorize?code={CODE}&next=https://outside.invalid")
        expect(page.locator("#consent-review")).to_have_count(0)
        page.get_by_label("账户", exact=True).fill("tester")
        page.get_by_label("密码", exact=True).fill("test-password")
        page.get_by_role("button", name="登录账户").click()
        expect(page.get_by_text(CODE, exact=True)).to_be_visible()
        assert page.url == f"{origin}/authorize?code={CODE}"
        expect(page.get_by_text("Sunshine 服务端", exact=True)).to_be_visible()
        expect(page.get_by_text("tester", exact=True)).to_be_visible()
        assert not decisions
        approve = page.get_by_role("button", name="允许登录")
        expect(approve).to_be_disabled()
        if decision == "approve":
            screenshot(page, "consent-mobile")
            page.get_by_role("checkbox").check()
            expect(approve).to_be_enabled()
            approve.click()
        else:
            page.get_by_role("button", name="拒绝").click()
        expect(page.locator("#consent-status")).to_contain_text("已允许" if decision == "approve" else "已拒绝")
        assert decisions == [{"decision": decision}]
        assert page.url == f"{origin}/authorize"
        assert not errors


def test_type_filter_and_revoke_are_separate_from_overview(portal):
    from playwright.sync_api import expect, sync_playwright

    origin, _, removals, _ = portal
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("KANADE_BROWSER_EXECUTABLE"))
        page = browser.new_page(viewport={"width": 1600, "height": 960}, reduced_motion="reduce")
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.context.add_cookies([dict(name="test_session", value="yes", url=origin)])
        page.goto(origin)
        expect(page.locator("#installations-list")).to_have_count(0)
        expect(page.get_by_role("link", name="管理员门户")).to_be_hidden()
        page.get_by_role("navigation").get_by_role("link", name="设备管理").click()
        expect(page.get_by_text("游戏掌机")).to_be_visible()
        expect(page.get_by_text("客厅主机")).to_be_visible()
        screenshot(page, "devices-wide")
        page.get_by_text("Moonlight 客户端", exact=True).first.click()
        expect(page.get_by_text("客厅主机")).to_have_count(0)
        page.get_by_role("button", name="移除 游戏掌机").click()
        expect(page.get_by_role("dialog")).to_be_visible()
        page.get_by_role("button", name="取消").click()
        assert not removals
        page.get_by_role("button", name="移除 游戏掌机").click()
        page.get_by_role("button", name="移除设备", exact=True).click()
        expect(page.get_by_text("没有 Moonlight 客户端")).to_be_visible()
        assert removals == ["moon"]
        page.get_by_role("button", name="显示全部设备").click()
        expect(page.get_by_text("客厅主机")).to_be_visible()
        assert not errors


def test_ice_provider_change_does_not_clear_hidden_cloudflare_reference(portal):
    from playwright.sync_api import expect, sync_playwright

    origin, _, _, policy_updates = portal
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("KANADE_BROWSER_EXECUTABLE"))
        page = browser.new_page(viewport={"width": 1280, "height": 960}, reduced_motion="reduce")
        page.context.add_cookies([dict(name="test_session", value="yes", url=origin), dict(name="test_role", value="admin", url=origin)])
        page.goto(f"{origin}/admin/ice")
        expect(page.locator("#svc-save")).to_be_enabled()
        screenshot(page, "ice-admin")
        page.get_by_label("TURN 中继提供者").select_option("coturn")
        expect(page.locator("#svc-cloudflare")).to_be_hidden()
        page.locator("#svc-save").click()
        expect(page.locator("#svc-save")).to_be_enabled()
        assert policy_updates == [{"provider": "coturn"}]
        page.get_by_label("TURN 中继提供者").select_option("cloudflare")
        page.get_by_text("Cloudflare 凭证引用", exact=True).click()
        expect(page.locator("#svc-ref")).to_have_value("KEEP_ME")
        expect(page.locator("#svc-keyver")).to_have_value("3")
        page.get_by_role("button", name="新增节点").click()
        expect(page.locator("#node-turn-fields")).to_be_hidden()
        page.locator("#node-kind").select_option("turn")
        expect(page.locator("#node-turn-fields")).to_be_visible()
