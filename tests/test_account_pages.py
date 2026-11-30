"""Page and asset checks for the account-center browser experience."""

from __future__ import annotations

from types import SimpleNamespace
import shutil
import subprocess

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from kanade.api import admin_web_auth
from kanade.api.ice_pages import WEB_DIR

assert callable(getattr(admin_web_auth, "get_web_account", None)), (
    "account page tests require the real get_web_account backend contract"
)


@pytest.fixture
def app():
    from kanade.main import app
    from kanade.persistence.db import get_db

    previous = app.dependency_overrides.get(get_db)

    def fake_db():
        yield object()

    app.dependency_overrides[get_db] = fake_db
    try:
        yield app
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = previous



@pytest.fixture
def web(app):
    with TestClient(app, base_url="https://account.example.test") as client:
        yield client


def test_account_page_requires_live_account_session(web, monkeypatch):
    def unauthorized(_request, _db):
        raise HTTPException(status_code=401, detail={"code": "web_session_invalid"})

    monkeypatch.setattr(admin_web_auth, "get_web_account", unauthorized)
    response = web.get("/account", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/account/login"
    assert "Cache-Control" in response.headers


@pytest.mark.parametrize("role", ["user", "admin", "owner"])
def test_live_account_roles_receive_account_shell(web, monkeypatch, role):
    user = SimpleNamespace(id=f"account-{role}", login=f"{role}@example.test", role=role)
    monkeypatch.setattr(admin_web_auth, "get_web_account", lambda _request, _db: user)

    response = web.get("/account")
    assert response.status_code == 200
    assert "我的设备" in response.text
    assert "account.js" in response.text
    assert "Content-Security-Policy" in response.headers
    assert "Cache-Control" in response.headers


def test_account_login_redirects_existing_account_session(web, monkeypatch):
    user = SimpleNamespace(id="account-user", login="user@example.test", role="user")
    monkeypatch.setattr(admin_web_auth, "get_web_account", lambda _request, _db: user)

    response = web.get("/account/login", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/account"


def test_account_login_shell_is_public_but_same_origin_and_clear_about_roles(web, monkeypatch):
    def unauthorized(_request, _db):
        raise HTTPException(status_code=401)

    monkeypatch.setattr(admin_web_auth, "get_web_account", unauthorized)
    response = web.get("/account/login")
    assert response.status_code == 200
    assert "Kanade · 账户登录" in response.text
    assert 'href="/login"' in response.text
    assert "原生 PIN 仍在 Foundation 面板输入" in response.text
    assert "https://" not in response.text
    assert "Content-Security-Policy" in response.headers


def test_account_assets_are_csp_protected_and_html_is_not_publicly_fetchable(web):
    for name in ("account.css", "account.js"):
        response = web.get("/web/" + name)
        assert response.status_code == 200
        assert "Content-Security-Policy" in response.headers
        assert "Cache-Control" in response.headers
        assert "'self'" in response.headers["Content-Security-Policy"]
    css = web.get("/web/account.css").text
    assert "[hidden] { display: none !important; }" in css
    for name in ("account.html", "account-login.html"):
        assert web.get("/web/" + name).status_code == 404


def test_account_ui_uses_contract_and_keeps_credentials_out_of_browser_storage():
    script = (WEB_DIR / "account.js").read_text(encoding="utf-8")
    shell = (WEB_DIR / "account.html").read_text(encoding="utf-8")
    login = (WEB_DIR / "account-login.html").read_text(encoding="utf-8")

    for endpoint in (
        "/v1/account/web/login",
        "/v1/account/web/session",
        "/v1/account/web/logout",
        "/v1/account/web/installations",
        "/v1/admin/accounts",
    ):
        assert endpoint in script
    assert '"X-CSRF-Token"' in script
    assert 'credentials: "same-origin"' in script
    assert "localStorage" not in script and "sessionStorage" not in script
    assert "innerHTML" not in script
    assert "accountRole !== \"owner\"" in script
    assert "云端配对申请由 Kanade 主机伴随程序处理" in shell
    assert "云端配对" in login


def test_account_page_has_only_same_origin_assets_and_owner_scoped_admin_option():
    shell = (WEB_DIR / "account.html").read_text(encoding="utf-8")
    login = (WEB_DIR / "account-login.html").read_text(encoding="utf-8")
    assert 'href="/web/admin.css"' in shell
    assert 'href="/web/account.css"' in shell
    assert 'src="/web/account.js"' in shell
    assert 'id="new-account-admin-option" hidden' in shell
    assert 'id="rail-admin-link" href="/admin/ice" hidden' in shell
    assert 'href="/login"' in login


def test_account_html_uses_valid_scoped_ids():
    from html.parser import HTMLParser

    class IdParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids = []

        def handle_starttag(self, _tag, attrs):
            for name, value in attrs:
                if name == "id":
                    self.ids.append(value)

    parser = IdParser()
    parser.feed((WEB_DIR / "account.html").read_text(encoding="utf-8"))
    assert len(parser.ids) == len(set(parser.ids))


@pytest.mark.parametrize("scheme,decision,expected", [("http:", "cancel", 0), ("http:", "send", 1), ("https:", "none", 1)])
def test_login_transport_confirmation(scheme, decision, expected):
    """Exercise the shipped handlers with DOM/fetch doubles; send no real credentials."""
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for JS interaction test")
    harness = r'''
const assert = require('node:assert/strict');
const [file, protocol, decision, expected] = process.argv.slice(1);
const origin = protocol + '//lan.example:8090';
global.window = {location:{protocol, origin, assign(){}}};
const nodes = {}, posts = [];
function el(id) { return nodes[id] ||= {hidden:true, value:'sample', focus(){this.focused=true},
  addEventListener(name, fn){this[name]=fn}, querySelector: el, showModal(){this.open=true}}; }
global.document = {readyState:'complete', getElementById:id=>id==='account-logout'?null:el(id),
  querySelector:()=>({parentElement:{}})};
global.fetch = async (path, opts)=>{posts.push([path,opts]); return {ok:true,status:204}};
require(file);
(async()=>{
  const form=el('account-login-form'), dialog=el('http-dialog');
  const result=form.submit({preventDefault(){},target:form});
  if(protocol==='http:') {
    assert.equal(posts.length,0); assert.equal(el('http-origin').textContent,origin);
    assert.equal(el('http-confirm-origin').textContent,origin); assert.equal(dialog.open,true);
    assert.equal(dialog.returnValue,'cancel'); assert.equal(el('[value="cancel"]').focused,true);
    dialog.returnValue=decision; dialog.close();
  } else {assert.equal(dialog.open,undefined);assert.equal(el('http-notice').hidden,true)}
  await result; assert.equal(posts.length,Number(expected));
  if(posts.length) {const [path,o]=posts[0];assert.equal(path,'/v1/account/web/login');
    assert.equal(o.method,'POST'); assert.equal(o.mode,'same-origin');assert.equal(o.redirect,'error')}
})().catch(err=>{console.error(err);process.exitCode=1});
'''
    subprocess.run([node, "-e", harness, str(WEB_DIR / "account.js"), scheme, decision, str(expected)], check=True)


@pytest.mark.parametrize("role", ["admin", "owner"])
def test_http_privileged_account_stays_read_only(role):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for JS interaction test")
    harness = r'''
const assert=require('node:assert/strict'); const [file,role]=process.argv.slice(1);
const nodes={}, calls=[];
function el(id){return nodes[id]||={hidden:true,setAttribute(){},addEventListener(n,f){this[n]=f}}}
global.window={location:{protocol:'http:'}};
global.document={readyState:'complete',getElementById:id=>id==='account-login-form'?null:el(id)};
global.fetch=async path=>{calls.push(path);return {status:200,ok:true,json:async()=>path.endsWith('/session')?
  {login:'viewer',role,csrf_token:'example'}:{installations:[]}}};
require(file);
setImmediate(async()=>{
  assert.equal(el('account-login').textContent,'viewer');assert.equal(el('account-management').hidden,true);
  assert.equal(el('rail-admin-link').hidden,true);assert.equal(el('http-account-note').hidden,false);
  await el('account-create-form').submit({preventDefault(){}});
  assert.deepEqual(calls,['/v1/account/web/session','/v1/account/web/installations']);
});'''
    subprocess.run([node, "-e", harness, str(WEB_DIR / "account.js"), role], check=True)
