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


@pytest.mark.parametrize("path", ["/login", "/account", "/account/login"])
def test_legacy_entry_redirects_to_portal(web, path):
    response = web.get(path, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/"


@pytest.mark.parametrize("guard_status,expected", [(401, 303), (403, 403), (200, 200)])
@pytest.mark.parametrize("path,title", [("/admin", "管理员门户"), ("/admin/accounts", "用户管理"), ("/admin/ice", "ICE 管理")])
def test_admin_page_access(web, monkeypatch, guard_status, expected, path, title):
    from kanade.api import ice_pages

    def guard(request, db):
        if guard_status != 200:
            raise HTTPException(status_code=guard_status)
        return SimpleNamespace(role="admin")

    monkeypatch.setattr(ice_pages, "get_web_admin", guard)
    response = web.get(path, follow_redirects=False)
    assert response.status_code == expected
    if expected == 303:
        assert response.headers["location"] == "/"
    if expected == 200:
        assert f"<title>Kanade · {title}</title>" in response.text


@pytest.mark.parametrize("role", ["user", "admin", "owner"])
def test_live_account_roles_receive_account_shell(web, monkeypatch, role):
    user = SimpleNamespace(id=f"account-{role}", login=f"{role}@example.test", role=role)
    monkeypatch.setattr(admin_web_auth, "get_web_account", lambda _request, _db: user)

    response = web.get("/", follow_redirects=False)
    assert response.status_code == 200
    assert 'href="/devices"' in response.text
    assert 'id="installations-list"' not in response.text
    assert 'id="account-management"' not in response.text
    assert "account.js" in response.text
    assert "Content-Security-Policy" in response.headers
    assert "Cache-Control" in response.headers


@pytest.mark.parametrize("path", ["/", "/devices", "/authorize?code=0123456789ABCDEF"])
def test_account_login_shell_is_public_but_same_origin_and_clear_about_roles(web, monkeypatch, path):
    def unauthorized(_request, _db):
        raise HTTPException(status_code=401)

    monkeypatch.setattr(admin_web_auth, "get_web_account", unauthorized)
    response = web.get(path, follow_redirects=False)
    assert response.status_code == 200
    assert "Kanade · 账户登录" in response.text
    assert 'href="/login"' not in response.text
    assert "原生 PIN 仍在 Foundation 面板输入" in response.text
    assert "https://" not in response.text
    assert "Content-Security-Policy" in response.headers
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"
    assert "0123456789ABCDEF" not in response.text


@pytest.mark.parametrize("path,marker", [("/devices", 'id="installations-list"'), ("/authorize?code=0123456789ABCDEF", 'id="consent-review"')])
def test_account_tools_have_distinct_guarded_shells(web, monkeypatch, path, marker):
    monkeypatch.setattr(admin_web_auth, "get_web_account", lambda _request, _db: SimpleNamespace(role="user"))
    response = web.get(path)
    assert response.status_code == 200
    assert marker in response.text
    assert "0123456789ABCDEF" not in response.text
    assert 'id="account-management"' not in response.text


def test_account_assets_are_csp_protected_and_html_is_not_publicly_fetchable(web):
    for name in ("account.css", "account.js"):
        response = web.get("/web/" + name)
        assert response.status_code == 200
        assert "Content-Security-Policy" in response.headers
        assert "Cache-Control" in response.headers
        assert "'self'" in response.headers["Content-Security-Policy"]
    css = web.get("/web/account.css").text
    assert "[hidden] { display: none !important; }" in css
    for name in ("account.html", "account-login.html", "login.html", "login.js", "devices.html", "authorize.html", "admin-accounts.html", "admin-home.html"):
        assert web.get("/web/" + name).status_code == 404


def test_account_ui_uses_contract_and_keeps_credentials_out_of_browser_storage():
    ice = (WEB_DIR / "admin.js").read_text(encoding="utf-8")
    assert "/v1/account/web/session" in ice and "/v1/account/web/logout" in ice
    assert "/v1/admin/web/" not in ice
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
    assert 'id="new-account-admin-option" hidden' in (WEB_DIR / "admin-accounts.html").read_text(encoding="utf-8")
    assert 'id="rail-admin-link" href="/admin" hidden' in shell
    assert 'href="/login"' not in login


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


@pytest.mark.parametrize("scheme", ["http:", "https:"])
def test_single_step_login(scheme):
    """Exercise the shipped handlers with DOM/fetch doubles; send no real credentials."""
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for JS interaction test")
    harness = r'''
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const [file, protocol] = process.argv.slice(1);
const html = fs.readFileSync(path.join(path.dirname(file), 'account-login.html'), 'utf8');
const ids = new Set(Array.from(html.matchAll(/\bid="([^"]+)"/g), m => m[1]));
const origin = protocol + '//lan.example:8090';
global.location = {protocol, origin, pathname:'/', search:'', replace(path){assert.equal(path,"/")}};
global.window = {location};
const nodes = {}, posts = [];
function el(id) { return nodes[id] ||= {hidden:true, value:'sample', focus(){this.focused=true},
  addEventListener(name, fn){this[name]=fn}, querySelector: el, showModal(){this.open=true}}; }
global.document = {readyState:'complete', getElementById:id=>ids.has(id)?el(id):null,
  querySelector:()=>({parentElement:{}})};
global.fetch = async (path, opts)=>{posts.push([path,opts]); return {ok:true,status:204}};
require(file);
(async()=>{
  const form=el('account-login-form'), dialog=el('http-dialog');
  const result=form.submit({preventDefault(){},target:form});
  assert.equal(dialog.open,undefined);
  assert.equal(el('http-notice').hidden,protocol!=='http:');
  await result; assert.equal(posts.length,1);
  if(posts.length) {const [path,o]=posts[0];assert.equal(path,'/v1/account/web/login');
    assert.equal(o.method,'POST'); assert.equal(o.mode,'same-origin');assert.equal(o.redirect,'error')}
})().catch(err=>{console.error(err);process.exitCode=1});
'''
    subprocess.run([node, "-e", harness, str(WEB_DIR / "account.js"), scheme], check=True)


@pytest.mark.parametrize("scheme", ["http:", "https:"])
@pytest.mark.parametrize("role", ["user", "admin", "owner"])
def test_settings_follow_role_not_scheme(role, scheme):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for JS interaction test")
    harness = r'''
const assert=require('node:assert/strict'); const [file,role,protocol]=process.argv.slice(1);
const fs=require('node:fs'), path=require('node:path');
// Exercise role controls from both account and admin-account surfaces together.
const ids=new Set(['account.html','admin-accounts.html'].flatMap(name=>Array.from(
  fs.readFileSync(path.join(path.dirname(file),name),'utf8').matchAll(/\bid="([^"]+)"/g),m=>m[1])));
const nodes={}, calls=[];
function el(id){return nodes[id]||={hidden:true,appendChild(){},setAttribute(){},addEventListener(n,f){this[n]=f}}}
global.window={location:{protocol}};
global.document={createElement:()=>({appendChild(){}}),readyState:'complete',getElementById:id=>ids.has(id)?el(id):null};
global.fetch=async path=>{calls.push(path);return {status:200,ok:true,json:async()=>path.endsWith('/session')?
  {login:'viewer',role,csrf_token:'example'}:{installations:[],accounts:[]}}};
require(file);
setImmediate(async()=>{
  assert.equal(el('account-login').textContent,'viewer');assert.equal(el('account-management').hidden,role==='user');
  assert.equal(el('rail-admin-link').hidden,role==='user');
  assert.equal(el('new-account-admin-option').hidden,role!=='owner');
  assert.equal(calls.includes('/v1/admin/accounts'),role!=='user');
  assert.equal(calls.filter(p=>p.endsWith('/session')).length,1);
});'''
    subprocess.run([node, "-e", harness, str(WEB_DIR / "account.js"), role, scheme], check=True)
