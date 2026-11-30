"""An ordinary user can follow Foundation's /account link to a private browser session."""

import json

from .conftest import api_get


def test_http_admin_portal_without_tls(client, accounts):
    origin = str(client.base_url).rstrip("/")
    headers = {"Origin": origin}
    response = client.post("/v1/account/web/login", headers=headers, json={
        "login": accounts.admin_login, "password": accounts.admin_password,
    })
    assert response.status_code == 204
    cookie = next(iter(client.cookies.jar))
    assert cookie.name == "kanade_lan_account" and not cookie.secure
    session = client.get("/v1/account/web/session")
    assert session.status_code == 200
    assert session.json()["role"] == "admin"
    headers["X-CSRF-Token"] = session.json()["csrf_token"]
    assert client.get("/admin/ice", follow_redirects=False).status_code == 200
    policy = client.patch("/v1/admin/ice-services/default", headers=headers,
                          json={"stun_enabled": False})
    assert policy.status_code == 200
    assert policy.json()["stun_enabled"] is False
    assert client.post("/v1/account/web/logout", headers=headers).status_code == 204
    stale = {"Cookie": f"{cookie.name}={cookie.value}"}
    for path in ("/v1/account/web/session", "/v1/admin/ice-servers"):
        assert client.get(path, headers=stale).status_code == 401


def test_user_enters_account_without_admin_access(page, webapp, accounts):
    page.navigate(webapp + "/account")
    page.wait_for("location.pathname === '/' && document.querySelector('input[type=password]')")
    page.eval(
        "(function(login, password) {"
        "const pw = document.querySelector('input[type=password]');"
        "const form = pw.form;"
        "const name = form.querySelector('[autocomplete=username],input[type=text],input[type=email]');"
        "name.value = login; pw.value = password;"
        "for (const input of [name, pw]) input.dispatchEvent(new Event('input', {bubbles:true}));"
        "form.requestSubmit(); return true;})"
        f"({json.dumps(accounts.user_login)},{json.dumps(accounts.user_password)})"
    )
    page.wait_for(
        "location.pathname === '/' && document.body.innerText.includes("
        + json.dumps(accounts.user_login) + ")"
    )
    cookies = page.cookies_for(webapp)
    session = api_get(webapp, "/v1/account/web/session", cookies)
    assert session.status_code == 200
    assert session.json()["role"] == "user"
    assert page.eval("!document.querySelector('#rail-admin-link')?.offsetWidth")
    assert page.eval("!document.querySelector('#account-management')?.offsetWidth")
    for path in ("/admin/ice", "/v1/admin/accounts", "/v1/admin/ice-servers"):
        assert api_get(webapp, path, cookies).status_code == 403
    page.eval("document.querySelector('#account-logout').click()")
    page.wait_for("!!document.querySelector('#account-login-form')")
    assert api_get(webapp, "/v1/account/web/session", cookies).status_code == 401
