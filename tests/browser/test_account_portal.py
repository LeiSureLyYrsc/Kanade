"""An ordinary user can follow Foundation's /account link to a private browser session."""

import json

from .conftest import api_get


def test_user_enters_account_without_admin_access(page, webapp, accounts):
    page.navigate(webapp + "/account")
    page.wait_for("location.pathname === '/account/login' && document.querySelector('input[type=password]')")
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
        "location.pathname === '/account' && document.body.innerText.includes("
        + json.dumps(accounts.user_login) + ")"
    )
    cookies = page.cookies_for(webapp)
    session = api_get(webapp, "/v1/account/web/session", cookies)
    assert session.status_code == 200
    assert session.json()["role"] == "user"
    assert api_get(webapp, "/v1/admin/accounts", cookies).status_code in {401, 403}
    page.navigate(webapp + "/admin/ice")
    page.wait_for("location.pathname === '/login'")
