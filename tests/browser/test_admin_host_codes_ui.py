import httpx
from sqlalchemy.orm import Session

from kanade.persistence import identity
from kanade.persistence.db import engine
from tests.pair_helpers import device_auth, new_installation

from . import ui


def test_admin_host_code_is_displayed_once(page, webapp, accounts):
    with Session(engine(), expire_on_commit=False) as db:
        user = identity.get_user_by_login(db, accounts.user_login)
        host, _ = new_installation(db, user, "host", "Browser Sunshine")
        headers = device_auth(db, user, host)
    with httpx.Client(base_url=webapp, verify=False, trust_env=False) as device:
        assert device.post("/v1/hosts", headers=headers, json={"display_name": "Browser Sunshine"}).status_code == 201

    page.navigate(webapp + "/")
    page.wait_for("!!document.querySelector('#account-login-form button:not(:disabled)')")
    ui.fill(page, "login_name", accounts.admin_login)
    ui.fill(page, "login_password", accounts.admin_password)
    ui.click(page, "login_submit")
    page.wait_for("document.querySelector('#rail-admin-link')?.offsetWidth > 0")
    page.eval("document.querySelector('#rail-admin-link').click()")
    page.wait_for("!!document.querySelector('main a[href=\"/admin/hosts\"]')")
    page.eval("document.querySelector('main a[href=\"/admin/hosts\"]').click()")
    page.wait_for("!!document.querySelector('#host-code-form:not([hidden])')")
    page.eval("""(() => {
        const target = document.querySelector('#host-code-target');
        target.selectedIndex = 1;
        target.dispatchEvent(new Event('change'));
        window.confirm = () => true;
        document.querySelector('#host-code-input').value = '001234567890';
        document.querySelector('#host-code-form').requestSubmit();
    })()""")
    page.wait_for("document.querySelector('#host-code-output')?.textContent === '001234567890'")
    assert page.eval("document.querySelector('#host-code-input').value === ''")
    page.eval("window.dispatchEvent(new PageTransitionEvent('pagehide'))")
    assert page.eval("document.querySelector('#host-code-result').hidden && document.querySelector('#host-code-output').textContent === ''")
    page.navigate(webapp + "/admin/hosts")
    page.wait_for("!!document.querySelector('#host-code-form:not([hidden])')")
    assert page.eval("document.querySelector('#host-code-result').hidden && !document.body.textContent.includes('001234567890')")
    page.eval("""(() => {
        document.querySelector('#host-code-target').selectedIndex = 1;
        window.confirm = () => true;
        document.querySelector('#host-code-form').requestSubmit();
    })()""")
    page.wait_for("/^[0-9]{12}$/.test(document.querySelector('#host-code-output').textContent)")
    assert page.eval("document.querySelector('#host-code-output').textContent !== '001234567890'")
