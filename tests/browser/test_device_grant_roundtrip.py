"""Real browser consent and revocation, with a separate device HTTP client."""
import json

import httpx

from kanade.security import identity as sec

from . import ui


def test_browser_grant_issues_device_credentials_then_revokes_them(page, webapp, accounts):
    label = "Browser roundtrip Moonlight"
    public_key, private_key = sec.build_keypair()
    # TLS certificate belongs to the ephemeral loopback fixture. This client
    # never shares the browser transport, cookie jar, or web CSRF token.
    with httpx.Client(base_url=webapp, verify=False, trust_env=False, timeout=10) as device:
        issued = device.post("/v1/device-grants", json={
            "public_key": public_key, "role": "client", "label": label,
        })
        assert issued.status_code == 200
        user_code = issued.json()["user_code"]
        device_code = issued.json()["device_code"]
        proof = sec.sign_message(private_key, f"kanade.device.grant.v1\n{device_code}\n{public_key}".encode())
        packet = {"device_code": device_code, "proof": proof}
        assert device.post("/v1/device-grants/poll", json=packet).json().get("status") == "pending"

        page.navigate(f"{webapp}/authorize?code={user_code}")
        page.wait_for("document.querySelector('#account-login-form button:not(:disabled)') !== null")
        ui.fill(page, "login_name", accounts.user_login)
        ui.fill(page, "login_password", accounts.user_password)
        page.eval("document.querySelector('#account-login-form button').click()")
        page.wait_for("document.querySelector('#consent-review:not([hidden])') !== null")
        assert page.eval("document.querySelector('#consent-code').textContent === " + json.dumps(user_code))
        assert page.eval("document.querySelector('#consent-account').textContent === " + json.dumps(accounts.user_login))
        assert page.eval("document.querySelector('#consent-device').textContent === " + json.dumps(label))
        assert page.eval("document.querySelector('#consent-role').textContent.includes('Moonlight')")
        assert page.eval("document.querySelector('#consent-approve').disabled")
        assert device.post("/v1/device-grants/poll", json=packet).json().get("status") == "pending"
        page.eval("document.querySelector('#consent-match').click()")
        page.eval("document.querySelector('#consent-approve').click()")
        page.wait_for("document.querySelector('#consent-status')?.textContent.includes('已允许登录') === true")

        approved = device.post("/v1/device-grants/poll", json=packet)
        assert approved.status_code == 200
        assert approved.json().get("status") == "approved"
        installation_id = approved.json()["installation_id"]
        challenge = device.post("/v1/auth/device-challenge", json={"installation_id": installation_id})
        assert challenge.status_code == 200
        data = challenge.json()
        tokens = device.post("/v1/auth/device-token", json={
            "challenge_id": data["challenge_id"],
            "proof": sec.sign_message(private_key, data["canonical_message"].encode()),
        })
        assert tokens.status_code == 200
        bearer = {"Authorization": "Bearer " + tokens.json()["access_token"]}
        assert device.get("/v1/auth/me", headers=bearer).status_code == 200

        page.navigate(f"{webapp}/devices")
        page.wait_for("document.querySelector('.installation-name')?.textContent === " + json.dumps(label))
        page.eval("document.querySelector('.device-remove').click()")
        page.wait_for("document.querySelector('#revoke-dialog[open]') !== null")
        assert device.get("/v1/auth/me", headers=bearer).status_code == 200
        page.eval("document.querySelector('#revoke-confirm').click()")
        page.wait_for("document.querySelector('#device-feedback:not([hidden])')?.textContent.includes('已移除') === true")
        refused = device.get("/v1/auth/me", headers=bearer)
        assert refused.status_code == 401
        assert refused.json()["detail"]["code"] == "installation_revoked"
        assert not device.cookies

        # Reload to verify the server's list, not just the DOM's optimistic state.
        page.navigate(f"{webapp}/devices")
        page.wait_for("document.querySelector('#installations-empty:not([hidden])') !== null")
        assert page.eval("document.querySelector('#installations-list').children.length === 0")
