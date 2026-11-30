"""Portal sessions work for every role, but only at the issuing origin."""

import pytest
import hashlib
from fastapi.testclient import TestClient

from kanade.api.admin_web_auth import ACCOUNT_COOKIE_NAME, COOKIE_NAME, LAN_COOKIE_NAME
from kanade.persistence import identity

LAN = "http://kanade.test:8000"
TLS = "https://kanade.test:8000"
WEB = "/v1/account/web/"
CREDS = {"login": "lan-user", "password": "test-lan-password"}


@pytest.mark.parametrize("role", ["user", "owner"])
def test_lan_account_lifecycle(db, role):
    from kanade.main import app

    identity.create_user(db, **CREDS, role=role)
    db.commit()
    with TestClient(app, base_url=LAN) as c:
        def login(origin):
            return c.post(WEB + "login", json=CREDS, headers={"Origin": origin})

        for other in (TLS, LAN + "1", "http://other.test:8000"):
            assert login(other).status_code == 403
        response = login(LAN)
        assert response.status_code == 204
        cookie = response.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie
        assert "secure" not in cookie.split("; ")[1:] and "domain=" not in cookie
        token = c.cookies[LAN_COOKIE_NAME]
        session = c.get(WEB + "session").json()
        csrf = session["csrf_token"]
        assert session["role"] == role
        assert c.get(WEB + "installations").json() == {"installations": []}
        expected = 200 if role == "owner" else 403
        assert c.get("/v1/admin/accounts").status_code == expected
        ice = "/v1/admin/ice-services/default"
        assert c.get(ice).status_code == expected
        headers = {"Origin": LAN, "X-CSRF-Token": csrf}
        assert c.patch(ice, json={"stun_enabled": True}, headers=headers).status_code == expected
        assert c.patch(ice, json={"stun_enabled": True}, headers={"Origin": LAN}).status_code == 403
        assert c.post("/v1/admin/accounts", json={**CREDS, "login": "new-admin", "role": "admin"}, headers=headers).status_code == (201 if role == "owner" else 403)
        assert c.get(LAN + "1" + WEB + "session").status_code == 401
        for name, path in [(COOKIE_NAME, "/v1/admin/web/session"), (ACCOUNT_COOKIE_NAME, WEB + "session")]:
            assert c.get(TLS + path, headers={"Cookie": f"{name}={token}"}).status_code == 401
        if role == "owner":
            for path, name in [("/v1/admin/web/", COOKIE_NAME), (WEB, ACCOUNT_COOKIE_NAME)]:
                assert c.post(TLS + path + "login", json=CREDS, headers={"Origin": TLS}).status_code == 204
                secure_token = c.cookies[name]
                for target_name, target in [(LAN_COOKIE_NAME, WEB), (COOKIE_NAME, "/v1/admin/web/")]:
                    assert c.get(target + "session", headers={"Cookie": f"{target_name}={secure_token}"}).status_code == 401
        for headers in ({"Origin": LAN}, {"X-CSRF-Token": csrf}, {"Origin": TLS, "X-CSRF-Token": csrf}):
            assert c.post(WEB + "logout", headers=headers).status_code == 403
        assert c.post("/v1/admin/web/logout", headers={"Origin": LAN, "X-CSRF-Token": csrf}).status_code == 204
        assert LAN_COOKIE_NAME not in c.cookies
        assert c.get(WEB + "session", headers={"Cookie": f"{LAN_COOKIE_NAME}={token}"}).status_code == 401


@pytest.mark.parametrize(("host", "origin"), [
    ("192.168.1.20:8000", "http://192.168.1.20:8000"),
    ("10.2.3.4", "http://10.2.3.4"),
    ("KANade.test:80", "http://kanade.test"),
    ("[fd00:0::1]:80", "http://[fd00::1]"),
])
def test_instance_http_origins(db, host, origin):
    from kanade.main import app

    identity.create_user(db, **CREDS, role="user")
    db.commit()
    with TestClient(app, base_url=origin) as c:
        headers = {"Host": host, "Origin": origin, "X-Forwarded-Host": "untrusted.test",
                   "X-Forwarded-Proto": "https"}
        assert c.post(WEB + "login", json=CREDS, headers=headers).status_code == 204
        assert c.get(WEB + "session", headers=headers).status_code == 200
        token = c.cookies[LAN_COOKIE_NAME]
        assert c.get("http://other.test" + WEB + "session", headers={"Cookie": f"{LAN_COOKIE_NAME}={token}"}).status_code == 401
        cross = {"Origin": "http://other.test"}
        simple = c.get(WEB + "session", headers=cross)
        assert simple.status_code == 401
        preflight = c.options(WEB + "login", headers={**cross, "Access-Control-Request-Method": "POST"})
        for resp in (simple, preflight):
            assert "access-control-allow-origin" not in resp.headers
        for invalid in ("user@host", "bad/path", "-bad", "x:65536", "x,y", "bad..host"):
            assert c.get(WEB + "session", headers={"Host": invalid}).status_code == 401
        assert c.get(WEB + "session", headers=[("Host", host), ("Host", host)]).status_code == 401


def test_pre_portal_sessions_require_a_new_login(db):
    from kanade.main import app
    from kanade.persistence.sessions import AdminWebSession, hash_admin_web_token, now_seconds

    owner = identity.create_user(db, **CREDS, role="owner")
    for origin, cookie, token in [
        (LAN, LAN_COOKIE_NAME, "kanade_lan_" + hashlib.sha256(LAN.encode()).hexdigest() + "_owner_old"),
        (TLS, ACCOUNT_COOKIE_NAME, "kanade_account_owner_old"),
        (TLS, ACCOUNT_COOKIE_NAME, "kanade_admin_owner_old"),
        (TLS, "__Host-kanade_admin", "legacy-unprefixed"),
    ]:
        now = now_seconds()
        db.add(AdminWebSession(token_hash=hash_admin_web_token(token), user_id=owner.id,
                               issued_at=now, expires_at=now + 3600))
        db.commit()
        with TestClient(app, base_url=origin) as c:
            for path in (WEB + "session", "/v1/admin/accounts", "/v1/admin/ice-services/default"):
                assert c.get(path, headers={"Cookie": f"{cookie}={token}"}).status_code == 401


@pytest.mark.parametrize("origin", [LAN, TLS])
@pytest.mark.parametrize("role", ["user", "admin", "owner"])
def test_shared_portal_write_permissions_and_logout(db, origin, role):
    from kanade.main import app

    identity.create_user(db, **CREDS, role=role)
    db.commit()
    with TestClient(app, base_url=origin) as c:
        assert c.post(WEB + "login", json=CREDS, headers={"Origin": origin}).status_code == 204
        csrf = c.get(WEB + "session").json()["csrf_token"]
        headers = {"Origin": origin, "X-CSRF-Token": csrf}
        ice = "/v1/admin/ice-services/default"
        assert c.patch(ice, json={"stun_enabled": True}, headers=headers).status_code == (403 if role == "user" else 200)
        for target in ("user", "admin"):
            allowed = role == "owner" or (role == "admin" and target == "user")
            data = {**CREDS, "login": "created-" + target, "role": target}
            assert c.post("/v1/admin/accounts", json=data, headers=headers).status_code == (201 if allowed else 403)
        name = ACCOUNT_COOKIE_NAME if origin == TLS else LAN_COOKIE_NAME
        replay = {"Cookie": f"{name}={c.cookies[name]}"}
        assert c.post(WEB + "logout", headers=headers).status_code == 204
        for path in (WEB + "session", ice, "/v1/admin/accounts"):
            assert c.get(path, headers=replay).status_code == 401
