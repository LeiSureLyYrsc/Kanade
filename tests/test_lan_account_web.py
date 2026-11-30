"""Opt-in HTTP sessions are valid only at the issuing LAN account origin."""

import pytest
from fastapi.testclient import TestClient

from kanade.api.admin_web_auth import ACCOUNT_COOKIE_NAME, COOKIE_NAME, LAN_COOKIE_NAME
from kanade.persistence import identity

LAN = "http://kanade.test:8000"
TLS = "https://kanade.test:8000"
ENV = "KANADE_ALLOW_HTTP_ACCOUNT_LOGIN"
WEB = "/v1/account/web/"
CREDS = {"login": "lan-user", "password": "test-lan-password"}


@pytest.mark.parametrize("role", ["user", "owner"])
def test_lan_account_lifecycle(db, monkeypatch, role):
    from kanade.main import app

    identity.create_user(db, **CREDS, role=role)
    db.commit()
    monkeypatch.delenv(ENV, raising=False)
    with TestClient(app, base_url=LAN) as c:
        def login(origin):
            return c.post(WEB + "login", json=CREDS, headers={"Origin": origin})

        assert login(LAN).status_code == 403
        monkeypatch.setenv(ENV, "1")
        for other in (TLS, LAN + "1", "http://other.test:8000"):
            assert login(other).status_code == 403
        response = login(LAN)
        assert response.status_code == 204
        cookie = response.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie
        assert "secure" not in cookie.split("; ")[1:] and "domain=" not in cookie
        token = c.cookies[LAN_COOKIE_NAME]
        assert c.get("/account").status_code == 200
        session = c.get(WEB + "session").json()
        csrf = session["csrf_token"]
        assert session["role"] == role
        assert c.get(WEB + "installations").json() == {"installations": []}
        assert c.get("/v1/admin/accounts").status_code == 403
        assert c.post("/v1/admin/web/login", json=CREDS, headers={"Origin": LAN}).status_code == 403
        assert c.get(LAN + "1" + WEB + "session").status_code == 401
        monkeypatch.setenv(ENV, "0")
        assert c.get(WEB + "session").status_code == 401
        monkeypatch.setenv(ENV, "1")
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
        assert c.post(WEB + "logout", headers={"Origin": LAN, "X-CSRF-Token": csrf}).status_code == 204
        assert LAN_COOKIE_NAME not in c.cookies
        assert c.get(WEB + "session", headers={"Cookie": f"{LAN_COOKIE_NAME}={token}"}).status_code == 401


@pytest.mark.parametrize(("host", "origin"), [
    ("192.168.1.20:8000", "http://192.168.1.20:8000"),
    ("10.2.3.4", "http://10.2.3.4"),
    ("KANade.test:80", "http://kanade.test"),
    ("[fd00:0::1]:80", "http://[fd00::1]"),
])
def test_instance_http_origins(db, monkeypatch, host, origin):
    from kanade.main import app

    identity.create_user(db, **CREDS, role="user")
    db.commit()
    monkeypatch.setenv(ENV, "1")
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
