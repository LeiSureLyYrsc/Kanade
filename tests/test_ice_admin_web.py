"""Browser-auth tests for the same-origin admin web session and config APIs.

Covers ``kanade.api.admin_web_auth`` (login/session/logout) and
``kanade.api.ice_admin`` (service policy + node CRUD) through the actual app.

Security properties exercised here (KANADE-WEBUI.md section 1 acceptance):

* login issues a ``__Host-`` cookie only -- no bearer/refresh tokens are
  created for the browser, and no device identity is minted;
* anonymous and ordinary accounts are refused; a disabled account kills its
  live web sessions; expired/revoked sessions are refused;
* login and every cookie-authenticated write require a secure context and an
  exact ``Origin``, plus a matching ``X-CSRF-Token`` header;
* the historical admin device-token path keeps working without CSRF/Origin;
* a web session grants configuration powers only -- it never satisfies the
  device-bound ``/v1/sessions/*`` checks;
* no response carries a secret value, a session token, or a Cloudflare key.
"""

from __future__ import annotations

import base64

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from kanade.persistence import identity as identity_store
from kanade.persistence.sessions import (
    ICE_SERVICE_DEFAULT_ID,
    AdminWebSession,
    IceServer,
    IceService,
)

ADMIN_LOGIN = "web-admin@example.test"
ADMIN_PASSWORD = "admin-password-1"
ORIGIN = "https://admin.example.test"

CLOUDFLARE_REF = "TESTKEY"
CLOUDFLARE_KEY_ID = "test-turn-key-id"
CLOUDFLARE_BEARER = "cf-bearer-value-for-tests-only"
TURN_SECRET_REF = "TEST_REALM"
TURN_SECRET = "turn-shared-secret-for-tests"


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture
def admin_app() -> FastAPI:
    from kanade.main import app
    return app


@pytest.fixture
def web(admin_app) -> TestClient:
    """HTTPS same-origin client (secure context by scheme)."""

    with TestClient(admin_app, base_url=ORIGIN) as client:
        yield client


@pytest.fixture
def admin_user(db: Session):
    user = identity_store.create_user(
        db, login=ADMIN_LOGIN, password=ADMIN_PASSWORD, role="admin"
    )
    db.commit()
    return user


def _web_login(client: TestClient, login: str, password: str):
    return client.post(
        "/v1/admin/web/login",
        json={"login": login, "password": password},
        headers={"Origin": str(client.base_url)},
    )


def _web_admin_client(web: TestClient, admin_user):
    response = _web_login(web, ADMIN_LOGIN, ADMIN_PASSWORD)
    assert response.status_code == 204, response.text
    return web


def _csrf(web: TestClient) -> str:
    response = web.get("/v1/admin/web/session")
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _write_headers(web: TestClient, csrf: str, origin: str | None = "same"):
    value = str(web.base_url) if origin == "same" else origin
    return {"Origin": value, "X-CSRF-Token": csrf}


def _service(db: Session) -> IceService:
    # populate_existing: the API requests commit in their own sessions, so the
    # identity map must be refreshed before assertions.
    return db.execute(
        select(IceService).execution_options(populate_existing=True)
    ).scalar_one()


def _service_row(db: Session) -> dict:
    service = _service(db)
    return {
        "revision": int(service.revision),
        "last_issue_status": service.last_issue_status,
        "last_issue_at": service.last_issue_at,
    }


# --------------------------------------------------------------------------- #
# Login
# --------------------------------------------------------------------------- #


def test_web_login_sets_host_cookie_and_creates_no_tokens(
    web: TestClient, db: Session, admin_user
) -> None:
    response = _web_login(web, ADMIN_LOGIN, ADMIN_PASSWORD)

    assert response.status_code == 204, response.text
    assert response.content == b""

    set_cookie = response.headers["set-cookie"]
    assert "__Host-kanade_admin=" in set_cookie
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=strict" in set_cookie
    assert "Path=/" in set_cookie

    # No bearer/refresh tokens are minted for the browser, and no device row
    # appears: the web session is a configuration credential only.
    token_count = db.execute(
        select(func.count()).select_from(identity_store.AccessToken)
    ).scalar_one()
    assert token_count == 0
    installation_count = db.execute(
        select(func.count()).select_from(identity_store.Installation)
    ).scalar_one()
    assert installation_count == 0


def test_web_login_wrong_password_is_refused(web: TestClient, db: Session, admin_user) -> None:
    response = _web_login(web, ADMIN_LOGIN, "wrong-password")
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_credentials"
    assert "set-cookie" not in response.headers


def test_web_login_unknown_account_is_refused(web: TestClient, db: Session) -> None:
    response = _web_login(web, "nobody@example.test", "whatever-1")
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_credentials"


def test_web_login_ordinary_account_is_refused(web: TestClient, db: Session) -> None:
    identity_store.create_user(
        db, login="viewer@example.test", password="viewer-password-1", role="user"
    )
    db.commit()
    response = _web_login(web, "viewer@example.test", "viewer-password-1")
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "admin_required"


def test_web_login_disabled_account_is_refused(
    web: TestClient, db: Session, admin_user
) -> None:
    identity_store.set_user_disabled(db, admin_user, True)
    db.commit()
    response = _web_login(web, ADMIN_LOGIN, ADMIN_PASSWORD)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "user_disabled"


def test_web_login_rejects_cross_site_origin(
    web: TestClient, db: Session, admin_user
) -> None:
    response = web.post(
        "/v1/admin/web/login",
        json={"login": ADMIN_LOGIN, "password": ADMIN_PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "origin_mismatch"


def test_web_login_rejects_plain_http_non_loopback(admin_app, db: Session, admin_user) -> None:
    with TestClient(admin_app, base_url="http://admin.example.test") as insecure:
        response = _web_login(insecure, ADMIN_LOGIN, ADMIN_PASSWORD)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "insecure_origin"


def test_web_login_rejects_http_even_on_loopback(admin_app, db: Session, admin_user) -> None:
    # A spoofable ``Host: localhost`` must not downgrade the HTTPS requirement.
    with TestClient(admin_app, base_url="http://localhost") as loopback:
        response = loopback.post(
            "/v1/admin/web/login",
            json={"login": ADMIN_LOGIN, "password": ADMIN_PASSWORD},
            headers={"Origin": "http://localhost"},
        )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "insecure_origin"


# --------------------------------------------------------------------------- #
# Session / CSRF / logout / expiry / disable
# --------------------------------------------------------------------------- #


def test_session_endpoint_returns_csrf_and_rejects_anonymous(
    web: TestClient, db: Session, admin_user
) -> None:
    anonymous = web.get("/v1/admin/web/session")
    assert anonymous.status_code == 401

    _web_admin_client(web, admin_user)
    response = web.get("/v1/admin/web/session")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"csrf_token"}
    assert len(body["csrf_token"]) == 64  # HMAC-SHA256 hex digest


def test_session_endpoint_ignores_device_tokens(
    web: TestClient, db: Session, admin_user
) -> None:
    device = _admin_device(db)
    response = web.get(
        "/v1/admin/web/session",
        headers={"Authorization": f"Bearer {device.token}"},
    )
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "web_session_invalid"


def test_expired_web_session_is_refused(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    db.execute(update(AdminWebSession).values(expires_at=1))
    db.commit()
    response = web.get("/v1/admin/web/session")
    assert response.status_code == 401


def test_disabled_account_invalidates_live_sessions(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    identity_store.set_user_disabled(db, admin_user, True)
    db.commit()

    assert web.get("/v1/admin/web/session").status_code == 401
    csrf_probe = web.get("/v1/admin/ice-services/default")
    assert csrf_probe.status_code in (401, 403)


def test_logout_revokes_session_and_clears_cookie(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)
    response = web.post(
        "/v1/admin/web/logout",
        headers=_write_headers(web, csrf),
    )
    assert response.status_code == 204, response.text

    cleared = response.headers["set-cookie"]
    assert "kanade_admin=" in cleared
    assert "Secure" in cleared
    assert "HttpOnly" in cleared
    assert "SameSite=strict" in cleared
    assert "Path=/" in cleared
    assert "max-age=0" in cleared.lower() or "expires=" in cleared.lower()

    assert web.get("/v1/admin/web/session").status_code == 401

    stored = db.execute(select(AdminWebSession)).scalar_one()
    assert stored.revoked_at is not None


def test_logout_without_csrf_is_refused_and_keeps_session(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    response = web.post(
        "/v1/admin/web/logout", headers={"Origin": str(web.base_url)}
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "csrf_token_invalid"
    assert web.get("/v1/admin/web/session").status_code == 200


def test_logout_with_non_ascii_csrf_is_refused_not_500(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    response = web.post(
        "/v1/admin/web/logout",
        headers={
            "Origin": str(web.base_url),
            "X-CSRF-Token": "日本語トークン".encode("utf-8"),
        },
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "csrf_token_invalid"


def test_logout_rejects_cross_site_origin_and_keeps_session(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    response = web.post(
        "/v1/admin/web/logout", headers={"Origin": "https://evil.example"}
    )
    assert response.status_code == 403
    assert web.get("/v1/admin/web/session").status_code == 200


def test_config_writes_require_csrf(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    headers = {"Origin": str(web.base_url)}

    missing = web.patch(
        "/v1/admin/ice-services/default", json={"stun_enabled": True}, headers=headers
    )
    assert missing.status_code == 403
    assert missing.json()["detail"]["code"] == "csrf_token_invalid"

    wrong = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": True},
        headers={**headers, "X-CSRF-Token": "0" * 64},
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"]["code"] == "csrf_token_invalid"

    csrf = _csrf(web)
    ok = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": True},
        headers=_write_headers(web, csrf),
    )
    assert ok.status_code == 200, ok.text


def test_config_writes_reject_cross_site_origin(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)
    response = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": True},
        headers=_write_headers(web, csrf, origin="https://evil.example"),
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "origin_mismatch"


def test_config_write_with_non_ascii_headers_is_refused_not_500(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)
    response = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": True},
        headers={
            "Origin": str(web.base_url),
            "X-CSRF-Token": (csrf + "é").encode("utf-8"),
        },
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "csrf_token_invalid"

    cross_site = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": True},
        headers={
            "Origin": "https://évil.example".encode("utf-8"),
            "X-CSRF-Token": csrf.encode("ascii"),
        },
    )
    assert cross_site.status_code == 403
    assert cross_site.json()["detail"]["code"] == "origin_mismatch"


def test_anonymous_and_ordinary_cannot_read_config(
    web: TestClient, db: Session, admin_user
) -> None:
    anonymous = web.get("/v1/admin/ice-services/default")
    assert anonymous.status_code == 401

    device = _ordinary_device(db)
    refused = web.get(
        "/v1/admin/ice-services/default",
        headers={"Authorization": f"Bearer {device.token}"},
    )
    assert refused.status_code == 403
    assert refused.json()["detail"]["code"] == "admin_required"


# --------------------------------------------------------------------------- #
# Service policy API
# --------------------------------------------------------------------------- #


def test_read_service_default_view(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    response = web.get("/v1/admin/ice-services/default")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["id"] == ICE_SERVICE_DEFAULT_ID
    # Fresh-install defaults (migration 0002).
    assert body["provider"] == "cloudflare"
    assert body["relay_enabled"] is False
    assert body["stun_enabled"] is True
    assert body["credential_ref"] is None
    assert body["status"] == "stun_only"
    assert body["last_issue_status"] == "never_issued"
    # STUN is on with no configured node: the fallback is announced.
    assert body["stun"]["fallback_url"] == "stun:stun.cloudflare.com:3478"


def test_enable_relay_requires_deployed_cloudflare_pair(
    web: TestClient, db: Session, admin_user, monkeypatch
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    # Reference set but nothing deployed in the secret store.
    refused = web.patch(
        "/v1/admin/ice-services/default",
        json={
            "credential_ref": CLOUDFLARE_REF,
            "key_version": 1,
            "relay_enabled": True,
        },
        headers=_write_headers(web, csrf),
    )
    assert refused.status_code == 409
    assert refused.json()["detail"]["code"] == "credential_not_configured"
    service = _service(db)
    assert service.relay_enabled is False  # rolled back

    monkeypatch.setenv(
        f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_ID", CLOUDFLARE_KEY_ID
    )
    monkeypatch.setenv(
        f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_BEARER", CLOUDFLARE_BEARER
    )
    enabled = web.patch(
        "/v1/admin/ice-services/default",
        json={
            "credential_ref": CLOUDFLARE_REF,
            "key_version": 1,
            "relay_enabled": True,
        },
        headers=_write_headers(web, csrf),
    )
    assert enabled.status_code == 200, enabled.text
    body = enabled.json()
    assert body["relay_enabled"] is True
    assert body["status"] == "ready"  # configured, never issued
    assert body["credential_ref"] == CLOUDFLARE_REF
    assert CLOUDFLARE_BEARER not in enabled.text
    assert CLOUDFLARE_KEY_ID not in enabled.text


def test_disable_relay_allowed_even_without_reference(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    on = web.patch(
        "/v1/admin/ice-services/default",
        json={"relay_enabled": True},
        headers=_write_headers(web, csrf),
    )
    assert on.status_code == 409  # cloudflare provider, nothing deployed

    off = web.patch(
        "/v1/admin/ice-services/default",
        json={"relay_enabled": False},
        headers=_write_headers(web, csrf),
    )
    assert off.status_code == 200, off.text
    assert off.json()["status"] == "stun_only"


def test_config_change_bumps_revision_and_resets_issue_state(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    service = _service(db)
    service.last_issue_status = "issued"
    service.last_issue_at = 1_700_000_000
    service.revision = 7
    db.commit()

    response = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": False},
        headers=_write_headers(web, csrf),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["revision"] == 8
    assert body["last_issue_status"] == "never_issued"
    assert body["last_issue_at"] is None
    assert body["status"] == "disabled"


def test_unknown_service_id_is_404(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    response = web.get("/v1/admin/ice-services/nope")
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "ice_service_not_found"


def test_null_policy_fields_are_rejected_not_500(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)
    for field in ("provider", "relay_enabled", "stun_enabled"):
        response = web.patch(
            "/v1/admin/ice-services/default",
            json={field: None},
            headers=_write_headers(web, csrf),
        )
        assert response.status_code == 422, response.text
        assert response.json()["detail"]["code"] == "invalid_ice_service"


def test_api_cannot_reach_a_second_service_or_its_nodes(
    web: TestClient, db: Session, admin_user
) -> None:
    """Even if a second row somehow exists, this API must not see or mutate it."""

    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    second = IceService(
        id="second",
        provider="coturn",
        relay_enabled=False,
        stun_enabled=False,
        revision=1,
        created_at=1,
        updated_at=1,
    )
    db.add(second)
    db.flush()
    stray_node = IceServer(
        id="0" * 36,
        kind="stun",
        service_id="second",
        urls=["stun:other.example.test:3478"],
        priority=1,
        enabled=True,
        created_at=1,
        updated_at=1,
    )
    db.add(stray_node)
    db.commit()

    assert web.get("/v1/admin/ice-services/second").status_code == 404
    patched = web.patch(
        "/v1/admin/ice-services/second",
        json={"relay_enabled": True},
        headers=_write_headers(web, csrf),
    )
    assert patched.status_code == 404

    db.execute(
        select(IceService).where(IceService.id == "second").execution_options(
            populate_existing=True
        )
    )
    untouched = db.execute(
        select(IceService).where(IceService.id == "second")
    ).scalar_one()
    assert untouched.relay_enabled is False  # second row not mutated

    node_patch = web.patch(
        f"/v1/admin/ice-servers/{'0' * 36}",
        json={"enabled": False},
        headers=_write_headers(web, csrf),
    )
    assert node_patch.status_code == 404
    node_delete = web.delete(
        f"/v1/admin/ice-servers/{'0' * 36}", headers=_write_headers(web, csrf)
    )
    assert node_delete.status_code == 404

    listed = web.get("/v1/admin/ice-servers").json()["ice_servers"]
    assert all(n["service_id"] == ICE_SERVICE_DEFAULT_ID for n in listed)


def test_enable_coturn_relay_requires_signing_node(
    web: TestClient, db: Session, admin_user, monkeypatch
) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    # No TURN node at all.
    refused = web.patch(
        "/v1/admin/ice-services/default",
        json={"provider": "coturn", "relay_enabled": True},
        headers=_write_headers(web, csrf),
    )
    assert refused.status_code == 409
    assert refused.json()["detail"]["code"] == "turn_not_configured"
    assert _service(db).provider == "cloudflare"  # rolled back

    # A TURN node whose shared secret is not deployed is still not usable.
    node = web.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turn:turn.example.test:3478?transport=udp"],
            "secret_ref": TURN_SECRET_REF,
        },
        headers=_write_headers(web, csrf),
    )
    assert node.status_code == 201, node.text
    still_refused = web.patch(
        "/v1/admin/ice-services/default",
        json={"provider": "coturn", "relay_enabled": True},
        headers=_write_headers(web, csrf),
    )
    assert still_refused.status_code == 409
    assert still_refused.json()["detail"]["code"] == "turn_not_configured"

    # With the secret deployed the same patch succeeds.
    monkeypatch.setenv("KANADE_TURN_SECRET_" + TURN_SECRET_REF, TURN_SECRET)
    enabled = web.patch(
        "/v1/admin/ice-services/default",
        json={"provider": "coturn", "relay_enabled": True},
        headers=_write_headers(web, csrf),
    )
    assert enabled.status_code == 200, enabled.text
    body = enabled.json()
    assert body["status"] == "ready"
    assert body["relay"]["provider_ready"] is True

    # Losing the secret afterwards is visible immediately on the next read.
    monkeypatch.delenv("KANADE_TURN_SECRET_" + TURN_SECRET_REF)
    after = web.get("/v1/admin/ice-services/default").json()
    assert after["relay"]["provider_ready"] is False
    assert after["status"] == "no_turn_node"


def test_status_maps_vendor_codes_and_keeps_relay_visibility(
    web: TestClient, db: Session, admin_user, monkeypatch
) -> None:
    _web_admin_client(web, admin_user)

    monkeypatch.setenv(
        f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_ID", CLOUDFLARE_KEY_ID
    )
    monkeypatch.setenv(
        f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_BEARER", CLOUDFLARE_BEARER
    )
    service = _service(db)
    service.credential_ref = CLOUDFLARE_REF
    service.key_version = 1
    service.relay_enabled = True
    db.commit()

    def _status() -> dict:
        return web.get("/v1/admin/ice-services/default").json()

    # Success constant recorded by the signing lane.
    service.last_issue_status = "issued"
    service.last_issue_at = 1_700_000_000
    db.commit()
    body = _status()
    assert body["status"] == "issued"
    assert body["relay"]["enabled"] is True

    # A specific vendor error code maps onto issue_failed but stays visible.
    service.last_issue_status = "cloudflare_unauthorized"
    db.commit()
    body = _status()
    assert body["status"] == "issue_failed"
    assert body["last_issue_status"] == "cloudflare_unauthorized"
    assert body["relay"]["enabled"] is True  # relay close still visible

    # A vanished reference shows credential_missing ahead of the failure.
    monkeypatch.delenv(f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_BEARER")
    body = _status()
    assert body["status"] == "credential_missing"
    assert body["relay"]["provider_ready"] is False


# --------------------------------------------------------------------------- #
# Node administration via the web session
# --------------------------------------------------------------------------- #


def _create_stun_node(web: TestClient, csrf: str, urls=None) -> str:
    response = web.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "stun",
            "urls": urls or ["stun:stun.example.test:3478"],
            "region": "test",
            "priority": 50,
        },
        headers=_write_headers(web, csrf),
    )
    assert response.status_code == 201, response.text
    return response.json()["ice_server"]["id"]


def test_node_crud_via_web_cookie(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)
    before = _service_row(db)

    node_id = _create_stun_node(web, csrf)

    listed = web.get("/v1/admin/ice-servers")
    assert listed.status_code == 200
    nodes = listed.json()["ice_servers"]
    assert [n["id"] for n in nodes] == [node_id]
    assert nodes[0]["service_id"] == ICE_SERVICE_DEFAULT_ID

    patched = web.patch(
        f"/v1/admin/ice-servers/{node_id}",
        json={"priority": 10},
        headers=_write_headers(web, csrf),
    )
    assert patched.status_code == 200
    assert patched.json()["ice_server"]["priority"] == 10

    # STUN is enabled on the service, so the last valid STUN node is guarded.
    guarded = web.delete(
        f"/v1/admin/ice-servers/{node_id}", headers=_write_headers(web, csrf)
    )
    assert guarded.status_code == 409
    assert guarded.json()["detail"]["code"] == "last_stun_node"

    stun_off = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": False},
        headers=_write_headers(web, csrf),
    )
    assert stun_off.status_code == 200, stun_off.text

    deleted = web.delete(
        f"/v1/admin/ice-servers/{node_id}", headers=_write_headers(web, csrf)
    )
    assert deleted.status_code == 204

    after = _service_row(db)
    assert after["revision"] > before["revision"]


def test_node_urls_must_match_kind(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    smuggled = web.post(
        "/v1/admin/ice-servers",
        json={"kind": "stun", "urls": ["turn:turn.example.test:3478"]},
        headers=_write_headers(web, csrf),
    )
    assert smuggled.status_code == 422
    assert smuggled.json()["detail"]["code"] == "ice_server_invalid"

    bad_patch = web.post(
        "/v1/admin/ice-servers",
        json={"kind": "stun", "urls": ["stun:stun.example.test:3478"]},
        headers=_write_headers(web, csrf),
    )
    node_id = bad_patch.json()["ice_server"]["id"]
    turned = web.patch(
        f"/v1/admin/ice-servers/{node_id}",
        json={"kind": "turn"},
        headers=_write_headers(web, csrf),
    )
    assert turned.status_code == 422
    assert turned.json()["detail"]["code"] == "ice_server_invalid"


def test_last_valid_stun_node_is_protected(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    only = _create_stun_node(web, csrf)

    removed = web.delete(
        f"/v1/admin/ice-servers/{only}", headers=_write_headers(web, csrf)
    )
    assert removed.status_code == 409
    assert removed.json()["detail"]["code"] == "last_stun_node"

    disabled = web.patch(
        f"/v1/admin/ice-servers/{only}",
        json={"enabled": False},
        headers=_write_headers(web, csrf),
    )
    assert disabled.status_code == 409
    assert disabled.json()["detail"]["code"] == "last_stun_node"

    hollowed = web.patch(
        f"/v1/admin/ice-servers/{only}",
        json={"urls": ["stun:backup.example.test:3478"]},
        headers=_write_headers(web, csrf),
    )
    assert hollowed.status_code == 200  # a replacement URL keeps STUN alive

    # With the service-level STUN setting explicitly off, clearing is allowed.
    stun_off = web.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": False},
        headers=_write_headers(web, csrf),
    )
    assert stun_off.status_code == 200, stun_off.text

    removed_after = web.delete(
        f"/v1/admin/ice-servers/{only}", headers=_write_headers(web, csrf)
    )
    assert removed_after.status_code == 204


def test_stun_replacement_then_removal(web: TestClient, db: Session, admin_user) -> None:
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    first = _create_stun_node(web, csrf)
    second = _create_stun_node(web, csrf, urls=["stun:replacement.example.test:3478"])

    removed = web.delete(
        f"/v1/admin/ice-servers/{first}", headers=_write_headers(web, csrf)
    )
    assert removed.status_code == 204

    remaining = web.get("/v1/admin/ice-servers").json()["ice_servers"]
    assert [n["id"] for n in remaining] == [second]


def test_turn_node_keeps_secret_ref_name_only(
    web: TestClient, db: Session, admin_user, monkeypatch
) -> None:
    monkeypatch.setenv("KANADE_TURN_SECRET_" + TURN_SECRET_REF, TURN_SECRET)
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    created = web.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turn:turn.example.test:3478?transport=udp"],
            "realm": "example.test",
            "secret_ref": TURN_SECRET_REF,
            "key_version": 1,
        },
        headers=_write_headers(web, csrf),
    )
    assert created.status_code == 201, created.text
    body = created.json()["ice_server"]
    assert body["secret_ref"] == TURN_SECRET_REF
    assert body["secret_configured"] is True
    assert TURN_SECRET not in created.text


# --------------------------------------------------------------------------- #
# Historical admin device path
# --------------------------------------------------------------------------- #


class _Device:
    def __init__(self, user: identity_store.User, token: str) -> None:
        self.user = user
        self.token = token


def _device_token(db: Session, *, role: str) -> _Device:
    from kanade.security import identity as sec

    user = identity_store.create_user(
        db,
        login=f"device-{role}-{sec.new_id()}@example.test",
        password="device-password-1",
        role="admin" if role == "admin" else "user",
    )
    installation = identity_store.create_installation(
        db,
        owner_id=user.id,
        role="host",
        public_key=base64.b64encode(b"k" * 32).decode(),
    )
    issued = identity_store.issue_tokens(db, user_id=user.id, installation_id=installation.id)
    db.commit()
    return _Device(user=user, token=issued.access_token)


def _admin_device(db: Session) -> _Device:
    return _device_token(db, role="admin")


def _ordinary_device(db: Session) -> _Device:
    return _device_token(db, role="user")


def test_historical_admin_device_token_still_configures(
    web: TestClient, db: Session, admin_user
) -> None:
    device = _admin_device(db)

    listed = web.get(
        "/v1/admin/ice-servers",
        headers={"Authorization": f"Bearer {device.token}"},
    )
    assert listed.status_code == 200, listed.text

    # Historical behavior: the bearer alone authorizes writes, no CSRF/Origin.
    created = web.post(
        "/v1/admin/ice-servers",
        json={"kind": "stun", "urls": ["stun:legacy.example.test:3478"]},
        headers={"Authorization": f"Bearer {device.token}"},
    )
    assert created.status_code == 201, created.text


def test_ordinary_device_token_cannot_configure(
    web: TestClient, db: Session, admin_user
) -> None:
    device = _ordinary_device(db)
    response = web.get(
        "/v1/admin/ice-servers",
        headers={"Authorization": f"Bearer {device.token}"},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "admin_required"


# --------------------------------------------------------------------------- #
# No device powers, no leaks
# --------------------------------------------------------------------------- #


def test_web_session_grants_no_device_powers(
    web: TestClient, db: Session, admin_user
) -> None:
    _web_admin_client(web, admin_user)

    # /v1/sessions/* requires a device-bound bearer; the web cookie (and its
    # CSRF tokens) must never satisfy that check, for reads or for writes.
    offering = web.post("/v1/sessions", json={"grant_id": "does-not-matter"})
    assert offering.status_code in (401, 403)

    snapshot = web.get("/v1/sessions/does-not-matter")
    assert snapshot.status_code in (401, 403)


def test_admin_responses_never_carry_secrets_or_tokens(
    web: TestClient, db: Session, admin_user, monkeypatch
) -> None:
    monkeypatch.setenv("KANADE_TURN_SECRET_" + TURN_SECRET_REF, TURN_SECRET)
    monkeypatch.setenv(
        f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_ID", CLOUDFLARE_KEY_ID
    )
    monkeypatch.setenv(
        f"KANADE_CLOUDFLARE_TURN_{CLOUDFLARE_REF}_1_BEARER", CLOUDFLARE_BEARER
    )
    _web_admin_client(web, admin_user)
    csrf = _csrf(web)

    blob = ""
    blob += web.get("/v1/admin/ice-services/default").text
    blob += web.get("/v1/admin/ice-servers").text
    blob += web.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turn:turn.example.test:3478"],
            "secret_ref": TURN_SECRET_REF,
        },
        headers=_write_headers(web, csrf),
    ).text
    blob += web.patch(
        "/v1/admin/ice-services/default",
        json={
            "credential_ref": CLOUDFLARE_REF,
            "key_version": 1,
            "relay_enabled": True,
        },
        headers=_write_headers(web, csrf),
    ).text
    blob += web.get("/v1/admin/web/session").text

    for secret in (TURN_SECRET, CLOUDFLARE_BEARER, CLOUDFLARE_KEY_ID):
        assert secret not in blob
    # The admin web session token lives only in the HttpOnly cookie jar.
    jar = web.cookies.get("__Host-kanade_admin", "")
    assert jar and jar not in blob
