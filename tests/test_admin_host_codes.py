from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from sqlalchemy import update

from kanade.domain import pairing
from kanade.main import app
from kanade.persistence import identity
from kanade.persistence.pairing import Host
from tests.pair_helpers import device_auth, new_installation, new_user


ORIGIN = "https://accounts.example.test"
PASSWORD = "correct horse battery"


def _portal(user):
    portal = TestClient(app, base_url=ORIGIN)
    origin = {"Origin": ORIGIN}
    assert portal.post("/v1/account/web/login", headers=origin, json={
        "login": user.login, "password": PASSWORD,
    }).status_code == 204
    token = portal.get("/v1/account/web/session").json()["csrf_token"]
    return portal, {**origin, "X-CSRF-Token": token}


def _host(client, db, user, label):
    device, _ = new_installation(db, user, "host", label)
    headers = device_auth(db, user, device)
    response = client.post("/v1/hosts", headers=headers, json={"display_name": label})
    assert response.status_code == 201
    body = response.json()
    return body["host"]["id"], body["device_code"], headers


def test_admin_rotation_invalidate_legacy_code_preserve_grant(client, db, monkeypatch):
    user = new_user(db, "host-owner")
    admin = identity.create_user(db, login="code-admin", password=PASSWORD, role="admin")
    db.commit()
    with monkeypatch.context() as patch:
        patch.setattr(pairing.secrets, "choice", lambda alphabet: alphabet[0])
        host_id, issued, host_headers = _host(client, db, user, "Desktop")
    assert issued == "000000000000"
    legacy = "ABCDEFGHJKMN"
    db.execute(update(Host).where(Host.id == host_id).values(device_code_digest=pairing.device_code_digest(legacy)))
    db.commit()
    assert client.post("/v1/installations/heartbeat", headers=host_headers).json()["code_version"] == 1
    viewer, _ = new_installation(db, user, "client", "Viewer")
    viewer_headers = device_auth(db, user, viewer)
    assert client.put(f"/v1/hosts/{host_id}/add-password", headers=host_headers,
                      json={"password": PASSWORD}).status_code == 200
    paired = client.post("/v1/pair-requests", headers=viewer_headers, json={
        "device_code": "abcd-efgh-jkmn", "method": "password", "password": PASSWORD,
    })
    assert paired.status_code in (200, 201)
    devices_before = client.get("/v1/devices", headers=viewer_headers).json()["devices"]
    assert len(devices_before) == 1
    path = f"/v1/admin/hosts/{host_id}/code:rotate"
    code = "001234567890"
    with _portal(user)[0] as member:
        assert member.get("/v1/admin/hosts").status_code == 403
        assert member.get("/admin/hosts").status_code == 403
    portal, headers = _portal(admin)
    with portal:
        assert portal.get("/admin/hosts").status_code == 200
        assert portal.get("/v1/admin/hosts").json() == {"hosts": [
            {"id": host_id, "display_name": "Desktop", "owner_login": user.login},
        ]}
        assert portal.post(path, headers={"Origin": ORIGIN}, json={}).status_code == 403
        assert portal.post(path, headers={**headers, "Origin": "https://other.test"}, json={}).status_code == 403
        for invalid in (123456789012, "123４56789012", "1234-5678-9012"):
            rejected = portal.post(path, headers=headers, json={"device_code": invalid})
            assert rejected.status_code == 422
            assert rejected.json() == {"detail": {"code": "invalid_input"}}
        changed = portal.post(path, headers=headers, json={"device_code": code})
        assert changed.status_code == 200
        assert changed.headers["cache-control"] == "no-store"
        assert changed.json()["device_code"] == code
        assert changed.json()["device_code_formatted"] == "0012-3456-7890"
        assert changed.json()["code_version"] == 2
        assert portal.post(path, headers=headers, json={"device_code": code}).status_code == 409
        assert code not in portal.get("/v1/admin/hosts").text
    beat = client.post("/v1/heartbeat", headers=host_headers).json()
    assert beat["code_version"] == 2 and "device_code" not in beat
    assert client.post("/v1/heartbeat", headers=viewer_headers).json()["code_version"] is None
    devices_after = client.get("/v1/devices", headers=viewer_headers)
    assert code not in devices_after.text
    assert devices_before == devices_after.json()["devices"]
    old_pairing = client.post("/v1/pair-requests", headers=viewer_headers, json={
        "device_code": legacy, "method": "confirm",
    })
    assert old_pairing.status_code == 404
    with db.begin():
        assert pairing.lookup_host_by_code(db, legacy)[0] is None
        assert pairing.lookup_host_by_code(db, "0012-3456-7890")[0].id == host_id


def test_concurrent_custom_code_has_exactly_one_winner(client, db):
    owner = new_user(db, "owners-hosts")
    admin = identity.create_user(db, login="rotate-admin", password=PASSWORD, role="admin")
    db.commit()
    first, _, first_headers = _host(client, db, owner, "First")
    second, _, second_headers = _host(client, db, owner, "Second")
    portal, headers = _portal(admin)
    with portal, ThreadPoolExecutor(max_workers=2) as pool:
        def rotate(host_id):
            return portal.post(f"/v1/admin/hosts/{host_id}/code:rotate", headers=headers,
                               json={"device_code": "000001234567"}).status_code

        assert sorted(pool.map(rotate, (first, second))) == [200, 409]
    versions = [client.post("/v1/heartbeat", headers=h).json()["code_version"]
                for h in (first_headers, second_headers)]
    assert sorted(versions) == [1, 2]
