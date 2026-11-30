import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from kanade.api import host_bindings as api
from kanade.main import app
from kanade.persistence import identity as store
from kanade.persistence.host_bindings import HostBinding
from tests.test_account_web_auth import (
    ACCOUNT_PASSWORD, ORIGIN, _account_csrf, _account_user, _login, _write_headers,
)

ISSUE = "/v1/account/web/host-bindings"
REDEEM = "/v1/host-bindings/redeem"


def _key():
    private = Ed25519PrivateKey.generate()
    return private, base64.b64encode(private.public_key().public_bytes_raw()).decode()


def _payload(private, key, code, *, suffix=""):
    signature = private.sign(f"kanade.host.bind.v1\n{code}\n{key}{suffix}".encode())
    return {"public_key": key, "code": code, "proof": base64.b64encode(signature).decode()}


def _signin(client, user):
    assert _login(client, "/v1/account/web/login", user.login, ACCOUNT_PASSWORD).status_code == 204
    return _write_headers(client, _account_csrf(client))


def _issue(client, headers, key):
    res = client.post(ISSUE, json={"public_key": key, "label": "Office PC"}, headers=headers)
    assert res.status_code == 200, res.text
    return res.json()


def test_portal_requires_session_origin_and_csrf_and_stores_only_digest(db):
    user = _account_user(db)
    _, key = _key()
    body = {"public_key": key, "label": "Office PC"}
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.post(ISSUE, json=body, headers={"Origin": ORIGIN}).status_code == 401
        headers = _signin(client, user)
        assert client.post(ISSUE, json=body, headers={"Origin": ORIGIN}).status_code == 403
        assert client.post(ISSUE, json=body, headers=headers | {"Origin": "https://else.test"}).status_code == 403
        assert client.post(ISSUE, json=body, headers=headers | {"Authorization": "Bearer test"}).status_code == 401
        res = client.post(ISSUE, json=body | {"public_key": key.rstrip("=")}, headers=headers)
        assert res.json() == {"detail": {"code": "invalid_input"}}
        now = api.sec.utc_now_ts()
        result = _issue(client, headers, key)
    assert result.keys() == {"code", "expires_at"}
    assert len(base64.urlsafe_b64decode(result["code"] + "=")) == 32
    assert now < result["expires_at"] <= api.sec.utc_now_ts() + 300
    binding = db.scalars(select(HostBinding)).one()
    assert binding.code_hash == hashlib.sha256(result["code"].encode()).hexdigest()
    assert (binding.owner_id, binding.public_key, binding.label) == (user.id, key, "Office PC")


def test_redeem_requires_exact_proof_and_recovers_ids_only_until_expiry_or_revocation(db):
    user = _account_user(db)
    private, key = _key()
    wrong_private, wrong_key = _key()
    with TestClient(app, base_url=ORIGIN) as portal, TestClient(app, base_url=ORIGIN) as native:
        headers = _signin(portal, user)
        first = _issue(portal, headers, key)
        code = first["code"]
        good = _payload(private, key, code)
        for bad in (_payload(wrong_private, key, code), _payload(wrong_private, wrong_key, code),
                    _payload(private, key, code, suffix="\n"), good | {"code": "a" * 43}):
            response = native.post(REDEEM, json=bad)
            assert response.status_code == 400
            assert response.json()["detail"]["code"] == "host_binding_invalid"
        created = native.post(REDEEM, json=good)
        assert created.status_code == 200, created.text
        result = created.json()
        assert result.keys() == {"installation_id", "user_id"}
        assert result["user_id"] == user.id
        assert native.post(REDEEM, json=good).json() == result
        assert native.post(REDEEM, json=good | {"proof": "bad"}).status_code == 400
        host = db.get(store.Installation, result["installation_id"])
        assert (host.role, host.label, host.public_key) == ("host", "Office PC", key)
        assert db.scalar(select(func.count()).select_from(store.AccessToken)) == 0
        assert db.scalar(select(func.count()).select_from(store.RefreshSession)) == 0
        binding = db.scalars(select(HostBinding)).one()
        binding.expires_at = api.sec.utc_now_ts()
        db.commit()
        assert native.post(REDEEM, json=good).status_code == 400
        second = _issue(portal, headers, key)
        new_proof = _payload(private, key, second["code"])
        assert native.post(REDEEM, json=new_proof).json() == result
        store.revoke_installation(db, host)
        db.commit()
        assert native.post(REDEEM, json=new_proof).status_code == 400
        third = _issue(portal, headers, key)
        assert native.post(REDEEM, json=_payload(private, key, third["code"])).status_code == 400
    assert db.scalar(select(func.count()).select_from(store.Installation)) == 1


def test_concurrent_redemption_cannot_create_duplicates_or_assign_key_to_another_owner(db):
    users = [_account_user(db), _account_user(db, login="other@example.test")]
    private, key = _key()
    issued = []
    for user in users:
        with TestClient(app, base_url=ORIGIN) as portal:
            issued.append(_issue(portal, _signin(portal, user), key)["code"])
    assert issued[0] != issued[1]
    # Each owner retries the same code while competing with the other owner's code.
    ready = Barrier(4, timeout=15)

    def redeem(index):
        with TestClient(app, base_url=ORIGIN) as client:
            ready.wait()
            return index, client.post(REDEEM, json=_payload(private, key, issued[index]))

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(redeem, [0, 1, 0, 1]))
    assert sorted(res.status_code for _, res in results) == [200, 200, 400, 400]
    (i, first), (j, second) = [(i, res) for i, res in results if res.status_code == 200]
    assert i == j and first.json() == second.json()
    assert first.json()["user_id"] == users[i].id
    assert db.scalars(select(store.Installation)).one().owner_id == users[i].id


def test_pending_cap_rate_limit_and_expired_cleanup(db):
    user = _account_user(db)
    private, key = _key()
    with TestClient(app, base_url=ORIGIN) as client:
        headers = _signin(client, user)
        codes = [_issue(client, headers, key)["code"] for _ in range(api.MAX_PENDING)]
        assert client.post(ISSUE, headers=headers, json={"public_key": key, "label": "PC"}).status_code == 429
        for row in db.scalars(select(HostBinding)):
            row.expires_at = api.sec.utc_now_ts()
        db.commit()
        assert client.post(REDEEM, json=_payload(private, key, codes[0])).status_code == 400
        for _ in range(4):
            _issue(client, headers, key)
        limited = client.post(ISSUE, headers=headers, json={"public_key": key, "label": "PC"})
        assert limited.status_code == 429 and "retry-after" in limited.headers
    assert db.scalar(select(func.count()).select_from(HostBinding)) == 4


def test_global_capacity_applies_across_owners(db, monkeypatch):
    monkeypatch.setattr(api, "MAX_RETAINED", 1)
    first = _account_user(db)
    second = _account_user(db, login="other@example.test")
    _, key = _key()
    with TestClient(app, base_url=ORIGIN) as a, TestClient(app, base_url=ORIGIN) as b:
        _issue(a, _signin(a, first), key)
        res = b.post(ISSUE, headers=_signin(b, second), json={"public_key": key, "label": "PC"})
        assert res.status_code == 429
        assert "code" not in res.json()
    assert db.scalars(select(HostBinding)).one().owner_id == first.id
