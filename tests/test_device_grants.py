import re
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from sqlalchemy import event, select

from kanade.persistence import identity as store
from kanade.persistence.db import engine
from kanade.security import identity as sec

ORIGIN = "http://testserver"
PASSWORD = "valid device enrollment passphrase"


def browser_login(browser, login):
    assert browser.post("/v1/account/web/login", json={"login": login, "password": PASSWORD},
                        headers={"Origin": ORIGIN}).status_code == 204
    csrf = browser.get("/v1/account/web/session").json()["csrf_token"]
    return {"Origin": ORIGIN, "X-CSRF-Token": csrf}


def grant(client, role="client"):
    key, private = sec.build_keypair()
    reply = client.post("/v1/device-grants", json={"public_key": key, "role": role, "label": "Test PC"})
    assert reply.status_code == 200, reply.text
    data = reply.json()
    assert re.fullmatch(r"[0-9A-F]{16}", data["user_code"])
    assert data["interval"] == 5
    path = "/v1/account/web/device-grants/" + data["user_code"]
    code = data["device_code"]
    proof = sec.sign_message(private, f"kanade.device.grant.v1\n{code}\n{key}".encode())
    return private, key, path, {"device_code": code, "proof": proof}


def error(reply, status, code):
    assert (reply.status_code, reply.json()["detail"]["code"]) == (status, code)


def test_grant_to_device_token_and_target_only_portal_revocation(client, db):
    user = store.create_user(db, login="alice", password=PASSWORD)
    other = store.create_user(db, login="bob", password=PASSWORD)
    sibling = store.create_installation(db, owner_id=user.id, role="client", public_key=sec.build_keypair()[0])
    sibling_tokens = store.issue_tokens(db, user_id=user.id, installation_id=sibling.id)
    foreign = store.create_installation(db, owner_id=other.id, role="host", public_key=sec.build_keypair()[0])
    db.commit()

    private, key, path, packet = grant(client)
    assert client.post("/v1/device-grants/poll", json=packet).json() == {"status": "pending"}
    error(client.post("/v1/device-grants/poll", json={**packet, "proof": "bad"}), 401, "proof_invalid")
    error(client.get(path), 401, "web_session_invalid")
    headers = browser_login(client, "alice")
    assert client.get(path).json()["label"] == "Test PC"
    assert client.get(path).json()["role"] == "client"
    error(client.post(path, json={"decision": "approve"}, headers={"Origin": ORIGIN}), 403, "csrf_token_invalid")
    assert client.post(path, json={"decision": "approve"}, headers=headers).status_code == 204
    error(client.post(path, json={"decision": "deny"}, headers=headers), 409, "grant_already_decided")

    with ThreadPoolExecutor(max_workers=2) as pool:
        polls = list(pool.map(lambda _: client.post("/v1/device-grants/poll", json=packet), range(2)))
    approved = polls[0].json()
    installation_id = approved["installation_id"]
    assert all(r.status_code == 200 and r.json() == approved for r in polls)
    assert approved == {"status": "approved", "installation_id": installation_id, "user_id": user.id}
    challenge = client.post("/v1/auth/device-challenge", json={"installation_id": installation_id}).json()
    device_login = {"challenge_id": challenge["challenge_id"],
                    "proof": sec.sign_message(private, challenge["canonical_message"].encode())}
    device_tokens = client.post("/v1/auth/device-token", json=device_login).json()
    old_challenge = client.post("/v1/auth/device-challenge", json={"installation_id": installation_id}).json()

    bearer = {"Authorization": "Bearer " + device_tokens["access_token"]}
    deletion = "/v1/account/web/installations/"
    error(client.delete(deletion + foreign.id, headers=headers), 404, "installation_not_found")
    assert client.delete(deletion + installation_id, headers=headers).status_code == 204
    assert client.delete(deletion + installation_id, headers=headers).status_code == 204
    assert client.get("/v1/account/web/session").status_code == 200
    assert client.get("/v1/auth/me", headers={"Authorization": "Bearer " + sibling_tokens.access_token}).status_code == 200
    error(client.get("/v1/auth/me", headers=bearer), 401, "installation_revoked")
    error(client.post("/v1/auth/refresh", json={"refresh_token": device_tokens["refresh_token"]}), 401, "installation_revoked")
    error(client.post("/v1/auth/device-token", json={"challenge_id": old_challenge["challenge_id"],
          "proof": sec.sign_message(private, old_challenge["canonical_message"].encode())}), 401, "installation_revoked")
    error(client.post("/v1/device-grants/poll", json=packet), 401, "installation_revoked")
    error(client.post("/v1/device-grants", json={"role": "host", "public_key": key}), 409, "installation_key_in_use")
    login = client.post("/v1/auth/login", json={"login": "alice", "password": PASSWORD}).json()
    user_bearer = {"Authorization": "Bearer " + login["access_token"]}
    error(client.delete("/v1/installations/self", headers=user_bearer), 403, "device_required")
    error(client.post("/v1/installations/challenge", json={"role": "client", "public_key": key},
                      headers=user_bearer), 409, "installation_key_in_use")


def test_denial_expiry_and_device_self_logout(client, db, monkeypatch):
    user = store.create_user(db, login="alice", password=PASSWORD)
    host = store.create_installation(db, owner_id=user.id, role="host", public_key=sec.build_keypair()[0])
    tokens = store.issue_tokens(db, user_id=user.id, installation_id=host.id)
    db.commit()
    _, _, path, packet = grant(client, "host")
    headers = browser_login(client, "alice")
    assert client.post(path, json={"decision": "deny"}, headers=headers).status_code == 204
    error(client.post("/v1/device-grants/poll", json=packet), 403, "grant_denied")
    assert client.delete("/v1/installations/self", headers={"Authorization": "Bearer " + tokens.access_token}).status_code == 204
    _, _, path, packet = grant(client)
    now = sec.utc_now_ts()
    monkeypatch.setattr(sec, "utc_now_ts", lambda: now + 601)
    error(client.post("/v1/device-grants/poll", json=packet), 410, "grant_expired")


def test_legacy_and_browser_cannot_claim_same_key_for_different_role_or_owner(client, db):
    alice = store.create_user(db, login="alice", password=PASSWORD)
    bob = store.create_user(db, login="bob", password=PASSWORD)
    db.commit()
    private, key, path, packet = grant(client)
    token = store.issue_tokens(db, user_id=bob.id)
    db.commit()
    bearer = {"Authorization": "Bearer " + token.access_token}
    legacy = client.post("/v1/installations/challenge", headers=bearer,
                         json={"role": "host", "public_key": key}).json()
    headers = browser_login(client, "alice")
    assert client.post(path, json={"decision": "approve"}, headers=headers).status_code == 204
    approval = client.post("/v1/device-grants/poll", json=packet).json()
    assert approval["user_id"] == alice.id
    legacy_packet = {"challenge_id": legacy["challenge_id"],
                     "proof": sec.sign_message(private, legacy["canonical_message"].encode())}
    error(client.post("/v1/installations", headers=bearer, json=legacy_packet), 409, "installation_key_in_use")
    assert client.delete("/v1/account/web/installations/" + approval["installation_id"], headers=headers).status_code == 204
    error(client.post("/v1/installations", headers=bearer, json=legacy_packet), 409, "installation_key_in_use")


@pytest.mark.parametrize("removal", ["portal", "self"])
@pytest.mark.parametrize("all_families", [False, True])
def test_device_removal_races_existing_logout(client, db, removal, all_families):
    user = store.create_user(db, login="alice", password=PASSWORD)
    target = store.create_installation(db, owner_id=user.id, role="client", public_key=sec.build_keypair()[0])
    sibling = store.create_installation(db, owner_id=user.id, role="host", public_key=sec.build_keypair()[0])
    tokens = store.issue_tokens(db, user_id=user.id, installation_id=target.id)
    store.issue_tokens(db, user_id=user.id, installation_id=sibling.id)
    account_tokens = store.issue_tokens(db, user_id=user.id) if all_families else None
    db.commit()
    portal_headers = browser_login(client, "alice")
    bearer = {"Authorization": "Bearer " + tokens.access_token}
    logout_bearer = {"Authorization": "Bearer " + account_tokens.access_token} if account_tokens else bearer
    logout_holds_refresh = Event()
    removal_at_refresh = Event()
    bind = engine()

    def bound_waits(conn, _cursor, statement, *_):
        if statement.startswith("UPDATE refresh_sessions"):
            conn.exec_driver_sql("SET LOCAL statement_timeout = '5s'")
            if "refresh_sessions.installation_id =" in statement:
                removal_at_refresh.set()

    def pause_logout(_conn, _cursor, statement, *_):
        if statement.startswith("UPDATE refresh_sessions") and (
            "refresh_sessions.family_id =" in statement or "refresh_sessions.user_id =" in statement
        ):
            logout_holds_refresh.set()
            assert removal_at_refresh.wait(5), "removal did not reach refresh update"

    def remove():
        if removal == "self":
            return client.delete("/v1/installations/self", headers=bearer)
        return client.delete(f"/v1/account/web/installations/{target.id}", headers=portal_headers)

    event.listen(bind, "before_cursor_execute", bound_waits)
    event.listen(bind, "after_cursor_execute", pause_logout)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            logout = pool.submit(client.post, "/v1/auth/logout", headers=logout_bearer,
                                 json={"all_families": all_families})
            assert logout_holds_refresh.wait(5), "logout did not lock refresh rows"
            deleting = pool.submit(remove)
            assert logout.result(timeout=10).status_code == 204
            assert deleting.result(timeout=10).status_code == 204
    finally:
        event.remove(bind, "before_cursor_execute", bound_waits)
        event.remove(bind, "after_cursor_execute", pause_logout)

    db.expire_all()
    assert target.is_revoked and not sibling.is_revoked
    for model in (store.AccessToken, store.RefreshSession):
        rows = {row.installation_id: row for row in db.scalars(select(model))}
        assert rows[target.id].revoked_at is not None
        assert (rows[sibling.id].revoked_at is not None) == all_families


def test_legacy_installation_management_requires_account_except_self_removal(client, db):
    user = store.create_user(db, login="alice", password=PASSWORD)
    device = store.create_installation(db, owner_id=user.id, role="host", public_key=sec.build_keypair()[0])
    sibling = store.create_installation(db, owner_id=user.id, role="client", public_key=sec.build_keypair()[0])
    tokens = store.issue_tokens(db, user_id=user.id, installation_id=device.id)
    sibling_tokens = store.issue_tokens(db, user_id=user.id, installation_id=sibling.id)
    db.commit()
    account = client.post("/v1/auth/login", json={"login": "alice", "password": PASSWORD}).json()
    account_headers = {"Authorization": "Bearer " + account["access_token"]}
    device_headers = {"Authorization": "Bearer " + tokens.access_token}
    error(client.post("/v1/auth/logout", headers=device_headers, json={"all_families": True}), 403, "account_required")
    assert client.get("/v1/auth/me", headers={"Authorization": "Bearer " + sibling_tokens.access_token}).status_code == 200
    key, private = sec.build_keypair()
    enrollment = {"role": "client", "public_key": key}
    error(client.post("/v1/installations/challenge", headers=device_headers, json=enrollment), 403, "account_required")
    challenge = client.post("/v1/installations/challenge", headers=account_headers, json=enrollment).json()
    packet = {"challenge_id": challenge["challenge_id"],
              "proof": sec.sign_message(private, challenge["canonical_message"].encode())}
    error(client.post("/v1/installations", headers=device_headers, json=packet), 403, "account_required")
    assert client.post("/v1/installations", headers=account_headers, json=packet).status_code == 201
    sibling_path = f"/v1/installations/{sibling.id}"
    error(client.delete(sibling_path, headers=device_headers), 403, "account_required")
    assert client.delete(sibling_path, headers=account_headers).status_code == 204
    assert client.delete(f"/v1/installations/{device.id}", headers=device_headers).status_code == 204
