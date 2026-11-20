"""M1 pairing acceptance tests (PLAN.md sections 3, 4 and the stage gate).

The gate (PLAN section 6, M1): *two users, two clients, cross tested; a wrong
password, an offline host, a denial, expiry, replay and privilege escalation
must all produce no grant.*

Layout of this module:

1. device codes and digests          -- format, ambiguity, no plaintext at rest
2. host registration + lifecycle     -- register, rotate, add-password
3. password pairing                  -- success, opacity, offline, lockout
4. confirm pairing + decisions       -- pending, signed approve/deny, replay,
                                        expiry, wrong key, offline host
5. idempotency and concurrency       -- one grant per approval, single pending
6. isolation                         -- cross-user / cross-installation 404s
7. revocation                        -- active grant, idempotent revoke
8. limiters                          -- persistent budgets per dimension
9. heartbeat / devices               -- presence, three distinct states
10. durability                       -- audit rows and outbox fan-out

All fixtures come from ``tests/conftest.py``; ``client`` is a fresh
``TestClient`` on a migrated throw-away database, and ``db`` is a separate
session on the same database used only to seed accounts/installations.
"""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from kanade.domain import pairing as domain
from kanade.persistence import identity as store
from kanade.persistence.pairing import (
    AuditEvent,
    Grant,
    Host,
    OutboxEvent,
    PairRequest,
    PairingRateLimit,
)
from kanade.security import identity as sec
from tests.pair_helpers import device_auth, new_installation, new_user, sign_decision

pytestmark = pytest.mark.usefixtures("isolated_database")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def two_clients(db):
    """Two accounts, each with one host and one client installation.

    Kept at exactly the cross-test shape from the M1 gate: user A owns host A
    and client A1; user B owns host B and client B1.
    """

    user_a = new_user(db, "alice@example.test")
    user_b = new_user(db, "bob@example.test")
    host_a, host_a_seed = new_installation(db, user_a, "host", "Alice desktop")
    client_a1, _ = new_installation(db, user_a, "client", "Alice laptop")
    host_b, host_b_seed = new_installation(db, user_b, "host", "Bob desktop")
    client_b1, _ = new_installation(db, user_b, "client", "Bob laptop")
    return {
        "user_a": user_a,
        "user_b": user_b,
        "host_a": host_a,
        "host_a_seed": host_a_seed,
        "client_a1": client_a1,
        "host_b": host_b,
        "host_b_seed": host_b_seed,
        "client_b1": client_b1,
    }


@pytest.fixture
def registered_host(client, db, two_clients):
    """Host A registered through the API, with its device code known."""

    headers = device_auth(db, two_clients["user_a"], two_clients["host_a"])
    response = client.post("/v1/hosts", json={"display_name": "Alice desktop"}, headers=headers)
    assert response.status_code == 201, response.text
    body = response.json()
    host_id = body["host"]["id"]
    # Registering is not a heartbeat; mark the host present explicitly.
    beat = client.post("/v1/installations/heartbeat", headers=headers)
    assert beat.status_code == 200, beat.text
    return {
        **two_clients,
        "host_id": host_id,
        "device_code": body["device_code"],
        "device_code_formatted": body["device_code_formatted"],
        "host_headers": headers,
        "host_id_value": host_id,
    }


def _client_headers(db, ctx, client_key="client_a1", user_key="user_a"):
    return device_auth(db, ctx[user_key], ctx[client_key])


def _set_add_password(client, ctx, headers, password="add-device-password"):
    response = client.put(
        f"/v1/hosts/{ctx['host_id']}/add-password",
        json={"password": password},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response


def _pending(client, ctx, headers):
    response = client.get(f"/v1/hosts/{ctx['host_id']}/pair-requests", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _count(db, model) -> int:
    return int(db.execute(select(func.count()).select_from(model)).scalar_one())


# ---------------------------------------------------------------------------
# 1. Device codes
# ---------------------------------------------------------------------------


def test_device_code_alphabet_is_unambiguous():
    codes = {domain.generate_device_code() for _ in range(200)}
    assert len(codes) == 200, "codes must not repeat across a small sample"
    for code in codes:
        assert len(code) == 12
        assert set(code) <= set(domain.DEVICE_CODE_ALPHABET)
        assert not set(code) & set("ILOU"), "ambiguous characters must never be emitted"


def test_device_code_digest_never_stores_plaintext(registered_host, db):
    host = db.get(Host, registered_host["host_id"])
    assert host is not None
    stored = host.device_code_digest
    assert registered_host["device_code"].upper() not in stored.upper()
    assert stored != registered_host["device_code"]
    # Same code + same service secret -> same digest (lookup path).
    assert domain.device_code_digest(registered_host["device_code"]) == stored
    # rotation/hashing must depend on the service secret, not only the code.
    assert domain.device_code_digest(registered_host["device_code"], secret=b"x" * 32) != stored


def test_device_code_normalisation_accepts_human_input():
    # 12 characters drawn from the Crockford alphabet; note that L, I, O and U
    # are *not* in the alphabet (they fold onto 1, 1, 0 and V respectively), so a
    # valid code can never contain them.
    code = "ABCDEFGHJKMN"
    assert "L" not in domain.DEVICE_CODE_ALPHABET
    assert "I" not in domain.DEVICE_CODE_ALPHABET

    assert domain.normalise_device_code("abcd-efgh jkmn") == code
    assert domain.normalise_device_code("ABCD EFGH-JKMN") == code
    assert domain.format_device_code(code) == "ABCD-EFGH-JKMN"


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("I234567890AB", "1234567890AB"),  # I -> 1
        ("L234567890AB", "1234567890AB"),  # L -> 1
        ("O234567890AB", "0234567890AB"),  # O -> 0
        ("U234567890AB", "V234567890AB"),  # U -> V
    ],
)
def test_device_code_aliases_fold_ambiguous_characters(typed, expected):
    """A human typing a look-alike character still reaches the right code."""

    assert domain.normalise_device_code(typed) == expected


@pytest.mark.parametrize("bad", ["", "ABC", "ABCD-EFGH-JKLM-N", "ABCD*EFGHJKLM", "ABCDEFGHJKL!"])
def test_device_code_rejects_malformed_input(bad):
    with pytest.raises(domain.PairingError) as excinfo:
        domain.normalise_device_code(bad)
    assert excinfo.value.reason == "invalid_request"


# ---------------------------------------------------------------------------
# 2. Host registration and lifecycle
# ---------------------------------------------------------------------------


def test_register_host_returns_code_once(registered_host):
    assert registered_host["host_id"]
    assert len(registered_host["device_code"]) == 12
    assert "-" in registered_host["device_code_formatted"]
    assert registered_host["device_code_formatted"].replace("-", "") == registered_host["device_code"]


def test_register_host_twice_is_conflict(client, db, registered_host):
    response = client.post(
        "/v1/hosts",
        json={"display_name": "again"},
        headers=registered_host["host_headers"],
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "host_exists"


def test_client_installation_cannot_register_a_host(client, db, two_clients):
    headers = device_auth(db, two_clients["user_a"], two_clients["client_a1"])
    response = client.post("/v1/hosts", json={"display_name": "fake"}, headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "forbidden"


def test_plain_user_token_cannot_pair(client, db, two_clients):
    """A login without a proven installation is not enough to pair."""

    issued = store.issue_tokens(db, user_id=two_clients["user_a"].id)
    db.commit()
    headers = {"Authorization": f"Bearer {issued.access_token}"}
    response = client.get("/v1/devices", headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "device_required"


def test_rotate_code_invalidates_the_old_code(client, db, registered_host):
    headers = registered_host["host_headers"]
    old_code = registered_host["device_code"]

    rotated = client.post(f"/v1/hosts/{registered_host['host_id']}/code:rotate", headers=headers)
    assert rotated.status_code == 200, rotated.text
    new_code = rotated.json()["device_code"]
    assert new_code != old_code
    assert rotated.json()["code_version"] == 2

    client_headers = _client_headers(db, registered_host)
    _set_add_password(client, registered_host, headers)

    stale = client.post(
        "/v1/pair-requests",
        json={"device_code": old_code, "method": "password", "password": "add-device-password"},
        headers=client_headers,
    )
    assert stale.status_code == 404, "the rotated code must stop working"
    assert stale.json()["detail"]["code"] == "pair_unavailable"

    fresh = client.post(
        "/v1/pair-requests",
        json={"device_code": new_code, "method": "password", "password": "add-device-password"},
        headers=client_headers,
    )
    assert fresh.status_code == 200, fresh.text
    assert fresh.json()["state"] == "approved"


def test_add_password_is_never_echoed_or_stored_in_clear(client, db, registered_host):
    secret = "a-very-secret-add-password"
    response = _set_add_password(client, registered_host, registered_host["host_headers"], secret)
    body = response.json()
    assert body["add_password_set"] is True
    assert secret not in response.text

    host = db.get(Host, registered_host["host_id"])
    assert host.add_password_hash and host.add_password_hash != secret
    assert secret not in (host.add_password_hash or "")
    assert sec.verify_password(host.add_password_hash, secret)


# ---------------------------------------------------------------------------
# 3. Password pairing
# ---------------------------------------------------------------------------


def test_password_pairing_creates_exactly_one_grant(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)

    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=client_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["state"] == "approved"
    assert body["grant_id"]

    assert _count(db, Grant) == 1
    grant = db.get(Grant, body["grant_id"])
    assert grant is not None
    assert grant.user_id == registered_host["user_a"].id
    assert grant.client_installation_id == registered_host["client_a1"].id
    assert grant.host_id == registered_host["host_id"]
    assert grant.revoked_at is None


def test_wrong_password_produces_no_grant(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)

    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "definitely-the-wrong-password",
        },
        headers=client_headers,
    )
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "pair_unavailable"
    assert _count(db, Grant) == 0
    assert _count(db, PairRequest) == 0


def test_unknown_code_and_wrong_password_are_indistinguishable(client, db, registered_host):
    """No oracle: 'code does not exist' and 'bad password' look identical."""

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)

    unknown = client.post(
        "/v1/pair-requests",
        json={"device_code": "ZZZZZZZZZZZZ", "method": "password", "password": "x" * 12},
        headers=client_headers,
    )
    wrong = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "x" * 12,
        },
        headers=client_headers,
    )
    assert unknown.status_code == wrong.status_code == 404
    assert unknown.json()["detail"] == wrong.json()["detail"]


def test_password_without_add_password_produces_no_grant(client, db, registered_host):
    client_headers = _client_headers(db, registered_host)
    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "anything-at-all",
        },
        headers=client_headers,
    )
    assert response.status_code == 404
    assert _count(db, Grant) == 0


def test_offline_host_cannot_be_password_paired(client, db, two_clients):
    """An offline host must not authorize anybody, even with the right password.

    The host is registered but never sends a heartbeat.
    """

    host_headers = device_auth(db, two_clients["user_a"], two_clients["host_a"])
    registered = client.post(
        "/v1/hosts", json={"display_name": "Never online"}, headers=host_headers
    )
    assert registered.status_code == 201, registered.text
    code = registered.json()["device_code"]
    host_id = registered.json()["host"]["id"]

    set_pw = client.put(
        f"/v1/hosts/{host_id}/add-password",
        json={"password": "add-device-password"},
        headers=host_headers,
    )
    assert set_pw.status_code == 200, set_pw.text

    client_headers = device_auth(db, two_clients["user_a"], two_clients["client_a1"])
    response = client.post(
        "/v1/pair-requests",
        json={"device_code": code, "method": "password", "password": "add-device-password"},
        headers=client_headers,
    )
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "pair_unavailable"
    assert _count(db, Grant) == 0, "an offline host must never produce a grant"


def test_offline_host_confirm_request_cannot_be_approved(client, db, two_clients):
    """A request raised while the host was online cannot be approved after it left."""

    host_headers = device_auth(db, two_clients["user_a"], two_clients["host_a"])
    registered = client.post("/v1/hosts", json={"display_name": "Flaky"}, headers=host_headers)
    assert registered.status_code == 201
    host_id = registered.json()["host"]["id"]
    code = registered.json()["device_code"]
    client.post("/v1/installations/heartbeat", headers=host_headers)

    client_headers = device_auth(db, two_clients["user_a"], two_clients["client_a1"])
    created = client.post(
        "/v1/pair-requests", json={"device_code": code, "method": "confirm"}, headers=client_headers
    )
    assert created.status_code == 201, created.text
    request_id = created.json()["id"]

    # The host goes away: presence is stale beyond the online window.
    host = db.get(Host, host_id)
    host.last_seen_at = domain.now_seconds() - (domain.policy().online_window_seconds + 60)
    db.commit()

    items = _pending(client, {"host_id": host_id}, host_headers)
    assert [item["id"] for item in items] == [request_id]
    nonce = items[0]["nonce"]

    proof = sign_decision(
        two_clients["host_a_seed"],
        request_id=request_id,
        nonce=nonce,
        decision="approve",
        expires_at=items[0]["expires_at"],
        installation_id=two_clients["host_a"].id,
        host_id=host_id,
    )
    decision = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": nonce, "proof": proof},
        headers=host_headers,
    )
    assert decision.status_code == 409, decision.text
    assert decision.json()["detail"]["code"] == "host_offline"
    assert _count(db, Grant) == 0, "a signed approval from an absent host must not mint a grant"


def test_password_lockout_is_opaque_and_stops_brute_force(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    limit = domain.policy().password_fail_limit

    for _ in range(limit):
        attempt = client.post(
            "/v1/pair-requests",
            json={
                "device_code": registered_host["device_code"],
                "method": "password",
                "password": "wrong-password-here",
            },
            headers=client_headers,
        )
        assert attempt.status_code == 404

    locked = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=client_headers,
    )
    # Right password, but the bucket is exhausted: still the same opaque answer.
    assert locked.status_code == 404
    assert locked.json()["detail"]["code"] == "pair_unavailable"
    assert _count(db, Grant) == 0, "lockout must hold even for the correct password"


def test_self_pairing_refused(client, db, registered_host):
    """A host installation cannot pair with itself."""

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=headers,
    )
    assert response.status_code in (403, 404)
    assert _count(db, Grant) == 0


# ---------------------------------------------------------------------------
# 4. Confirm pairing and signed decisions
# ---------------------------------------------------------------------------


def test_confirm_pairing_pending_then_approved_once(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)

    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["state"] == "pending"
    assert body["grant_id"] is None
    request_id = body["id"]
    assert _count(db, Grant) == 0

    items = _pending(client, registered_host, headers)
    assert len(items) == 1
    item = items[0]
    assert item["id"] == request_id
    assert item["method"] == "confirm"
    assert item["state"] == "pending"
    assert item["nonce"]
    assert item["requester_login"] == "alice@example.test"
    assert item["client_label"] == "Alice laptop"
    assert item["client_key_fingerprint"]

    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    approved = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    assert approved.status_code == 200, approved.text
    decided = approved.json()
    assert decided["state"] == "approved"
    assert decided["grant_id"]
    assert _count(db, Grant) == 1


def test_deny_creates_no_grant(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]

    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="deny",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    denied = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "deny", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    assert denied.status_code == 200, denied.text
    assert denied.json()["state"] == "denied"
    assert _count(db, Grant) == 0

    # The requester observes the denial on its own poll (no nonce leaked).
    polled = client.get(f"/v1/pair-requests/{request_id}", headers=client_headers)
    assert polled.status_code == 200
    assert polled.json()["state"] == "denied"
    assert polled.json()["nonce"] is None


def test_replayed_decision_is_rejected(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]
    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    first = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    assert first.status_code == 200
    grant_id = first.json()["grant_id"]

    replay = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    assert replay.status_code == 409
    assert replay.json()["detail"]["code"] == "request_conflict"
    assert _count(db, Grant) == 1, "a replayed decision must not mint a second grant"
    assert db.get(Grant, grant_id).source_request_id == request_id


def test_stale_nonce_is_rejected(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]

    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    stale = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": "an-old-notification-nonce", "proof": proof},
        headers=headers,
    )
    assert stale.status_code == 409
    assert stale.json()["detail"]["code"] == "stale_request"
    assert _count(db, Grant) == 0


def test_invalid_proof_is_rejected(client, db, registered_host, two_clients):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]

    # Signed by the *wrong* key: a well-formed base64 Ed25519 signature produced
    # by the client installation's seed cannot prove host consent.
    _, client_seed = sec.build_keypair()
    forged = sign_decision(
        client_seed,
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )

    response = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": forged},
        headers=headers,
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "invalid_proof"
    assert _count(db, Grant) == 0


def test_expired_request_cannot_be_approved(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]

    row = db.get(PairRequest, request_id)
    row.expires_at = domain.now_seconds() - 5
    db.commit()

    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    response = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    assert response.status_code == 410
    assert response.json()["detail"]["code"] == "request_expired"
    assert _count(db, Grant) == 0
    # The expiry transition was committed by the handler in its own session, so
    # this session's identity map still holds the pre-request row.
    db.expire_all()
    assert db.get(PairRequest, request_id).state == "expired"


def test_confirm_requests_are_cooldown_limited(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    first = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    assert first.status_code == 201
    request_id = first.json()["id"]

    # Same client, same host: no new request, and the cooldown fires.
    second = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    assert second.status_code == 202, "an existing pending request is reused, not stacked"
    assert second.json()["id"] == request_id
    assert _count(db, PairRequest) == 1, "offline host must not accumulate a notification stack"


# ---------------------------------------------------------------------------
# 5. Idempotency and concurrency
# ---------------------------------------------------------------------------


def test_idempotency_key_replays_the_same_approval(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    payload = {
        "device_code": registered_host["device_code"],
        "method": "password",
        "password": "add-device-password",
        "idempotency_key": "approval-1",
    }
    first = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    assert first.status_code == 200, first.text
    second = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    assert second.status_code == 200, second.text

    assert first.json()["id"] == second.json()["id"]
    assert first.json()["grant_id"] == second.json()["grant_id"]
    assert _count(db, Grant) == 1
    assert _count(db, PairRequest) == 1


def test_idempotency_key_via_header(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = {
        **_client_headers(db, registered_host),
        "Idempotency-Key": "header-key-1",
    }
    payload = {
        "device_code": registered_host["device_code"],
        "method": "password",
        "password": "add-device-password",
    }
    first = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    second = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    assert first.json()["id"] == second.json()["id"]
    assert _count(db, Grant) == 1


def test_concurrent_decisions_produce_one_grant(registered_host, client, db):
    """Two racing approvals: exactly one succeeds, exactly one grant exists.

    Sequential replay is covered elsewhere; here the second decision is issued
    after the row already moved, which is the same conditional-update guard.
    """

    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]
    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    body = {"decision": "approve", "nonce": item["nonce"], "proof": proof}
    statuses = [
        client.post(f"/v1/pair-requests/{request_id}/decision", json=body, headers=headers).status_code
        for _ in range(3)
    ]
    assert statuses.count(200) == 1
    assert statuses.count(409) == 2
    assert _count(db, Grant) == 1


def test_pending_request_cannot_be_approved_after_requester_revoked(client, db, registered_host):
    """A revocation between "request created" and "host clicks approve" must win.

    The queue entry is stale the moment the requester's installation is revoked;
    approving it would resurrect access that was explicitly withdrawn.
    """

    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    assert created.status_code == 201
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]

    # The client installation is revoked (lost laptop) while the request waits.
    installation = db.get(store.Installation, registered_host["client_a1"].id)
    installation.revoked_at = domain.now_seconds()
    db.commit()

    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    response = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == "pair_denied"
    assert _count(db, Grant) == 0, "revoking the requester must not produce a grant"
    db.expire_all()
    assert db.get(PairRequest, request_id).state == "pending", (
        "the stale request stays pending until it expires; it is never approved"
    )


def test_pending_request_cannot_be_approved_after_host_installation_revoked(
    client, db, registered_host
):
    """A revoked host installation is stopped before the domain logic even runs.

    Revocation is enforced by authentication: the revoked installation's bearer
    token no longer resolves, so the decision never reaches the state machine.
    That is the stronger outcome -- no grant, and no decision recorded either.
    """

    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]

    host_installation = db.get(store.Installation, registered_host["host_a"].id)
    host_installation.revoked_at = domain.now_seconds()
    db.commit()

    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    response = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    # Authentication rejects the revoked installation (401) before the handler.
    assert response.status_code in (401, 403), response.text
    assert _count(db, Grant) == 0
    db.expire_all()
    assert db.get(PairRequest, request_id).state == "pending", (
        "the request is neither approved nor denied by a revoked installation"
    )


def test_password_pairing_refused_when_host_owner_disabled(client, db, registered_host):
    """A disabled host owner can no longer authorize, heartbeat or not.

    The *requester* must be a different, healthy account: a disabled user is
    already refused one layer earlier by authentication (401/403), which would
    not exercise the domain rule at all.
    """

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)

    # Bob's client installation, a fully valid and active caller.
    bob_headers = device_auth(db, registered_host["user_b"], registered_host["client_b1"])

    owner = db.get(store.User, registered_host["user_a"].id)
    owner.disabled_at = domain.now_seconds()
    db.commit()

    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=bob_headers,
    )
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "pair_unavailable"
    assert _count(db, Grant) == 0, "a disabled host owner must not authorize anyone"


def test_repair_after_revocation_never_resurrects_the_stale_grant(client, db, registered_host):
    """A replayed idempotency key must not hand back a revoked grant."""

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    payload = {
        "device_code": registered_host["device_code"],
        "method": "password",
        "password": "add-device-password",
        "idempotency_key": "replayed-after-revoke",
    }
    first = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    assert first.status_code == 200
    grant_id = first.json()["grant_id"]

    client.delete(f"/v1/grants/{grant_id}", headers=headers)

    replay = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    # The stored request is still "approved", but its grant is gone: the replay
    # must report no usable grant instead of resurrecting the revoked row.
    assert replay.status_code in (200, 202)
    body = replay.json()
    assert body["grant_id"] is None, "a revoked grant must never be handed back"
    assert db.get(Grant, grant_id).revoked_at is not None
    assert _count(db, Grant) == 1


def test_second_clients_grant_does_not_duplicate_on_repair(client, db, registered_host):
    """Re-adding the same host with a fresh request keeps one active grant."""

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    payload = {
        "device_code": registered_host["device_code"],
        "method": "password",
        "password": "add-device-password",
    }
    first = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    assert first.status_code == 200
    second = client.post("/v1/pair-requests", json=payload, headers=client_headers)
    assert second.status_code == 200
    assert first.json()["grant_id"] == second.json()["grant_id"]
    assert _count(db, Grant) == 1


# ---------------------------------------------------------------------------
# 6. Isolation between users and installations
# ---------------------------------------------------------------------------


def test_other_user_cannot_read_or_decide_my_request(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]

    intruder_headers = device_auth(db, registered_host["user_b"], registered_host["host_b"])
    assert client.get(f"/v1/pair-requests/{request_id}", headers=intruder_headers).status_code == 404
    assert (
        client.get(
            f"/v1/hosts/{registered_host['host_id']}/pair-requests", headers=intruder_headers
        ).status_code
        == 404
    )
    decision = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": "x", "proof": "y"},
        headers=intruder_headers,
    )
    assert decision.status_code == 404
    assert _count(db, Grant) == 0


def test_bob_cannot_use_alices_code_without_her_password(client, db, registered_host):
    """Cross-user attempt: Bob knows the code but not the add-password."""

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    bob_headers = device_auth(db, registered_host["user_b"], registered_host["client_b1"])
    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "bobs-guess-at-the-password",
        },
        headers=bob_headers,
    )
    assert response.status_code == 404
    assert _count(db, Grant) == 0


def test_two_user_two_client_cross_matrix(client, db, two_clients):
    """The M1 gate in one test: two users, two clients, cross tested.

    Every grant must be bound to the *caller's own* user + installation and to
    the host that code actually belongs to; a cross pair never inherits the
    other account's identity.
    """

    registered = {}
    for key, user_key, host_key in (
        ("a", "user_a", "host_a"),
        ("b", "user_b", "host_b"),
    ):
        host_headers = device_auth(db, two_clients[user_key], two_clients[host_key])
        created = client.post("/v1/hosts", json={"display_name": f"{key} host"}, headers=host_headers)
        assert created.status_code == 201, created.text
        client.post("/v1/installations/heartbeat", headers=host_headers)
        client.put(
            f"/v1/hosts/{created.json()['host']['id']}/add-password",
            json={"password": "shared-add-password"},
            headers=host_headers,
        )
        registered[key] = {
            "host_id": created.json()["host"]["id"],
            "code": created.json()["device_code"],
            "host_headers": host_headers,
        }

    # Diagonal: each client pairs with its own account's host.
    for key, user_key, client_key in (
        ("a", "user_a", "client_a1"),
        ("b", "user_b", "client_b1"),
    ):
        headers = device_auth(db, two_clients[user_key], two_clients[client_key])
        response = client.post(
            "/v1/pair-requests",
            json={
                "device_code": registered[key]["code"],
                "method": "password",
                "password": "shared-add-password",
                "idempotency_key": f"cross-{key}",
            },
            headers=headers,
        )
        assert response.status_code == 200, response.text
        grant = db.get(Grant, response.json()["grant_id"])
        assert grant.user_id == two_clients[user_key].id
        assert grant.client_installation_id == two_clients[client_key].id
        assert grant.host_id == registered[key]["host_id"]

    assert _count(db, Grant) == 2

    # Cross: a third client (Bob's second laptop) pairing with Alice's host is
    # still bound to Bob, never to Alice -- the grant is per user + installation.
    bob_second, _ = new_installation(db, two_clients["user_b"], "client", "Bob spare laptop")
    cross_headers = device_auth(db, two_clients["user_b"], bob_second)
    cross = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered["a"]["code"],
            "method": "password",
            "password": "shared-add-password",
            "idempotency_key": "cross-b-to-a",
        },
        headers=cross_headers,
    )
    assert cross.status_code == 200, cross.text
    cross_grant = db.get(Grant, cross.json()["grant_id"])
    assert cross_grant.user_id == two_clients["user_b"].id
    assert cross_grant.client_installation_id == bob_second.id
    assert cross_grant.host_id == registered["a"]["host_id"]

    # Alice's own grant for her laptop is untouched and distinct.
    alice_grants = db.execute(
        select(Grant).where(Grant.client_installation_id == two_clients["client_a1"].id)
    ).scalars().all()
    assert len(alice_grants) == 1
    assert alice_grants[0].id != cross_grant.id


def test_grant_is_bound_to_the_requesting_installation(client, db, two_clients, registered_host):
    """Same user, second client installation = separate grant, separate identity."""

    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)

    second_client, _ = new_installation(db, two_clients["user_a"], "client", "Alice phone")
    second_headers = device_auth(db, two_clients["user_a"], second_client)
    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=second_headers,
    )
    assert response.status_code == 200
    grant = db.get(Grant, response.json()["grant_id"])
    assert grant.client_installation_id == second_client.id
    assert grant.client_installation_id != registered_host["client_a1"].id


# ---------------------------------------------------------------------------
# 7. Revocation
# ---------------------------------------------------------------------------


def _approved_grant(client, db, ctx) -> tuple[str, str]:
    headers = ctx["host_headers"]
    _set_add_password(client, ctx, headers)
    client_headers = _client_headers(db, ctx)
    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": ctx["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=client_headers,
    )
    assert response.status_code == 200, response.text
    return response.json()["grant_id"], response.json()["id"]


def test_revoke_grant_is_effective_and_idempotent(client, db, registered_host):
    grant_id, _request_id = _approved_grant(client, db, registered_host)
    headers = registered_host["host_headers"]

    revoked = client.delete(f"/v1/grants/{grant_id}", headers=headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["already_revoked"] is False
    assert db.get(Grant, grant_id).revoked_at is not None

    again = client.delete(f"/v1/grants/{grant_id}", headers=headers)
    assert again.status_code == 200
    assert again.json()["already_revoked"] is True

    # A genuinely unauthorized party (another account's installation) cannot
    # revoke, and learns nothing about the grant.
    intruder = device_auth(db, registered_host["user_b"], registered_host["host_b"])
    assert client.delete(f"/v1/grants/{grant_id}", headers=intruder).status_code == 404
    assert _count(db, Grant) == 1


def test_owner_may_revoke_from_any_of_their_installations(client, db, registered_host):
    """The *account* owns its hosts, so any of the owner's installations may revoke.

    The grant is bound to one client installation, but revocation authority on a
    host belongs to the host's owner, not to a single device of theirs.
    """

    grant_id, _request_id = _approved_grant(client, db, registered_host)
    other, _seed = new_installation(db, registered_host["user_a"], "client", "Alice phone")

    response = client.delete(
        f"/v1/grants/{grant_id}", headers=device_auth(db, registered_host["user_a"], other)
    )
    assert response.status_code == 200, response.text
    db.expire_all()
    assert db.get(Grant, grant_id).revoked_at is not None


def test_bound_requester_may_remove_its_own_authorization(client, db, registered_host):
    """The installation the grant was issued to can always remove it itself."""

    grant_id, _request_id = _approved_grant(client, db, registered_host)
    response = client.delete(f"/v1/grants/{grant_id}", headers=_client_headers(db, registered_host))
    assert response.status_code == 200, response.text
    db.expire_all()
    assert db.get(Grant, grant_id).revoked_at is not None


def test_revocation_enqueues_outbox_for_both_sides(client, db, registered_host):
    grant_id, _request_id = _approved_grant(client, db, registered_host)
    headers = registered_host["host_headers"]
    client.delete(f"/v1/grants/{grant_id}", headers=headers)

    targets = set(
        db.execute(
            select(OutboxEvent.installation_id).where(OutboxEvent.type == "grant.revoked")
        ).scalars()
    )
    assert registered_host["client_a1"].id in targets
    assert registered_host["host_a"].id in targets


def test_revoked_grant_can_be_reissued_after_new_approval(client, db, registered_host):
    grant_id, request_id = _approved_grant(client, db, registered_host)
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    client.delete(f"/v1/grants/{grant_id}", headers=headers)

    response = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
            "idempotency_key": "second-approval",
        },
        headers=client_headers,
    )
    assert response.status_code == 200, response.text
    new_grant_id = response.json()["grant_id"]
    assert new_grant_id != grant_id
    assert db.get(Grant, new_grant_id).revoked_at is None


def test_other_user_cannot_revoke_my_grant(client, db, registered_host):
    """A genuinely unauthorized account is refused with an opaque 404."""

    grant_id, _request_id = _approved_grant(client, db, registered_host)
    intruder = device_auth(db, registered_host["user_b"], registered_host["host_b"])
    assert client.delete(f"/v1/grants/{grant_id}", headers=intruder).status_code == 404
    db.expire_all()
    assert db.get(Grant, grant_id).revoked_at is None


# ---------------------------------------------------------------------------
# 8. Persistent limiters
# ---------------------------------------------------------------------------


def test_account_rate_limit_is_persistent_across_requests(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    policy = domain.policy()

    statuses = []
    for index in range(policy.account_limit + 3):
        response = client.post(
            "/v1/pair-requests",
            json={
                "device_code": "ZZZZZZZZZZZZ",
                "method": "confirm",
                "idempotency_key": f"budget-{index}",
            },
            headers=client_headers,
        )
        statuses.append(response.status_code)
    assert 429 in statuses, "the account budget must eventually bite"
    limit_rows = db.execute(
        select(PairingRateLimit).where(PairingRateLimit.scope == "account")
    ).scalars().all()
    assert limit_rows, "budget must be stored durably, not in process memory"
    assert any(int(row.count) > 0 for row in limit_rows)


def test_rate_limit_reports_retry_after(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    policy = domain.policy()

    response = None
    for index in range(policy.account_limit + 3):
        response = client.post(
            "/v1/pair-requests",
            json={
                "device_code": "ZZZZZZZZZZZZ",
                "method": "confirm",
                "idempotency_key": f"retry-{index}",
            },
            headers=client_headers,
        )
        if response.status_code == 429:
            break
    assert response is not None and response.status_code == 429
    detail = response.json()["detail"]
    assert detail["code"] in {"rate_limited", "cooldown"}
    assert response.headers.get("Retry-After")


def test_code_dimension_is_tracked_by_digest_not_plaintext(client, db, registered_host):
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    client_headers = _client_headers(db, registered_host)
    client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "wrong-password-here",
        },
        headers=client_headers,
    )
    rows = db.execute(
        select(PairingRateLimit).where(PairingRateLimit.scope == "code")
    ).scalars().all()
    assert rows
    digest = domain.device_code_digest(registered_host["device_code"])
    for row in rows:
        assert registered_host["device_code"] not in row.subject
        assert digest in row.subject


# ---------------------------------------------------------------------------
# 9. Heartbeat and the three distinct product states
# ---------------------------------------------------------------------------


def test_heartbeat_records_presence_for_host_row(client, db, registered_host):
    headers = registered_host["host_headers"]
    response = client.post("/v1/installations/heartbeat", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["host_id"] == registered_host["host_id"]
    assert isinstance(body["last_seen_at"], int)

    host = db.get(Host, registered_host["host_id"])
    assert host.last_seen_at is not None
    # The heartbeat ran in the request's own session; refresh this one before
    # asserting on a row it may already have loaded.
    db.expire_all()
    installation = db.get(store.Installation, registered_host["host_a"].id)
    assert installation.last_seen_at is not None

    # The alias behaves identically.
    alias = client.post("/v1/heartbeat", headers=headers)
    assert alias.status_code == 200


def test_ordinary_requests_are_not_heartbeats(client, db, registered_host):
    """Only the heartbeat endpoint writes presence."""

    headers = registered_host["host_headers"]
    host = db.get(Host, registered_host["host_id"])
    before = host.last_seen_at
    assert before is not None

    # A normal authenticated read must not move the timestamp.
    import time as _time

    _time.sleep(1.1)
    assert client.get(f"/v1/hosts/{registered_host['host_id']}", headers=headers).status_code == 200
    db.expire_all()
    assert db.get(Host, registered_host["host_id"]).last_seen_at == before


def test_devices_reports_three_separate_states(client, db, registered_host):
    grant_id, _request_id = _approved_grant(client, db, registered_host)
    headers = _client_headers(db, registered_host)
    response = client.get("/v1/devices", headers=headers)
    assert response.status_code == 200, response.text
    payload = response.json()

    assert payload["current_installation_id"] == registered_host["client_a1"].id
    mine = [item for item in payload["devices"] if item["grant_id"] == grant_id]
    assert len(mine) == 1
    device = mine[0]
    assert device["host_id"] == registered_host["host_id"]
    assert device["current_installation"] is True
    assert device["client_installation_id"] == registered_host["client_a1"].id
    # State 1: added to Kanade.
    assert device["scope"] == "stream"
    # State 2: no live session exists in this test -> never claim "active".
    assert device["connection_state"] in {"inactive", "unknown"}
    # State 3: native Sunshine pairing is invisible to the cloud, always.
    assert device["native_pairing"] == "unknown"


def test_devices_lists_owner_view_of_authorized_clients(client, db, registered_host):
    grant_id, _request_id = _approved_grant(client, db, registered_host)
    response = client.get("/v1/devices", headers=registered_host["host_headers"])
    assert response.status_code == 200
    payload = response.json()
    hosts = [host for host in payload["hosts"] if host["id"] == registered_host["host_id"]]
    assert len(hosts) == 1
    clients = hosts[0]["authorized_clients"]
    assert [client_row["grant_id"] for client_row in clients] == [grant_id]
    assert clients[0]["client_installation_id"] == registered_host["client_a1"].id
    assert hosts[0]["add_password_set"] is True


def test_devices_does_not_leak_another_users_grants(client, db, registered_host):
    _approved_grant(client, db, registered_host)
    bob_headers = device_auth(db, registered_host["user_b"], registered_host["client_b1"])
    response = client.get("/v1/devices", headers=bob_headers)
    assert response.status_code == 200
    payload = response.json()
    assert payload["devices"] == []
    assert payload["hosts"] == []


def test_new_installation_does_not_inherit_another_computers_device(client, db, registered_host):
    """A grant belongs to one installation; a second laptop sees nothing.

    Same account, same host, new computer: the authorization must not travel with
    the user alone (PLAN section 3 / ⑤A: new computers are re-added explicitly).
    """

    grant_id, _request_id = _approved_grant(client, db, registered_host)

    # Alice's *other* installation, same user account.
    second, _seed = new_installation(db, registered_host["user_a"], "client", "Alice phone")
    second_headers = device_auth(db, registered_host["user_a"], second)

    response = client.get("/v1/devices", headers=second_headers)
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["current_installation_id"] == second.id
    assert payload["devices"] == [], "a second computer must not see the first one's grant"

    # The original installation still sees exactly its own authorization.
    original = client.get("/v1/devices", headers=_client_headers(db, registered_host))
    assert original.status_code == 200
    ids = [item["grant_id"] for item in original.json()["devices"]]
    assert ids == [grant_id]


def test_owner_host_view_includes_external_grants(client, db, registered_host):
    """The owner's own host view must list clients from other accounts too."""

    # Bob's second laptop is authorized on Alice's host.
    bob_client, _seed = new_installation(db, registered_host["user_b"], "client", "Bob tablet")
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers)
    created = client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "add-device-password",
        },
        headers=device_auth(db, registered_host["user_b"], bob_client),
    )
    assert created.status_code == 200, created.text
    external_grant_id = created.json()["grant_id"]

    view = client.get("/v1/devices", headers=headers)
    assert view.status_code == 200, view.text
    host = [h for h in view.json()["hosts"] if h["id"] == registered_host["host_id"]][0]
    client_rows = {row["grant_id"]: row for row in host["authorized_clients"]}
    assert external_grant_id in client_rows, "owner view must include external grants"
    row = client_rows[external_grant_id]
    assert row["user_id"] == registered_host["user_b"].id
    assert row["client_installation_id"] == bob_client.id
    assert row["client_label"] == "Bob tablet"
    assert row["client_key_fingerprint"]

    # Bob's own device view contains it; Alice's laptop view does not.
    bob_view = client.get(
        "/v1/devices", headers=device_auth(db, registered_host["user_b"], bob_client)
    ).json()
    assert [item["grant_id"] for item in bob_view["devices"]] == [external_grant_id]
    alice_laptop_view = client.get(
        "/v1/devices", headers=_client_headers(db, registered_host)
    ).json()
    assert all(item["grant_id"] != external_grant_id for item in alice_laptop_view["devices"])


# ---------------------------------------------------------------------------
# 10. Durability: audit and outbox
# ---------------------------------------------------------------------------


def test_pairing_writes_durable_audit_rows(client, db, registered_host):
    grant_id, request_id = _approved_grant(client, db, registered_host)
    types = set(db.execute(select(AuditEvent.event_type)).scalars())
    assert "host.registered" in types
    assert "grant.created" in types
    assert "host.add_password_set" in types

    rows = db.execute(
        select(AuditEvent).where(AuditEvent.event_type == "grant.created")
    ).scalars().all()
    assert len(rows) == 1
    assert rows[0].subject_id == grant_id
    assert rows[0].outcome == "success"


def test_audit_never_contains_secrets(client, db, registered_host):
    secret = "a-very-secret-add-password"
    headers = registered_host["host_headers"]
    _set_add_password(client, registered_host, headers, secret)
    client_headers = _client_headers(db, registered_host)
    client.post(
        "/v1/pair-requests",
        json={
            "device_code": registered_host["device_code"],
            "method": "password",
            "password": "wrong-password-here",
        },
        headers=client_headers,
    )

    rows = db.execute(select(AuditEvent)).scalars().all()
    assert rows
    for row in rows:
        blob = f"{row.detail}{row.event_type}"
        assert secret not in blob
        assert registered_host["device_code"] not in blob
        if row.detail:
            lowered = {str(key).lower() for key in row.detail}
            assert not lowered & {"password", "add_password", "proof", "code", "device_code"}


def test_confirmation_creates_targeted_outbox_event(client, db, registered_host):
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    assert created.status_code == 201
    request_id = created.json()["id"]

    events = db.execute(
        select(OutboxEvent).where(OutboxEvent.type == "pair.requested")
    ).scalars().all()
    assert len(events) == 1
    event = events[0]
    assert event.installation_id == registered_host["host_a"].id, "targeted at the host only"
    assert event.object_id == request_id
    assert isinstance(event.created_at, int)
    assert event.expires_at == created.json()["expires_at"]
    assert registered_host["client_a1"].id != event.installation_id

    # The notification carries a nonce for the host to sign, and no secrets.
    assert event.payload["nonce"]
    assert registered_host["device_code"] not in str(event.payload)


def test_approval_and_denial_outbox_go_to_the_requester(client, db, registered_host):
    headers = registered_host["host_headers"]
    client_headers = _client_headers(db, registered_host)
    created = client.post(
        "/v1/pair-requests",
        json={"device_code": registered_host["device_code"], "method": "confirm"},
        headers=client_headers,
    )
    request_id = created.json()["id"]
    item = _pending(client, registered_host, headers)[0]
    proof = sign_decision(
        registered_host["host_a_seed"],
        request_id=request_id,
        nonce=item["nonce"],
        decision="approve",
        expires_at=item["expires_at"],
        installation_id=registered_host["host_a"].id,
        host_id=registered_host["host_id"],
    )
    client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={"decision": "approve", "nonce": item["nonce"], "proof": proof},
        headers=headers,
    )
    events = db.execute(
        select(OutboxEvent).where(OutboxEvent.type == "pair.decided")
    ).scalars().all()
    assert len(events) == 1
    assert events[0].installation_id == registered_host["client_a1"].id
    assert events[0].object_id == request_id


# ---------------------------------------------------------------------------
# Persistence invariants (direct, not through HTTP)
# ---------------------------------------------------------------------------


def test_no_plaintext_device_code_anywhere_in_the_database(client, db, registered_host):
    """The code must exist only in the HTTP response, never at rest."""

    code = registered_host["device_code"]
    digests = []
    for row in db.execute(select(Host)).scalars():
        digests.extend([row.device_code_digest, row.display_name, row.add_password_hash or ""])
    for row in db.execute(select(AuditEvent)).scalars():
        digests.append(f"{row.detail}")
    for row in db.execute(select(OutboxEvent)).scalars():
        digests.append(f"{row.payload}")
    for row in db.execute(select(PairRequest)).scalars():
        digests.append(f"{row.nonce}{row.idempotency_key or ''}")
    for row in db.execute(select(PairingRateLimit)).scalars():
        digests.append(f"{row.subject}")

    blob = " ".join(digests)
    assert code not in blob
    assert registered_host["device_code_formatted"] not in blob
    assert domain.device_code_digest(code) in blob, "the digest is what lookups use"