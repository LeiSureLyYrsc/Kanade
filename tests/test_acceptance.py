"""Black-box M1 acceptance suite (PLAN.md sections 3, 4 and the section 6 gate).

The M1 gate: *two users and two clients, cross tested; a wrong password, an
offline host, a denial, expiry, a replay and an authorization bypass must all
produce **no** grant*; the three product states (added to Kanade / connection
currently authorized / paired with Sunshine) stay separate; and a revoked grant
stops new leases.

Everything that matters for the gate goes through HTTP against the real
application on a disposable PostgreSQL schema (``client``) -- login, device
enrollment, host registration, both add flows, signed host decisions, devices,
sessions, leases, revocation and TURN signing.  Nothing is stubbed: the same
routers, SQL, constraints and Ed25519 checks that run in production run here.

The only non-HTTP seam is account provisioning: M1 is invite-only, so the
accounts are created through the same persistence call the administrator CLI
uses.  ``db`` is used for that and -- crucially -- for the *assertions* that a
refused attempt left no ``grants`` row behind (an HTTP 404 alone would not prove
absence).  All grant/request/session reads go through the fixture session, so a
bug that answers correctly but forgets to roll back is caught.

Native Sunshine pairing is deliberately **not** exercised: it is a manual,
two-machine step (``docs/lan-acceptance.md``) and Kanade must never claim to
know its outcome.  The suite asserts exactly that (``native_pairing`` is always
``unknown``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import pytest
from sqlalchemy import func, select

from kanade.domain import pairing as pairing_domain
from kanade.persistence import identity as identity_store
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.identity import Installation as InstallationRow
from kanade.persistence.pairing import AuditEvent, Grant, Host, OutboxEvent, PairRequest
from kanade.persistence.sessions import ConnectionSession, IceService, SessionTicket
from kanade.security import identity as sec

from tests.test_sessions import _legacy_coturn_service  # noqa: E402

ALICE_LOGIN = "alice@example.test"
ALICE_PASSWORD = "alice-account-password"
BOB_LOGIN = "bob@example.test"
BOB_PASSWORD = "bob-account-password"
ADMIN_LOGIN = "root@example.test"
ADMIN_PASSWORD = "root-account-password"

ADD_PASSWORD = "host-add-password-1"
WRONG_ADD_PASSWORD = "definitely-not-the-add-password"


# ---------------------------------------------------------------------------
# HTTP plumbing
# ---------------------------------------------------------------------------


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _detail_code(response) -> str:
    """The machine-readable code from the shared error envelope."""

    detail = response.json().get("detail")
    if isinstance(detail, dict):
        return str(detail.get("code"))
    return str(detail)


def _count(db, model) -> int:
    return int(db.execute(select(func.count()).select_from(model)).scalar_one())


def _grants(db) -> list[Grant]:
    db.expire_all()
    return list(db.execute(select(Grant).order_by(Grant.issued_at, Grant.id)).scalars())


def _active_grants(db) -> list[Grant]:
    db.expire_all()
    return list(
        db.execute(select(Grant).where(Grant.revoked_at.is_(None)).order_by(Grant.id)).scalars()
    )


def _grant(db, grant_id: str) -> Grant:
    db.expire_all()
    row = db.get(Grant, grant_id)
    assert row is not None, f"grant {grant_id} is missing"
    return row


def _request_row(db, request_id: str) -> PairRequest:
    db.expire_all()
    row = db.get(PairRequest, request_id)
    assert row is not None, f"pair request {request_id} is missing"
    return row


def _session_row(db, session_id: str) -> ConnectionSession:
    db.expire_all()
    row = db.get(ConnectionSession, session_id)
    assert row is not None, f"session {session_id} is missing"
    return row


def _host_row(db, host_id: str) -> Host:
    db.expire_all()
    row = db.get(Host, host_id)
    assert row is not None, f"host {host_id} is missing"
    return row


def _installations_for(db, user_id: str) -> list[InstallationRow]:
    db.expire_all()
    return list(
        db.execute(
            select(InstallationRow)
            .where(InstallationRow.owner_id == user_id)
            .order_by(InstallationRow.created_at)
        ).scalars()
    )


def _host_entry(devices_payload: dict, host_id: str) -> dict:
    matches = [row for row in devices_payload["hosts"] if row["id"] == host_id]
    assert len(matches) == 1, f"expected exactly one host {host_id}, got {len(matches)}"
    return matches[0]


def _device_entry(devices_payload: dict, grant_id: str) -> dict:
    matches = [row for row in devices_payload["devices"] if row["grant_id"] == grant_id]
    assert len(matches) == 1, f"expected exactly one device for {grant_id}, got {len(matches)}"
    return matches[0]


# ---------------------------------------------------------------------------
# Actors
# ---------------------------------------------------------------------------


@dataclass
class Account:
    user_id: str
    login: str
    user_token: str
    refresh_token: str

    @property
    def headers(self) -> dict[str, str]:
        return _bearer(self.user_token)


@dataclass
class Device:
    """One enrolled installation plus the private seed it proved possession of."""

    id: str
    role: str
    label: str
    public_key: str
    private_key: str
    access_token: str
    owner_id: str

    @property
    def headers(self) -> dict[str, str]:
        return _bearer(self.access_token)


@dataclass
class HostHandle:
    id: str
    display_name: str
    device_code: str
    installation: Device
    online: bool


@dataclass
class World:
    alice: Account
    bob: Account
    alice_host: HostHandle
    bob_host: HostHandle
    offline_host: HostHandle
    alice_client: Device
    alice_second_client: Device
    bob_client: Device


def _provision(db, login: str, password: str, *, role: str = "user"):
    """Create an invite-only account (the administrator CLI path)."""

    user = identity_store.create_user(
        db, login=login, password=password, display_name=login, role=role
    )
    db.commit()
    return user


def _login(client, login: str, password: str) -> dict:
    response = client.post("/v1/auth/login", json={"login": login, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


def _register_account(db, client, login: str, password: str, *, role: str = "user") -> Account:
    user = _provision(db, login, password, role=role)
    tokens = _login(client, login, password)
    assert tokens["user"]["id"] == user.id
    return Account(
        user_id=tokens["user"]["id"],
        login=login,
        user_token=tokens["access_token"],
        refresh_token=tokens["refresh_token"],
    )


def _enroll(client, user_token: str, *, role: str, label: str) -> Device:
    """Enroll a fresh Ed25519 identity through ``/installations`` (real proof)."""

    public_key, private_key = sec.build_keypair()
    challenge = client.post(
        "/v1/installations/challenge",
        json={"role": role, "public_key": public_key, "label": label},
        headers=_bearer(user_token),
    )
    assert challenge.status_code == 200, challenge.text
    body = challenge.json()
    assert body["purpose"] == "enrollment"
    assert body["role"] == role
    assert body["public_key"] == public_key

    proof = sec.sign_message(private_key, body["canonical_message"].encode("utf-8"))
    created = client.post(
        "/v1/installations",
        json={"challenge_id": body["challenge_id"], "proof": proof},
        headers=_bearer(user_token),
    )
    assert created.status_code == 201, created.text
    payload = created.json()
    assert payload["created"] is True
    installation = payload["installation"]
    tokens = payload["tokens"]
    assert installation["role"] == role
    assert installation["public_key"] == public_key
    assert installation["label"] == label
    assert installation["revoked_at"] is None
    assert tokens["installation"]["id"] == installation["id"]
    return Device(
        id=installation["id"],
        role=role,
        label=label,
        public_key=public_key,
        private_key=private_key,
        access_token=tokens["access_token"],
        owner_id=installation["owner_id"],
    )


def _register_host(client, installation: Device, display_name: str, *, heartbeat: bool) -> HostHandle:
    response = client.post(
        "/v1/hosts",
        json={"display_name": display_name},
        headers=installation.headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["device_code"]
    if heartbeat:
        beat = client.post("/v1/installations/heartbeat", headers=installation.headers)
        assert beat.status_code == 200, beat.text
        assert beat.json()["host_id"] == body["host"]["id"]
    return HostHandle(
        id=body["host"]["id"],
        display_name=display_name,
        device_code=body["device_code"],
        installation=installation,
        online=heartbeat,
    )


def _set_add_password(client, host: HostHandle, password: str = ADD_PASSWORD) -> dict:
    response = client.put(
        f"/v1/hosts/{host.id}/add-password",
        json={"password": password},
        headers=host.installation.headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _pair_with_password(
    client,
    installation: Device,
    host: HostHandle,
    *,
    password: str = ADD_PASSWORD,
    idempotency_key: str | None = None,
):
    payload: dict[str, object] = {
        "device_code": host.device_code,
        "method": "password",
        "password": password,
    }
    if idempotency_key is not None:
        payload["idempotency_key"] = idempotency_key
    return client.post("/v1/pair-requests", json=payload, headers=installation.headers)


def _request_confirmation(client, installation: Device, host: HostHandle):
    return client.post(
        "/v1/pair-requests",
        json={"device_code": host.device_code, "method": "confirm"},
        headers=installation.headers,
    )


def _pending_requests(client, host: HostHandle, state: str = "pending") -> list[dict]:
    response = client.get(
        f"/v1/hosts/{host.id}/pair-requests",
        params={"state": state},
        headers=host.installation.headers,
    )
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _decision_proof(
    private_key: str,
    *,
    host: HostHandle,
    item: dict,
    decision: str = "approve",
    nonce: str | None = None,
) -> str:
    """Sign exactly the bytes the host companion signs (shared canonical format)."""

    message = sec.decision_message(
        request_id=item["id"],
        nonce=item["nonce"] if nonce is None else nonce,
        decision=decision,
        expires_at=int(item["expires_at"]),
        installation_id=host.installation.id,
        host_id=host.id,
    )
    return sec.sign_message(private_key, message.encode("utf-8"))


def _decide(
    client,
    host: HostHandle,
    item: dict,
    *,
    decision: str = "approve",
    private_key: str | None = None,
    nonce: str | None = None,
):
    sent_nonce = item["nonce"] if nonce is None else nonce
    payload = {
        "decision": decision,
        "nonce": sent_nonce,
        "proof": _decision_proof(
            private_key or host.installation.private_key,
            host=host,
            item=item,
            decision=decision,
            nonce=nonce,
        ),
    }
    return client.post(
        f"/v1/pair-requests/{item['id']}/decision",
        json=payload,
        headers=host.installation.headers,
    )


class Clock:
    """Replaceable ``now_seconds``: real time plus a controllable offset."""

    def __init__(self) -> None:
        self.offset = 0

    def __call__(self) -> int:
        return int(time.time()) + self.offset

    def advance(self, seconds: int) -> None:
        self.offset += int(seconds)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def world(client, db) -> World:
    """Two users, two signed hosts plus one deliberately offline host, three clients.

    Built exclusively through the HTTP surface apart from account provisioning:
    every installation key is generated here and proven by a real signature.
    """

    alice = _register_account(db, client, ALICE_LOGIN, ALICE_PASSWORD)
    bob = _register_account(db, client, BOB_LOGIN, BOB_PASSWORD)

    alice_host_install = _enroll(client, alice.user_token, role="host", label="Alice host agent")
    alice_client = _enroll(client, alice.user_token, role="client", label="Alice laptop")
    alice_second_client = _enroll(
        client, alice.user_token, role="client", label="Alice spare laptop"
    )
    offline_install = _enroll(client, alice.user_token, role="host", label="Alice offline agent")
    bob_host_install = _enroll(client, bob.user_token, role="host", label="Bob host agent")
    bob_client = _enroll(client, bob.user_token, role="client", label="Bob laptop")

    alice_host = _register_host(client, alice_host_install, "Alice desktop", heartbeat=True)
    bob_host = _register_host(client, bob_host_install, "Bob desktop", heartbeat=True)
    offline_host = _register_host(client, offline_install, "Alice offline box", heartbeat=False)

    _set_add_password(client, alice_host)
    _set_add_password(client, bob_host)
    _set_add_password(client, offline_host)

    return World(
        alice=alice,
        bob=bob,
        alice_host=alice_host,
        bob_host=bob_host,
        offline_host=offline_host,
        alice_client=alice_client,
        alice_second_client=alice_second_client,
        bob_client=bob_client,
    )


@pytest.fixture
def pairing_clock(monkeypatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(pairing_domain, "now_seconds", clock)
    return clock


@pytest.fixture
def session_clock(monkeypatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(sessions_repo, "now_seconds", clock)
    return clock


# ---------------------------------------------------------------------------
# 1. Login and device registration
# ---------------------------------------------------------------------------


def test_login_and_device_enrollment_are_separate_steps(client, db, world):
    """A password login is not a device; enrollment is what binds a key."""

    me = client.get("/v1/auth/me", headers=world.alice.headers)
    assert me.status_code == 200, me.text
    assert me.json()["installation"] is None
    assert me.json()["user"]["id"] == world.alice.user_id

    # A plain account token cannot perform device actions, and no token at all
    # is a 401 rather than a 403.
    assert client.get("/v1/devices").status_code == 401
    plain = client.get("/v1/devices", headers=world.alice.headers)
    assert plain.status_code == 403
    assert _detail_code(plain) == "device_required"

    before = len(_installations_for(db, world.alice.user_id))
    installation = _enroll(client, world.alice.user_token, role="client", label="Alice third laptop")
    assert len(_installations_for(db, world.alice.user_id)) == before + 1
    assert installation.owner_id == world.alice.user_id

    device_me = client.get("/v1/auth/me", headers=installation.headers)
    assert device_me.status_code == 200
    assert device_me.json()["installation"]["id"] == installation.id
    assert device_me.json()["token"]["type"] == "device"

    # Host registration belongs to host-role installations only.
    forbidden = client.post(
        "/v1/hosts", json={"display_name": "not a host"}, headers=installation.headers
    )
    assert forbidden.status_code == 403
    assert _detail_code(forbidden) == "forbidden"

    # Revoking the installation kills its device token but not the account token.
    revoked = client.delete(f"/v1/installations/{installation.id}", headers=world.alice.headers)
    assert revoked.status_code == 204
    dead = client.get("/v1/auth/me", headers=installation.headers)
    assert dead.status_code == 401
    assert _detail_code(dead) == "installation_revoked"
    assert client.get("/v1/auth/me", headers=world.alice.headers).status_code == 200


def test_enrollment_challenge_is_single_use_and_requires_the_private_key(client, db, world):
    public_key, private_key = sec.build_keypair()
    challenge = client.post(
        "/v1/installations/challenge",
        json={"role": "client", "public_key": public_key, "label": "late arrival"},
        headers=world.bob.headers,
    )
    assert challenge.status_code == 200, challenge.text
    body = challenge.json()
    before = len(_installations_for(db, world.bob.user_id))

    # A valid signature by *another* key must not enroll this public key.
    _other_public, other_private = sec.build_keypair()
    forged = client.post(
        "/v1/installations",
        json={
            "challenge_id": body["challenge_id"],
            "proof": sec.sign_message(other_private, body["canonical_message"].encode("utf-8")),
        },
        headers=world.bob.headers,
    )
    assert forged.status_code == 400
    assert _detail_code(forged) == "proof_invalid"
    assert len(_installations_for(db, world.bob.user_id)) == before

    # A bad proof counts against the challenge, so a fresh one is needed; that
    # also proves the failed attempt burned nothing but a counter.
    fresh = client.post(
        "/v1/installations/challenge",
        json={"role": "client", "public_key": public_key, "label": "late arrival"},
        headers=world.bob.headers,
    )
    assert fresh.status_code == 200, fresh.text
    fresh_body = fresh.json()
    proof = sec.sign_message(private_key, fresh_body["canonical_message"].encode("utf-8"))
    payload = {"challenge_id": fresh_body["challenge_id"], "proof": proof}
    created = client.post("/v1/installations", json=payload, headers=world.bob.headers)
    assert created.status_code == 201, created.text
    assert len(_installations_for(db, world.bob.user_id)) == before + 1

    replay = client.post("/v1/installations", json=payload, headers=world.bob.headers)
    assert replay.status_code == 400
    assert _detail_code(replay) == "challenge_used"
    assert len(_installations_for(db, world.bob.user_id)) == before + 1


# ---------------------------------------------------------------------------
# 2. Add flow one: device code + add-device password
# ---------------------------------------------------------------------------


def test_password_pairing_creates_one_grant_bound_to_the_full_triple(client, db, world):
    before_hosts = _count(db, Host)
    response = _pair_with_password(client, world.alice_client, world.alice_host)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["state"] == "approved"
    assert body["grant_id"]
    assert body["host_id"] == world.alice_host.id
    assert body["method"] == "password"
    assert "nonce" not in body or body["nonce"] is None

    grants = _grants(db)
    assert len(grants) == 1, "a single approval must leave exactly one grant row"
    grant = grants[0]
    assert grant.id == body["grant_id"]
    assert (grant.host_id, grant.user_id, grant.client_installation_id) == (
        world.alice_host.id,
        world.alice.user_id,
        world.alice_client.id,
    )
    assert grant.scope == "stream"
    assert grant.revoked_at is None
    assert grant.source_request_id == body["id"]

    # Host metadata answers "is a password set" and never echoes the code or hash.
    host_view = client.get(
        f"/v1/hosts/{world.alice_host.id}", headers=world.alice_host.installation.headers
    )
    assert host_view.status_code == 200
    payload = host_view.json()
    assert payload["add_password_set"] is True
    assert payload["online"] is True
    assert "device_code" not in payload
    assert "add_password_hash" not in payload
    assert world.alice_host.device_code not in host_view.text

    stored = _host_row(db, world.alice_host.id)
    assert stored.device_code_digest != world.alice_host.device_code
    assert ADD_PASSWORD not in (stored.add_password_hash or "")
    assert sec.verify_password(stored.add_password_hash or "", ADD_PASSWORD)

    # The devices view separates added / connected / native pairing.
    devices = client.get("/v1/devices", headers=world.alice_client.headers).json()
    assert devices["current_installation_id"] == world.alice_client.id
    entry = _device_entry(devices, grant.id)
    assert entry["connection_state"] == "unknown", "no session yet -> no connection claim"
    assert entry["lease_until"] is None
    assert entry["native_pairing"] == "unknown"
    assert entry["current_installation"] is True
    assert entry["host_display_name"] == "Alice desktop"

    host_entry = _host_entry(devices, world.alice_host.id)
    assert [row["grant_id"] for row in host_entry["authorized_clients"]] == [grant.id]
    assert host_entry["active_grants"] == 1
    assert host_entry["online"] is True
    assert _host_entry(devices, world.offline_host.id)["online"] is False

    # Registering the same host installation twice is refused, not duplicated.
    again = client.post(
        "/v1/hosts",
        json={"display_name": "Alice desktop"},
        headers=world.alice_host.installation.headers,
    )
    assert again.status_code == 409
    assert _detail_code(again) == "host_exists"
    assert _count(db, Host) == before_hosts


def test_bad_password_and_unknown_code_are_indistinguishable_and_create_no_grant(
    client, db, world
):
    wrong = _pair_with_password(
        client, world.alice_client, world.alice_host, password=WRONG_ADD_PASSWORD
    )
    unknown = client.post(
        "/v1/pair-requests",
        json={"device_code": "ZZZZZZZZZZZZ", "method": "password", "password": ADD_PASSWORD},
        headers=world.alice_client.headers,
    )
    assert wrong.status_code == 404
    assert unknown.status_code == 404
    assert _detail_code(wrong) == "pair_unavailable"
    assert wrong.json() == unknown.json(), "the API must not be an existence oracle"
    assert _grants(db) == []
    assert _count(db, PairRequest) == 0, "a refused attempt must not leave a request row"

    # Brute force is opaque and, once exhausted, the *correct* password is refused too.
    limit = pairing_domain.policy().password_fail_limit
    for _ in range(limit - 1):
        assert (
            _pair_with_password(
                client, world.alice_client, world.alice_host, password=WRONG_ADD_PASSWORD
            ).status_code
            == 404
        )
    locked = _pair_with_password(client, world.alice_client, world.alice_host)
    assert locked.status_code == 404
    assert locked.json() == wrong.json()
    assert _grants(db) == []


def test_offline_host_cannot_issue_a_grant_on_either_add_flow(client, db, world):
    # Password path: the grant would be minted immediately, so an absent host is fatal.
    denied = _pair_with_password(client, world.alice_client, world.offline_host)
    assert denied.status_code == 404
    assert _detail_code(denied) == "pair_unavailable"
    assert _grants(db) == []

    # Confirm path: the request may wait, but the *approval* must not mint offline.
    created = _request_confirmation(client, world.alice_second_client, world.offline_host)
    assert created.status_code == 201, created.text
    request_id = created.json()["id"]
    assert created.json()["state"] == "pending"
    item = _pending_requests(client, world.offline_host)[0]
    assert item["id"] == request_id

    offline_approval = _decide(client, world.offline_host, item)
    assert offline_approval.status_code == 409
    assert _detail_code(offline_approval) == "host_offline"
    assert _grants(db) == []
    assert _request_row(db, request_id).state == "pending"

    # Presence arrives; the same still-pending request can now be approved.
    beat = client.post("/v1/installations/heartbeat", headers=world.offline_host.installation.headers)
    assert beat.status_code == 200
    approved = _decide(client, world.offline_host, item)
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "approved"
    grants = _grants(db)
    assert len(grants) == 1
    assert grants[0].client_installation_id == world.alice_second_client.id
    assert grants[0].host_id == world.offline_host.id


def test_same_user_second_installation_gets_its_own_grant_and_cannot_borrow(
    client, db, world
):
    first = _pair_with_password(client, world.alice_client, world.alice_host)
    second = _pair_with_password(client, world.alice_second_client, world.alice_host)
    assert first.status_code == second.status_code == 200
    first_grant = first.json()["grant_id"]
    second_grant = second.json()["grant_id"]
    assert first_grant != second_grant

    rows = _grants(db)
    assert len(rows) == 2
    assert {row.client_installation_id for row in rows} == {
        world.alice_client.id,
        world.alice_second_client.id,
    }
    assert len(_active_grants(db)) == 2

    # ``/devices`` lists only grants usable by *the calling installation*; a
    # second computer must not inherit what the first one was granted.
    first_view = client.get("/v1/devices", headers=world.alice_client.headers).json()
    assert [row["grant_id"] for row in first_view["devices"]] == [first_grant]
    assert first_view["devices"][0]["client_installation_id"] == world.alice_client.id
    assert first_view["devices"][0]["current_installation"] is True

    second_view = client.get("/v1/devices", headers=world.alice_second_client.headers).json()
    assert [row["grant_id"] for row in second_view["devices"]] == [second_grant]
    assert second_view["devices"][0]["client_installation_id"] == world.alice_second_client.id

    # The owner's host view, however, is the full authorization audit and lists
    # both installations side by side.
    owner_host = _host_entry(first_view, world.alice_host.id)
    assert {row["grant_id"] for row in owner_host["authorized_clients"]} == {
        first_grant,
        second_grant,
    }
    assert {
        row["client_installation_id"] for row in owner_host["authorized_clients"]
    } == {world.alice_client.id, world.alice_second_client.id}
    assert owner_host["active_grants"] == 2

    # A grant is usable only by the installation it was issued to...
    crossed = client.post(
        "/v1/sessions", json={"grant_id": second_grant}, headers=world.alice_client.headers
    )
    assert crossed.status_code == 403
    assert _detail_code(crossed) == "grant_not_bound_to_installation"
    # ...and only by the account it was issued to.
    foreign = client.post(
        "/v1/sessions", json={"grant_id": first_grant}, headers=world.bob_client.headers
    )
    assert foreign.status_code == 403
    assert _detail_code(foreign) == "grant_not_owned"
    assert _count(db, ConnectionSession) == 0


# ---------------------------------------------------------------------------
# 3. Add flow two: device code + signed host confirmation
# ---------------------------------------------------------------------------


def test_confirm_pairing_requires_a_valid_signed_host_decision(client, db, world):
    created = _request_confirmation(client, world.alice_client, world.alice_host)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["state"] == "pending"
    assert body["grant_id"] is None
    assert "nonce" not in body or body["nonce"] is None, "the requester never receives the nonce"
    request_id = body["id"]

    # The host's pending view is the offline-recovery snapshot: identity + nonce.
    item = _pending_requests(client, world.alice_host)[0]
    assert item["id"] == request_id
    assert item["nonce"]
    assert item["requester_login"] == ALICE_LOGIN
    assert item["client_installation_id"] == world.alice_client.id
    assert item["client_label"] == "Alice laptop"
    assert (
        item["client_key_fingerprint"]
        == sec.public_key_fingerprint(world.alice_client.public_key)[:16]
    )

    requester_view = client.get(
        f"/v1/pair-requests/{request_id}", headers=world.alice_client.headers
    )
    assert requester_view.status_code == 200
    assert requester_view.json()["state"] == "pending"
    assert requester_view.json()["nonce"] is None

    # A signature by a key that is not the host installation proves nothing.
    _other_public, other_private = sec.build_keypair()
    forged = _decide(client, world.alice_host, item, private_key=other_private)
    assert forged.status_code == 403
    assert _detail_code(forged) == "invalid_proof"
    assert _grants(db) == []

    # A signature over a stale notification (wrong nonce) is refused before minting.
    stale = _decide(client, world.alice_host, item, nonce="stale-notification-nonce")
    assert stale.status_code == 409
    assert _detail_code(stale) == "stale_request"
    assert _grants(db) == []
    assert _request_row(db, request_id).state == "pending"


def test_signed_approval_creates_one_grant_and_later_approvals_reuse_it(
    client, db, world, pairing_clock
):
    created = _request_confirmation(client, world.alice_client, world.alice_host)
    assert created.status_code == 201
    request_id = created.json()["id"]
    item = _pending_requests(client, world.alice_host)[0]

    approved = _decide(client, world.alice_host, item)
    assert approved.status_code == 200, approved.text
    payload = approved.json()
    assert payload["state"] == "approved"
    assert payload["decided_at"] is not None
    assert payload["grant_id"]

    grants = _grants(db)
    assert len(grants) == 1
    assert grants[0].source_request_id == request_id
    assert _request_row(db, request_id).state == "approved"

    replay = _decide(client, world.alice_host, item)
    assert replay.status_code == 409
    assert _detail_code(replay) == "request_conflict"
    assert len(_grants(db)) == 1, "a replayed decision must never mint a second grant"

    # A brand-new approval for the same (host, user, installation) triple must
    # reuse the single active grant rather than stack a second one.
    pairing_clock.advance(pairing_domain.policy().cooldown_seconds + 1)
    second = _request_confirmation(client, world.alice_client, world.alice_host)
    assert second.status_code == 201, second.text
    second_item = _pending_requests(client, world.alice_host)[0]
    assert second_item["id"] == second.json()["id"]
    second_approval = _decide(client, world.alice_host, second_item)
    assert second_approval.status_code == 200, second_approval.text
    assert second_approval.json()["grant_id"] == payload["grant_id"]
    assert len(_grants(db)) == 1
    # ...but it is recorded as its own request, so the audit trail stays honest.
    assert _request_row(db, second.json()["id"]).state == "approved"


def test_denied_request_creates_no_grant_and_cannot_be_approved_later(client, db, world):
    created = _request_confirmation(client, world.alice_client, world.alice_host)
    assert created.status_code == 201
    request_id = created.json()["id"]
    item = _pending_requests(client, world.alice_host)[0]

    denied = _decide(client, world.alice_host, item, decision="deny")
    assert denied.status_code == 200, denied.text
    assert denied.json()["state"] == "denied"
    assert denied.json()["grant_id"] is None
    assert _grants(db) == []
    assert _request_row(db, request_id).state == "denied"

    late = _decide(client, world.alice_host, item)
    assert late.status_code == 409
    assert _detail_code(late) == "request_conflict"
    assert _grants(db) == []

    devices = client.get("/v1/devices", headers=world.alice_client.headers).json()
    assert devices["devices"] == []
    assert _host_entry(devices, world.alice_host.id)["authorized_clients"] == []


def test_expired_request_cannot_be_approved_and_is_recorded_as_expired(
    client, db, world, pairing_clock
):
    created = _request_confirmation(client, world.alice_client, world.alice_host)
    assert created.status_code == 201
    request_id = created.json()["id"]
    item = _pending_requests(client, world.alice_host)[0]
    assert int(item["expires_at"]) > int(time.time())

    pairing_clock.advance(int(item["expires_at"]) - int(time.time()) + 5)
    late = _decide(client, world.alice_host, item)
    assert late.status_code == 410, late.text
    assert _detail_code(late) == "request_expired"
    assert _grants(db) == []
    assert _request_row(db, request_id).state == "expired"
    assert _pending_requests(client, world.alice_host) == []


# ---------------------------------------------------------------------------
# 4. Isolation: other users, other installations, wrong roles
# ---------------------------------------------------------------------------


def test_other_users_and_installations_cannot_read_or_decide(client, db, world):
    created = _request_confirmation(client, world.alice_client, world.alice_host)
    assert created.status_code == 201
    request_id = created.json()["id"]
    item = _pending_requests(client, world.alice_host)[0]

    bob_headers = world.bob_client.headers
    # Not the requester, not the target host: opaque 404 on every read.
    assert client.get(f"/v1/pair-requests/{request_id}", headers=bob_headers).status_code == 404
    assert (
        client.get(f"/v1/hosts/{world.alice_host.id}/pair-requests", headers=bob_headers).status_code
        == 404
    )
    assert (
        client.get(f"/v1/hosts/{world.alice_host.id}", headers=bob_headers).status_code == 404
    )

    # Bob's *host* installation is not the host this request belongs to.
    foreign_decision = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={
            "decision": "approve",
            "nonce": item["nonce"],
            "proof": sec.b64encode(bytes(64)),
        },
        headers=world.bob_host.installation.headers,
    )
    assert foreign_decision.status_code == 404

    # Alice's second client is the same account but a different installation.
    assert (
        client.get(f"/v1/pair-requests/{request_id}", headers=world.alice_second_client.headers).status_code
        == 404
    )

    # The requesting client holds a valid key but is not the host: 404, not 403.
    self_approval = client.post(
        f"/v1/pair-requests/{request_id}/decision",
        json={
            "decision": "approve",
            "nonce": item["nonce"],
            "proof": sec.sign_message(
                world.alice_client.private_key,
                sec.decision_message(
                    request_id=request_id,
                    nonce=item["nonce"],
                    decision="approve",
                    expires_at=int(item["expires_at"]),
                    installation_id=world.alice_client.id,
                    host_id=world.alice_host.id,
                ).encode("utf-8"),
            ),
        },
        headers=world.alice_client.headers,
    )
    assert self_approval.status_code == 404

    # A host installation cannot act as a pairing client.
    as_client = client.post(
        "/v1/pair-requests",
        json={"device_code": world.alice_host.device_code, "method": "confirm"},
        headers=world.alice_host.installation.headers,
    )
    assert as_client.status_code == 403
    assert _detail_code(as_client) == "forbidden"

    assert _grants(db) == []
    assert _request_row(db, request_id).state == "pending"


def test_cross_user_pairing_binds_to_the_caller_and_never_shares_grants(client, db, world):
    # Bob knows Alice's device code and add-password; the grant must still be his.
    bob_response = _pair_with_password(client, world.bob_client, world.alice_host)
    assert bob_response.status_code == 200, bob_response.text
    bob_grant_id = bob_response.json()["grant_id"]
    bob_grant = _grant(db, bob_grant_id)
    assert (
        bob_grant.user_id,
        bob_grant.client_installation_id,
        bob_grant.host_id,
    ) == (world.bob.user_id, world.bob_client.id, world.alice_host.id)

    alice_response = _pair_with_password(client, world.alice_client, world.alice_host)
    alice_grant_id = alice_response.json()["grant_id"]
    assert alice_grant_id != bob_grant_id
    assert len(_grants(db)) == 2

    # Alice (host owner) sees both authorizations on her host...
    alice_devices = client.get("/v1/devices", headers=world.alice_client.headers).json()
    assert [row["grant_id"] for row in alice_devices["devices"]] == [alice_grant_id]
    authorized = {
        row["grant_id"]: row
        for row in _host_entry(alice_devices, world.alice_host.id)["authorized_clients"]
    }
    assert set(authorized) == {alice_grant_id, bob_grant_id}
    assert authorized[bob_grant_id]["client_installation_id"] == world.bob_client.id
    assert authorized[bob_grant_id]["user_id"] == world.bob.user_id
    assert authorized[bob_grant_id]["client_label"] == "Bob laptop"

    # Alice's *second* computer holds no grant on this host, so it sees none --
    # even though the same account owns the host above.
    second_view = client.get("/v1/devices", headers=world.alice_second_client.headers).json()
    assert second_view["devices"] == []
    assert _host_entry(second_view, world.alice_host.id)["active_grants"] == 2

    # ...while Bob only sees his own grant as a device, and the only host he owns
    # is his own (he cannot see Alice's host at all).
    bob_devices = client.get("/v1/devices", headers=world.bob_client.headers).json()
    assert [row["grant_id"] for row in bob_devices["devices"]] == [bob_grant_id]
    assert bob_devices["devices"][0]["current_installation"] is True
    assert bob_devices["devices"][0]["host_display_name"] == "Alice desktop"
    assert [row["id"] for row in bob_devices["hosts"]] == [world.bob_host.id]
    assert _host_entry(bob_devices, world.bob_host.id)["authorized_clients"] == []

    # Bob cannot revoke Alice's grant; the host owner may revoke from *any* of
    # their own installations (that is host management, not grant inheritance).
    assert (
        client.delete(f"/v1/grants/{alice_grant_id}", headers=world.bob_client.headers).status_code
        == 404
    )
    revoked = client.delete(
        f"/v1/grants/{bob_grant_id}", headers=world.alice_second_client.headers
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["already_revoked"] is False
    assert {row.id for row in _active_grants(db)} == {alice_grant_id}

    # Bob may also drop the authorization from his own installation.
    bob_self_revoke = client.delete(
        f"/v1/grants/{bob_grant_id}", headers=world.bob_client.headers
    )
    assert bob_self_revoke.status_code == 200
    assert bob_self_revoke.json()["already_revoked"] is True


# ---------------------------------------------------------------------------
# 5. Idempotency and duplicate suppression across revocation
# ---------------------------------------------------------------------------


def test_idempotent_replay_after_revocation_mints_no_second_grant(client, db, world):
    key = "acceptance-password-1"
    first = _pair_with_password(client, world.alice_client, world.alice_host, idempotency_key=key)
    assert first.status_code == 200, first.text
    first_body = first.json()
    grant_id = first_body["grant_id"]
    assert len(_grants(db)) == 1

    revoked = client.delete(
        f"/v1/grants/{grant_id}", headers=world.alice_host.installation.headers
    )
    assert revoked.status_code == 200
    assert revoked.json()["already_revoked"] is False

    # The replayed key returns the recorded outcome, not a fresh grant.
    replay = _pair_with_password(client, world.alice_client, world.alice_host, idempotency_key=key)
    assert replay.status_code == 200, replay.text
    assert replay.json()["id"] == first_body["id"]
    # The request's own history is immutable -- it *was* approved -- but a
    # revoked grant is not reported as usable, so ``grant_id`` reads back null.
    assert replay.json()["state"] == "approved"
    assert replay.json()["grant_id"] is None, "a revoked grant must not look active on replay"
    rows = _grants(db)
    assert len(rows) == 1
    assert rows[0].id == grant_id
    assert rows[0].revoked_at is not None
    assert _active_grants(db) == []

    # A genuinely new attempt is allowed and creates exactly one new row.
    fresh = _pair_with_password(
        client, world.alice_client, world.alice_host, idempotency_key="acceptance-password-2"
    )
    assert fresh.status_code == 200, fresh.text
    assert fresh.json()["grant_id"] != grant_id
    assert len(_grants(db)) == 2
    assert len(_active_grants(db)) == 1

    fresh_replay = _pair_with_password(
        client, world.alice_client, world.alice_host, idempotency_key="acceptance-password-2"
    )
    assert fresh_replay.status_code == 200
    assert fresh_replay.json()["grant_id"] == fresh.json()["grant_id"]
    assert len(_grants(db)) == 2


def test_two_simultaneous_approvals_create_exactly_one_grant(client, db, world):
    """Double decision: one wins, one loses, exactly one grant row exists.

    Two independent HTTP clients (never one client shared across threads) race on
    the same signed approval.  The conditional ``pending -> approved`` update is
    the guard, so the loser must get a conflict instead of a second grant.
    """

    from fastapi.testclient import TestClient

    from kanade.main import app

    created = _request_confirmation(client, world.bob_client, world.bob_host)
    assert created.status_code == 201
    item = _pending_requests(client, world.bob_host)[0]
    payload = {
        "decision": "approve",
        "nonce": item["nonce"],
        "proof": _decision_proof(
            world.bob_host.installation.private_key, host=world.bob_host, item=item
        ),
    }
    barrier = threading.Barrier(2, timeout=30)

    def attempt() -> int:
        with TestClient(app) as http:
            barrier.wait()
            response = http.post(
                f"/v1/pair-requests/{item['id']}/decision",
                json=payload,
                headers=world.bob_host.installation.headers,
            )
            return response.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt) for _ in range(2)]
        statuses = sorted(future.result() for future in futures)

    assert statuses == [200, 409], statuses
    grants = _grants(db)
    assert len(grants) == 1
    assert grants[0].client_installation_id == world.bob_client.id
    assert _request_row(db, item["id"]).state == "approved"


# ---------------------------------------------------------------------------
# 6. Sessions: current connection state, renewal, revocation, expiry
# ---------------------------------------------------------------------------


def test_session_revoke_closes_the_connection_and_stops_renewal(client, db, world):
    paired = _pair_with_password(client, world.alice_client, world.alice_host)
    assert paired.status_code == 200
    grant_id = paired.json()["grant_id"]

    offered = client.post(
        "/v1/sessions",
        json={"grant_id": grant_id, "route_class": "direct"},
        headers=world.alice_client.headers,
    )
    assert offered.status_code == 201, offered.text
    session = offered.json()["session"]
    session_id = session["id"]
    assert session["state"] == "offered"
    assert session["lease_until"] is None
    assert offered.json()["expires_at"] == session["offered_until"]
    assert session["route_class"] == "direct"

    # Only the grant's host installation may accept.
    client_accept = client.post(
        f"/v1/sessions/{session_id}/accept", headers=world.alice_client.headers
    )
    assert client_accept.status_code == 403
    assert _detail_code(client_accept) == "not_host_owner"

    accepted = client.post(
        f"/v1/sessions/{session_id}/accept", headers=world.alice_host.installation.headers
    )
    assert accepted.status_code == 200, accepted.text
    accepted_body = accepted.json()
    assert accepted_body["role"] == "host"
    assert accepted_body["ticket"]
    assert accepted_body["ticket_expires_at"] <= accepted_body["session"]["lease_until"]
    active = accepted_body["session"]
    assert active["state"] == "active"
    assert active["lease_until"] > int(time.time())

    snapshot = client.get(f"/v1/sessions/{session_id}", headers=world.alice_client.headers)
    assert snapshot.status_code == 200
    assert snapshot.json()["role"] == "client"

    for outsider in (world.alice_second_client, world.bob_client):
        denied = client.get(f"/v1/sessions/{session_id}", headers=outsider.headers)
        assert denied.status_code == 403
        assert _detail_code(denied) == "not_session_participant"

    minted = client.post(
        f"/v1/sessions/{session_id}/tickets", headers=world.alice_client.headers
    )
    assert minted.status_code == 200
    assert minted.json()["role"] == "client"

    renewed = client.post(f"/v1/sessions/{session_id}/renew", headers=world.alice_client.headers)
    assert renewed.status_code == 200, renewed.text
    assert renewed.json()["lease_until"] >= active["lease_until"]

    # Three distinct product states: added (grant), connected (lease), native (unknown).
    devices = client.get("/v1/devices", headers=world.alice_client.headers).json()
    entry = _device_entry(devices, grant_id)
    assert entry["connection_state"] == "active"
    assert entry["lease_until"] == renewed.json()["lease_until"]
    assert entry["native_pairing"] == "unknown"

    from_host = client.get("/v1/devices", headers=world.alice_host.installation.headers).json()
    # The host side has no *client* grant of its own, so its ``devices`` list is
    # empty; the same authorization appears in the owner's host view instead.
    assert from_host["devices"] == []
    host_side = _host_entry(from_host, world.alice_host.id)["authorized_clients"]
    assert [row["grant_id"] for row in host_side] == [grant_id]
    assert host_side[0]["client_installation_id"] == world.alice_client.id

    # Revocation by the requester tears the live session down...
    revoked = client.delete(f"/v1/grants/{grant_id}", headers=world.alice_client.headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["already_revoked"] is False
    assert revoked.json()["sessions_closed"] == 1

    row = _session_row(db, session_id)
    assert row.state == "closed"
    assert row.closed_at is not None
    assert row.closed_reason == "grant_revoked"
    assert _grant(db, grant_id).revoked_at is not None
    db.expire_all()
    tickets = list(
        db.execute(select(SessionTicket).where(SessionTicket.session_id == session_id)).scalars()
    )
    assert tickets, "accept and ticket minting must have produced tickets"
    assert all(ticket.revoked_at is not None for ticket in tickets)

    # ...and the recheck on every later action refuses renewal or a new offer.
    late = client.post(f"/v1/sessions/{session_id}/renew", headers=world.alice_client.headers)
    assert late.status_code == 403
    assert _detail_code(late) == "grant_revoked"
    reopen = client.post(
        "/v1/sessions", json={"grant_id": grant_id}, headers=world.alice_client.headers
    )
    assert reopen.status_code == 403
    assert _detail_code(reopen) == "grant_revoked"

    # The revoked grant disappears from the devices view rather than lying.
    after = client.get("/v1/devices", headers=world.alice_client.headers).json()
    assert all(row["grant_id"] != grant_id for row in after["devices"])
    assert _host_entry(after, world.alice_host.id)["authorized_clients"] == []

    # Revocation is idempotent and notifies both sides.
    again = client.delete(f"/v1/grants/{grant_id}", headers=world.alice_host.installation.headers)
    assert again.status_code == 200
    assert again.json()["already_revoked"] is True
    assert again.json()["sessions_closed"] == 0

    db.expire_all()
    revoked_events = list(
        db.execute(select(OutboxEvent).where(OutboxEvent.type == "grant.revoked")).scalars()
    )
    assert {event.installation_id for event in revoked_events} == {
        world.alice_client.id,
        world.alice_host.installation.id,
    }
    assert all((event.payload or {}).get("grant_id") == grant_id for event in revoked_events)


def test_expired_offers_and_leases_are_recorded_and_refused(client, db, world, session_clock):
    paired = _pair_with_password(client, world.bob_client, world.bob_host)
    assert paired.status_code == 200
    grant_id = paired.json()["grant_id"]

    offer = client.post(
        "/v1/sessions", json={"grant_id": grant_id}, headers=world.bob_client.headers
    )
    assert offer.status_code == 201
    stale_id = offer.json()["session"]["id"]

    session_clock.advance(sessions_repo.OFFER_TTL_SECONDS + 5)
    late_accept = client.post(
        f"/v1/sessions/{stale_id}/accept", headers=world.bob_host.installation.headers
    )
    assert late_accept.status_code == 409
    assert _detail_code(late_accept) == "offer_expired"
    stale_row = _session_row(db, stale_id)
    assert stale_row.state == "expired"
    assert stale_row.closed_reason == "offer_expired"

    # A dead offer must not block a legitimate new one.
    session_clock.offset = 0
    fresh = client.post(
        "/v1/sessions", json={"grant_id": grant_id}, headers=world.bob_client.headers
    )
    assert fresh.status_code == 201, fresh.text
    session_id = fresh.json()["session"]["id"]
    accepted = client.post(
        f"/v1/sessions/{session_id}/accept", headers=world.bob_host.installation.headers
    )
    assert accepted.status_code == 200

    session_clock.advance(sessions_repo.LEASE_TTL_SECONDS + 5)
    expired_renew = client.post(
        f"/v1/sessions/{session_id}/renew", headers=world.bob_client.headers
    )
    assert expired_renew.status_code == 409
    assert _detail_code(expired_renew) == "lease_expired"
    row = _session_row(db, session_id)
    assert row.state == "expired"
    assert row.closed_reason == "lease_expired"

    repeat = client.post(f"/v1/sessions/{session_id}/renew", headers=world.bob_client.headers)
    assert repeat.status_code == 409
    assert _detail_code(repeat) == "session_expired"

    # Back to real time: the recorded closure is what the devices view reports,
    # and native pairing is still unknowable to Kanade.
    session_clock.offset = 0
    devices = client.get("/v1/devices", headers=world.bob_client.headers).json()
    entry = _device_entry(devices, grant_id)
    assert entry["connection_state"] == "inactive"
    assert entry["native_pairing"] == "unknown"

    closed = client.delete(f"/v1/sessions/{session_id}", headers=world.bob_client.headers)
    assert closed.status_code == 200


# ---------------------------------------------------------------------------
# 7. TURN credentials: live participants only, secret never leaves the process
# ---------------------------------------------------------------------------


def test_ice_credentials_require_a_live_session_and_never_reveal_the_secret(
    client, db, world, monkeypatch
):
    """Signing only: 10-minute credential, random alias, no lease clamp, no data plane."""

    secret = "acceptance-turn-shared-secret-0123456789"
    monkeypatch.setenv("KANADE_TURN_SECRET_ACCEPTANCE", secret)
    # These assertions are the frozen pre-WebUI coturn contract: pin the
    # service policy to the legacy lane explicitly (fresh databases seed the
    # Cloudflare / STUN-on / Relay-off first-version defaults).
    _legacy_coturn_service(db)

    admin = _register_account(db, client, ADMIN_LOGIN, ADMIN_PASSWORD, role="admin")
    admin_client = _enroll(client, admin.user_token, role="client", label="Admin console")

    forbidden = client.post(
        "/v1/admin/ice-servers",
        json={"kind": "turn", "urls": ["turn:turn.example.test:3478"], "secret_ref": "ACCEPTANCE"},
        headers=world.alice_client.headers,
    )
    assert forbidden.status_code == 403
    assert _detail_code(forbidden) == "admin_required"
    assert (
        client.get("/v1/admin/ice-servers", headers=world.alice_client.headers).status_code == 403
    )

    turn = client.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turn:turn.example.test:3478?transport=udp"],
            "region": "test",
            "priority": 10,
            "enabled": True,
            "realm": "kanade.test",
            "secret_ref": "ACCEPTANCE",
            "key_version": 1,
        },
        headers=admin_client.headers,
    )
    assert turn.status_code == 201, turn.text
    assert secret not in turn.text
    assert turn.json()["ice_server"]["secret_configured"] is True
    assert turn.json()["ice_server"]["secret_ref"] == "ACCEPTANCE"

    stun = client.post(
        "/v1/admin/ice-servers",
        json={"kind": "stun", "urls": ["stun:stun.example.test:3478"], "priority": 20},
        headers=admin_client.headers,
    )
    assert stun.status_code == 201, stun.text

    listing = client.get("/v1/admin/ice-servers", headers=admin_client.headers)
    assert listing.status_code == 200
    assert secret not in listing.text
    assert {row["kind"] for row in listing.json()["ice_servers"]} == {"stun", "turn"}

    paired = _pair_with_password(client, world.alice_client, world.alice_host)
    assert paired.status_code == 200
    grant_id = paired.json()["grant_id"]
    offer = client.post(
        "/v1/sessions", json={"grant_id": grant_id}, headers=world.alice_client.headers
    )
    session_id = offer.json()["session"]["id"]
    accepted = client.post(
        f"/v1/sessions/{session_id}/accept", headers=world.alice_host.installation.headers
    )
    assert accepted.status_code == 200
    lease_until = accepted.json()["session"]["lease_until"]

    started = int(time.time())
    credentials = client.post(
        f"/v1/sessions/{session_id}/ice-credentials", headers=world.alice_client.headers
    )
    finished = int(time.time())
    assert credentials.status_code == 200, credentials.text
    payload = credentials.json()
    assert secret not in credentials.text

    # Response shape of the accepted contract.
    assert payload["session_id"] == session_id
    assert payload["role"] == "client"
    assert payload["turn_available"] is True
    assert payload["realm"] == "kanade.test"
    assert payload["region"] == "test"
    assert payload["key_version"] == 1
    assert payload["secret_ref"] == "ACCEPTANCE"
    assert "turn:turn.example.test:3478?transport=udp" in payload["urls"]
    assert "stun:stun.example.test:3478" in payload["urls"]
    assert {row["kind"] for row in payload["servers"]} == {"stun", "turn"}

    # PLAN section 4: the default lifetime is 10 minutes, deliberately *not*
    # clamped to the 90s session lease.  A credential lapsing is not a signal to
    # tear down media, and this endpoint is not what reclaims an allocation.
    assert payload["expires_at"] - finished <= 600
    assert payload["expires_at"] - started >= 600
    assert payload["expires_at"] > lease_until + 300, (
        "the credential must not be clamped to the 90s lease"
    )

    # username = "<expiry unix seconds>:<alias>"; the alias must be fresh per issue.
    expiry_text, _, alias = payload["username"].partition(":")
    assert int(expiry_text) == payload["expires_at"]
    assert alias and ":" not in alias
    expected = base64.b64encode(
        hmac.new(secret.encode("utf-8"), payload["username"].encode("utf-8"), hashlib.sha1).digest()
    ).decode("ascii")
    assert payload["credential"] == expected, "coturn use-auth-secret compatibility"

    again = client.post(
        f"/v1/sessions/{session_id}/ice-credentials", headers=world.alice_client.headers
    )
    assert again.status_code == 200
    second = again.json()
    assert second["username"] != payload["username"], "the alias must not be stable per session"
    assert second["username"].partition(":")[2] != alias

    host_credentials = client.post(
        f"/v1/sessions/{session_id}/ice-credentials",
        headers=world.alice_host.installation.headers,
    )
    assert host_credentials.status_code == 200
    assert host_credentials.json()["role"] == "host"
    assert host_credentials.json()["credential"] != ""

    for outsider in (world.alice_second_client, world.bob_client):
        denied = client.post(f"/v1/sessions/{session_id}/ice-credentials", headers=outsider.headers)
        assert denied.status_code == 403
        assert _detail_code(denied) == "not_session_participant"

    assert client.delete(
        f"/v1/sessions/{session_id}", headers=world.alice_client.headers
    ).status_code == 200
    after_close = client.post(
        f"/v1/sessions/{session_id}/ice-credentials", headers=world.alice_client.headers
    )
    assert after_close.status_code == 409
    assert _detail_code(after_close) == "session_closed"


def test_ice_credentials_degrade_to_stun_only_without_a_turn_node(client, db, world, monkeypatch):
    """No TURN node: STUN URLs are still served, but no credential is signed.

    This proves the endpoint only ever *signs* -- there is no allocation, no
    candidate exchange and no media path to start (M1 has no data plane).
    """

    monkeypatch.setenv("KANADE_TURN_SECRET_ACCEPTANCE", "another-turn-secret-0123456789")
    _legacy_coturn_service(db)
    admin = _register_account(db, client, ADMIN_LOGIN, ADMIN_PASSWORD, role="admin")
    admin_client = _enroll(client, admin.user_token, role="client", label="Admin console")

    turn = client.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turns:turn.example.test:443?transport=tcp"],
            "realm": "kanade.test",
            "secret_ref": "ACCEPTANCE",
        },
        headers=admin_client.headers,
    )
    assert turn.status_code == 201, turn.text
    turn_id = turn.json()["ice_server"]["id"]
    stun = client.post(
        "/v1/admin/ice-servers",
        json={"kind": "stun", "urls": ["stun:stun.example.test:3478"]},
        headers=admin_client.headers,
    )
    assert stun.status_code == 201

    paired = _pair_with_password(client, world.bob_client, world.bob_host)
    assert paired.status_code == 200
    offer = client.post(
        "/v1/sessions",
        json={"grant_id": paired.json()["grant_id"]},
        headers=world.bob_client.headers,
    )
    session_id = offer.json()["session"]["id"]
    assert (
        client.post(
            f"/v1/sessions/{session_id}/accept", headers=world.bob_host.installation.headers
        ).status_code
        == 200
    )

    before = client.post(
        f"/v1/sessions/{session_id}/ice-credentials", headers=world.bob_client.headers
    )
    assert before.status_code == 200
    assert before.json()["turn_available"] is True

    disabled = client.patch(
        f"/v1/admin/ice-servers/{turn_id}",
        json={"enabled": False},
        headers=admin_client.headers,
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["ice_server"]["enabled"] is False
    assert "KANADE_TURN_SECRET_ACCEPTANCE" not in disabled.text

    after = client.post(
        f"/v1/sessions/{session_id}/ice-credentials", headers=world.bob_client.headers
    )
    assert after.status_code == 200, after.text
    payload = after.json()
    assert payload["turn_available"] is False
    assert payload["username"] is None
    assert payload["credential"] is None
    assert payload["expires_at"] is None
    assert payload["urls"] == ["stun:stun.example.test:3478"]

    # Deleting both nodes is a real refusal, not a silently empty answer.
    # (With the STUN fallback that ships in the first-version defaults, "no
    # nodes left" alone would now degrade to the documented public STUN URL;
    # pin STUN off so this scenario keeps asserting the fail-closed refusal.)
    db.expire_all()
    service = db.get(IceService, sessions_repo.ICE_SERVICE_DEFAULT_ID)
    assert service is not None
    service.stun_enabled = False
    db.commit()
    for server_id in (turn_id, stun.json()["ice_server"]["id"]):
        assert (
            client.delete(
                f"/v1/admin/ice-servers/{server_id}", headers=admin_client.headers
            ).status_code
            == 204
        )
    none_left = client.post(
        f"/v1/sessions/{session_id}/ice-credentials", headers=world.bob_client.headers
    )
    assert none_left.status_code == 503
    assert _detail_code(none_left) == "no_turn_server_available"


# ---------------------------------------------------------------------------
# 8. Nothing sensitive is stored or echoed
# ---------------------------------------------------------------------------


def test_no_secret_material_is_persisted_or_echoed(client, db, world):
    paired = _pair_with_password(client, world.alice_client, world.alice_host)
    assert paired.status_code == 200
    assert ADD_PASSWORD not in paired.text

    sensitive = [
        ALICE_PASSWORD,
        BOB_PASSWORD,
        ADD_PASSWORD,
        world.alice_host.device_code,
        world.alice_client.access_token,
        world.alice.refresh_token,
    ]

    db.expire_all()
    audit_details = list(db.execute(select(AuditEvent.detail)).scalars())
    outbox_payloads = list(db.execute(select(OutboxEvent.payload)).scalars())
    assert audit_details, "pairing must leave an audit trail"
    assert outbox_payloads, "a grant must notify the client installation"
    for document in audit_details + outbox_payloads:
        text = json.dumps(document or {})
        for value in sensitive:
            assert value not in text, f"secret leaked into an audit/outbox row: {text}"

    host_row = _host_row(db, world.alice_host.id)
    assert ADD_PASSWORD not in (host_row.add_password_hash or "")
    assert host_row.device_code_digest != world.alice_host.device_code
    assert len(host_row.device_code_digest) == 64

    # The device code is shown only at issue time, never by a later read.
    host_view = client.get(
        f"/v1/hosts/{world.alice_host.id}", headers=world.alice_host.installation.headers
    )
    assert world.alice_host.device_code not in host_view.text

    # Kanade never claims to know the Sunshine pairing state or to hold the PIN.
    devices = client.get("/v1/devices", headers=world.alice_client.headers).json()
    pair_grants = [row for row in devices["devices"] if row["grant_id"] == paired.json()["grant_id"]]
    assert pair_grants and pair_grants[0]["native_pairing"] == "unknown"
    for forbidden_key in ("pin", "sunshine_pin", "certificate"):
        assert forbidden_key not in paired.text
