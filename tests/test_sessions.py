"""Sessions, leases, role-bound tickets, revocation and TURN signing.

Every test runs inside a private PostgreSQL schema (``conftest.isolated_database``)
and talks to the real app mounted at ``/v1`` through ``TestClient`` -- there is no
mocked authorization layer.  The ``client`` fixture supplies a fresh app + schema,
and ``db`` a session bound to that same schema so a test can seed rows and assert
on committed state.

Only ``hosts`` / ``grants`` are seeded directly: creating them is the pairing
lane's business, and this suite must not depend on that lane's HTTP surface to
test the session lane.  Everything the session lane owns -- enrollment, device
tokens, offers, acceptance, tickets, leases, revocation, TURN signing -- goes
through the real public API.

What this suite deliberately does not test: ICE transport, candidates, media or
any data-plane behaviour.  M1 is control plane only (PLAN section 2).
"""

from __future__ import annotations

from typing import Dict, Optional

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from kanade.domain import pairing as pairing_domain
from kanade.domain import turn as turn_domain
from kanade.persistence import identity as identity_store
from kanade.persistence import pairing as pairing_store
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.identity import Installation, User
from kanade.persistence.sessions import (
    ConnectionSession,
    IceServer,
    IceService,
    SessionTicket,
    TICKET_ROLE_CLIENT,
    TICKET_ROLE_HOST,
    hash_ticket_token,
)
from kanade.security import identity as sec

pytestmark = pytest.mark.usefixtures("isolated_database")

PASSWORD_SUFFIX = "-password-123"
TURN_SECRET_ENV = "KANADE_TURN_SECRET_TEST_REALM"
TURN_SECRET = "turn-shared-secret-for-tests-0123456789"
TURN_SECRET_EU_ENV = "KANADE_TURN_SECRET_EU_REALM"
TURN_SECRET_EU = "turn-shared-secret-for-eu-0123456789ab"


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #


class Device:
    """An enrolled installation plus the bearer token bound to it."""

    def __init__(self, installation: Installation, token: str, private_key: str) -> None:
        self.installation = installation
        self.token = token
        self.private_key = private_key

    @property
    def id(self) -> str:
        return self.installation.id

    @property
    def role(self) -> str:
        return self.installation.role

    def headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


class Person:
    """One account with one host installation and one client installation."""

    def __init__(self, user: User, host: Device, client: Device) -> None:
        self.user = user
        self.host = host
        self.client = client


def _enroll(client: TestClient, user_token: str, *, role: str, label: str) -> Device:
    """Enroll a real Ed25519 installation through the public endpoints."""

    public_key, private_key = sec.build_keypair()
    challenge = client.post(
        "/v1/installations/challenge",
        json={"role": role, "public_key": public_key, "label": label},
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert challenge.status_code == 200, challenge.text
    body = challenge.json()
    proof = sec.sign_message(private_key, body["canonical_message"].encode("utf-8"))
    created = client.post(
        "/v1/installations",
        json={"challenge_id": body["challenge_id"], "proof": proof},
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert created.status_code == 201, created.text
    payload = created.json()
    # Build the device from the *persisted* row, so the test never depends on a
    # transient object that happens to have the right attributes.
    row = payload["installation"]
    installation = Installation(
        id=row["id"],
        owner_id=row["owner_id"],
        role=row["role"],
        public_key=row["public_key"],
        key_version=row["key_version"],
        created_at=int(row["created_at"]),
    )
    return Device(installation, payload["tokens"]["access_token"], private_key)


def _make_person(client: TestClient, db, login: str) -> Person:
    user = identity_store.create_user(
        db, login=login, password=f"{login}{PASSWORD_SUFFIX}"
    )
    db.commit()

    login_response = client.post(
        "/v1/auth/login",
        json={"login": login, "password": f"{login}{PASSWORD_SUFFIX}"},
    )
    assert login_response.status_code == 200, login_response.text
    user_token = login_response.json()["access_token"]

    host = _enroll(client, user_token, role="host", label=f"{login}-host")
    client_device = _enroll(client, user_token, role="client", label=f"{login}-client")
    db.expire_all()
    refreshed = identity_store.get_user(db, user.id)
    assert refreshed is not None
    return Person(user=refreshed, host=host, client=client_device)


def _register_host(
    db, person: Person, *, display_name: Optional[str] = None
) -> pairing_store.Host:
    """Insert the pairing ``Host`` row for a person's host installation."""

    stamp = sessions_repo.now_seconds()
    host = pairing_store.Host(
        id=sessions_repo.new_id(),
        host_installation_id=person.host.id,
        owner_id=person.user.id,
        device_code_digest=sec.token_hash(f"code-{person.host.id}"),
        display_name=display_name or f"{person.user.login}-host",
        add_password_hash=None,
        code_version=1,
        created_at=stamp,
        updated_at=stamp,
    )
    db.add(host)
    db.commit()
    return host


def _grant(
    db,
    person: Person,
    host: pairing_store.Host,
    *,
    client_installation_id: Optional[str] = None,
) -> pairing_store.Grant:
    """Insert an active grant (creating grants belongs to the pairing lane)."""

    stamp = sessions_repo.now_seconds()
    grant = pairing_store.Grant(
        id=sessions_repo.new_id(),
        host_id=host.id,
        user_id=person.user.id,
        client_installation_id=client_installation_id or person.client.id,
        scope="stream",
        source_request_id=None,
        issued_at=stamp,
        revoked_at=None,
    )
    db.add(grant)
    db.commit()
    return grant


def _offer(client: TestClient, device: Device, grant_id: str):
    return client.post("/v1/sessions", json={"grant_id": grant_id}, headers=device.headers())


def _accept(client: TestClient, device: Device, session_id: str):
    return client.post(f"/v1/sessions/{session_id}/accept", headers=device.headers())


def _renew(client: TestClient, device: Device, session_id: str):
    return client.post(f"/v1/sessions/{session_id}/renew", headers=device.headers())


def _ticket(client: TestClient, device: Device, session_id: str):
    return client.post(f"/v1/sessions/{session_id}/tickets", headers=device.headers())


def _session_row(db, session_id: str) -> ConnectionSession:
    db.expire_all()
    row = db.get(ConnectionSession, session_id)
    assert row is not None, f"session {session_id} not found"
    return row


def _tickets(db, session_id: str) -> list[SessionTicket]:
    db.expire_all()
    return list(
        db.execute(
            select(SessionTicket).where(SessionTicket.session_id == session_id)
        ).scalars()
    )


def _api_error(response) -> str:
    """Extract the ``code`` of the shared error envelope."""

    body = response.json()
    detail = body.get("detail")
    if isinstance(detail, dict):
        return str(detail.get("code"))
    return str(detail)


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture()
def alice(client: TestClient, db) -> Person:
    return _make_person(client, db, "alice")


@pytest.fixture()
def bob(client: TestClient, db) -> Person:
    return _make_person(client, db, "bob")


@pytest.fixture()
def alice_host(db, alice: Person) -> pairing_store.Host:
    return _register_host(db, alice)


@pytest.fixture()
def alice_grant(db, alice: Person, alice_host: pairing_store.Host):
    return _grant(db, alice, alice_host)


@pytest.fixture()
def open_session(client: TestClient, alice: Person, alice_grant) -> Dict[str, str]:
    """An offered session awaiting host acceptance."""

    offered = _offer(client, alice.client, alice_grant.id)
    assert offered.status_code == 201, offered.text
    return {"session_id": offered.json()["session"]["id"], "grant_id": alice_grant.id}


@pytest.fixture()
def live_session(client: TestClient, alice: Person, open_session) -> Dict[str, str]:
    """An accepted, leased session plus the host ticket from acceptance."""

    accepted = _accept(client, alice.host, open_session["session_id"])
    assert accepted.status_code == 200, accepted.text
    return {
        "session_id": open_session["session_id"],
        "grant_id": open_session["grant_id"],
        "host_ticket": accepted.json()["ticket"],
    }


# --------------------------------------------------------------------------- #
# Offer and acceptance
# --------------------------------------------------------------------------- #


def test_transport_exchange_is_scoped_immutable_and_not_activation(client, db, alice, bob, open_session):
    sid = open_session['session_id']
    url = f'/v1/sessions/{sid}/transport-endpoint'
    c, h = alice.client.headers(), alice.host.headers()
    host = {'address': '100.90.23.2', 'port': 57420, 'host_app_version': '7.1.431.-1'}
    endpoint = {'address': '100.90.23.3', 'port': 51453}
    assert client.post(url, headers=h, json=host).status_code == 409
    assert _accept(client, alice.host, sid).status_code == 200
    assert client.get(url, headers=c).json() == {'peer': None}
    assert client.post(url, headers=h, json=host).json() == {'peer': None}
    assert client.get(url, headers=bob.client.headers()).status_code == 403
    for bad in ({**endpoint, 'port': 443}, {**endpoint, 'port': '51453'},
                {**endpoint, 'address': '127.0.0.1'}, {**endpoint, 'address': '8.8.8.8'},
                {**endpoint, 'role': 'host'}, host):
        assert client.post(url, headers=c, json=bad).status_code == 422
    expected = {**host, 'installation_id': alice.host.id, 'key_version': 1, 'public_key': alice.host.installation.public_key}
    for _ in range(2):
        assert client.post(url, headers=c, json=endpoint).json() == {'peer': expected}
    assert client.post(url, headers=h, json={**host, 'port': 55000}).status_code == 409
    assert client.get(url, headers=h).json()['peer']['installation_id'] == alice.client.id
    assert client.delete(f'/v1/sessions/{sid}', headers=c).status_code == 200
    assert client.get(url, headers=c).status_code == 409
    row = _session_row(db, sid)
    assert row.client_transport is None and row.host_transport is None


def test_offer_creates_offered_session_with_ttl(
    client: TestClient, db, alice: Person, alice_grant, open_session
) -> None:
    row = _session_row(db, open_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_OFFERED
    assert row.closed_at is None
    assert row.accepted_at is None
    assert row.lease_until is None
    assert row.grant_id == alice_grant.id
    assert row.host_installation_id == alice.host.id
    assert row.client_installation_id == alice.client.id
    assert row.offered_until == row.created_at + sessions_repo.OFFER_TTL_SECONDS
    assert isinstance(row.created_at, int)
    # An offer grants nothing yet: no lease exists until the host accepts.
    assert row.lease_until is None


def test_offer_emits_only_a_host_notification(
    client: TestClient, db, alice: Person, open_session
) -> None:
    db.expire_all()
    events = list(
        db.execute(
            select(pairing_store.OutboxEvent).where(
                pairing_store.OutboxEvent.object_id == open_session["session_id"]
            )
        ).scalars()
    )
    assert len(events) == 1
    event = events[0]
    assert event.type == sessions_repo.EVENT_SESSION_OFFERED
    assert event.installation_id == alice.host.id
    assert event.expires_at is not None
    assert isinstance(event.created_at, int)
    # The outbox carries ids only, never a ticket or a key.
    assert not event.payload or "ticket" not in event.payload


def test_accept_activates_lease_and_issues_a_host_ticket(
    client: TestClient, db, alice: Person, live_session
) -> None:
    row = _session_row(db, live_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_ACTIVE
    assert row.accepted_at is not None
    assert row.lease_until == row.accepted_at + sessions_repo.LEASE_TTL_SECONDS

    tickets = _tickets(db, live_session["session_id"])
    assert len(tickets) == 1
    assert tickets[0].role == TICKET_ROLE_HOST
    assert tickets[0].installation_id == alice.host.id
    # Only the digest is stored, and the plaintext is not the digest.
    assert tickets[0].token_hash == hash_ticket_token(live_session["host_ticket"])
    assert tickets[0].token_hash != live_session["host_ticket"]
    assert tickets[0].expires_at <= row.lease_until


def test_client_receives_an_accepted_notification(
    client: TestClient, db, alice: Person, live_session
) -> None:
    db.expire_all()
    events = list(
        db.execute(
            select(pairing_store.OutboxEvent).where(
                pairing_store.OutboxEvent.type == sessions_repo.EVENT_SESSION_ACCEPTED
            )
        ).scalars()
    )
    assert len(events) == 1
    assert events[0].installation_id == alice.client.id
    assert events[0].object_id == live_session["session_id"]


def test_only_the_bound_host_may_accept(
    client: TestClient, db, alice: Person, bob: Person, open_session
) -> None:
    # bob's host installation is a real host installation, but not this grant's.
    response = _accept(client, bob.host, open_session["session_id"])
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_NOT_HOST_OWNER

    # Alice's *client* installation may not accept either.
    response = _accept(client, alice.client, open_session["session_id"])
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_NOT_HOST_OWNER

    assert _session_row(db, open_session["session_id"]).state == (
        sessions_repo.SESSION_STATE_OFFERED
    )


def test_accept_is_single_use(
    client: TestClient, alice: Person, open_session
) -> None:
    first = _accept(client, alice.host, open_session["session_id"])
    assert first.status_code == 200, first.text
    second = _accept(client, alice.host, open_session["session_id"])
    assert second.status_code == 409
    assert _api_error(second) == sessions_repo.ERR_SESSION_ALREADY_ACCEPTED


def test_accept_after_offer_expiry_is_refused_and_recorded(
    client: TestClient, db, alice: Person, open_session, monkeypatch
) -> None:
    row = _session_row(db, open_session["session_id"])
    # Jump the clock past the offer window.
    monkeypatch.setattr(
        sessions_repo, "now_seconds", lambda: row.offered_until + 1
    )
    response = _accept(client, alice.host, open_session["session_id"])
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_OFFER_EXPIRED

    row = _session_row(db, open_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_EXPIRED
    assert row.closed_reason == sessions_repo.REASON_OFFER_EXPIRED
    assert row.closed_at is not None


def test_cannot_redeem_an_expired_offer_with_a_ticket(
    client: TestClient, db, alice: Person, open_session, monkeypatch
) -> None:
    row = _session_row(db, open_session["session_id"])
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.offered_until + 1)
    response = _ticket(client, alice.host, open_session["session_id"])
    assert response.status_code == 409


# --------------------------------------------------------------------------- #
# Tickets: role binding and single use
# --------------------------------------------------------------------------- #


def test_client_may_only_receive_a_client_role_ticket(
    client: TestClient, db, alice: Person, live_session
) -> None:
    response = _ticket(client, alice.client, live_session["session_id"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["role"] == TICKET_ROLE_CLIENT

    tickets = _tickets(db, live_session["session_id"])
    roles = {ticket.role for ticket in tickets if ticket.installation_id == alice.client.id}
    assert roles == {TICKET_ROLE_CLIENT}
    # The host ticket from acceptance stays a host ticket; roles never mix.
    host_tickets = [t for t in tickets if t.installation_id == alice.host.id]
    assert [t.role for t in host_tickets] == [TICKET_ROLE_HOST]


def test_reissuing_a_ticket_revokes_the_previous_one(
    client: TestClient, db, alice: Person, live_session
) -> None:
    first = _ticket(client, alice.client, live_session["session_id"])
    assert first.status_code == 200, first.text
    second = _ticket(client, alice.client, live_session["session_id"])
    assert second.status_code == 200, second.text
    assert first.json()["ticket"] != second.json()["ticket"]

    live = [
        ticket
        for ticket in _tickets(db, live_session["session_id"])
        if ticket.installation_id == alice.client.id and ticket.revoked_at is None
    ]
    assert len(live) == 1
    assert live[0].token_hash == hash_ticket_token(second.json()["ticket"])


def _mint_ticket(
    client: TestClient, db, device: Device, session_id: str
) -> str:
    """Mint a ticket through the API and return its plaintext."""

    response = _ticket(client, device, session_id)
    assert response.status_code == 200, response.text
    return response.json()["ticket"]


def test_ticket_scope_is_mandatory_at_redeem_time(db, alice: Person, alice_grant):
    """There is no unscoped redemption: every dimension must be supplied."""

    session = _seed_active_session(db, alice, alice_grant)
    token = _seed_ticket(db, session, alice, role=TICKET_ROLE_CLIENT)

    for kwargs in (
        {},
        {"session_id": session.id},
        {"session_id": session.id, "installation_id": alice.client.id},
        {"installation_id": alice.client.id, "role": TICKET_ROLE_CLIENT},
    ):
        with pytest.raises(TypeError):
            # Missing keyword-only arguments are a hard signature error, not a
            # silently wider query.
            sessions_repo.consume_session_ticket(db, token, **kwargs)  # type: ignore[call-arg]
    db.rollback()

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(
            db,
            token,
            session_id=session.id,
            installation_id=alice.client.id,
            role="not-a-role",
        )
    assert failure.value.code == sessions_repo.ERR_TICKET_ROLE_INVALID
    db.rollback()


def _seed_active_session(db, person: Person, grant, *, lease_seconds: int = 300):
    stamp = sessions_repo.now_seconds()
    session = ConnectionSession(
        id=sessions_repo.new_id(),
        grant_id=grant.id,
        host_id=grant.host_id,
        host_installation_id=person.host.id,
        client_installation_id=person.client.id,
        host_key_version=1,
        client_key_version=1,
        state=sessions_repo.SESSION_STATE_ACTIVE,
        lease_until=stamp + lease_seconds,
        created_at=stamp,
        offered_until=stamp + 60,
        accepted_at=stamp,
    )
    db.add(session)
    db.commit()
    return session


def _seed_ticket(db, session, person: Person, *, role: str, ttl: int = 60) -> str:
    stamp = sessions_repo.now_seconds()
    token = f"ticket-{role}-{sessions_repo.new_id()}"
    db.add(
        SessionTicket(
            id=sessions_repo.new_id(),
            session_id=session.id,
            installation_id=(
                person.client.id if role == TICKET_ROLE_CLIENT else person.host.id
            ),
            role=role,
            key_version=1,
            token_hash=hash_ticket_token(token),
            issued_at=stamp,
            expires_at=stamp + ttl,
        )
    )
    db.commit()
    return token


def test_held_ticket_cannot_be_redeemed_after_the_grant_is_revoked(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    """A live token is not sufficient: the grant is rechecked at redemption."""

    token = _mint_ticket(client, db, alice.client, live_session["session_id"])
    stamp = sessions_repo.now_seconds()
    alice_grant.revoked_at = stamp
    db.commit()

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(
            db,
            token,
            session_id=live_session["session_id"],
            installation_id=alice.client.id,
            role=TICKET_ROLE_CLIENT,
            now=stamp + 1,  # well inside the ticket's own TTL
        )
    assert failure.value.code == sessions_repo.ERR_GRANT_REVOKED
    assert failure.value.http_status == 403
    db.rollback()

    # And the ticket was not consumed: the refusal happened before the UPDATE.
    live = [t for t in _tickets(db, live_session["session_id"]) if t.used_at is None]
    assert live, "the ticket must remain unspent after a failed redemption"


def test_held_ticket_cannot_be_redeemed_after_the_lease_lapses(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    token = _mint_ticket(client, db, alice.client, live_session["session_id"])
    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(
            db,
            token,
            session_id=row.id,
            installation_id=alice.client.id,
            role=TICKET_ROLE_CLIENT,
            now=row.lease_until + 1,
        )
    assert failure.value.code == sessions_repo.ERR_LEASE_EXPIRED
    assert failure.value.http_status == 409
    db.rollback()


def test_held_ticket_cannot_be_redeemed_after_an_installation_rekey(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    token = _mint_ticket(client, db, alice.client, live_session["session_id"])
    host_row = identity_store.get_installation(db, alice.host.id)
    assert host_row is not None
    host_row.key_version = 2
    db.commit()

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(
            db,
            token,
            session_id=live_session["session_id"],
            installation_id=alice.client.id,
            role=TICKET_ROLE_CLIENT,
        )
    assert failure.value.code == sessions_repo.ERR_SESSION_KEY_VERSION_STALE
    # The refusal carries ``state_changed``: the rekey closure is a real state
    # transition, so the caller must persist it exactly as the API handler does
    # (``_run`` commits when ``state_changed`` is set).  Rolling back here would
    # resurrect an open session whose keys are already stale.
    assert failure.value.state_changed is True
    db.commit()

    # The rekey also closed the session, so nothing is left to replay against.
    row = _session_row(db, live_session["session_id"])
    assert row.closed_reason == sessions_repo.REASON_KEY_ROTATED
    assert row.state == sessions_repo.SESSION_STATE_CLOSED
    assert row.closed_at is not None
    # Its unused tickets were burned by the same transition.
    assert all(ticket.revoked_at is not None for ticket in _tickets(db, row.id))


def test_held_ticket_cannot_be_redeemed_after_a_session_close(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    token = _mint_ticket(client, db, alice.client, live_session["session_id"])
    closed = client.delete(
        f"/v1/sessions/{live_session['session_id']}", headers=alice.client.headers()
    )
    assert closed.status_code == 200

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(
            db,
            token,
            session_id=live_session["session_id"],
            installation_id=alice.client.id,
            role=TICKET_ROLE_CLIENT,
        )
    assert failure.value.code in (
        sessions_repo.ERR_SESSION_CLOSED,
        sessions_repo.ERR_TICKET_INVALID,
    )
    db.rollback()


def test_held_ticket_cannot_be_redeemed_for_another_session_identity(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    """Even a fully live ticket is bound to its own session and installation."""

    token = _mint_ticket(client, db, alice.client, live_session["session_id"])
    other_session = _seed_active_session(db, alice, alice_grant, lease_seconds=600)

    for scope in (
        {
            "session_id": other_session.id,
            "installation_id": alice.client.id,
            "role": TICKET_ROLE_CLIENT,
        },
        {
            "session_id": live_session["session_id"],
            "installation_id": alice.host.id,
            "role": TICKET_ROLE_CLIENT,
        },
        {
            "session_id": live_session["session_id"],
            "installation_id": alice.client.id,
            "role": TICKET_ROLE_HOST,
        },
    ):
        with pytest.raises(sessions_repo.SessionError) as failure:
            sessions_repo.consume_session_ticket(db, token, **scope)
        assert failure.value.code in (
            sessions_repo.ERR_TICKET_INVALID,
            sessions_repo.ERR_TICKET_ROLE_INVALID,
            sessions_repo.ERR_NOT_SESSION_PARTICIPANT,
            sessions_repo.ERR_SESSION_CLOSED,
        )
        db.rollback()


def test_ticket_is_single_use_and_replay_leaves_it_spent(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    token = _mint_ticket(client, db, alice.client, live_session["session_id"])
    scope = {
        "session_id": live_session["session_id"],
        "installation_id": alice.client.id,
        "role": TICKET_ROLE_CLIENT,
    }

    consumed = sessions_repo.consume_session_ticket(db, token, **scope)
    db.commit()
    assert consumed.used_at is not None

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(db, token, **scope)
    assert failure.value.code == sessions_repo.ERR_TICKET_INVALID
    db.rollback()

    db.expire_all()
    stored = db.execute(
        select(SessionTicket).where(SessionTicket.token_hash == hash_ticket_token(token))
    ).scalar_one()
    assert stored.used_at == consumed.used_at


def test_ticket_is_bound_to_one_session_installation_and_role(db, alice: Person, alice_grant):
    """Wrong session / installation / role / key version are all refused."""

    session = _seed_active_session(db, alice, alice_grant)
    token = _seed_ticket(db, session, alice, role=TICKET_ROLE_CLIENT)

    for installation_id, role in (
        (alice.host.id, TICKET_ROLE_CLIENT),  # right role, wrong installation
        (alice.client.id, TICKET_ROLE_HOST),  # right installation, wrong role
    ):
        with pytest.raises(sessions_repo.SessionError):
            sessions_repo.consume_session_ticket(
                db,
                token,
                session_id=session.id,
                installation_id=installation_id,
                role=role,
            )
        db.rollback()

    consumed = sessions_repo.consume_session_ticket(
        db,
        token,
        session_id=session.id,
        installation_id=alice.client.id,
        role=TICKET_ROLE_CLIENT,
    )
    db.commit()
    assert consumed.used_at is not None


def test_ticket_key_version_comes_from_the_session_not_the_caller(
    db, alice: Person, alice_grant
) -> None:
    """A caller cannot widen scope by passing a matching-but-stale key version."""

    session = _seed_active_session(db, alice, alice_grant)
    stamp = sessions_repo.now_seconds()
    token = "stale-key-version-ticket"
    db.add(
        SessionTicket(
            id=sessions_repo.new_id(),
            session_id=session.id,
            installation_id=alice.client.id,
            role=TICKET_ROLE_CLIENT,
            # Minted for key version 1, but the session snapshot says 1 too; bump
            # the session so the ticket's own value is now stale.
            key_version=1,
            token_hash=hash_ticket_token(token),
            issued_at=stamp,
            expires_at=stamp + 60,
        )
    )
    session.host_key_version = 2
    db.commit()

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.consume_session_ticket(
            db,
            token,
            session_id=session.id,
            installation_id=alice.client.id,
            role=TICKET_ROLE_CLIENT,
        )
    # The session's own snapshot no longer matches the live installation key.
    assert failure.value.code in (
        sessions_repo.ERR_SESSION_KEY_VERSION_STALE,
        sessions_repo.ERR_TICKET_INVALID,
    )
    db.rollback()


def test_ticket_expires_with_the_lease(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 1)
    response = _ticket(client, alice.client, live_session["session_id"])
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_LEASE_EXPIRED


# --------------------------------------------------------------------------- #
# Leases
# --------------------------------------------------------------------------- #


def test_renew_extends_the_lease(client: TestClient, db, alice: Person, live_session) -> None:
    before = _session_row(db, live_session["session_id"]).lease_until
    response = _renew(client, alice.client, live_session["session_id"])
    assert response.status_code == 200, response.text
    after = _session_row(db, live_session["session_id"]).lease_until
    assert after is not None and before is not None and after >= before
    assert response.json()["lease_until"] == after


def test_renew_after_lease_expiry_records_expired_state(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 5)

    response = _renew(client, alice.client, live_session["session_id"])
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_LEASE_EXPIRED

    row = _session_row(db, live_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_EXPIRED
    assert row.closed_reason == sessions_repo.REASON_LEASE_EXPIRED
    # Expiry burns the unused tickets so a stale one cannot be redeemed later.
    assert all(ticket.revoked_at is not None for ticket in _tickets(db, row.id))


def test_expiry_of_one_session_frees_the_single_session_slot(
    client: TestClient, db, alice: Person, alice_grant, live_session, monkeypatch
) -> None:
    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 1)

    offered = _offer(client, alice.client, alice_grant.id)
    assert offered.status_code == 201, offered.text
    assert offered.json()["session"]["id"] != live_session["session_id"]


# --------------------------------------------------------------------------- #
# Single open session: across grants, per client and per host
# --------------------------------------------------------------------------- #


def test_second_offer_from_same_client_is_refused(
    client: TestClient, alice: Person, alice_grant, open_session
) -> None:
    response = _offer(client, alice.client, alice_grant.id)
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_SESSION_ALREADY_OPEN


def _extra_host_installation(client: TestClient, db, person: Person) -> pairing_store.Host:
    """Enroll a second real host installation and its pairing ``Host`` row.

    A second *grant* needs a second host, because ``hosts.host_installation_id``
    is unique and ``grants`` is unique per active
    ``(host, user, client installation)``.
    """

    login_response = client.post(
        "/v1/auth/login",
        json={
            "login": person.user.login,
            "password": f"{person.user.login}{PASSWORD_SUFFIX}",
        },
    )
    assert login_response.status_code == 200, login_response.text
    device = _enroll(
        client,
        login_response.json()["access_token"],
        role="host",
        label=f"{person.user.login}-host-2",
    )

    stamp = sessions_repo.now_seconds()
    host = pairing_store.Host(
        id=sessions_repo.new_id(),
        host_installation_id=device.id,
        owner_id=person.user.id,
        device_code_digest=sec.token_hash(f"code-{device.id}"),
        display_name=f"{person.user.login}-host-2",
        add_password_hash=None,
        code_version=1,
        created_at=stamp,
        updated_at=stamp,
    )
    db.add(host)
    db.commit()
    return host


def test_same_client_cannot_open_a_session_through_another_grant(
    client: TestClient, db, alice: Person, alice_grant, open_session
) -> None:
    """The invariant is per installation, not per grant."""

    second_host = _extra_host_installation(client, db, alice)
    second_grant = _grant(db, alice, second_host)

    response = _offer(client, alice.client, second_grant.id)
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_SESSION_ALREADY_OPEN


def test_host_installation_accepts_only_one_session_at_a_time(
    client: TestClient, db, alice: Person, bob: Person, alice_grant, alice_host, open_session
) -> None:
    """Two different users' clients sharing one host installation must serialize."""

    bob_grant = _grant(db, bob, alice_host)

    response = _offer(client, bob.client, bob_grant.id)
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_SESSION_ALREADY_OPEN

    # And it is the *host* slot that is full: bob's own client slot is free.
    assert sessions_repo.list_open_sessions_for_client(db, bob.client.id) == []


def test_other_users_cannot_offer_against_someone_elses_grant(
    client: TestClient, db, alice: Person, bob: Person, alice_grant
) -> None:
    # bob the *user* trying alice's grant from his own client installation.
    response = _offer(client, bob.client, alice_grant.id)
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_GRANT_NOT_OWNED

    # The same installation id with a different authenticated user is impossible
    # through the API, so assert the persisted invariant instead.
    assert _session_row_count(db) == 0


def _session_row_count(db) -> int:
    db.expire_all()
    return len(list(db.execute(select(ConnectionSession)).scalars()))


# --------------------------------------------------------------------------- #
# Revocation and grant rechecks
# --------------------------------------------------------------------------- #


def test_offer_on_a_revoked_grant_is_refused(
    client: TestClient, db, alice: Person, alice_grant
) -> None:
    alice_grant.revoked_at = sessions_repo.now_seconds()
    db.commit()

    response = _offer(client, alice.client, alice_grant.id)
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_GRANT_REVOKED
    assert _session_row_count(db) == 0


def test_revoke_closes_live_sessions_and_burns_tickets(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    stamp = sessions_repo.now_seconds()
    # Reproduce the pairing lane's revoke: lock the grant, stamp it, then ask the
    # session lane to close everything -- all in one transaction.
    locked = sessions_repo.lock_grant(db, alice_grant.id)
    assert locked is not None
    locked.revoked_at = stamp
    closed = turn_domain.close_grant_sessions(db, alice_grant.id, now=stamp)
    db.commit()

    assert closed == 1
    row = _session_row(db, live_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_CLOSED
    assert row.closed_reason == turn_domain.REASON_GRANT_REVOKED
    assert row.closed_at == stamp
    assert all(ticket.revoked_at is not None for ticket in _tickets(db, row.id))


def test_revoke_emits_closed_notifications_for_both_participants(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    turn_domain.close_grant_sessions(db, alice_grant.id)
    db.commit()

    db.expire_all()
    events = list(
        db.execute(
            select(pairing_store.OutboxEvent).where(
                pairing_store.OutboxEvent.type == sessions_repo.EVENT_SESSION_CLOSED,
                pairing_store.OutboxEvent.object_id == live_session["session_id"],
            )
        ).scalars()
    )
    assert {event.installation_id for event in events} == {
        alice.host.id,
        alice.client.id,
    }
    assert len(events) == 2


def test_revoke_is_idempotent_and_does_not_double_close(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    first = turn_domain.close_grant_sessions(db, alice_grant.id)
    db.commit()
    second = turn_domain.close_grant_sessions(db, alice_grant.id)
    db.commit()
    assert first == 1
    assert second == 0


def test_renewal_is_refused_after_revoke_even_without_a_close(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    """Defence in depth: the grant recheck alone must stop the lease."""

    alice_grant.revoked_at = sessions_repo.now_seconds()
    db.commit()

    for device in (alice.client, alice.host):
        response = _renew(client, device, live_session["session_id"])
        assert response.status_code == 403
        assert _api_error(response) == sessions_repo.ERR_GRANT_REVOKED

    # A revoked grant also blocks minting a ticket and fetching ICE credentials.
    assert _api_error(_ticket(client, alice.client, live_session["session_id"])) == (
        sessions_repo.ERR_GRANT_REVOKED
    )
    ice = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert ice.status_code == 403
    assert _api_error(ice) == sessions_repo.ERR_GRANT_REVOKED


def test_disabled_host_blocks_further_actions(
    client: TestClient, db, alice: Person, alice_host, live_session
) -> None:
    alice_host.disabled_at = sessions_repo.now_seconds()
    db.commit()

    for device in (alice.client, alice.host):
        response = _renew(client, device, live_session["session_id"])
        assert response.status_code == 403
        assert _api_error(response) == sessions_repo.ERR_HOST_DISABLED

    assert _api_error(_ticket(client, alice.client, live_session["session_id"])) == (
        sessions_repo.ERR_HOST_DISABLED
    )
    # A disabled host also cannot accept a fresh offer.
    offered = _offer(client, alice.client, live_session["grant_id"])
    assert offered.status_code == 403
    assert _api_error(offered) == sessions_repo.ERR_HOST_DISABLED


def test_revoked_installation_blocks_further_actions(
    client: TestClient, db, alice: Person, live_session
) -> None:
    client_row = identity_store.get_installation(db, alice.client.id)
    assert client_row is not None
    identity_store.revoke_installation(db, client_row)
    db.commit()

    closed = _session_row(db, live_session["session_id"])
    assert closed.closed_reason == turn_domain.REASON_INSTALLATION_REVOKED
    assert all(ticket.revoked_at is not None for ticket in _tickets(db, closed.id))
    assert set(db.scalars(select(pairing_store.OutboxEvent.installation_id).where(
        pairing_store.OutboxEvent.type == sessions_repo.EVENT_SESSION_CLOSED,
        pairing_store.OutboxEvent.object_id == closed.id,
    ))) == {alice.host.id, alice.client.id}

    # The bearer token is revoked with the installation, so the API refuses at
    # authentication (401).  The session lane's own recheck is asserted directly
    # so a re-enabled token can never resurrect the session.
    response = _renew(client, alice.client, live_session["session_id"])
    assert response.status_code == 401

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.renew_session(
            db,
            session_id=live_session["session_id"],
            installation_id=alice.host.id,
        )
    assert failure.value.code == sessions_repo.ERR_CLIENT_INSTALLATION_REVOKED
    assert failure.value.http_status == 403


def test_disabled_owner_blocks_the_session(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    identity_store.set_user_disabled(db, alice.user, True)
    db.commit()

    with pytest.raises(sessions_repo.SessionError) as failure:
        sessions_repo.renew_session(
            db,
            session_id=live_session["session_id"],
            installation_id=alice.host.id,
        )
    assert failure.value.code == sessions_repo.ERR_USER_DISABLED


def test_rekey_closes_the_session_instead_of_extending_stale_keys(
    client: TestClient, db, alice: Person, live_session
) -> None:
    """A rotated installation key must invalidate, never silently continue."""

    host_row = identity_store.get_installation(db, alice.host.id)
    assert host_row is not None
    host_row.key_version = 2
    db.commit()

    response = _renew(client, alice.client, live_session["session_id"])
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_SESSION_KEY_VERSION_STALE

    row = _session_row(db, live_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_CLOSED
    assert row.closed_reason == sessions_repo.REASON_KEY_ROTATED


def test_close_is_idempotent_and_allowed_after_revoke(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    alice_grant.revoked_at = sessions_repo.now_seconds()
    db.commit()

    first = client.delete(
        f"/v1/sessions/{live_session['session_id']}", headers=alice.client.headers()
    )
    assert first.status_code == 200, first.text
    assert first.json()["session"]["state"] == sessions_repo.SESSION_STATE_CLOSED
    closed_at = first.json()["session"]["closed_at"]
    assert closed_at is not None

    # A second close (now from the other party) is a no-op, not an error, and
    # must not move the timestamp or reclassify the reason.
    second = client.delete(
        f"/v1/sessions/{live_session['session_id']}", headers=alice.host.headers()
    )
    assert second.status_code == 200, second.text
    body = second.json()["session"]
    assert body["closed_at"] == closed_at
    assert body["closed_reason"] == sessions_repo.REASON_CLIENT_CLOSED


def test_non_participant_cannot_read_or_close(
    client: TestClient, bob: Person, live_session
) -> None:
    read = client.get(
        f"/v1/sessions/{live_session['session_id']}", headers=bob.client.headers()
    )
    assert read.status_code == 403
    assert _api_error(read) == sessions_repo.ERR_NOT_SESSION_PARTICIPANT

    close = client.delete(
        f"/v1/sessions/{live_session['session_id']}", headers=bob.client.headers()
    )
    assert close.status_code == 403


def test_participants_can_read_the_snapshot(client: TestClient, alice: Person, live_session):
    for device, role in ((alice.client, "client"), (alice.host, "host")):
        response = client.get(
            f"/v1/sessions/{live_session['session_id']}", headers=device.headers()
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["role"] == role
        assert body["session"]["state"] == sessions_repo.SESSION_STATE_ACTIVE
        assert body["session"]["grant_id"] == live_session["grant_id"]


def test_authentication_is_required_and_must_be_device_bound(
    client: TestClient, db, alice: Person, live_session
) -> None:
    anonymous = client.post(f"/v1/sessions/{live_session['session_id']}/renew")
    assert anonymous.status_code == 401

    # A user-only token (no installation) is not a device principal.
    login = client.post(
        "/v1/auth/login", json={"login": "alice", "password": f"alice{PASSWORD_SUFFIX}"}
    )
    assert login.status_code == 200
    user_only = login.json()["access_token"]
    denied = client.post(
        f"/v1/sessions/{live_session['session_id']}/renew",
        headers={"Authorization": f"Bearer {user_only}"},
    )
    assert denied.status_code == 403
    assert _api_error(denied) == "device_required"


# --------------------------------------------------------------------------- #
# Connection state helper (pairing lane contract)
# --------------------------------------------------------------------------- #


def test_connection_state_reports_offered_then_active(
    client: TestClient, db, alice: Person, alice_grant, open_session
) -> None:
    offered = sessions_repo.connection_state_for_installation(db, alice.client.id)
    assert offered["state"] == "offered"
    assert offered["session_id"] == open_session["session_id"]
    assert offered["expires_at"] == _session_row(db, open_session["session_id"]).offered_until

    _accept(client, alice.host, open_session["session_id"])
    active = sessions_repo.connection_state_for_installation(db, alice.client.id)
    assert active["state"] == "active"
    assert active["lease_until"] is not None

    # The host side sees the same connection from its own perspective.
    host_view = sessions_repo.connection_state_for_installation(db, alice.host.id)
    assert host_view["state"] == "active"
    assert host_view["session_id"] == open_session["session_id"]


def test_connection_state_is_read_only_and_reports_idle_when_stale(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 60)

    state = sessions_repo.connection_state_for_installation(db, alice.client.id)
    assert state["state"] == "idle"
    assert state["session_id"] is None
    # Read-only means the row was not mutated by the query.
    assert _session_row(db, live_session["session_id"]).state == (
        sessions_repo.SESSION_STATE_ACTIVE
    )


def test_connection_state_of_unknown_installation_is_idle(db, alice: Person) -> None:
    assert sessions_repo.connection_state_for_installation(db, "does-not-exist") == {
        "installation_id": "does-not-exist",
        "state": "idle",
        "session_id": None,
        "host_id": None,
        "lease_until": None,
        "expires_at": None,
    }


def test_grant_revoke_through_the_pairing_domain_closes_sessions(
    client: TestClient, db, alice: Person, alice_host, alice_grant, live_session
) -> None:
    """End-to-end: the pairing lane's own revoke fans out to this lane.

    This is the integration point PLAN section 3 depends on -- revoking a Kanade
    grant must stop new leases and close the live one, without deleting Sunshine's
    native trust.
    """

    from kanade.domain import pairing as pairing_domain

    stamp = sessions_repo.now_seconds()
    # The pairing lane locks the grant, then revokes; the session fan-out runs
    # inside that same transaction (lock order: grant -> sessions).
    locked = pairing_domain.load_grant(db, alice_grant.id, for_update=True)
    grant, closed, already = pairing_domain.revoke_grant(
        db,
        grant=locked,
        actor_user_id=alice.user.id,
        actor_installation_id=alice.client.id,
        reason="owner_revoked",
        now=stamp,
    )
    db.commit()

    assert already is False
    assert closed == 1
    assert grant.revoked_at == stamp

    row = _session_row(db, live_session["session_id"])
    assert row.state == sessions_repo.SESSION_STATE_CLOSED
    assert row.closed_at == stamp
    # The Sunssine-facing installations are untouched: Kanade revocation is not a
    # certificate removal (PLAN section 3).
    assert identity_store.get_installation(db, alice.host.id).revoked_at is None
    assert identity_store.get_installation(db, alice.client.id).revoked_at is None

    # And the session cannot be renewed afterwards.
    response = _renew(client, alice.client, live_session["session_id"])
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_GRANT_REVOKED


def test_pairing_devices_view_sees_the_live_connection(
    client: TestClient, db, alice: Person, alice_grant, live_session
) -> None:
    """``connection_states`` must read this lane's rows without mutating them."""

    states = pairing_domain.connection_states(
        db, [alice_grant.id], now=sessions_repo.now_seconds()
    )
    state = states[alice_grant.id]
    assert state.state == "active"
    assert state.lease_until == _session_row(db, live_session["session_id"]).lease_until

    # Closing the session flips the same view to inactive.
    client.delete(
        f"/v1/sessions/{live_session['session_id']}", headers=alice.client.headers()
    )
    states = pairing_domain.connection_states(
        db, [alice_grant.id], now=sessions_repo.now_seconds()
    )
    assert states[alice_grant.id].state == "inactive"


# --------------------------------------------------------------------------- #
# TURN credential signing
# --------------------------------------------------------------------------- #


def _legacy_coturn_service(
    db, *, relay_enabled: bool = True, stun_enabled: bool = True
) -> IceService:
    """Pin the seeded service policy to the pre-WebUI coturn behavior.

    A fresh database seeds the first-version defaults (Cloudflare provider,
    STUN on, Relay off).  The legacy coturn assertions in this module predate
    the service policy, so each of them configures the policy explicitly
    instead of relying on installation defaults.
    """

    db.expire_all()
    service = db.get(IceService, sessions_repo.ICE_SERVICE_DEFAULT_ID)
    assert service is not None, "migration must seed the default service policy"
    service.provider = sessions_repo.ICE_PROVIDER_COTURN
    service.relay_enabled = relay_enabled
    service.stun_enabled = stun_enabled
    db.commit()
    return service


def _add_ice_servers(db) -> None:
    _legacy_coturn_service(db)
    stamp = sessions_repo.now_seconds()
    db.add_all(
        [
            IceServer(
                id=sessions_repo.new_id(),
                kind="stun",
                urls=["stun:stun.example.cn:3478"],
                region="cn",
                priority=10,
                enabled=True,
                realm=None,
                secret_ref=None,
                key_version=None,
                created_at=stamp,
                updated_at=stamp,
            ),
            IceServer(
                id=sessions_repo.new_id(),
                kind="turn",
                urls=["turns:turn.example.cn:443?transport=tcp"],
                region="cn",
                priority=20,
                enabled=True,
                realm="turn.example.cn",
                secret_ref="TEST_REALM",
                key_version=1,
                created_at=stamp,
                updated_at=stamp,
            ),
        ]
    )
    db.commit()


def test_ice_credentials_are_signed_with_coturn_hmac(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    response = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert response.status_code == 200, response.text
    body = response.json()

    username = body["username"]
    expiry, _, alias = username.partition(":")
    assert int(expiry) == body["expires_at"]
    assert alias, "coturn username must carry an alias"
    # coturn compatibility: Base64(HMAC-SHA1(secret, username)).
    expected = turn_domain.turn_credential(TURN_SECRET.encode(), username)
    assert body["credential"] == expected
    assert "stun:stun.example.cn:3478" in body["urls"]
    assert "turns:turn.example.cn:443?transport=tcp" in body["urls"]
    assert body["realm"] == "turn.example.cn"
    assert body["turn_available"] is True
    assert body["role"] == TICKET_ROLE_CLIENT
    # The shared secret is never echoed, only the controlled reference name.
    assert body["secret_ref"] == "TEST_REALM"
    assert TURN_SECRET not in response.text


def test_turn_credentials_use_the_ten_minute_default_not_the_lease(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    """PLAN section 4: 10 minute TURN credentials, independent of the 90s lease."""

    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None
    # Only a few seconds of lease remain at request time ...
    stamp = row.lease_until - 5
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: stamp)

    response = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert response.status_code == 200, response.text
    body = response.json()

    # ... yet the credential keeps the full 10 minute TURN lifetime.  A short
    # lease must not force a mid-stream re-allocation, and a credential expiring
    # is not what closes the session.
    assert body["expires_at"] == stamp + turn_domain.TURN_CREDENTIAL_TTL_SECONDS
    assert body["expires_at"] > row.lease_until
    assert sessions_repo.LEASE_TTL_SECONDS < turn_domain.TURN_CREDENTIAL_TTL_SECONDS


def test_turn_aliases_are_random_not_derived_from_the_session(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    aliases = set()
    for _ in range(3):
        response = client.post(
            f"/v1/sessions/{live_session['session_id']}/ice-credentials",
            headers=alice.client.headers(),
        )
        assert response.status_code == 200, response.text
        username = response.json()["username"]
        aliases.add(username.partition(":")[2])
        # The alias must not embed the session id or the installation id.
        assert live_session["session_id"] not in username
        assert alice.client.id not in username
        assert alice.host.id not in username

    assert len(aliases) == 3, "every issuance must carry a fresh random alias"


def test_ice_credentials_recheck_the_grant_at_issuance(
    client: TestClient, db, alice: Person, alice_grant, live_session, monkeypatch
) -> None:
    """A credential is minted only while the authorization is still live."""

    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    alice_grant.revoked_at = sessions_repo.now_seconds()
    db.commit()

    response = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_GRANT_REVOKED


def test_stun_only_deployment_returns_urls_without_a_credential(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    """No TURN node: candidate discovery still works, relaying does not."""

    stamp = sessions_repo.now_seconds()
    db.add(
        IceServer(
            id=sessions_repo.new_id(),
            kind="stun",
            urls=["stun:stun.example.cn:3478"],
            region="cn",
            priority=10,
            enabled=True,
            realm=None,
            secret_ref=None,
            key_version=None,
            created_at=stamp,
            updated_at=stamp,
        )
    )
    db.commit()
    monkeypatch.delenv(TURN_SECRET_ENV, raising=False)

    response = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["urls"] == ["stun:stun.example.cn:3478"]
    assert body["username"] is None
    assert body["credential"] is None
    assert body["expires_at"] is None
    assert body["turn_available"] is False


def test_preferred_region_orders_turn_selection(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    _add_ice_servers(db)
    # A higher priority node in a different region: priority alone would win.
    stamp = sessions_repo.now_seconds()
    db.add(
        IceServer(
            id=sessions_repo.new_id(),
            kind="turn",
            urls=["turn:turn-eu.example.cn:3478"],
            region="eu",
            priority=1,
            enabled=True,
            realm="eu.example.cn",
            secret_ref="EU_REALM",
            key_version=1,
            created_at=stamp,
            updated_at=stamp,
        )
    )
    db.commit()
    # Both realm secrets must be resolvable: whichever node selection picks, the
    # request has to be able to sign.  A missing EU secret would make the
    # priority branch fail closed for the wrong reason and mask a selection bug.
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)
    monkeypatch.setenv(TURN_SECRET_EU_ENV, TURN_SECRET_EU)

    # No hint: configured priority wins -> the EU node.
    default = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert default.status_code == 200, default.text
    assert default.json()["region"] == "eu"

    # Hint "cn": the cn node wins even though its priority is lower.
    hinted = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        params={"preferred_region": "cn"},
        headers=alice.client.headers(),
    )
    assert hinted.status_code == 200, hinted.text
    assert hinted.json()["region"] == "cn"
    # The hint only reorders; it cannot conjure a region that does not exist.
    unknown = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        params={"preferred_region": "moon"},
        headers=alice.client.headers(),
    )
    assert unknown.status_code == 200
    assert unknown.json()["region"] == "eu"


def test_ice_credentials_require_a_participant_and_a_live_session(
    client: TestClient, db, alice: Person, bob: Person, live_session, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    outsider = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=bob.client.headers(),
    )
    assert outsider.status_code == 403
    assert _api_error(outsider) == sessions_repo.ERR_NOT_SESSION_PARTICIPANT

    row = _session_row(db, live_session["session_id"])
    assert row.lease_until is not None
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 1)
    expired = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert expired.status_code == 409


def test_ice_credentials_fail_closed_without_a_configured_secret(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.delenv(TURN_SECRET_ENV, raising=False)

    response = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert response.status_code == 503
    assert _api_error(response) == turn_domain.ERR_SECRET_UNCONFIGURED
    assert TURN_SECRET not in response.text


def test_ice_credentials_fail_closed_with_no_nodes_at_all(
    client: TestClient, db, alice: Person, live_session, monkeypatch
) -> None:
    """No usable node and STUN disabled: a real refusal, not an empty answer.

    (With the first-version defaults STUN would fall back to the documented
    ``stun:stun.cloudflare.com:3478``; this legacy scenario pins STUN off so
    the fail-closed behavior it always asserted is still what is tested.)
    """

    _legacy_coturn_service(db, stun_enabled=False)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)
    response = client.post(
        f"/v1/sessions/{live_session['session_id']}/ice-credentials",
        headers=alice.client.headers(),
    )
    assert response.status_code == 503
    assert _api_error(response) == turn_domain.ERR_NO_TURN_SERVER


# --------------------------------------------------------------------------- #
# TURN secret references: controlled names only, never arbitrary env disclosure
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "bad_ref",
    [
        "lowercase",
        "HAS-DASH",
        "HAS.DOT",
        "PATH/SEGMENT",
        "WITH SPACE",
        "",
        "A" * 49,
        "LEADING=EQUALS",
        "KANADE_SECRET\n",
    ],
)
def test_secret_ref_validation_rejects_anything_but_a_controlled_name(bad_ref: str) -> None:
    with pytest.raises(turn_domain.TurnError) as failure:
        turn_domain.validate_secret_ref(bad_ref)
    assert failure.value.code == turn_domain.ERR_SECRET_REF_INVALID


def test_a_shape_valid_ref_still_cannot_reach_a_foreign_environment_key(monkeypatch) -> None:
    """Shape validation is not the boundary; the mandatory prefix is.

    ``KANADE_SECRET`` is a legitimate reference *shape*.  It must never resolve
    the real ``KANADE_SECRET`` (the service signing key), only the prefixed
    ``KANADE_TURN_SECRET_KANADE_SECRET``.
    """

    monkeypatch.setenv("KANADE_SECRET", "service-signing-key-must-never-be-readable")
    monkeypatch.delenv("KANADE_TURN_SECRET_KANADE_SECRET", raising=False)

    assert turn_domain.validate_secret_ref("KANADE_SECRET") == "KANADE_SECRET"
    env_name = turn_domain.secret_env_name("KANADE_SECRET")
    assert env_name == "KANADE_TURN_SECRET_KANADE_SECRET"
    assert env_name != "KANADE_SECRET"

    with pytest.raises(turn_domain.TurnError) as failure:
        turn_domain.resolve_secret("KANADE_SECRET")
    assert failure.value.code == turn_domain.ERR_SECRET_UNCONFIGURED
    assert "service-signing-key-must-never-be-readable" not in failure.value.message

    # And with only the prefixed key present, that is what gets used.
    monkeypatch.setenv(env_name, "a" * 32)
    assert turn_domain.resolve_secret("KANADE_SECRET") == b"a" * 32


def test_secret_lookup_never_reads_another_namespace(monkeypatch) -> None:
    monkeypatch.setenv("KANADE_SECRET", "x" * 64)
    monkeypatch.setenv("KANADE_TURN_SECRET_OTHER", "y" * 32)
    monkeypatch.delenv(TURN_SECRET_ENV, raising=False)

    with pytest.raises(turn_domain.TurnError) as failure:
        turn_domain.resolve_secret("TEST_REALM")
    assert turn_domain.TURN_SECRET_ENV_PREFIX + "TEST_REALM" in failure.value.message
    # Only the controlled name appears; no other environment value leaks.
    assert "y" * 32 not in failure.value.message
    assert "x" * 64 not in failure.value.message


def test_resolve_secret_rejects_short_secrets(monkeypatch) -> None:
    monkeypatch.setenv(TURN_SECRET_ENV, "too-short")
    with pytest.raises(turn_domain.TurnError) as failure:
        turn_domain.resolve_secret("TEST_REALM")
    assert failure.value.code == turn_domain.ERR_SECRET_UNCONFIGURED


def test_signed_credentials_have_a_bounded_ttl() -> None:
    with pytest.raises(turn_domain.TurnError):
        turn_domain.signed_turn_credentials(b"x" * 32, ttl_seconds=0)
    with pytest.raises(turn_domain.TurnError):
        turn_domain.signed_turn_credentials(b"x" * 32, ttl_seconds=90_000)


def test_turn_username_shape_and_credential_are_deterministic() -> None:
    username = turn_domain.turn_username(1_700_000_000, alias="abc123")
    assert username == "1700000000:abc123"
    secret = b"shared-secret-value"
    assert turn_domain.turn_credential(secret, username) == (
        turn_domain.turn_credential(secret, username)
    )
    assert turn_domain.turn_credential(secret, username) != (
        turn_domain.turn_credential(b"other-secret", username)
    )


# --------------------------------------------------------------------------- #
# ICE node administration
# --------------------------------------------------------------------------- #


def _admin_token(client: TestClient, db, login: str = "root") -> Device:
    user = identity_store.create_user(
        db, login=login, password=f"{login}{PASSWORD_SUFFIX}", role="admin"
    )
    db.commit()
    login_response = client.post(
        "/v1/auth/login", json={"login": login, "password": f"{login}{PASSWORD_SUFFIX}"}
    )
    assert login_response.status_code == 200
    return _enroll(
        client, login_response.json()["access_token"], role="host", label=f"{login}-host"
    )


def test_admin_can_create_and_list_ice_servers_without_leaking_secrets(
    client: TestClient, db, monkeypatch
) -> None:
    admin = _admin_token(client, db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    created = client.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turn:turn.example.cn:3478?transport=udp"],
            "region": "cn",
            "priority": 20,
            "realm": "turn.example.cn",
            "secret_ref": "TEST_REALM",
            "key_version": 1,
        },
        headers=admin.headers(),
    )
    assert created.status_code == 201, created.text
    body = created.json()["ice_server"]
    assert body["secret_ref"] == "TEST_REALM"
    assert body["secret_configured"] is True
    assert TURN_SECRET not in created.text

    listed = client.get("/v1/admin/ice-servers", headers=admin.headers())
    assert listed.status_code == 200, listed.text
    assert len(listed.json()["ice_servers"]) == 1
    assert TURN_SECRET not in listed.text


def test_admin_can_disable_and_delete_ice_servers(client: TestClient, db) -> None:
    admin = _admin_token(client, db)
    created = client.post(
        "/v1/admin/ice-servers",
        json={"kind": "stun", "urls": ["stun:stun.example.cn:3478"]},
        headers=admin.headers(),
    )
    assert created.status_code == 201, created.text
    server_id = created.json()["ice_server"]["id"]

    # The last valid configured STUN node is guarded while service-level STUN
    # stays on; clearing it requires an explicit STUN-off policy change first.
    stun_off = client.patch(
        "/v1/admin/ice-services/default",
        json={"stun_enabled": False},
        headers=admin.headers(),
    )
    assert stun_off.status_code == 200, stun_off.text

    patched = client.patch(
        f"/v1/admin/ice-servers/{server_id}",
        json={"enabled": False, "priority": 5},
        headers=admin.headers(),
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["ice_server"]["enabled"] is False
    assert patched.json()["ice_server"]["priority"] == 5

    deleted = client.delete(
        f"/v1/admin/ice-servers/{server_id}", headers=admin.headers()
    )
    assert deleted.status_code == 204
    assert client.get("/v1/admin/ice-servers", headers=admin.headers()).json() == {
        "ice_servers": []
    }
    missing = client.delete(
        f"/v1/admin/ice-servers/{server_id}", headers=admin.headers()
    )
    assert missing.status_code == 404


def test_ice_admin_rejects_invalid_urls_and_secret_refs(client: TestClient, db) -> None:
    admin = _admin_token(client, db)

    bad_scheme = client.post(
        "/v1/admin/ice-servers",
        json={"kind": "turn", "urls": ["https://turn.example.cn"]},
        headers=admin.headers(),
    )
    assert bad_scheme.status_code == 422

    bad_ref = client.post(
        "/v1/admin/ice-servers",
        json={
            "kind": "turn",
            "urls": ["turn:turn.example.cn:3478"],
            "secret_ref": "lowercase-name",
        },
        headers=admin.headers(),
    )
    assert bad_ref.status_code == 400
    assert _api_error(bad_ref) == turn_domain.ERR_SECRET_REF_INVALID


def test_non_admin_cannot_touch_ice_servers(client: TestClient, alice: Person) -> None:
    for method, path, kwargs in (
        ("get", "/v1/admin/ice-servers", {}),
        ("post", "/v1/admin/ice-servers", {"json": {"kind": "stun", "urls": ["stun:a:1"]}}),
        ("delete", "/v1/admin/ice-servers/whatever", {}),
    ):
        response = getattr(client, method)(
            path, headers=alice.client.headers(), **kwargs
        )
        assert response.status_code == 403, (method, path, response.text)
        assert _api_error(response) == turn_domain.ERR_ADMIN_REQUIRED


def test_administrator_role_confers_no_device_authorization(client: TestClient, db) -> None:
    """PLAN section 4: an admin manages configuration, never implicit grants."""

    admin = _admin_token(client, db)
    response = client.post(
        "/v1/sessions",
        json={"grant_id": sessions_repo.new_id()},
        headers=admin.headers(),
    )
    assert response.status_code == 404
    assert _api_error(response) == sessions_repo.ERR_GRANT_NOT_FOUND


# --------------------------------------------------------------------------- #
# Contract guardrails
# --------------------------------------------------------------------------- #


def test_session_table_declares_the_plan_columns() -> None:
    columns = set(ConnectionSession.__table__.columns.keys())
    # PLAN section 4 names, plus the bookkeeping this lane enforces invariants on.
    assert {
        "id",
        "grant_id",
        "host_key_version",
        "client_key_version",
        "state",
        "lease_until",
        "closed_at",
        "route_class",
    } <= columns
    # No candidate, ICE, media or secret column may ever appear here.
    for forbidden in ("candidate", "sdp", "ice_ufrag", "turn_password", "media"):
        assert forbidden not in columns


def test_no_foreign_key_points_at_a_missing_table() -> None:
    """Every FK must resolve inside ``Base.metadata`` (checked at flush time)."""

    from kanade.persistence.db import Base
    import kanade.persistence.identity  # noqa: F401  (register tables)
    import kanade.persistence.pairing  # noqa: F401
    import kanade.persistence.sessions  # noqa: F401

    tables = set(Base.metadata.tables)
    for table in Base.metadata.tables.values():
        for foreign_key in table.foreign_keys:
            assert foreign_key.column.table.name in tables, (
                f"{table.name}.{foreign_key.parent.name} -> "
                f"{foreign_key.column.table.name}"
            )


def test_session_ids_are_uuids_and_timestamps_are_integers(
    client: TestClient, db, alice: Person, open_session
) -> None:
    import uuid

    row = _session_row(db, open_session["session_id"])
    assert uuid.UUID(row.id).version == 4
    for field in ("created_at", "offered_until"):
        assert isinstance(getattr(row, field), int)
    # No datetime is leaked into the wire response either.
    body = client.get(
        f"/v1/sessions/{open_session['session_id']}", headers=alice.client.headers()
    ).json()
    assert isinstance(body["session"]["created_at"], int)
    assert isinstance(body["session"]["offered_until"], int)


def test_closing_a_session_never_touches_sunshine_trust(
    client: TestClient, db, alice: Person, live_session
) -> None:
    """PLAN section 3: Kanade revocation is not a certificate removal."""

    before = {
        "host_public_key": identity_store.get_installation(db, alice.host.id).public_key,
        "client_public_key": identity_store.get_installation(
            db, alice.client.id
        ).public_key,
    }
    client.delete(f"/v1/sessions/{live_session['session_id']}", headers=alice.client.headers())

    db.expire_all()
    assert (
        identity_store.get_installation(db, alice.host.id).public_key
        == before["host_public_key"]
    )
    assert (
        identity_store.get_installation(db, alice.client.id).public_key
        == before["client_public_key"]
    )
