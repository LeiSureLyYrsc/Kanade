"""Session activation (contract ``session-activation-v1``) and recovery reads.

Two layers, deliberately separated:

* ``TestActivationFormat`` -- pure, database-free unit tests for the strict
  wire encodings and the canonical signed message.  These run anywhere,
  including without ``KANADE_TEST_DATABASE_URL``.
* ``TestSessionActivationApi`` -- real app + real PostgreSQL (private schema
  per case, ``conftest.isolated_database``), defined for CI.  Every proof in
  this layer is a genuine Ed25519 signature over the exact canonical message
  a sidecar would sign; nothing is mocked.

No test here contacts a second machine, a real transport or a real
database outside the disposable ``_test`` schema.
"""

from __future__ import annotations

import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Dict, Optional

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from kanade.persistence import identity as identity_store
from kanade.persistence import pairing as pairing_store
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.identity import Installation, User
from kanade.persistence.sessions import (
    ConnectionSession,
    SessionActivation,
    SessionTicket,
    TICKET_ROLE_CLIENT,
    TICKET_ROLE_HOST,
    hash_ticket_token,
)
from kanade.security import identity as sec
from kanade.security import session_activation as activation_format

PASSWORD_SUFFIX = "-password-123"


def _binding_b64(seed: bytes = b"exporter") -> str:
    """Canonical wire spelling of a 32 byte binding digest."""

    return (
        base64.urlsafe_b64encode(hashlib.sha256(seed).digest())
        .rstrip(b"=")
        .decode("ascii")
    )


# --------------------------------------------------------------------------- #
# Pure format tests -- no database
# --------------------------------------------------------------------------- #


class TestActivationFormat:
    """Strict encodings and the canonical signed message (no DB)."""

    def test_channel_binding_roundtrip_is_canonical(self) -> None:
        raw = hashlib.sha256(b"roundtrip").digest()
        wire = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        assert activation_format.channel_binding_hex(wire) == raw.hex()

    @pytest.mark.parametrize(
        "wire",
        [
            "",  # empty
            "A" * 65,  # oversized
            "abc=",  # padding
            "ab+c",  # standard alphabet
            "ab/c",
            "ab c",  # whitespace
            "ab\nc",
            "====",
            base64.urlsafe_b64encode(b"x" * 16).rstrip(b"=").decode(),  # short
            base64.urlsafe_b64encode(b"x" * 33).rstrip(b"=").decode(),  # long
        ],
    )
    def test_channel_binding_rejects_non_wire_spellings(self, wire: str) -> None:
        with pytest.raises(ValueError):
            activation_format.channel_binding_hex(wire)

    def test_channel_binding_rejects_non_string(self) -> None:
        for value in (None, 1, b"abc", ["a"]):
            with pytest.raises((ValueError, TypeError)):
                activation_format.channel_binding_hex(value)  # type: ignore[arg-type]

    def test_channel_binding_rejects_ignored_tail_bits(self) -> None:
        """A second spelling that decodes to the same bytes must be refused.

        32 bytes encode to 43 base64url characters; the last character
        carries 4 meaningful bits and 2 ignored ones.  Flipping only the
        ignored bits yields a different string decoding to identical bytes
        under a lenient decoder -- exactly what strictness must reject.
        """

        raw = hashlib.sha256(b"tail-bits").digest()
        wire = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        assert len(wire) == 43
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last = alphabet.index(wire[-1])
        assert last % 4 == 0  # low 2 bits are the ignored ones
        for delta in (1, 2, 3):
            variant = wire[:-1] + alphabet[last | delta]
            assert variant != wire
            # A lenient decoder ignores the tail bits...
            padding = "=" * ((-len(variant)) % 4)
            assert base64.urlsafe_b64decode(variant + padding) == raw
            # ...but the strict wire format does not.
            with pytest.raises(ValueError):
                activation_format.channel_binding_hex(variant)

    def test_message_is_domain_separated_canonical_json(self) -> None:
        message = activation_format.activation_message(
            session_id="11111111-1111-1111-1111-111111111111",
            role=TICKET_ROLE_CLIENT,
            client_installation_id="22222222-2222-2222-2222-222222222222",
            host_installation_id="33333333-3333-3333-3333-333333333333",
            client_key_version=3,
            host_key_version=4,
            ticket_sha256="a" * 64,
            channel_binding="b" * 64,
        )
        prefix = "kanade.session-activation.v1\n"
        assert message.startswith(prefix)
        body = message[len(prefix):]
        # Canonical JSON: sorted keys, compact separators, ASCII only.
        assert body == (
            '{"channel_binding":"' + "b" * 64 + '",'
            '"client_installation_id":"22222222-2222-2222-2222-222222222222",'
            '"client_key_version":3,'
            '"host_installation_id":"33333333-3333-3333-3333-333333333333",'
            '"host_key_version":4,'
            '"role":"client",'
            '"session_id":"11111111-1111-1111-1111-111111111111",'
            '"ticket_sha256":"' + "a" * 64 + '",'
            '"version":1}'
        )
        assert message.encode("ascii") == activation_format.activation_message_bytes(
            session_id="11111111-1111-1111-1111-111111111111",
            role=TICKET_ROLE_CLIENT,
            client_installation_id="22222222-2222-2222-2222-222222222222",
            host_installation_id="33333333-3333-3333-3333-333333333333",
            client_key_version=3,
            host_key_version=4,
            ticket_sha256="a" * 64,
            channel_binding="b" * 64,
        )

    def test_message_rejects_bad_role_and_non_hex_digests(self) -> None:
        base = dict(
            session_id="s",
            role=TICKET_ROLE_HOST,
            client_installation_id="c",
            host_installation_id="h",
            client_key_version=1,
            host_key_version=1,
            ticket_sha256="a" * 64,
            channel_binding="b" * 64,
        )
        with pytest.raises(ValueError):
            activation_format.activation_message(**{**base, "role": "admin"})
        with pytest.raises(ValueError):
            activation_format.activation_message(**{**base, "channel_binding": "zz" * 32})
        with pytest.raises(ValueError):
            activation_format.activation_message(**{**base, "ticket_sha256": "A" * 64})
        with pytest.raises(ValueError):
            activation_format.activation_message(**{**base, "ticket_sha256": ""})

    def test_signature_recipe_roundtrips(self) -> None:
        """The exact recipe a sidecar implements: build, sign, verify."""

        public_key, private_key = sec.build_keypair()
        message = activation_format.activation_message(
            session_id="s",
            role=TICKET_ROLE_HOST,
            client_installation_id="c",
            host_installation_id="h",
            client_key_version=1,
            host_key_version=2,
            ticket_sha256=hash_ticket_token("ticket"),
            channel_binding=hashlib.sha256(b"exporter").hexdigest(),
        )
        proof = sec.sign_message(private_key, message.encode("utf-8"))
        assert activation_format.canonical_proof(proof) == proof
        assert sec.verify_signature(public_key, message.encode("utf-8"), proof)

    def test_canonical_proof_rejects_lenient_spellings(self) -> None:
        # A *deterministic* key and message.  A random signature may legitimately
        # contain neither '+' nor '/', in which case the "url-safe alphabet"
        # variant is byte-identical to the canonical proof and the case becomes
        # vacuous.  This fixed pair is asserted to contain both characters, so
        # the alternative-spelling check can never silently stop testing
        # anything.
        private_key = sec.b64encode(bytes(range(32)))
        proof = sec.sign_message(private_key, b"message-0")
        assert "+" in proof and "/" in proof
        assert activation_format.canonical_proof(proof) == proof

        stripped = proof.rstrip("=")
        assert stripped != proof  # 64 bytes always encode with one '='
        url_safe = proof.replace("+", "-").replace("/", "_")
        assert url_safe != proof
        for variant in (
            stripped,  # missing padding
            url_safe,  # url-safe alphabet
            f" {proof}",  # whitespace
            proof[:-2] + "AA",  # padding replaced by data: decodes 66 bytes
            proof[:-1],  # one '=' short: decodes 65 bytes
            "",
            "not base64 !!!",
        ):
            with pytest.raises(ValueError):
                activation_format.canonical_proof(variant)
        with pytest.raises((ValueError, TypeError)):
            activation_format.canonical_proof(None)  # type: ignore[arg-type]

    def test_request_model_is_strict(self) -> None:
        from pydantic import ValidationError

        from kanade.api.sessions import SessionActivationRequest

        good = dict(ticket="t", channel_binding=_binding_b64(), proof="p")
        assert SessionActivationRequest(version=1, **good).version == 1
        for bad_version in (True, False, "1", 1.0, 2, 0, None):
            with pytest.raises(ValidationError):
                SessionActivationRequest(version=bad_version, **good)
        with pytest.raises(ValidationError):  # extra fields are forbidden
            SessionActivationRequest(version=1, role="host", **good)
        with pytest.raises(ValidationError):  # missing proof
            SessionActivationRequest(version=1, ticket="t", channel_binding="c")

    def test_published_contract_pins_the_activation_surface(self) -> None:
        """The activation contract in ``contracts/openapi.json`` is explicit.

        Guards the API-visible shape this file documents: the version is a
        single allowed value, no identity field is accepted from the caller,
        and the recovery read is registered on its own path (so it cannot be
        shadowed by the parameterized ``/sessions/{session_id}`` route).
        """

        import json
        from pathlib import Path

        from kanade.main import app

        published = json.loads(
            (Path(__file__).resolve().parents[1] / "contracts" / "openapi.json")
            .read_text(encoding="utf-8")
        )
        assert published == app.openapi()

        schema = published["components"]["schemas"]["SessionActivationRequest"]
        assert schema["additionalProperties"] is False
        assert schema["properties"]["version"] == {
            "const": 1,
            "title": "Version",
            "type": "integer",
        }
        assert set(schema["properties"]) == {
            "version",
            "ticket",
            "channel_binding",
            "proof",
        }
        assert set(schema["required"]) == {
            "version",
            "ticket",
            "channel_binding",
            "proof",
        }
        for forbidden in ("role", "installation_id", "session_id", "key_version"):
            assert forbidden not in schema["properties"]

        paths = published["paths"]
        assert "/v1/sessions/current" in paths
        assert "get" in paths["/v1/sessions/current"]
        activate = paths["/v1/sessions/{session_id}/activate"]
        assert set(activate) == {"post"}
        assert (
            activate["post"]["requestBody"]["content"]["application/json"]["schema"]
            == {"$ref": "#/components/schemas/SessionActivationRequest"}
        )


# --------------------------------------------------------------------------- #
# API + database tests (CI: disposable PostgreSQL schema per case)
# --------------------------------------------------------------------------- #

pytestmark_api = pytest.mark.usefixtures("isolated_database")


class Device:
    """An enrolled installation plus its bearer token and signing key."""

    def __init__(self, installation: Installation, token: str, private_key: str) -> None:
        self.installation = installation
        self.token = token
        self.private_key = private_key

    @property
    def id(self) -> str:
        return self.installation.id

    def headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


class Person:
    def __init__(self, user: User, host: Device, client: Device) -> None:
        self.user = user
        self.host = host
        self.client = client


def _enroll(client: TestClient, user_token: str, *, role: str, label: str) -> Device:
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


def _register_host(db, person: Person) -> pairing_store.Host:
    stamp = sessions_repo.now_seconds()
    host = pairing_store.Host(
        id=sessions_repo.new_id(),
        host_installation_id=person.host.id,
        owner_id=person.user.id,
        device_code_digest=sec.token_hash(f"code-{person.host.id}"),
        display_name=f"{person.user.login}-host",
        add_password_hash=None,
        code_version=1,
        created_at=stamp,
        updated_at=stamp,
    )
    db.add(host)
    db.commit()
    return host


def _grant(db, person: Person, host: pairing_store.Host) -> pairing_store.Grant:
    stamp = sessions_repo.now_seconds()
    grant = pairing_store.Grant(
        id=sessions_repo.new_id(),
        host_id=host.id,
        user_id=person.user.id,
        client_installation_id=person.client.id,
        scope="stream",
        source_request_id=None,
        issued_at=stamp,
        revoked_at=None,
    )
    db.add(grant)
    db.commit()
    return grant


def _snapshot(client: TestClient, device: Device, session_id: str) -> Dict:
    response = client.get(f"/v1/sessions/{session_id}", headers=device.headers())
    assert response.status_code == 200, response.text
    return response.json()


def _sign_activation(
    device: Device,
    snapshot: Dict,
    *,
    role: str,
    ticket: str,
    binding_b64: str,
) -> Dict[str, object]:
    """Build the exact request body a sidecar would send."""

    session = snapshot["session"]
    binding_hex = activation_format.channel_binding_hex(binding_b64)
    message = activation_format.activation_message(
        session_id=session["id"],
        role=role,
        client_installation_id=session["client_installation_id"],
        host_installation_id=session["host_installation_id"],
        client_key_version=int(session["client_key_version"]),
        host_key_version=int(session["host_key_version"]),
        ticket_sha256=hash_ticket_token(ticket),
        channel_binding=binding_hex,
    )
    return {
        "version": 1,
        "ticket": ticket,
        "channel_binding": binding_b64,
        "proof": sec.sign_message(device.private_key, message.encode("utf-8")),
    }


def _activate(client: TestClient, device: Device, session_id: str, body: Dict):
    return client.post(
        f"/v1/sessions/{session_id}/activate", json=body, headers=device.headers()
    )


def _lenient_proof_spelling(proof: str) -> str:
    """A *guaranteed* second spelling of the same 64 byte signature.

    A 64 byte signature encodes to 86 data characters plus ````==````; the
    final data character carries only 2 meaningful bits and 4 ignored ones, so
    raising those ignored bits yields a different string that a lenient decoder
    still maps to the identical signature bytes.  This is deterministic: unlike
    ``str.replace('+', '-')``, which is a no-op whenever the random signature
    happens to contain no ``'+'``, it can never silently stop testing anything.
    """

    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert proof.endswith("==")
    index = alphabet.index(proof[-3])
    assert index % 16 == 0  # low 4 bits are the ignored ones
    variant = proof[:-3] + alphabet[index | 1] + "=="
    assert variant != proof
    assert sec.b64decode(variant) == sec.b64decode(proof)
    return variant


def _api_error(response) -> str:
    detail = response.json().get("detail")
    if isinstance(detail, dict):
        return str(detail.get("code"))
    return str(detail)


def _session_row(db, session_id: str) -> ConnectionSession:
    db.expire_all()
    row = db.get(ConnectionSession, session_id)
    assert row is not None
    return row


def _activation_rows(db, session_id: str) -> list:
    db.expire_all()
    return list(
        db.execute(
            select(SessionActivation).where(
                SessionActivation.session_id == session_id
            )
        ).scalars()
    )


@pytest.fixture()
def alice(client: TestClient, db) -> Person:
    return _make_person(client, db, "alice")


@pytest.fixture()
def bob(client: TestClient, db) -> Person:
    return _make_person(client, db, "bob")


@pytest.fixture()
def live_session(client: TestClient, db, alice: Person) -> Dict[str, str]:
    """Offered + accepted session; host ticket from accept, client ticket minted."""

    host = _register_host(db, alice)
    grant = _grant(db, alice, host)
    offered = client.post(
        "/v1/sessions", json={"grant_id": grant.id}, headers=alice.client.headers()
    )
    assert offered.status_code == 201, offered.text
    session_id = offered.json()["session"]["id"]
    accepted = client.post(
        f"/v1/sessions/{session_id}/accept", headers=alice.host.headers()
    )
    assert accepted.status_code == 200, accepted.text
    minted = client.post(
        f"/v1/sessions/{session_id}/tickets", headers=alice.client.headers()
    )
    assert minted.status_code == 200, minted.text
    return {
        "session_id": session_id,
        "grant_id": grant.id,
        "host_ticket": accepted.json()["ticket"],
        "client_ticket": minted.json()["ticket"],
    }


@pytestmark_api
class TestSessionActivationApi:
    """Real app, real schema: activation, fail-closed paths, recovery reads."""

    # ------------------------------------------------------------------ #
    # Happy path
    # ------------------------------------------------------------------ #

    def test_both_parties_activate_over_one_binding(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        binding = _binding_b64(b"shared-exporter")

        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=binding,
        )
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["role"] == TICKET_ROLE_CLIENT
        assert result["activation"]["client"]["activated"] is True
        assert result["activation"]["host"]["activated"] is False
        assert result["activation"]["both_activated"] is False
        assert isinstance(result["server_time"], int)
        # The response echoes no secret-bearing value.
        assert live_session["client_ticket"] not in response.text
        assert binding not in response.text
        assert body["proof"] not in response.text
        assert activation_format.channel_binding_hex(binding) not in response.text

        host_body = _sign_activation(
            alice.host,
            snapshot,
            role=TICKET_ROLE_HOST,
            ticket=live_session["host_ticket"],
            binding_b64=binding,
        )
        host_response = _activate(client, alice.host, session_id, host_body)
        assert host_response.status_code == 200, host_response.text
        assert host_response.json()["activation"]["both_activated"] is True

        rows = _activation_rows(db, session_id)
        assert {row.role for row in rows} == {TICKET_ROLE_CLIENT, TICKET_ROLE_HOST}
        assert {row.channel_binding for row in rows} == {
            activation_format.channel_binding_hex(binding)
        }
        # Both tickets were really consumed, exactly once.
        db.expire_all()
        tickets = list(
            db.execute(
                select(SessionTicket).where(SessionTicket.session_id == session_id)
            ).scalars()
        )
        assert all(ticket.used_at is not None for ticket in tickets)

    def test_idempotent_retry_returns_the_recorded_activation(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        binding = _binding_b64(b"retry")
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=binding,
        )
        first = _activate(client, alice.client, session_id, body)
        assert first.status_code == 200, first.text
        second = _activate(client, alice.client, session_id, body)
        assert second.status_code == 200, second.text
        assert len(_activation_rows(db, session_id)) == 1
        assert _session_row(db, session_id).closed_at is None

    def test_concurrent_exact_replay_consumes_one_ticket(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        before = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client, before, role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"], binding_b64=_binding_b64(b"parallel"),
        )
        start = Barrier(2, timeout=10)

        def send():
            start.wait()
            return _activate(client, alice.client, session_id, body)

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.submit(send), pool.submit(send)
            receipts = [future.result(timeout=15) for future in (first, second)]

        assert [receipt.status_code for receipt in receipts] == [200, 200]
        assert receipts[0].json()["activation"] == receipts[1].json()["activation"]
        assert len(_activation_rows(db, session_id)) == 1
        tickets = list(db.scalars(select(SessionTicket).where(SessionTicket.session_id == session_id)))
        assert sum(ticket.used_at is not None for ticket in tickets) == 1
        assert _session_row(db, session_id).lease_until == before["session"]["lease_until"]

    def test_activation_racing_grant_revocation_cannot_leave_a_live_path(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id, grant_id = live_session["session_id"], live_session["grant_id"]
        before = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.host, before, role=TICKET_ROLE_HOST,
            ticket=live_session["host_ticket"], binding_b64=_binding_b64(b"revoke-race"),
        )
        start = Barrier(2, timeout=10)

        def activate():
            start.wait()
            return _activate(client, alice.host, session_id, body)

        def revoke():
            start.wait()
            return client.delete(f"/v1/grants/{grant_id}", headers=alice.client.headers())

        with ThreadPoolExecutor(max_workers=2) as pool:
            activation, revocation = pool.submit(activate), pool.submit(revoke)
            activated, revoked = activation.result(timeout=15), revocation.result(timeout=15)

        assert revoked.status_code == 200
        assert revoked.json()["sessions_closed"] == 1
        if activated.status_code == 200:
            assert activated.json()["activation"]["both_activated"] is False
            assert len(_activation_rows(db, session_id)) == 1
        else:
            assert activated.status_code == 403
            assert _api_error(activated) == sessions_repo.ERR_GRANT_REVOKED
            assert not _activation_rows(db, session_id)
        assert _session_row(db, session_id).state == sessions_repo.SESSION_STATE_CLOSED
        tickets = list(db.scalars(select(SessionTicket).where(SessionTicket.session_id == session_id)))
        assert all(ticket.used_at is not None or ticket.revoked_at is not None for ticket in tickets)
        replay = _activate(client, alice.host, session_id, body)
        assert replay.status_code == 403
        assert _api_error(replay) == sessions_repo.ERR_GRANT_REVOKED

    @pytest.mark.parametrize("action", ("renew", "tickets", "activate"))
    def test_expiry_while_acquiring_locks_refuses_action(
        self, client: TestClient, db, alice: Person, live_session, monkeypatch, action: str
    ) -> None:
        session_id = live_session["session_id"]
        before = _snapshot(client, alice.client, session_id)
        deadline = before["session"]["lease_until"]
        clock = deadline - 1
        real_lock = sessions_repo.lock_session

        def lock_then_advance(session_db, locked_id):
            nonlocal clock
            row = real_lock(session_db, locked_id)
            assert locked_id == session_id
            clock = deadline  # deterministically elapse during the row-lock wait
            return row

        body = None
        if action == "activate":
            body = _sign_activation(
                alice.client, before, role=TICKET_ROLE_CLIENT,
                ticket=live_session["client_ticket"], binding_b64=_binding_b64(b"lock-boundary"),
            )
        with monkeypatch.context() as scoped:
            scoped.setattr(sessions_repo, "now_seconds", lambda: clock)
            scoped.setattr(sessions_repo, "lock_session", lock_then_advance)
            response = client.post(f"/v1/sessions/{session_id}/{action}",
                                   headers=alice.client.headers(), json=body)

        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_LEASE_EXPIRED
        assert _session_row(db, session_id).state == sessions_repo.SESSION_STATE_EXPIRED
        assert not _activation_rows(db, session_id)
        tickets = list(db.scalars(select(SessionTicket).where(SessionTicket.session_id == session_id)))
        assert len(tickets) == 2
        assert all(ticket.used_at is None and ticket.revoked_at is not None for ticket in tickets)

    # ------------------------------------------------------------------ #
    # Proof and encoding strictness
    # ------------------------------------------------------------------ #

    def test_wrong_key_proof_is_refused_and_ticket_stays_unspent(
        self, client: TestClient, db, alice: Person, bob: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"wrong-key"),
        )
        # Re-sign the very same message with a *different* installation key.
        body["proof"] = sec.sign_message(
            bob.client.private_key,
            activation_format.activation_message(
                session_id=session_id,
                role=TICKET_ROLE_CLIENT,
                client_installation_id=snapshot["session"]["client_installation_id"],
                host_installation_id=snapshot["session"]["host_installation_id"],
                client_key_version=int(snapshot["session"]["client_key_version"]),
                host_key_version=int(snapshot["session"]["host_key_version"]),
                ticket_sha256=hash_ticket_token(live_session["client_ticket"]),
                channel_binding=activation_format.channel_binding_hex(
                    _binding_b64(b"wrong-key")
                ),
            ).encode("utf-8"),
        )
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 401
        assert _api_error(response) == sessions_repo.ERR_ACTIVATION_PROOF_INVALID
        assert body["proof"] not in response.text
        assert live_session["client_ticket"] not in response.text

        db.expire_all()
        ticket = db.execute(
            select(SessionTicket).where(
                SessionTicket.token_hash
                == hash_ticket_token(live_session["client_ticket"])
            )
        ).scalar_one()
        assert ticket.used_at is None, "a failed proof must never spend the ticket"
        assert _activation_rows(db, session_id) == []

    def test_non_canonical_proof_spelling_is_refused_before_verification(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"spelling"),
        )
        proof = str(body["proof"])
        assert proof.endswith("=")
        for variant in (
            proof.rstrip("="),
            _lenient_proof_spelling(proof),  # guaranteed-different spelling
            " " + proof,
        ):
            response = _activate(
                client, alice.client, session_id, {**body, "proof": variant}
            )
            assert response.status_code == 401
            assert _api_error(response) == sessions_repo.ERR_ACTIVATION_PROOF_INVALID
        assert _activation_rows(db, session_id) == []

    @pytest.mark.parametrize(
        "binding",
        [
            "with=padding",
            "ab+c-def",
            "tooshort",
            base64.urlsafe_b64encode(b"x" * 33).rstrip(b"=").decode(),
        ],
    )
    def test_invalid_binding_encodings_are_refused(
        self, client: TestClient, db, alice: Person, live_session, binding: str
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"valid"),
        )
        body["channel_binding"] = binding
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code in (400, 422)
        if response.status_code == 400:
            assert _api_error(response) == sessions_repo.ERR_CHANNEL_BINDING_INVALID
        assert binding not in response.text
        assert _activation_rows(db, session_id) == []

    def test_non_canonical_binding_tail_bits_are_refused(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        binding = _binding_b64(b"tail")
        alphabet = (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        )
        last = alphabet.index(binding[-1])
        assert last % 4 == 0
        variant = binding[:-1] + alphabet[last | 1]
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=binding,
        )
        body["channel_binding"] = variant
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 400
        assert _api_error(response) == sessions_repo.ERR_CHANNEL_BINDING_INVALID
        assert _activation_rows(db, session_id) == []

    def test_unsupported_or_coerced_version_is_rejected(
        self, client: TestClient, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        for bad in (2, True, "1", 1.0):
            response = _activate(
                client,
                alice.client,
                session_id,
                {
                    "version": bad,
                    "ticket": live_session["client_ticket"],
                    "channel_binding": _binding_b64(),
                    "proof": "x" * 88,
                },
            )
            assert response.status_code == 422
            assert _api_error(response) == "invalid_input"

    def test_role_cannot_be_supplied_by_the_caller(
        self, client: TestClient, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        response = _activate(
            client,
            alice.client,
            session_id,
            {
                "version": 1,
                "ticket": live_session["client_ticket"],
                "channel_binding": _binding_b64(),
                "proof": "x" * 88,
                "role": "host",
            },
        )
        assert response.status_code == 422

    # ------------------------------------------------------------------ #
    # Fail closed: mismatch, conflict, replay
    # ------------------------------------------------------------------ #

    def test_peer_binding_mismatch_closes_the_session(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)

        client_body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"binding-A"),
        )
        assert _activate(client, alice.client, session_id, client_body).status_code == 200

        host_body = _sign_activation(
            alice.host,
            snapshot,
            role=TICKET_ROLE_HOST,
            ticket=live_session["host_ticket"],
            binding_b64=_binding_b64(b"binding-B"),
        )
        response = _activate(client, alice.host, session_id, host_body)
        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_ACTIVATION_MISMATCH
        assert _binding_b64(b"binding-A") not in response.text
        assert _binding_b64(b"binding-B") not in response.text

        row = _session_row(db, session_id)
        assert row.state == sessions_repo.SESSION_STATE_CLOSED
        assert row.closed_reason == sessions_repo.REASON_ACTIVATION_MISMATCH
        # Only the first activation exists; the mismatch was never recorded.
        assert [r.role for r in _activation_rows(db, session_id)] == [
            TICKET_ROLE_CLIENT
        ]

    def test_conflicting_reactivation_closes_the_session(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)
        first = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"first"),
        )
        assert _activate(client, alice.client, session_id, first).status_code == 200

        # A fresh ticket for the same role, but a *different* binding.
        minted = client.post(
            f"/v1/sessions/{session_id}/tickets", headers=alice.client.headers()
        )
        assert minted.status_code == 200, minted.text
        second = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=minted.json()["ticket"],
            binding_b64=_binding_b64(b"second"),
        )
        response = _activate(client, alice.client, session_id, second)
        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_ACTIVATION_CONFLICT

        row = _session_row(db, session_id)
        assert row.state == sessions_repo.SESSION_STATE_CLOSED
        assert row.closed_reason == sessions_repo.REASON_ACTIVATION_CONFLICT
        assert len(_activation_rows(db, session_id)) == 1

    def test_same_binding_different_ticket_is_still_a_conflict(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        """Idempotency is bound to the exact ticket, not just the binding."""

        session_id = live_session["session_id"]
        binding = _binding_b64(b"one-binding")
        snapshot = _snapshot(client, alice.client, session_id)
        first = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=binding,
        )
        assert _activate(client, alice.client, session_id, first).status_code == 200

        minted = client.post(
            f"/v1/sessions/{session_id}/tickets", headers=alice.client.headers()
        )
        assert minted.status_code == 200, minted.text
        second = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=minted.json()["ticket"],
            binding_b64=binding,
        )
        response = _activate(client, alice.client, session_id, second)
        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_ACTIVATION_CONFLICT
        assert _session_row(db, session_id).state == sessions_repo.SESSION_STATE_CLOSED

    # ------------------------------------------------------------------ #
    # State rechecks: not accepted, expired, revoked, rekeyed
    # ------------------------------------------------------------------ #

    def test_activation_requires_an_accepted_session(
        self, client: TestClient, db, alice: Person
    ) -> None:
        host = _register_host(db, alice)
        grant = _grant(db, alice, host)
        offered = client.post(
            "/v1/sessions", json={"grant_id": grant.id}, headers=alice.client.headers()
        )
        assert offered.status_code == 201
        session_id = offered.json()["session"]["id"]
        # A ticket cannot be issued before acceptance. Sign the placeholder so
        # the request passes wire validation and exercises the session gate.
        body = _sign_activation(
            alice.client,
            _snapshot(client, alice.client, session_id),
            role=TICKET_ROLE_CLIENT,
            ticket="not-issued",
            binding_b64=_binding_b64(),
        )
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_SESSION_NOT_ACCEPTED

    def test_activation_after_lease_expiry_is_refused_and_recorded(
        self, client: TestClient, db, alice: Person, live_session, monkeypatch
    ) -> None:
        session_id = live_session["session_id"]
        body = _sign_activation(
            alice.client,
            _snapshot(client, alice.client, session_id),
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(),
        )
        row = _session_row(db, session_id)
        assert row.lease_until is not None
        monkeypatch.setattr(
            sessions_repo, "now_seconds", lambda: row.lease_until + 1
        )
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_LEASE_EXPIRED
        assert _session_row(db, session_id).state == sessions_repo.SESSION_STATE_EXPIRED

    def test_activation_after_grant_revoke_is_refused(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        body = _sign_activation(
            alice.client,
            _snapshot(client, alice.client, session_id),
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(),
        )
        grant = db.get(pairing_store.Grant, live_session["grant_id"])
        assert grant is not None
        grant.revoked_at = sessions_repo.now_seconds()
        db.commit()

        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 403
        assert _api_error(response) == sessions_repo.ERR_GRANT_REVOKED

    def test_activation_after_rekey_closes_instead_of_extending(
        self, client: TestClient, db, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        body = _sign_activation(
            alice.client,
            _snapshot(client, alice.client, session_id),
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(),
        )
        host_row = identity_store.get_installation(db, alice.host.id)
        assert host_row is not None
        host_row.key_version = 2
        db.commit()

        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 409
        assert _api_error(response) == sessions_repo.ERR_SESSION_KEY_VERSION_STALE
        assert _session_row(db, session_id).state == (
            sessions_repo.SESSION_STATE_CLOSED
        )

    def test_expired_ticket_cannot_activate(
        self, client: TestClient, db, alice: Person, live_session, monkeypatch
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"late"),
        )
        # Ticket TTL is 60s, the lease is 90s: jump into the gap.
        db.expire_all()
        ticket = db.execute(
            select(SessionTicket).where(
                SessionTicket.token_hash
                == hash_ticket_token(live_session["client_ticket"])
            )
        ).scalar_one()
        monkeypatch.setattr(
            sessions_repo, "now_seconds", lambda: int(ticket.expires_at) + 1
        )
        response = _activate(client, alice.client, session_id, body)
        assert response.status_code == 401
        assert _api_error(response) == sessions_repo.ERR_TICKET_INVALID
        assert live_session["client_ticket"] not in response.text
        assert _activation_rows(db, session_id) == []

    def test_non_participant_cannot_activate(
        self, client: TestClient, db, alice: Person, bob: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        snapshot = _snapshot(client, alice.client, session_id)
        # Bob signs a perfectly valid proof for *his own* key; the scope
        # recheck refuses him before the signature is even consulted.
        body = _sign_activation(
            bob.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=_binding_b64(b"intruder"),
        )
        response = _activate(client, bob.client, session_id, body)
        assert response.status_code == 403
        assert _api_error(response) == sessions_repo.ERR_NOT_SESSION_PARTICIPANT
        assert _activation_rows(db, session_id) == []

    # ------------------------------------------------------------------ #
    # Recovery read: GET /v1/sessions/current
    # ------------------------------------------------------------------ #

    def test_current_is_null_when_idle(self, client: TestClient, alice: Person) -> None:
        for device in (alice.client, alice.host):
            response = client.get("/v1/sessions/current", headers=device.headers())
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["session"] is None
            assert body["role"] is None
            assert body["activation"] is None
            assert isinstance(body["server_time"], int)

    def test_current_returns_the_own_session_for_both_roles(
        self, client: TestClient, alice: Person, live_session
    ) -> None:
        for device, role in ((alice.client, "client"), (alice.host, "host")):
            response = client.get("/v1/sessions/current", headers=device.headers())
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["session"]["id"] == live_session["session_id"]
            assert body["role"] == role
            assert body["activation"]["both_activated"] is False
            assert isinstance(body["server_time"], int)

    def test_current_is_scoped_to_the_callers_own_installation(
        self, client: TestClient, alice: Person, bob: Person, live_session
    ) -> None:
        """Alice's live session is invisible to every other installation."""

        for device in (bob.client, bob.host):
            response = client.get("/v1/sessions/current", headers=device.headers())
            assert response.status_code == 200, response.text
            assert response.json()["session"] is None
            assert live_session["session_id"] not in response.text

    def test_current_records_expiry_and_then_reports_null(
        self, client: TestClient, db, alice: Person, live_session, monkeypatch
    ) -> None:
        row = _session_row(db, live_session["session_id"])
        assert row.lease_until is not None
        monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 1)
        response = client.get("/v1/sessions/current", headers=alice.client.headers())
        assert response.status_code == 200, response.text
        assert response.json()["session"] is None
        assert _session_row(db, live_session["session_id"]).state == (
            sessions_repo.SESSION_STATE_EXPIRED
        )

    def test_current_requires_device_authentication(
        self, client: TestClient, alice: Person
    ) -> None:
        assert client.get("/v1/sessions/current").status_code == 401
        login = client.post(
            "/v1/auth/login",
            json={"login": "alice", "password": f"alice{PASSWORD_SUFFIX}"},
        )
        user_only = login.json()["access_token"]
        denied = client.get(
            "/v1/sessions/current",
            headers={"Authorization": f"Bearer {user_only}"},
        )
        assert denied.status_code == 403
        assert _api_error(denied) == "device_required"

    # ------------------------------------------------------------------ #
    # Snapshots and server_time
    # ------------------------------------------------------------------ #

    def test_read_snapshot_carries_common_activation_state_only(
        self, client: TestClient, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        binding = _binding_b64(b"snapshot")
        snapshot = _snapshot(client, alice.client, session_id)
        body = _sign_activation(
            alice.client,
            snapshot,
            role=TICKET_ROLE_CLIENT,
            ticket=live_session["client_ticket"],
            binding_b64=binding,
        )
        assert _activate(client, alice.client, session_id, body).status_code == 200

        read = client.get(f"/v1/sessions/{session_id}", headers=alice.host.headers())
        assert read.status_code == 200, read.text
        result = read.json()
        assert result["activation"]["client"]["activated"] is True
        assert result["activation"]["host"]["activated"] is False
        assert result["activation"]["both_activated"] is False
        assert isinstance(result["server_time"], int)
        # Common state only: no binding, ticket, digest or proof anywhere.
        assert binding not in read.text
        assert activation_format.channel_binding_hex(binding) not in read.text
        assert live_session["client_ticket"] not in read.text

    def test_server_time_is_present_on_lease_responses(
        self, client: TestClient, alice: Person, live_session
    ) -> None:
        session_id = live_session["session_id"]
        renewed = client.post(
            f"/v1/sessions/{session_id}/renew", headers=alice.client.headers()
        )
        assert renewed.status_code == 200, renewed.text
        body = renewed.json()
        assert isinstance(body["server_time"], int)
        assert body["server_time"] <= body["lease_until"]

        snapshot = _snapshot(client, alice.client, session_id)
        assert isinstance(snapshot["server_time"], int)
