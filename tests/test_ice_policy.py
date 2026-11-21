"""ICE issuance policy: service switches, both response contracts, metadata
filtering, in-flight rechecks, provider failures and zero-vendor-call
guarantees.

These tests run against the real app on a private PostgreSQL schema (through
the same ``client`` bridge as the legacy suites, which mounts the policy-gated
``kanade.api.ice_credentials`` route).  Every Cloudflare exchange goes through a
scripted fake injected over ``kanade.domain.ice_providers._stdlib_transport``
-- no test in this module performs real network I/O, and the scripted fake
records every call, so "zero vendor calls" is asserted, not assumed.

Diagnostics contract under test: ``last_issue_status``/``last_issue_at`` carry
safe codes only.  They are written for authorized issuance outcomes (success
or a stable provider/failure code), never for pure-STUN answers, never for
authorization refusals, and never over a configuration that moved on while a
vendor call was in flight.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as hmac_mod
import json
from typing import Any, Dict, List, Optional, Tuple

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from kanade.domain import ice_providers as providers
from kanade.domain import turn as turn_domain
from kanade.persistence import identity as identity_store
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.identity import AuthThrottle
from kanade.persistence.pairing import Grant
from kanade.persistence.sessions import (
    ICE_ISSUE_STATUS_NEVER_ISSUED,
    ICE_ISSUE_STATUS_SUCCESS,
    ICE_PROVIDER_CLOUDFLARE,
    ICE_SERVICE_DEFAULT_ID,
    ConnectionSession,
    IceServer,
    IceService,
)

# Reuse the enrollment/host/grant harness  from the
# legacy sessions suite instead of duplicating it.
from tests.test_sessions import (  # noqa: E402
    TURN_SECRET,
    TURN_SECRET_ENV,
    _accept,
    _add_ice_servers,
    _api_error,
    _legacy_coturn_service,
    _make_person,
    _offer,
    _register_host,
    _grant,
)

pytestmark = pytest.mark.usefixtures("isolated_database")

# --------------------------------------------------------------------------- #
# Cloudflare (fake) key material -- names only, values are test doubles
# --------------------------------------------------------------------------- #

CF_REF = "TURNKEY"
CF_VERSION = 1
CF_ID_ENV = "KANADE_CLOUDFLARE_TURN_TURNKEY_1_ID"
CF_BEARER_ENV = "KANADE_CLOUDFLARE_TURN_TURNKEY_1_BEARER"
CF_KEY_ID = "key-abc123"
CF_BEARER = "cf-test-bearer-" + "x" * 40

CF_STUN_URL = "stun:stun.cloudflare.com:3478"
CF_TURN_URLS = [
    "turn:turn.cloudflare.com:3478?transport=udp",
    "turn:turn.cloudflare.com:3478?transport=tcp",
    "turns:turn.cloudflare.com:5349?transport=tcp",
]
CF_USERNAME = "user-timestamp-token"
CF_CREDENTIAL = "credential-token"

OWN_STUN_URL = "stun:stun.example.cn:3478"


def _multiport_document() -> Dict[str, Any]:
    return {
        "iceServers": [
            {
                "urls": [CF_STUN_URL] + CF_TURN_URLS,
                "username": CF_USERNAME,
                "credential": CF_CREDENTIAL,
            }
        ]
    }


def _json_reply(document: Any, status: int = 200) -> Tuple[int, Dict[str, str], bytes]:
    return (
        status,
        {"Content-Type": "application/json"},
        json.dumps(document).encode("utf-8"),
    )


class FakeTransport:
    """Scripted stand-in for the single bounded vendor exchange.

    ``replies`` may contain tuples ``(status, headers, body)`` or callables
    ``(host, path, headers, body, timeout) -> (status, headers, body)`` (used to
    move the database "while the call is in flight").  Every invocation is
    recorded in ``calls`` before the reply is consumed.
    """

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, host, path, headers, body, timeout):
        self.calls.append(
            {
                "host": host,
                "path": path,
                "headers": headers,
                "body": body,
                "timeout": timeout,
            }
        )
        if not self.replies:
            raise AssertionError("policy lane called the vendor without authorization")
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return reply(host, path, headers, body, timeout)
        return reply


# --------------------------------------------------------------------------- #
# Local fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture()
def alice(client: TestClient, db) -> Any:
    return _make_person(client, db, "alice")


@pytest.fixture()
def bob(client: TestClient, db) -> Any:
    return _make_person(client, db, "bob")


@pytest.fixture()
def alice_host(db, alice: Any):
    return _register_host(db, alice)


@pytest.fixture()
def alice_grant(db, alice: Any, alice_host):
    return _grant(db, alice, alice_host)


@pytest.fixture()
def live_session(client: TestClient, alice: Any, alice_grant) -> str:
    offered = _offer(client, alice.client, alice_grant.id)
    assert offered.status_code == 201, offered.text
    session_id = offered.json()["session"]["id"]
    accepted = _accept(client, alice.host, session_id)
    assert accepted.status_code == 200, accepted.text
    return session_id


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _ice_path(session_id: str) -> str:
    return f"/v1/sessions/{session_id}/ice-credentials"


def _service(db) -> IceService:
    db.expire_all()
    service = db.get(IceService, ICE_SERVICE_DEFAULT_ID)
    assert service is not None
    return service


def _cloudflare_service(
    db,
    monkeypatch,
    *,
    relay_enabled: bool = True,
    stun_enabled: bool = True,
    key_version: int = CF_VERSION,
) -> IceService:
    """Pin the policy to Cloudflare issuance with a fake (test-double) key pair."""

    monkeypatch.setenv(CF_ID_ENV, CF_KEY_ID)
    monkeypatch.setenv(CF_BEARER_ENV, CF_BEARER)
    service = _service(db)
    service.provider = ICE_PROVIDER_CLOUDFLARE
    service.relay_enabled = relay_enabled
    service.stun_enabled = stun_enabled
    service.credential_ref = CF_REF
    service.key_version = key_version
    db.commit()
    return service


def _add_node(db, **kwargs: Any) -> IceServer:
    stamp = sessions_repo.now_seconds()
    fields = {
        "id": sessions_repo.new_id(),
        "kind": "stun",
        "urls": [OWN_STUN_URL],
        "region": "cn",
        "priority": 10,
        "enabled": True,
        "realm": None,
        "secret_ref": None,
        "key_version": None,
        "created_at": stamp,
        "updated_at": stamp,
    }
    fields.update(kwargs)
    node = IceServer(**fields)
    db.add(node)
    db.commit()
    return node


def _patch_transport(monkeypatch, transport: FakeTransport) -> FakeTransport:
    monkeypatch.setattr(providers, "_stdlib_transport", transport)
    return transport


def _assert_no_secret_leaks(response, *secrets: str) -> None:
    for secret in secrets:
        assert secret not in response.text


# --------------------------------------------------------------------------- #
# Relay switch: stop issuance, keep STUN, zero vendor calls, no diagnostics
# --------------------------------------------------------------------------- #


def test_relay_disabled_serves_stun_fallback_with_zero_vendor_calls(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    # Fresh-install defaults: Cloudflare provider, STUN on, Relay off, no nodes.
    transport = _patch_transport(monkeypatch, FakeTransport())

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["urls"] == [sessions_repo.DEFAULT_STUN_FALLBACK_URL]
    assert body["username"] is None
    assert body["credential"] is None
    assert body["expires_at"] is None
    assert body["turn_available"] is False
    assert body["role"] == "client"
    assert body["session_id"] == live_session
    assert response.headers["cache-control"] == "no-store"

    # The grouped contract answers the same policy decision: STUN group urls
    # only (no username/credential keys at all) and an explicit expires_at null.
    grouped = client.post(
        _ice_path(live_session),
        params={"format": "ice-servers"},
        headers=alice.client.headers(),
    )
    assert grouped.status_code == 200, grouped.text
    assert grouped.json() == {
        "iceServers": [{"urls": [sessions_repo.DEFAULT_STUN_FALLBACK_URL]}],
        "expires_at": None,
        "turn_available": False,
        "role": "client",
        "session_id": live_session,
    }

    assert transport.calls == []
    # Pure STUN answers never claim an issuance happened.
    service = _service(db)
    assert service.last_issue_status == ICE_ISSUE_STATUS_NEVER_ISSUED
    assert service.last_issue_at is None


def test_stun_disabled_and_relay_disabled_is_a_recorded_refusal(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    service = _service(db)
    service.stun_enabled = False
    db.commit()
    transport = _patch_transport(monkeypatch, FakeTransport())

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 503
    assert _api_error(response) == turn_domain.ERR_NO_TURN_SERVER
    assert transport.calls == []
    # An *authorized* refusal is a safe diagnostic; an outsider's never is.
    service = _service(db)
    assert service.last_issue_status == turn_domain.ERR_NO_TURN_SERVER
    assert service.last_issue_at is not None


def test_relay_disabled_still_uses_the_services_own_stun_nodes(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _add_node(db)
    transport = _patch_transport(monkeypatch, FakeTransport())

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    assert response.json()["urls"] == [OWN_STUN_URL]
    assert response.json()["turn_available"] is False
    assert transport.calls == []


def test_stun_switch_off_ignores_the_services_own_stun_nodes(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    """The STUN switch gates *every* STUN source, catalogue nodes included."""

    _add_node(db)
    service = _service(db)
    service.stun_enabled = False
    service.relay_enabled = False
    db.commit()

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 503
    assert _api_error(response) == turn_domain.ERR_NO_TURN_SERVER
    assert OWN_STUN_URL not in response.text


# --------------------------------------------------------------------------- #
# Metadata contract: only nodes the answer actually delivers are described
# --------------------------------------------------------------------------- #


def test_relay_disabled_never_lists_turn_nodes_or_their_references(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    """A closed Relay must not leak TURN node ids, realms or secret references."""

    _add_node(db)
    _add_node(
        db,
        kind="turn",
        urls=["turn:turn.example.cn:3478"],
        priority=20,
        realm="turn.example.cn",
        secret_ref="TEST_REALM",
        key_version=1,
    )
    transport = _patch_transport(monkeypatch, FakeTransport())

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["turn_available"] is False
    assert all(entry["kind"] == "stun" for entry in body["servers"])
    assert "turn.example.cn" not in response.text
    assert "TEST_REALM" not in response.text
    assert transport.calls == []


def test_stun_node_with_mixed_urls_is_filtered_everywhere(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    """A kind=stun row cannot smuggle a turn: URL into either list or metadata."""

    _add_node(db, urls=["stun:stun.example.cn:3478", "turn:evil.example.cn:3478"])
    transport = _patch_transport(monkeypatch, FakeTransport())

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["urls"] == ["stun:stun.example.cn:3478"]
    assert body["servers"][0]["urls"] == ["stun:stun.example.cn:3478"]
    assert "turn:evil.example.cn" not in response.text
    assert transport.calls == []


def test_coturn_selection_lists_only_the_delivered_nodes(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    """Unselected TURN nodes stay out of both urls and the servers metadata."""

    _legacy_coturn_service(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)
    monkeypatch.setenv("KANADE_TURN_SECRET_EU_REALM", "eu-turn-secret-0123456789ab")
    _add_node(db)
    selected = _add_node(
        db,
        kind="turn",
        urls=["turn:turn-eu.example.cn:3478"],
        region="eu",
        priority=1,
        realm="eu.example.cn",
        secret_ref="EU_REALM",
        key_version=1,
    )
    _add_node(
        db,
        kind="turn",
        urls=["turns:turn-cn.example.cn:443?transport=tcp"],
        region="cn",
        priority=5,
        realm="turn.example.cn",
        secret_ref="TEST_REALM",
        key_version=1,
    )

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["region"] == "eu"
    assert "turn:turn-eu.example.cn:3478" in body["urls"]
    assert "turns:turn-cn.example.cn:443?transport=tcp" not in body["urls"]
    listed_ids = {entry["id"] for entry in body["servers"]}
    turn_entries = [entry for entry in body["servers"] if entry["kind"] == "turn"]
    assert len(turn_entries) == 1
    assert turn_entries[0]["id"] == selected.id
    assert len(listed_ids) == len(body["servers"])


# --------------------------------------------------------------------------- #
# coturn lane through the policy gate
# --------------------------------------------------------------------------- #


def test_coturn_local_issuance_signature_ttl_and_shape(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)
    stamp = sessions_repo.now_seconds()
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: stamp)

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["urls"] == [OWN_STUN_URL, "turns:turn.example.cn:443?transport=tcp"]
    assert body["expires_at"] == stamp + 600
    assert body["turn_available"] is True
    assert body["role"] == "client"
    assert body["session_id"] == live_session
    assert body["secret_ref"] == "TEST_REALM"
    assert body["realm"] == "turn.example.cn"

    expiry, _, alias = body["username"].partition(":")
    assert int(expiry) == body["expires_at"]
    assert alias and ":" not in alias
    expected = base64.b64encode(
        hmac_mod.new(
            TURN_SECRET.encode("utf-8"), body["username"].encode("utf-8"), hashlib.sha1
        ).digest()
    ).decode("ascii")
    assert body["credential"] == expected

    assert response.headers["cache-control"] == "no-store"
    _assert_no_secret_leaks(response, TURN_SECRET)
    service = _service(db)
    assert service.last_issue_status == ICE_ISSUE_STATUS_SUCCESS
    assert service.last_issue_at == stamp


def test_coturn_issuance_through_the_grouped_contract(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    response = client.post(
        _ice_path(live_session),
        params={"format": "ice-servers"},
        headers=alice.client.headers(),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {
        "iceServers",
        "expires_at",
        "turn_available",
        "role",
        "session_id",
    }
    assert body["turn_available"] is True
    assert body["expires_at"] is not None
    assert body["role"] == "client"
    assert body["session_id"] == live_session
    stun_group, turn_group = body["iceServers"]
    assert stun_group == {"urls": [OWN_STUN_URL]}
    assert turn_group["urls"] == ["turns:turn.example.cn:443?transport=tcp"]
    assert turn_group["username"].partition(":")[0] == str(body["expires_at"])
    assert turn_group["credential"]
    # The grouped model never carries key references.
    assert "secret_ref" not in response.text
    assert "credential_ref" not in response.text
    _assert_no_secret_leaks(response, TURN_SECRET)


def test_coturn_missing_secret_still_fails_closed_and_records_the_code(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _legacy_coturn_service(db)
    _add_node(
        db,
        kind="turn",
        urls=["turn:turn.example.cn:3478"],
        priority=20,
        realm="turn.example.cn",
        secret_ref="TEST_REALM",
        key_version=1,
    )
    monkeypatch.delenv(TURN_SECRET_ENV, raising=False)

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 503
    assert _api_error(response) == turn_domain.ERR_SECRET_UNCONFIGURED
    _assert_no_secret_leaks(response, TURN_SECRET)
    assert _service(db).last_issue_status == turn_domain.ERR_SECRET_UNCONFIGURED


# --------------------------------------------------------------------------- #
# Cloudflare success -- grouped named model and legacy projection, TTL 600s
# --------------------------------------------------------------------------- #


def test_cloudflare_success_grouped_format(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)
    _add_node(db)
    transport = _patch_transport(
        monkeypatch, FakeTransport(_json_reply(_multiport_document()))
    )
    stamp = sessions_repo.now_seconds()
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: stamp)

    response = client.post(
        _ice_path(live_session),
        params={"format": "ice-servers"},
        headers=alice.client.headers(),
    )
    assert response.status_code == 200, response.text
    body = response.json()

    assert set(body) == {"iceServers", "expires_at", "turn_available", "role", "session_id"}
    stun_group, turn_group = body["iceServers"]
    # The static STUN configuration (own node; the vendor STUN group was
    # validated but dropped by the provider client) stays urls-only.
    assert stun_group == {"urls": [OWN_STUN_URL]}
    assert turn_group == {
        "urls": CF_TURN_URLS,
        "username": CF_USERNAME,
        "credential": CF_CREDENTIAL,
    }
    assert body["expires_at"] == stamp + 600
    assert body["turn_available"] is True
    assert body["role"] == "client"
    assert body["session_id"] == live_session
    assert response.headers["cache-control"] == "no-store"
    _assert_no_secret_leaks(response, CF_BEARER, CF_KEY_ID)

    # The single bounded exchange: fixed host, pinned TTL, no redirects.
    assert len(transport.calls) == 1
    request = transport.calls[0]
    assert request["host"] == providers.CLOUDFLARE_TURN_API_HOST
    assert request["path"] == providers.CLOUDFLARE_TURN_API_PATH_TEMPLATE.format(
        key_id=CF_KEY_ID
    )
    assert json.loads(request["body"].decode("ascii")) == {"ttl": 600}
    assert request["timeout"] == providers.CLOUDFLARE_REQUEST_TIMEOUT_SECONDS
    assert request["headers"]["Authorization"] == f"Bearer {CF_BEARER}"

    service = _service(db)
    assert service.last_issue_status == ICE_ISSUE_STATUS_SUCCESS
    assert service.last_issue_at == stamp


def test_cloudflare_success_legacy_format_projects_the_single_group(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)
    transport = _patch_transport(
        monkeypatch, FakeTransport(_json_reply(_multiport_document()))
    )
    stamp = sessions_repo.now_seconds()
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: stamp)

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()

    # Flat frozen shape with nulls preserved: the vendor TURN group projected
    # onto the legacy fields, documented fallback STUN, node metadata absent.
    assert body["urls"] == [sessions_repo.DEFAULT_STUN_FALLBACK_URL] + CF_TURN_URLS
    assert body["username"] == CF_USERNAME
    assert body["credential"] == CF_CREDENTIAL
    assert body["expires_at"] == stamp + 600
    assert body["turn_available"] is True
    assert "realm" in body and body["realm"] is None
    assert "region" in body and body["region"] is None
    assert "key_version" in body and body["key_version"] is None
    assert "secret_ref" in body and body["secret_ref"] is None
    assert body["role"] == "client"
    assert body["session_id"] == live_session
    assert response.headers["cache-control"] == "no-store"
    _assert_no_secret_leaks(response, CF_BEARER, CF_KEY_ID)
    assert _service(db).last_issue_status == ICE_ISSUE_STATUS_SUCCESS


# --------------------------------------------------------------------------- #
# Legacy projection rules: coalesce equal credentials, 409 on distinct groups
# --------------------------------------------------------------------------- #


def _group(urls: List[str], username: str, credential: str) -> Dict[str, Any]:
    return {"urls": urls, "username": username, "credential": credential}


def test_cloudflare_equal_credential_groups_coalesce_in_legacy_format(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)
    document = {
        "iceServers": [
            _group([CF_TURN_URLS[0]], CF_USERNAME, CF_CREDENTIAL),
            _group([CF_TURN_URLS[1], CF_TURN_URLS[2]], CF_USERNAME, CF_CREDENTIAL),
        ]
    }
    _patch_transport(monkeypatch, FakeTransport(_json_reply(document)))

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["turn_available"] is True
    assert body["username"] == CF_USERNAME
    assert body["credential"] == CF_CREDENTIAL
    for url in CF_TURN_URLS:
        assert url in body["urls"]
    # Merged once -- no duplicates.
    assert len(body["urls"]) == len(set(body["urls"]))


def test_cloudflare_distinct_credential_groups_require_the_grouped_format(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)
    document = {
        "iceServers": [
            _group(CF_TURN_URLS, "user-one", "credential-one"),
            _group(["turn:turn-other.example.com:3478"], "user-two", "credential-two"),
        ]
    }
    transport = _patch_transport(
        monkeypatch,
        FakeTransport(_json_reply(document), _json_reply(document)),
    )

    legacy = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert legacy.status_code == 409
    assert _api_error(legacy) == "multiple_turn_credentials"
    # Never deliver one password against another group's URLs.
    assert "credential-one" not in legacy.text
    assert "credential-two" not in legacy.text

    grouped = client.post(
        _ice_path(live_session),
        params={"format": "ice-servers"},
        headers=alice.client.headers(),
    )
    assert grouped.status_code == 200, grouped.text
    body = grouped.json()
    turn_groups = [g for g in body["iceServers"] if "username" in g]
    assert [(g["username"], g["credential"]) for g in turn_groups] == [
        ("user-one", "credential-one"),
        ("user-two", "credential-two"),
    ]
    assert len(transport.calls) == 2


# --------------------------------------------------------------------------- #
# In-flight races: the vendor result is never delivered stale
# --------------------------------------------------------------------------- #


def test_grant_revoked_inflight_discards_the_vendor_result(
    client: TestClient, db, alice: Any, alice_grant: Grant, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)

    def _revoke_then_reply(host, path, headers, body, timeout):
        db.expire_all()
        grant = db.get(Grant, alice_grant.id)
        grant.revoked_at = sessions_repo.now_seconds()
        db.commit()
        return _json_reply(_multiport_document())

    _patch_transport(monkeypatch, FakeTransport(_revoke_then_reply))

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 403
    assert _api_error(response) == sessions_repo.ERR_GRANT_REVOKED
    # The freshly issued vendor credential must not reach the client.
    assert CF_USERNAME not in response.text
    assert CF_CREDENTIAL not in response.text
    # A denied in-flight result never touches the diagnostic row.
    assert _service(db).last_issue_status == ICE_ISSUE_STATUS_NEVER_ISSUED


def test_lease_expiry_inflight_discards_the_vendor_result(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)
    row = db.get(ConnectionSession, live_session)
    assert row is not None and row.lease_until is not None

    def _expire_then_reply(host, path, headers, body, timeout):
        monkeypatch.setattr(sessions_repo, "now_seconds", lambda: row.lease_until + 5)
        return _json_reply(_multiport_document())

    _patch_transport(monkeypatch, FakeTransport(_expire_then_reply))

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 409
    assert _api_error(response) == sessions_repo.ERR_LEASE_EXPIRED
    assert CF_USERNAME not in response.text
    assert CF_CREDENTIAL not in response.text
    assert _service(db).last_issue_status == ICE_ISSUE_STATUS_NEVER_ISSUED


def test_policy_rotation_inflight_discards_the_vendor_result(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)

    def _rotate_then_reply(host, path, headers, body, timeout):
        db.expire_all()
        service = db.get(IceService, ICE_SERVICE_DEFAULT_ID)
        service.revision += 1
        service.key_version = 2  # key rotated while the call was in flight
        db.commit()
        return _json_reply(_multiport_document())

    _patch_transport(monkeypatch, FakeTransport(_rotate_then_reply))

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 409
    assert _api_error(response) == "ice_policy_changed"
    assert CF_USERNAME not in response.text
    assert CF_CREDENTIAL not in response.text
    # The newer configuration is never overwritten by the stale result.
    service = _service(db)
    assert service.last_issue_status == ICE_ISSUE_STATUS_NEVER_ISSUED
    assert service.key_version == 2
    assert service.revision >= 2


# --------------------------------------------------------------------------- #
# Provider failures: explicit STUN-only degradation, safe codes, zero leaks
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "reply,code",
    [
        (_json_reply({"error": "denied"}, status=401), providers.ERR_PROVIDER_UNAUTHORIZED),
        (_json_reply({"error": "denied"}, status=403), providers.ERR_PROVIDER_UNAUTHORIZED),
        (_json_reply({"error": "slow down"}, status=429), providers.ERR_PROVIDER_RATE_LIMITED),
        (_json_reply({"error": "boom"}, status=500), providers.ERR_PROVIDER_UNAVAILABLE),
        (TimeoutError("timed out"), providers.ERR_PROVIDER_TIMEOUT),
        ((200, {}, b"<html>not json</html>"), providers.ERR_PROVIDER_MALFORMED),
    ],
)
def test_cloudflare_failure_degrades_to_stun_and_records_a_safe_code(
    client: TestClient,
    db,
    alice: Any,
    live_session: str,
    monkeypatch,
    reply: Any,
    code: str,
) -> None:
    _cloudflare_service(db, monkeypatch)
    _add_node(db)
    _patch_transport(monkeypatch, FakeTransport(reply))

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["urls"] == [OWN_STUN_URL]
    assert body["turn_available"] is False
    assert body["username"] is None
    assert body["credential"] is None
    # Safe diagnostics: the stable code only, never the vendor body.
    assert _service(db).last_issue_status == code
    assert "slow down" not in response.text
    assert "boom" not in response.text
    _assert_no_secret_leaks(response, CF_BEARER, CF_KEY_ID)


def test_cloudflare_failure_without_any_stun_is_a_safe_refusal(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch, stun_enabled=False)
    transport = _patch_transport(
        monkeypatch, FakeTransport(_json_reply({"error": "denied"}, status=401))
    )

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    assert response.status_code == 503
    assert _api_error(response) == providers.ERR_PROVIDER_UNAUTHORIZED
    _assert_no_secret_leaks(response, CF_BEARER, "denied")
    service = _service(db)
    assert service.last_issue_status == providers.ERR_PROVIDER_UNAUTHORIZED
    assert len(transport.calls) == 1


def test_relay_enabled_without_reference_makes_zero_vendor_calls(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    service = _service(db)
    service.provider = ICE_PROVIDER_CLOUDFLARE
    service.relay_enabled = True
    service.credential_ref = None
    service.key_version = None
    db.commit()
    transport = _patch_transport(monkeypatch, FakeTransport())

    response = client.post(_ice_path(live_session), headers=alice.client.headers())
    # STUN fallback answers; the vendor is never dialed without a reference.
    assert response.status_code == 200, response.text
    assert response.json()["turn_available"] is False
    assert transport.calls == []
    assert _service(db).last_issue_status == providers.ERR_PROVIDER_UNCONFIGURED


# --------------------------------------------------------------------------- #
# Zero vendor calls for unauthorized callers; persistent rate limiting
# --------------------------------------------------------------------------- #


def test_unauthorized_participant_triggers_zero_vendor_calls(
    client: TestClient, db, bob: Any, live_session: str, monkeypatch
) -> None:
    _cloudflare_service(db, monkeypatch)
    transport = _patch_transport(monkeypatch, FakeTransport())

    denied = client.post(_ice_path(live_session), headers=bob.client.headers())
    assert denied.status_code == 403
    assert _api_error(denied) == sessions_repo.ERR_NOT_SESSION_PARTICIPANT
    assert transport.calls == []
    # A refused attempt leaves the diagnostic state untouched.
    assert _service(db).last_issue_status == ICE_ISSUE_STATUS_NEVER_ISSUED


def test_issuance_is_rate_limited_per_session_and_per_service(
    client: TestClient, db, alice: Any, live_session: str, monkeypatch
) -> None:
    _add_ice_servers(db)
    monkeypatch.setenv(TURN_SECRET_ENV, TURN_SECRET)

    succeeded = 0
    last = None
    for _ in range(15):
        response = client.post(_ice_path(live_session), headers=alice.client.headers())
        last = response
        if response.status_code == 429:
            break
        assert response.status_code == 200, response.text
        succeeded += 1

    assert succeeded == 10, (
        f"expected 10 issuances before the budget locks, got {succeeded}"
    )
    assert last is not None and last.status_code == 429
    assert _api_error(last) == "too_many_requests"
    assert last.headers.get("Retry-After")

    db.expire_all()
    expected_keys = {
        identity_store.throttle_key("ice_issue", live_session),
        identity_store.throttle_key("ice_issue_service", ICE_SERVICE_DEFAULT_ID),
    }
    actual_keys = {
        row.key for row in db.execute(select(AuthThrottle)).scalars()
    }
    assert expected_keys <= actual_keys
