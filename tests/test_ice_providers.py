"""Unit tests for the independent ICE issuance adapters.

No database, no network, no real accounts: every Cloudflare exchange goes
through a fake transport, and the (fake) key material is injected through
``monkeypatch.setenv`` or the ``environ`` parameter only.  Covers, per the
delivery plan: static URL validation/filtering by kind (including bracketed
IPv6, port and query hygiene), the alias+version namespaced pair, missing
references, 401/403/429, timeout, malformed and oversized responses, the
realistic wire shape (unauthenticated STUN group + TURN credential groups,
string-or-array ``urls``, mixed-group splitting, no-TURN failure), key
rotation, fixed-host/HTTPS posture with ``debuglevel`` pinned to 0, and
redaction (no secrets in errors, exception chains or logs, even at DEBUG).
"""

from __future__ import annotations

import json
import logging

import pytest

from kanade.domain import ice_providers as providers
from kanade.domain import turn as turn_domain

REF = "TURNKEY"
VERSION = "v1"
ID_ENV = "KANADE_CLOUDFLARE_TURN_TURNKEY_V1_ID"
BEARER_ENV = "KANADE_CLOUDFLARE_TURN_TURNKEY_V1_BEARER"
FAKE_KEY_ID = "key-abc123"
FAKE_BEARER = "bearer-" + "x" * 40  # meets MIN_SECRET_BYTES, still fake

STUN_URL = "stun:stun.cloudflare.com:3478"
TURN_URLS = [
    "turn:turn.cloudflare.com:3478?transport=udp",
    "turn:turn.cloudflare.com:3478?transport=tcp",
    "turns:turn.cloudflare.com:5349?transport=tcp",
]

# The realistic vendor wire shape: an unauthenticated STUN group first
# (``urls`` sometimes a plain string), then the TURN credential group(s).
REALISTIC_WIRE_RESPONSE = {
    "iceServers": [
        {"urls": STUN_URL},
        {"urls": TURN_URLS, "username": "user-timestamp-token", "credential": "credential-token"},
    ]
}


def _pair_env(monkeypatch, key_id: str = FAKE_KEY_ID, bearer: str = FAKE_BEARER):
    monkeypatch.setenv(ID_ENV, key_id)
    monkeypatch.setenv(BEARER_ENV, bearer)


class FakeTransport:
    """Records the request and replies from a scripted queue."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, host, path, headers, body, timeout):
        self.calls.append(
            {"host": host, "path": path, "headers": headers, "body": body, "timeout": timeout}
        )
        if not self.replies:
            raise AssertionError("fake transport called more times than scripted")
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def _json_reply(document, status=200):
    return (status, {"Content-Type": "application/json"}, json.dumps(document).encode("utf-8"))


# --------------------------------------------------------------------------- #
# validate_ice_url / filter_urls_for_kind
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "url",
    [
        "stun:stun.cloudflare.com:3478",
        "stuns:stun.example.com",
        "stun:192.0.2.1",
        "stun:host.example.com:65535",
        "stun:[2001:db8::1]",  # bracketed IPv6, no port
        "stun:[2001:db8::1]:3478",  # bracketed IPv6 with port
    ],
)
def test_validate_ice_url_accepts_safe_stun_urls(url):
    assert providers.validate_ice_url(url, "stun") is True


@pytest.mark.parametrize(
    "url",
    [
        "turn:turn.example.com:3478",
        "turns:turn.example.com:5349?transport=tcp",
        "turn:turn.example.com:3478?transport=udp",
        "turn:[2001:db8::2]:3478?transport=udp",  # bracketed IPv6 TURN node
    ],
)
def test_validate_ice_url_accepts_safe_turn_urls(url):
    assert providers.validate_ice_url(url, "turn") is True


@pytest.mark.parametrize(
    "url",
    [
        "",  # empty
        "turn:turn.example.com:3478",  # wrong kind: STUN row must not carry TURN
        "http://stun.example.com",  # wrong scheme family
        "stun:",  # no host
        "stun:host:99999",  # port out of range
        "stun:host:notaport",  # non-numeric port
        "stun:host:",  # empty explicit port
        "stun:host:0",  # port 0
        "stun:[2001:db8::1]:",  # empty explicit port after bracketed IPv6
        "stun:[2001:db8::1]junk",  # junk after the bracket
        "stun:[not-ipv6]",  # brackets without an IPv6 address
        "stun:[::1",  # unterminated bracket
        "stun:2001:db8::1",  # bare (unbracketed) IPv6 is not a valid hostname
        "stun:user@host",  # userinfo has no place in an ICE URL
        "stun:ho/st",  # path separator
        "stun:ho\\st",  # backslash
        "stun:host?transport=udp&bad param",  # whitespace in params
        "stün:host",  # non-ASCII
        "stun:host?raw",  # param without '='
        "stun:host?foo=bar",  # non-transport query parameter
        "stun:host?transport=",  # empty transport value
    ],
)
def test_validate_ice_url_rejects_unsafe_or_wrong_kind(url):
    assert providers.validate_ice_url(url, "stun") is False


def test_validate_ice_url_rejects_unknown_kind():
    assert providers.validate_ice_url("stun:stun.example.com", "dns") is False
    assert providers.validate_ice_url("stun:stun.example.com", None) is False
    assert providers.validate_ice_url(None, "stun") is False


def test_kind_schemes_are_disjoint():
    assert providers.KIND_SCHEMES["stun"].isdisjoint(providers.KIND_SCHEMES["turn"])


def test_filter_urls_for_kind_drops_wrong_kind_and_duplicates():
    urls = [
        "stun:stun.cloudflare.com:3478",
        "turn:turn.example.com:3478",  # smuggled turn URL on a stun list
        "stun:stun.cloudflare.com:3478",  # duplicate
        "stun:ok.example.com",
    ]
    assert providers.filter_urls_for_kind(urls, "stun") == [
        "stun:stun.cloudflare.com:3478",
        "stun:ok.example.com",
    ]
    assert providers.filter_urls_for_kind(urls, "turn") == ["turn:turn.example.com:3478"]


# --------------------------------------------------------------------------- #
# cloudflare_env_pair / cloudflare_configured -- namespaced pair, rotation
# --------------------------------------------------------------------------- #


def test_env_pair_is_namespaced_and_version_normalized():
    id_name, bearer_name = providers.cloudflare_env_pair(REF, "V1")
    assert id_name == ID_ENV
    assert bearer_name == BEARER_ENV
    # Disjoint from the coturn namespace: a CF bearer can never be read as a
    # coturn HMAC secret and vice versa.
    assert not id_name.startswith(turn_domain.TURN_SECRET_ENV_PREFIX)
    assert not bearer_name.startswith(turn_domain.TURN_SECRET_ENV_PREFIX)
    assert turn_domain.TURN_SECRET_ENV_PREFIX not in id_name


@pytest.mark.parametrize("ref", ["", "lower", "a/b", "x" * 49, None, 12])
@pytest.mark.parametrize("version", ["", "v 1", "v1!", "x" * 17, None])
def test_env_pair_rejects_bad_ref_or_version(ref, version):
    with pytest.raises(providers.ProviderError) as failure:
        providers.cloudflare_env_pair(ref, version)
    assert failure.value.code == providers.ERR_PROVIDER_REF_INVALID


def test_configured_false_when_pair_missing(monkeypatch):
    monkeypatch.delenv(ID_ENV, raising=False)
    monkeypatch.delenv(BEARER_ENV, raising=False)
    assert providers.cloudflare_configured(REF, VERSION) is False


def test_configured_false_when_only_one_present(monkeypatch):
    _pair_env(monkeypatch)
    monkeypatch.delenv(BEARER_ENV, raising=False)
    assert providers.cloudflare_configured(REF, VERSION) is False
    monkeypatch.setenv(BEARER_ENV, FAKE_BEARER)
    monkeypatch.delenv(ID_ENV, raising=False)
    assert providers.cloudflare_configured(REF, VERSION) is False


def test_configured_false_when_bearer_too_short(monkeypatch):
    _pair_env(monkeypatch, bearer="short")
    assert providers.cloudflare_configured(REF, VERSION) is False


def test_configured_true_with_valid_pair(monkeypatch):
    _pair_env(monkeypatch)
    assert providers.cloudflare_configured(REF, VERSION) is True


def test_key_rotation_by_version(monkeypatch):
    """A new version string resolves to a fresh pair; the old one is untouched."""
    _pair_env(monkeypatch)
    v2_id = "KANADE_CLOUDFLARE_TURN_TURNKEY_V2_ID"
    v2_bearer = "KANADE_CLOUDFLARE_TURN_TURNKEY_V2_BEARER"
    monkeypatch.setenv(v2_id, "key-rotated")
    monkeypatch.setenv(v2_bearer, "bearer-" + "y" * 40)

    assert providers.cloudflare_configured(REF, "v1") is True
    assert providers.cloudflare_configured(REF, "v2") is True

    transport = FakeTransport(_json_reply(REALISTIC_WIRE_RESPONSE))
    groups = providers.issue_cloudflare(REF, "v2", transport=transport)
    assert groups[0]["username"] == "user-timestamp-token"
    request = transport.calls[0]
    assert "key-rotated" in request["path"]
    assert request["headers"]["Authorization"] == "Bearer " + "bearer-" + "y" * 40


# --------------------------------------------------------------------------- #
# issue_cloudflare -- realistic wire shape
# --------------------------------------------------------------------------- #


def test_issue_success_returns_only_turn_groups(monkeypatch):
    _pair_env(monkeypatch)
    transport = FakeTransport(_json_reply(REALISTIC_WIRE_RESPONSE))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport, now=1_000)

    # The unauthenticated STUN group is validated but never returned: the API
    # lane owns its independent static STUN configuration.
    assert len(groups) == 1
    group = groups[0]
    assert group["urls"] == TURN_URLS
    assert group["username"] == "user-timestamp-token"
    assert group["credential"] == "credential-token"
    assert group["expires_at"] == 1_000 + providers.CLOUDFLARE_CREDENTIAL_TTL_SECONDS
    assert providers.CLOUDFLARE_CREDENTIAL_TTL_SECONDS == 600
    assert 600 != 86400  # the vendor example TTL is never used

    request = transport.calls[0]
    assert request["host"] == providers.CLOUDFLARE_TURN_API_HOST
    assert request["path"] == f"/v1/turn/keys/{FAKE_KEY_ID}/credentials/generate-ice-servers"
    assert request["timeout"] == providers.CLOUDFLARE_REQUEST_TIMEOUT_SECONDS
    assert json.loads(request["body"].decode("ascii")) == {"ttl": 600}
    assert request["headers"]["Authorization"] == f"Bearer {FAKE_BEARER}"


def test_issue_accepts_urls_as_plain_string(monkeypatch):
    _pair_env(monkeypatch)
    document = {
        "iceServers": [
            {"urls": STUN_URL},
            {"urls": "turn:turn.cloudflare.com:3478?transport=udp", "username": "u", "credential": "c"},
        ]
    }
    transport = FakeTransport(_json_reply(document))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert groups[0]["urls"] == ["turn:turn.cloudflare.com:3478?transport=udp"]


def test_issue_splits_mixed_group(monkeypatch):
    """A group carrying both STUN and TURN URLs is split: the STUN half is
    dropped from the result, the TURN half keeps the credentials."""
    _pair_env(monkeypatch)
    document = {
        "iceServers": [
            {
                "urls": [STUN_URL, *TURN_URLS],
                "username": "u",
                "credential": "c",
            }
        ]
    }
    transport = FakeTransport(_json_reply(document))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert len(groups) == 1
    assert groups[0]["urls"] == TURN_URLS
    assert groups[0]["username"] == "u"


def test_issue_fails_when_response_has_no_turn_group(monkeypatch):
    _pair_env(monkeypatch)
    transport = FakeTransport(_json_reply({"iceServers": [{"urls": STUN_URL}]}))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_NO_TURN


def test_issue_malformed_when_turn_group_lacks_credentials(monkeypatch):
    _pair_env(monkeypatch)
    document = {"iceServers": [{"urls": TURN_URLS}]}  # TURN without auth
    transport = FakeTransport(_json_reply(document))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED


def test_issue_response_urls_are_filtered(monkeypatch):
    _pair_env(monkeypatch)
    document = {
        "iceServers": [
            {"urls": STUN_URL},
            {
                "urls": [
                    STUN_URL,
                    "http://evil.example.com/steal",  # dropped
                    "turn:turn.cloudflare.com:3478?transport=udp",
                ],
                "username": "u",
                "credential": "c",
            },
        ]
    }
    transport = FakeTransport(_json_reply(document))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert groups[0]["urls"] == ["turn:turn.cloudflare.com:3478?transport=udp"]


def test_issue_accepts_multiple_turn_groups(monkeypatch):
    _pair_env(monkeypatch)
    turn_group = REALISTIC_WIRE_RESPONSE["iceServers"][1]
    document = {"iceServers": [turn_group, dict(turn_group, username="u2", credential="c2")]}
    transport = FakeTransport(_json_reply(document))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert len(groups) == 2
    assert [g["username"] for g in groups] == ["user-timestamp-token", "u2"]
    # Each group keeps its own credential pair (never merged across groups).
    assert groups[0]["urls"] is not groups[1]["urls"]


def test_issue_supports_ipv6_static_nodes_in_groups(monkeypatch):
    _pair_env(monkeypatch)
    document = {
        "iceServers": [
            {"urls": ["stun:[2001:db8::1]:3478"]},
            {
                "urls": ["turn:[2001:db8::2]:3478?transport=udp"],
                "username": "u",
                "credential": "c",
            },
        ]
    }
    transport = FakeTransport(_json_reply(document))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert groups[0]["urls"] == ["turn:[2001:db8::2]:3478?transport=udp"]


# --------------------------------------------------------------------------- #
# issue_cloudflare -- refusals and transport failures
# --------------------------------------------------------------------------- #


def test_issue_refuses_missing_pair(monkeypatch):
    monkeypatch.delenv(ID_ENV, raising=False)
    monkeypatch.delenv(BEARER_ENV, raising=False)
    transport = FakeTransport(_json_reply(REALISTIC_WIRE_RESPONSE))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_UNCONFIGURED
    assert transport.calls == []  # no provider call without a reference


def test_issue_refuses_invalid_key_id(monkeypatch):
    _pair_env(monkeypatch, key_id="../secrets")
    transport = FakeTransport(_json_reply(REALISTIC_WIRE_RESPONSE))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_KEY_INVALID
    assert transport.calls == []  # never place an unvalidated token in a path


@pytest.mark.parametrize(
    "status,code",
    [
        (401, providers.ERR_PROVIDER_UNAUTHORIZED),
        (403, providers.ERR_PROVIDER_UNAUTHORIZED),
        (429, providers.ERR_PROVIDER_RATE_LIMITED),
        (500, providers.ERR_PROVIDER_UNAVAILABLE),
        (302, providers.ERR_PROVIDER_UNAVAILABLE),  # redirects are never followed
    ],
)
def test_issue_maps_error_statuses(monkeypatch, status, code):
    _pair_env(monkeypatch)
    transport = FakeTransport(_json_reply({"error": "nope"}, status=status))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == code
    # The safe error must not echo the response body either.
    assert "nope" not in str(failure.value)


def test_issue_timeout(monkeypatch):
    _pair_env(monkeypatch)
    transport = FakeTransport(TimeoutError("timed out"))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_TIMEOUT
    assert "timed out" not in str(failure.value)


def test_issue_recursion_error_from_transport_is_sanitized(monkeypatch):
    _pair_env(monkeypatch)
    transport = FakeTransport(RecursionError("deep"))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED
    assert "deep" not in str(failure.value)


def test_issue_unexpected_transport_error_is_sanitized(monkeypatch):
    _pair_env(monkeypatch)
    transport = FakeTransport(RuntimeError(f"bad stuff {FAKE_BEARER}"))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_UNAVAILABLE
    assert FAKE_BEARER not in str(failure.value)


@pytest.mark.parametrize(
    "document",
    [
        {},  # no iceServers
        {"iceServers": []},  # empty
        {"iceServers": "nope"},  # wrong type
        {"iceServers": [[]]},  # group not an object
        {"iceServers": [{"username": "u", "credential": "c"}]},  # missing urls
        {"iceServers": [{"urls": [], "username": "u", "credential": "c"}]},  # empty urls
        {"iceServers": [{"urls": ["http://evil.example.com"], "username": "u", "credential": "c"}]},
        {"iceServers": [{"urls": TURN_URLS, "username": 12, "credential": "c"}]},  # wrong type
        {"iceServers": [{"urls": TURN_URLS, "username": "", "credential": "c"}]},
        {"iceServers": [{"urls": TURN_URLS, "username": "u", "credential": ""}]},
    ],
)
def test_issue_malformed_documents(monkeypatch, document):
    _pair_env(monkeypatch)
    transport = FakeTransport(_json_reply(document))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED


def test_issue_rejects_non_json_and_oversize(monkeypatch):
    _pair_env(monkeypatch)
    bad = FakeTransport((200, {"Content-Type": "text/html"}, b"<html>nope</html>"))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=bad)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED

    big = FakeTransport((200, {}, b'"' + b"x" * (providers.CLOUDFLARE_MAX_RESPONSE_BYTES + 1) + b'"'))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=big)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED


def test_issue_bounds_group_and_url_counts(monkeypatch):
    _pair_env(monkeypatch)
    turn_group = REALISTIC_WIRE_RESPONSE["iceServers"][1]
    too_many_groups = {"iceServers": [turn_group] * (providers.CLOUDFLARE_MAX_ICE_GROUPS + 1)}
    transport = FakeTransport(_json_reply(too_many_groups))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED

    too_many_urls = {
        "iceServers": [
            {
                "urls": [f"stun:host{i}.example.com" for i in range(providers.CLOUDFLARE_MAX_URLS_PER_GROUP + 1)],
                "username": "u",
                "credential": "c",
            }
        ]
    }
    transport = FakeTransport(_json_reply(too_many_urls))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.code == providers.ERR_PROVIDER_MALFORMED


# --------------------------------------------------------------------------- #
# Redaction: secrets never reach errors, chains or logs, even at DEBUG
# --------------------------------------------------------------------------- #


def test_error_messages_never_carry_secrets(monkeypatch):
    _pair_env(monkeypatch)
    transport = FakeTransport(_json_reply({"oops": FAKE_BEARER}, status=500))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    message = str(failure.value)
    assert FAKE_BEARER not in message
    assert FAKE_KEY_ID not in message
    assert "oops" not in message


@pytest.mark.parametrize(
    "exc",
    [
        RuntimeError(f"leak {FAKE_BEARER} and {FAKE_KEY_ID}"),
        TimeoutError(f"timeout with {FAKE_BEARER}"),
        RecursionError(f"deep {FAKE_BEARER}"),
    ],
)
def test_exception_chain_is_suppressed_and_secret_free(monkeypatch, exc):
    """Every raise site uses ``from None``: no ``__cause__``/``__context__``
    chain can smuggle a secret-bearing transport error past the message."""
    _pair_env(monkeypatch)
    transport = FakeTransport(exc)
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.__cause__ is None
    assert failure.value.__suppress_context__ is True
    text = str(failure.value) + repr(failure.value.__cause__) + repr(failure.value.__context__)
    assert FAKE_BEARER not in text
    assert FAKE_KEY_ID not in text


def test_parse_and_refusal_chains_are_suppressed(monkeypatch):
    _pair_env(monkeypatch)
    # A malformed payload could itself contain credential text; its parse
    # error must not chain either.
    transport = FakeTransport((200, {}, b'{"iceServers": [{"urls": "turn:a.com:1?transport=udp"}]}'))
    with pytest.raises(providers.ProviderError) as failure:
        providers.issue_cloudflare(REF, VERSION, transport=transport)
    assert failure.value.__cause__ is None
    assert failure.value.__suppress_context__ is True


def test_module_logs_nothing_even_at_debug(monkeypatch, caplog):
    _pair_env(monkeypatch)
    transport = FakeTransport(_json_reply(REALISTIC_WIRE_RESPONSE))
    with caplog.at_level(logging.DEBUG, logger="kanade"):
        providers.issue_cloudflare(REF, VERSION, transport=transport)
        providers.cloudflare_configured(REF, VERSION)
        try:
            providers.issue_cloudflare(REF, VERSION, transport=FakeTransport((500, {}, b"{}")))
        except providers.ProviderError:
            pass
    blob = caplog.text
    assert FAKE_BEARER not in blob
    assert FAKE_KEY_ID not in blob
    assert "user-timestamp-token" not in blob
    assert "credential-token" not in blob


def test_default_transport_pins_https_host_and_zero_debuglevel(monkeypatch):
    """The real transport refuses any host but the fixed vendor host and pins
    ``debuglevel`` to 0 on its connection -- provable offline with a fake
    connection class, no socket opened."""
    _pair_env(monkeypatch)
    made = []

    class FakeConnection:
        def __init__(self, host, timeout):
            self.host = host
            self.timeout = timeout
            self.debuglevel = 1  # simulate a hostile inherited default
            made.append(self)

        def request(self, method, path, body, headers):
            self.request_args = (method, path, body, headers)

        def getresponse(self):
            class FakeResponse:
                status = 200

                @staticmethod
                def getheaders():
                    return [("Content-Type", "application/json")]

                @staticmethod
                def read(limit):
                    return json.dumps(REALISTIC_WIRE_RESPONSE).encode("utf-8")

            return FakeResponse()

        def close(self):
            self.closed = True

    monkeypatch.setattr(providers.http.client, "HTTPSConnection", FakeConnection)

    # Foreign host: refused before any connection is built.
    with pytest.raises(providers.ProviderError) as failure:
        providers._stdlib_transport(
            "evil.example.com", "/x", {}, b"", providers.CLOUDFLARE_REQUEST_TIMEOUT_SECONDS
        )
    assert failure.value.code == providers.ERR_PROVIDER_UNAVAILABLE
    assert made == []

    # Fixed host: exactly one connection, debuglevel forced back to 0.
    groups = providers.issue_cloudflare(REF, VERSION)
    assert len(made) == 1
    assert made[0].host == providers.CLOUDFLARE_TURN_API_HOST
    assert made[0].debuglevel == 0
    assert made[0].request_args[0] == "POST"
    assert made[0].closed is True
    assert groups[0]["username"] == "user-timestamp-token"


def test_environ_injection_avoids_process_env(monkeypatch):
    """The ``environ`` seam lets callers pass an explicit mapping; process env
    is not consulted when it is given."""
    monkeypatch.delenv(ID_ENV, raising=False)
    monkeypatch.delenv(BEARER_ENV, raising=False)
    environ = {ID_ENV: FAKE_KEY_ID, BEARER_ENV: FAKE_BEARER}
    transport = FakeTransport(_json_reply(REALISTIC_WIRE_RESPONSE))
    groups = providers.issue_cloudflare(REF, VERSION, transport=transport, environ=environ)
    assert groups[0]["username"] == "user-timestamp-token"
    assert providers.cloudflare_configured(REF, VERSION) is False  # process env untouched
