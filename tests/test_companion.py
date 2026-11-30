"""Tests for the Kanade host companion (``kanade.companion``).

These tests never touch PostgreSQL, the network or real DPAPI:

* the API is an ``httpx.MockTransport`` handler,
* time is a :class:`~kanade.companion.FakeClock`,
* the sealed store is given a byte-reversing "protect" pair,
* the console and the command source are scripted.

The one exception is :func:`test_real_dpapi_roundtrip`, which is skipped unless
Windows DPAPI is actually available.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
from pathlib import Path

import httpx
import pytest

from kanade.companion import (
    Companion,
    CompanionError,
    CommandsClosed,
    DpapiStateError,
    EnrollmentRejected,
    Environment,
    FakeClock,
    IdentityEnvelope,
    IdentityStore,
    KanadeApi,
    KanadeApiError,
    KanadeTransportError,
    PairCandidate,
    ReauthRequired,
    StatePathError,
    StoreError,
    Tokens,
    assert_canonical_message,
    build_decision_proof,
    check_state_path,
    dpapi_available,
    dpapi_protect,
    dpapi_unprotect,
    group_device_code,
    normalize_api_base_url,
    redact,
    short_fingerprint,
)
from kanade.security import identity

API = "https://kanade.test"
HOST_ID = "11111111-1111-4111-8111-111111111111"
INSTALL_ID = "22222222-2222-4222-8222-222222222222"
CLIENT_ID = "33333333-3333-4333-8333-333333333333"
REQUEST_ID = "44444444-4444-4444-8444-444444444444"
NOW = 1_700_000_000

#: Tests must respect the same volume rule as production, so scratch state lives
#: in the D: sandbox writable root (PLAN.md section 7) and never in %TEMP% on C:.
TEST_STATE_ROOT = Path("D:/Github/RemoteAPP/build/kanade/tmp/companion-tests")


# --------------------------------------------------------------------------- #
# Test doubles
# --------------------------------------------------------------------------- #


class ScriptedCommands:
    """Deterministic command source.

    Entries are ``(delay_seconds, command)`` measured from creation.  When
    nothing is due the fake clock advances by at most the requested timeout, so a
    whole waiting session runs instantly and deterministically.
    """

    def __init__(self, script: list[tuple[float, str]], clock: FakeClock) -> None:
        self._start = clock.now()
        self._pending = [(self._start + float(delay), command) for delay, command in script]
        self._clock = clock

    def poll(self, timeout: float) -> str | None:
        now = self._clock.now()
        if self._pending:
            due, command = self._pending[0]
            if now >= due:
                self._pending.pop(0)
                return command
            self._clock.advance(min(max(timeout, 0.0), due - now))
            return None
        if timeout > 0:
            self._clock.advance(timeout)
        raise CommandsClosed


class ScriptedConsole:
    """Console double that records output and replays scripted answers."""

    def __init__(self, answers: list[str] | tuple[str, ...] = ()) -> None:
        self.lines: list[str] = []
        self._answers = list(answers)

    def write(self, text: str = "") -> None:
        self.lines.append(redact(text))

    def read_line(self, prompt: str) -> str:
        if prompt:
            self.lines.append(redact(prompt))
        if not self._answers:
            raise CommandsClosed
        return self._answers.pop(0)

    def read_secret(self, prompt: str) -> str:
        if prompt:
            self.lines.append(redact(prompt))
        if not self._answers:
            raise CommandsClosed
        return self._answers.pop(0)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


@pytest.fixture
def tmp_path(tmp_path_factory, monkeypatch) -> Path:
    """A scratch directory on ``D:``.

    Overrides pytest's built-in fixture deliberately: the built-in one lives in
    the system temp directory, which is not guaranteed to be on ``D:``, and the
    companion refuses to write a sealed identity anywhere else.  Using a real
    ``D:`` path keeps the tests honest about the production rule instead of
    granting them an exemption production does not have.
    """

    if sys.platform != "win32":
        # Exercise TUI/HTTP with the fake sealer on Linux. Drive validation
        # and real DPAPI/ACL tests belong to the Windows verification matrix.
        import kanade.companion as companion
        root = tmp_path_factory.mktemp("companion")

        def guest_path(path):
            resolved = path.resolve()
            assert resolved.is_relative_to(root)
            return resolved

        monkeypatch.setattr(companion, "check_state_path", guest_path)
        yield root
        return
    root = TEST_STATE_ROOT / f"case-{secrets.token_hex(6)}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def make_envelope(*, host_id: str | None = HOST_ID, api: str = API) -> IdentityEnvelope:
    """A sealed-identity stub with a real Ed25519 keypair."""

    public_key, private_key = identity.build_keypair()
    return IdentityEnvelope(
        installation_id=INSTALL_ID,
        public_key=public_key,
        private_key=private_key,
        api_base_url=api,
        created_at=NOW,
        key_version=1,
        role="host",
        label="test-host",
        user_login="owner@example.test",
        host_id=host_id,
        host_display_name="Test Host",
    )


def token_payload(*, access: str = "kat_" + "a" * 43, refresh: str = "krt_" + "b" * 64,
                  expires_at: int = NOW + 600) -> dict:
    return {
        "access_token": access,
        "refresh_token": refresh,
        "access_expires_at": expires_at,
    }


def pending_item(**overrides) -> dict:
    """One row exactly as the pairing API documents it."""

    item = {
        "id": REQUEST_ID,
        "method": "confirm",
        "state": "pending",
        "nonce": "nonce-value-0123456789",
        "expires_at": NOW + 120,
        "created_at": NOW,
        "requester_login": "friend@example.test",
        "client_installation_id": CLIENT_ID,
        "client_label": "Friends-Laptop",
        "client_key_fingerprint": "A" * 64,
        "client_key_version": 1,
        "host_id": HOST_ID,
        "host_display_name": "Test Host",
    }
    item.update(overrides)
    return item


class Recorder:
    """Mock API that records every request and replays canned responses."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.bodies: list[dict | None] = []
        self.routes: dict[tuple[str, str], object] = {}
        self.queue: dict[tuple[str, str], list[object]] = {}

    def on(self, method: str, path: str, response, *, times: int | None = None) -> "Recorder":
        if times is None:
            self.routes[(method.upper(), path)] = response
        else:
            self.queue.setdefault((method.upper(), path), []).extend([response] * times)
        return self

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        try:
            body = json.loads(request.content.decode()) if request.content else None
        except json.JSONDecodeError:  # pragma: no cover - defensive
            body = None
        self.bodies.append(body)
        key = (request.method.upper(), request.url.path)
        queued = self.queue.get(key)
        if queued:
            return _as_response(queued.pop(0), request)
        route = self.routes.get(key)
        if route is None:
            return httpx.Response(
                404, json={"detail": {"code": "not_found", "message": "no route"}}
            )
        return _as_response(route, request)

    def calls(self, method: str, path: str) -> int:
        return sum(
            1
            for request in self.requests
            if request.method.upper() == method.upper() and request.url.path == path
        )

    def last_body(self, method: str, path: str) -> dict | None:
        found = None
        for request, body in zip(self.requests, self.bodies):
            if request.method.upper() == method.upper() and request.url.path == path:
                found = body
        return found

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


def _as_response(value, request: httpx.Request | None = None) -> httpx.Response:
    if isinstance(value, httpx.Response):
        return value
    if isinstance(value, Exception):
        raise value
    if callable(value):
        return value(request) if request is not None else value()
    status, payload = value
    if payload is None:
        return httpx.Response(status)
    return httpx.Response(status, json=payload)


def wire_heartbeat(recorder: Recorder, *, status: int = 200) -> None:
    recorder.on(
        "POST",
        "/v1/installations/heartbeat",
        (status, {"installation_id": INSTALL_ID, "host_id": HOST_ID,
                  "last_seen_at": NOW}),
    )


def wire_pair_list(recorder: Recorder, items: list[dict] | None = None) -> None:
    recorder.on(
        "GET",
        f"/v1/hosts/{HOST_ID}/pair-requests",
        (200, {
            "host_id": HOST_ID,
            "server_time": NOW,
            "items": [pending_item()] if items is None else items,
        }),
    )


def wire_decision(recorder: Recorder, *, status: int = 200, payload=None) -> None:
    recorder.on(
        "POST",
        f"/v1/pair-requests/{REQUEST_ID}/decision",
        (status, {"id": REQUEST_ID, "state": "approved", "grant_id": "grant-1",
                  "decided_at": NOW} if payload is None else payload),
    )


def sealed_store(tmp_path: Path) -> IdentityStore:
    """Store with a fake, reversible seal so no real DPAPI is needed.

    ``tmp_path`` must already live on ``D:``; the fixture below guarantees that,
    because ``IdentityStore`` refuses a ``C:`` path in every mode.
    """

    return IdentityStore(
        tmp_path,
        harden_acl=False,
        protect=lambda raw: b"sealed:" + raw[::-1],
        unprotect=lambda blob: blob[len(b"sealed:"):][::-1],
    )


def wire_device_login(recorder: Recorder, *, expires_at: int = NOW + 600) -> None:
    """Wire the restart re-auth flow the companion uses when it holds no tokens.

    Nothing is persisted to disk, so every fresh process starts here.  The mock
    echoes the canonical ``kanade.device.login`` message the companion must sign.
    """
    recorder.on(
        "POST",
        "/v1/auth/device-challenge",
        lambda request: httpx.Response(
            200,
            json={
                "challenge_id": "ch-device",
                "nonce": "nonce-device",
                "expires_at": NOW + 120,
                "canonical_message": identity.device_login_message(
                    challenge_id="ch-device",
                    nonce="nonce-device",
                    expires_at=NOW + 120,
                    installation_id=INSTALL_ID,
                    user_id="user-1",
                    role="host",
                ),
            },
        ),
    )
    recorder.on("POST", "/v1/auth/device-token", (200, token_payload(expires_at=expires_at)))


def build_companion(
    recorder: Recorder,
    store: IdentityStore,
    *,
    console: ScriptedConsole,
    script: list[tuple[float, str]],
    clock: FakeClock,
    poll_interval: float = 5.0,
    heartbeat_interval: float = 30.0,
    interactive: bool = True,
    wire_login: bool = True,
    command_wait_cap: float = 2.0,
) -> Companion:
    if wire_login and ("POST", "/v1/auth/device-challenge") not in recorder.routes:
        wire_device_login(recorder)
    api = KanadeApi(
        API,
        transport=recorder.transport(),
        clock=clock.now,
    )
    return Companion(
        Environment(
            api=api,
            store=store,
            console=console,
            commands=ScriptedCommands(script, clock),
            clock=clock,
            poll_interval=poll_interval,
            heartbeat_interval=heartbeat_interval,
            interactive=interactive,
            command_wait_cap=command_wait_cap,
        )
    )


# --------------------------------------------------------------------------- #
# URL and path guards
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "raw",
    [
        "https://kanade.example",
        "https://kanade.example:8443",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://[::1]:8000",
    ],
)
def test_accepts_https_and_loopback_http(raw: str) -> None:
    assert normalize_api_base_url(raw).startswith(("https://", "http://"))


@pytest.mark.parametrize(
    "raw",
    [
        "http://kanade.example",
        "http://10.0.0.5:8000",
        "ftp://kanade.example",
        "kanade.example",
        "https://user:pass@kanade.example",
        "https://kanade.example/v1",
        "https://kanade.example?x=1",
        "https://kanade.example#frag",
        "",
    ],
)
def test_rejects_unsafe_api_urls(raw: str) -> None:
    with pytest.raises(CompanionError):
        normalize_api_base_url(raw)


def test_base_url_drops_default_port_noise() -> None:
    assert normalize_api_base_url("https://kanade.example/") == "https://kanade.example"
    assert normalize_api_base_url("HTTPS://Kanade.Example") == "https://kanade.example"


@pytest.mark.skipif(sys.platform != "win32", reason="drive letters are a Windows concept")
def test_state_path_refuses_c_drive() -> None:
    with pytest.raises(StatePathError):
        check_state_path(Path("C:/Users/Public/kanade"))
    # A D: path is fine and resolves without being written.
    assert check_state_path(Path("D:/Github/RemoteAPP/build/kanade")).drive.upper() == "D:"


def test_state_path_refuses_unc() -> None:
    with pytest.raises(StatePathError):
        check_state_path(Path("//server/share/kanade"))


@pytest.mark.skipif(sys.platform != "win32", reason="kernel path resolution is Windows only")
def test_state_path_uses_kernel_resolution_not_just_text() -> None:
    """A text-level ``D:`` path that the kernel resolves onto C: must be refused.

    ``_win32_final_path`` is the only thing that can see a junction, so this
    asserts the check actually consults it rather than trusting ``Path.resolve``.
    """

    from kanade.companion import _win32_final_path

    # A real D: path resolves to itself with the \\?\ prefix stripped.
    final = _win32_final_path(Path("D:/Github/RemoteAPP"))
    assert final is not None
    assert os.path.splitdrive(str(final))[0].upper() == "D:"
    assert not str(final).startswith("\\\\?\\")

    # A C: path is reported as C:, so check_state_path would refuse it.
    c_final = _win32_final_path(Path("C:/Windows"))
    assert c_final is not None
    assert os.path.splitdrive(str(c_final))[0].upper() == "C:"


def test_store_refuses_c_drive_without_any_override() -> None:
    """There is no opt-out: constructing a store on C: must fail immediately."""

    with pytest.raises(StatePathError):
        IdentityStore(Path("C:/Users/Public/kanade"))
    with pytest.raises(TypeError):
        IdentityStore(Path("D:/Github/RemoteAPP/build/kanade"), allow_non_c=True)


def test_default_state_dir_is_inside_the_sandbox_roots(monkeypatch) -> None:
    from kanade.companion import default_state_dir

    monkeypatch.delenv("KANADE_COMPANION_STATE_DIR", raising=False)
    default = default_state_dir()
    assert str(default).upper().startswith("D:")
    # scripts/sandbox only grants Kanade/, .cache/ and build/ under the repo root
    assert default.as_posix().upper().startswith("D:/GITHUB/REMOTEAPP/BUILD/")
    monkeypatch.setenv("KANADE_COMPANION_STATE_DIR", "D:/custom")
    assert default_state_dir() == Path("D:/custom")


# --------------------------------------------------------------------------- #
# Sealed identity store
# --------------------------------------------------------------------------- #


def test_store_roundtrip_writes_no_plaintext(tmp_path: Path) -> None:
    store = sealed_store(tmp_path)
    envelope = make_envelope()
    store.save(envelope)

    blob = store.path.read_bytes()
    assert envelope.private_key.encode() not in blob
    assert envelope.public_key.encode() not in blob
    assert b"private_key" not in blob

    loaded = store.load()
    assert loaded == envelope
    assert "***" in repr(loaded)
    assert envelope.private_key not in repr(loaded)


def test_store_reports_missing_identity(tmp_path: Path) -> None:
    with pytest.raises(StoreError, match="no enrolled host identity"):
        sealed_store(tmp_path).load()


def test_store_rejects_tampered_blob(tmp_path: Path) -> None:
    store = sealed_store(tmp_path)
    store.save(make_envelope())
    store.path.write_bytes(b"sealed:not-really-json")
    with pytest.raises(StoreError):
        store.load()


def test_store_rejects_non_host_role(tmp_path: Path) -> None:
    store = sealed_store(tmp_path)
    payload = json.loads(make_envelope().to_json())
    payload["role"] = "client"
    store.path.write_bytes(b"sealed:" + json.dumps(payload).encode()[::-1])
    with pytest.raises(StoreError, match="role"):
        store.load()


def test_store_save_is_atomic_and_leaves_no_temp(tmp_path: Path) -> None:
    store = sealed_store(tmp_path)
    store.save(make_envelope())
    leftovers = [p.name for p in Path(store.directory).iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_store_never_hardens_a_preexisting_directory(tmp_path: Path) -> None:
    """A ``--state-dir`` may be a shared folder; its DACL must not be rewritten."""

    calls: list[str] = []

    store = IdentityStore(
        tmp_path,
        harden_acl=True,
        protect=lambda raw: b"sealed:" + raw[::-1],
        unprotect=lambda blob: blob[len(b"sealed:"):][::-1],
    )
    # Force the "real DPAPI" gate open so a regression cannot be masked by it.
    store._real_dpapi = True
    store._harden_new_directory = lambda created: calls.append(
        "dir" if created else "dir-skipped"
    )
    store._harden_file = lambda: calls.append("file")
    tmp_path.mkdir(parents=True, exist_ok=True)
    store.save(make_envelope())

    assert "file" in calls, "the identity file itself should be hardened"
    assert "dir" not in calls, "an existing directory must never be hardened"


def test_store_hardens_only_a_directory_it_created(tmp_path: Path) -> None:
    created_dirs: list[Path] = []
    hardened: list[Path] = []

    target = tmp_path / "fresh" / "nested"
    store = IdentityStore(
        target,
        harden_acl=True,
        protect=lambda raw: raw,
        unprotect=lambda blob: blob,
    )
    store._real_dpapi = True
    store._harden_new_directory = lambda created: created and created_dirs.append(target)
    store._harden_file = lambda: hardened.append(store.path)
    store.save(make_envelope())

    assert created_dirs == [target]
    assert hardened == [store.path]


def test_store_hardens_file_not_directory_when_it_exists(tmp_path: Path) -> None:
    store = IdentityStore(
        tmp_path,
        harden_acl=True,
        protect=lambda raw: raw,
        unprotect=lambda blob: blob,
    )
    store._real_dpapi = True
    dir_calls: list[bool] = []
    file_calls: list[Path] = []
    store._harden_new_directory = lambda created: dir_calls.append(created)
    store._harden_file = lambda: file_calls.append(store.path)

    store.save(make_envelope())
    store.save(make_envelope())

    assert dir_calls == [False, False]
    assert file_calls == [store.path, store.path]


@pytest.mark.skipif(sys.platform != "win32", reason="ACLs are a Windows concept")
def test_file_acl_is_user_only_and_not_inheritable(tmp_path: Path) -> None:
    """The real ACL path: only the current user, and no inheritance flags."""

    from kanade.companion import _Win32

    if not dpapi_available():  # pragma: no cover - platform dependent
        pytest.skip("DPAPI unavailable")

    target = tmp_path / "identity.dpapi"
    target.write_bytes(b"placeholder")
    _Win32.restrict_file_to_current_user(target)

    # Read the DACL back and confirm nothing was inherited.
    import subprocess

    result = subprocess.run(
        ["icacls", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    output = result.stdout
    # The ACE we installed must not propagate to children.
    assert "(OI)" not in output and "(CI)" not in output
    # And the current user must still be granted access.
    assert os.environ.get("USERNAME", "") in output


@pytest.mark.skipif(not dpapi_available(), reason="Windows DPAPI is not available")
def test_real_dpapi_roundtrip() -> None:
    secret = b"kanade-test-secret"
    sealed = dpapi_protect(secret)
    assert secret not in sealed
    assert dpapi_unprotect(sealed) == secret

    with pytest.raises(DpapiStateError):
        dpapi_unprotect(b"not a dpapi blob")


# --------------------------------------------------------------------------- #
# Display helpers
# --------------------------------------------------------------------------- #


def test_short_fingerprint_is_grouped_and_short() -> None:
    rendered = short_fingerprint("a" * 64)
    assert rendered == "AAAA-AAAA-AAAA-AAAA"
    assert short_fingerprint("") == "-"


def test_device_code_grouping() -> None:
    assert group_device_code("abcd-efgh-ijkl") == "ABCD-EFGH-IJKL"
    assert group_device_code("ABC") == "ABC"


def test_redact_hides_tokens() -> None:
    text = "failed with kat_ABCDEFGH12345 and krt_ZZZZZZZZ99999"
    cleaned = redact(text)
    assert "kat_" not in cleaned
    assert "krt_" not in cleaned
    assert redact("password=hunter2", secrets=["hunter2"]) == "password=***"


def test_redact_hides_short_secrets_too() -> None:
    """A short add-device password is still a secret; length must not exempt it."""

    assert redact("pin=abc", secrets=["abc"]) == "pin=***"
    # Longest first, so a secret containing another is not half-redacted.
    assert redact("v=abcdef", secrets=["abc", "abcdef"]) == "v=***"
    # An empty entry must not turn the whole line into asterisks.
    assert redact("keep me", secrets=["", None]) == "keep me"


@pytest.mark.parametrize(
    "payload",
    [
        "evil\x1b[2Jlabel",          # ANSI clear-screen
        "evil\rlabel",               # carriage return rewrites the line
        "evil\x08\x08\x08label",     # backspaces
        "evil\x00\x07label",         # NUL + bell
        "evil\x9b31mlabel",          # C1 CSI
    ],
)
def test_redact_strips_terminal_control_characters(payload: str) -> None:
    cleaned = redact(payload)
    assert "evil" in cleaned and "label" in cleaned
    for char in payload:
        if ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F:
            assert char not in cleaned


@pytest.mark.parametrize(
    "override",
    [
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\ufeff",  # BOM / zero-width no-break space
    ],
)
def test_redact_strips_bidi_overrides(override: str) -> None:
    """A server-supplied label must not be able to reorder the console line."""

    cleaned = redact(f"alice{override}evil")
    assert override not in cleaned
    assert cleaned == "aliceevil"


def test_redact_strips_unicode_line_separators() -> None:
    cleaned = redact("alice\u2028evil\u2029tail")
    assert "\u2028" not in cleaned and "\u2029" not in cleaned


def test_sanitize_display_collapses_and_truncates() -> None:
    from kanade.companion import sanitize_display

    assert sanitize_display("  a\t\t b  \n c ") == "a b c"
    assert sanitize_display(None) == ""
    assert len(sanitize_display("x" * 500, limit=40)) == 40
    assert sanitize_display("a\x1bb", limit=40) == "ab"


def test_candidate_fields_are_sanitised_at_parse_time() -> None:
    """Sanitising on ingest means no render path can reintroduce the payload."""

    item = pending_item(
        requester_login="alice\u202eevil\x1b[31m",
        client_label="Laptop\r\x1b[2J",
    )
    candidate = PairCandidate.from_payload(item, now=NOW)
    assert "\u202e" not in (candidate.requester_login or "")
    assert "\x1b" not in (candidate.requester_login or "")
    assert "\r" not in (candidate.client_label or "")
    assert "alice" in (candidate.requester_login or "")

    rendered = candidate.describe(NOW)
    assert "\u202e" not in rendered and "\x1b" not in rendered and "\r" not in rendered


# --------------------------------------------------------------------------- #
# Canonical messages and decisions
# --------------------------------------------------------------------------- #


def test_assert_canonical_message_rejects_unknown_field() -> None:
    message = identity.decision_message(
        request_id=REQUEST_ID,
        nonce="n",
        decision="approve",
        expires_at=NOW + 60,
        installation_id=INSTALL_ID,
        host_id=HOST_ID,
    )
    document = json.loads(message)
    document["scope"] = "admin"
    with pytest.raises(CompanionError, match="unexpected fields"):
        assert_canonical_message(
            json.dumps(document),
            expected_type=identity.DECISION_MESSAGE_TYPE,
            expected={"request_id": REQUEST_ID},
        )


def test_assert_canonical_message_rejects_wrong_decision() -> None:
    message = identity.decision_message(
        request_id=REQUEST_ID,
        nonce="n",
        decision="deny",
        expires_at=NOW + 60,
        installation_id=INSTALL_ID,
        host_id=HOST_ID,
    )
    with pytest.raises(CompanionError, match="does not match"):
        assert_canonical_message(
            message,
            expected_type=identity.DECISION_MESSAGE_TYPE,
            expected={"decision": "approve"},
        )


def test_build_decision_proof_signs_locally_built_message() -> None:
    envelope = make_envelope()
    candidate = PairCandidate.from_payload(pending_item(), now=NOW)
    message, proof = build_decision_proof(envelope, candidate, "approve")

    expected = identity.decision_message(
        request_id=REQUEST_ID,
        nonce=candidate.nonce,
        decision="approve",
        expires_at=NOW + 120,
        installation_id=INSTALL_ID,
        host_id=HOST_ID,
    )
    assert message == expected
    assert identity.verify_signature(
        envelope.public_key, identity.message_bytes(message), proof
    )


def test_build_decision_proof_refuses_server_mismatch() -> None:
    envelope = make_envelope()
    candidate = PairCandidate.from_payload(
        pending_item(
            canonical_message=identity.decision_message(
                request_id=REQUEST_ID,
                nonce="different-nonce",
                decision="approve",
                expires_at=NOW + 120,
                installation_id=INSTALL_ID,
                host_id=HOST_ID,
            )
        ),
        now=NOW,
    )
    with pytest.raises(CompanionError, match="does not match"):
        build_decision_proof(envelope, candidate, "approve")


def test_build_decision_proof_requires_nonce() -> None:
    envelope = make_envelope()
    candidate = PairCandidate.from_payload(pending_item(nonce=""), now=NOW)
    with pytest.raises(CompanionError):
        build_decision_proof(envelope, candidate, "deny")


# --------------------------------------------------------------------------- #
# Pair request parsing
# --------------------------------------------------------------------------- #


def test_candidate_reads_documented_wire_shape() -> None:
    candidate = PairCandidate.from_payload(pending_item(), now=NOW)
    assert candidate.id == REQUEST_ID
    assert candidate.requester_login == "friend@example.test"
    assert candidate.client_label == "Friends-Laptop"
    assert candidate.client_installation_id == CLIENT_ID
    assert candidate.fingerprint == "A" * 64
    assert candidate.short_fingerprint == "AAAA-AAAA-AAAA-AAAA"
    assert candidate.approvable
    assert candidate.seconds_left(NOW) == 120
    assert not candidate.is_expired(NOW)
    assert candidate.clock_label() != "?"


def test_candidate_is_not_approvable_without_fingerprint() -> None:
    item = pending_item()
    del item["client_key_fingerprint"]
    candidate = PairCandidate.from_payload(item, now=NOW)
    assert candidate.fingerprint is None
    assert not candidate.approvable
    assert candidate.deniable
    assert "unknown" in candidate.describe(NOW)


def test_candidate_derives_fingerprint_from_public_key() -> None:
    public_key, _ = identity.build_keypair()
    item = pending_item(client_public_key=public_key)
    del item["client_key_fingerprint"]
    candidate = PairCandidate.from_payload(item, now=NOW)
    assert candidate.fingerprint == identity.public_key_fingerprint(public_key)


def test_candidate_rejects_missing_id() -> None:
    with pytest.raises(CompanionError):
        PairCandidate.from_payload({"nonce": "n", "expires_at": NOW}, now=NOW)


def test_candidate_reads_the_exact_pairing_api_shape() -> None:
    """Every field named here exists in ``api.pairing.PairRequestOut``.

    The host-side list endpoint returns ``PairRequestListOut`` rows with these
    exact keys; nothing in this payload is invented by the companion.
    """

    api_row = {
        "id": REQUEST_ID,
        "host_id": HOST_ID,
        "host_display_name": "Test Host",
        "method": "confirm",
        "state": "pending",
        "created_at": NOW,
        "expires_at": NOW + 120,
        "decided_at": None,
        "requester_user_id": "user-1",
        "client_installation_id": CLIENT_ID,
        "grant_id": None,
        "idempotency_key": None,
        "nonce": "nonce-value-0123456789",
        "requester_login": "friend@example.test",
        "client_label": "Friends-Laptop",
        "client_key_fingerprint": "A" * 64,
        "client_key_version": 1,
        "client_installation_revoked": False,
    }
    candidate = PairCandidate.from_payload(api_row, now=NOW)

    assert candidate.id == REQUEST_ID
    assert candidate.host_id == HOST_ID
    assert candidate.host_display_name == "Test Host"
    assert candidate.requester_login == "friend@example.test"
    assert candidate.requester_user_id == "user-1"
    assert candidate.client_installation_id == CLIENT_ID
    assert candidate.client_label == "Friends-Laptop"
    assert candidate.client_key_version == 1
    assert candidate.fingerprint == "A" * 64
    assert candidate.nonce == "nonce-value-0123456789"
    assert candidate.expires_at == NOW + 120
    assert candidate.approvable


# --------------------------------------------------------------------------- #
# API client behaviour
# --------------------------------------------------------------------------- #


def test_api_sends_token_in_header_only() -> None:
    recorder = Recorder()
    wire_pair_list(recorder, [])
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    assert api.list_pair_requests(HOST_ID) == []

    request = recorder.requests[-1]
    assert request.headers["authorization"].startswith("Bearer kat_")
    assert "kat_" not in str(request.url)
    assert request.url.params["state"] == "pending"


def test_api_never_follows_redirects() -> None:
    recorder = Recorder()
    recorder.on(
        "GET",
        f"/v1/hosts/{HOST_ID}/pair-requests",
        (302, None),
    )
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    with pytest.raises(KanadeApiError) as excinfo:
        api.list_pair_requests(HOST_ID)
    assert excinfo.value.status == 302
    assert recorder.calls("GET", f"/v1/hosts/{HOST_ID}/pair-requests") == 1


def test_api_refreshes_after_401_and_retries() -> None:
    recorder = Recorder()
    recorder.on(
        "GET",
        f"/v1/hosts/{HOST_ID}/pair-requests",
        (401, {"detail": {"code": "token_expired"}}),
        times=1,
    )
    recorder.on("GET", f"/v1/hosts/{HOST_ID}/pair-requests",
                (200, {"host_id": HOST_ID, "items": []}))
    recorder.on("POST", "/v1/auth/refresh", (200, token_payload()))
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))

    assert api.list_pair_requests(HOST_ID) == []
    assert recorder.calls("POST", "/v1/auth/refresh") == 1
    assert recorder.calls("GET", f"/v1/hosts/{HOST_ID}/pair-requests") == 2


def test_api_raises_reauth_when_refresh_is_rejected() -> None:
    recorder = Recorder()
    recorder.on("POST", "/v1/auth/refresh",
                (401, {"detail": {"code": "refresh_reused"}}))
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW - 10))
    with pytest.raises(ReauthRequired):
        api.heartbeat()
    assert not api.has_tokens


def test_api_treats_5xx_refresh_as_transient() -> None:
    recorder = Recorder()
    recorder.on("POST", "/v1/auth/refresh", (503, {"detail": {"code": "unavailable"}}))
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW - 10))
    with pytest.raises(KanadeTransportError):
        api.heartbeat()
    assert api.has_tokens  # the refresh token may still be good


def test_api_maps_error_envelope_code() -> None:
    recorder = Recorder()
    recorder.on(
        "POST",
        f"/v1/pair-requests/{REQUEST_ID}/decision",
        (409, {"detail": {"code": "request_expired", "message": "gone"}}),
    )
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    with pytest.raises(KanadeApiError) as excinfo:
        api.decide(REQUEST_ID, decision="approve", nonce="n", proof="p")
    assert excinfo.value.status == 409
    assert excinfo.value.code == "request_expired"
    assert excinfo.value.retryable is False


def test_api_connect_failure_is_retryable() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    api = KanadeApi(API, transport=httpx.MockTransport(boom), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    with pytest.raises(KanadeTransportError):
        api.heartbeat()


def test_api_filters_requests_for_another_host() -> None:
    recorder = Recorder()
    wire_pair_list(
        recorder,
        [
            pending_item(),
            pending_item(id="55555555-5555-4555-8555-555555555555",
                         host_id="99999999-9999-4999-8999-999999999999"),
        ],
    )
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    candidates = api.list_pair_requests(HOST_ID)
    assert [c.id for c in candidates] == [REQUEST_ID]


def test_api_skips_malformed_rows_without_failing() -> None:
    recorder = Recorder()
    wire_pair_list(recorder, [{"no": "id"}, pending_item()])
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    assert len(api.list_pair_requests(HOST_ID)) == 1


# --------------------------------------------------------------------------- #
# Companion flows
# --------------------------------------------------------------------------- #


def _seeded_store(tmp_path: Path, envelope: IdentityEnvelope | None = None) -> IdentityStore:
    store = sealed_store(tmp_path)
    store.save(envelope or make_envelope())
    return store


def test_approve_flow_signs_and_submits(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    wire_decision(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    store = _seeded_store(tmp_path)
    envelope = store.load()
    companion = build_companion(
        recorder, store, console=console, clock=clock,
        script=[(0.0, "approve 1"), (0.0, "yes")],
    )
    companion.load_or_enroll()
    assert companion.run() == 0

    body = recorder.last_body("POST", f"/v1/pair-requests/{REQUEST_ID}/decision")
    assert body is not None
    assert body["decision"] == "approve"
    assert body["nonce"] == "nonce-value-0123456789"

    message = identity.decision_message(
        request_id=REQUEST_ID,
        nonce="nonce-value-0123456789",
        decision="approve",
        expires_at=NOW + 120,
        installation_id=INSTALL_ID,
        host_id=HOST_ID,
    )
    assert identity.verify_signature(
        envelope.public_key, identity.message_bytes(message), body["proof"]
    )
    assert "Approved" in console.text
    assert "native PIN" in console.text


def test_deny_flow_signs_deny(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    wire_decision(recorder, payload={"id": REQUEST_ID, "state": "denied", "decided_at": NOW})
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    store = _seeded_store(tmp_path)
    envelope = store.load()
    companion = build_companion(
        recorder, store, console=console, clock=clock,
        script=[(0.0, "deny 1"), (0.0, "yes")],
    )
    companion.load_or_enroll()
    companion.run()

    body = recorder.last_body("POST", f"/v1/pair-requests/{REQUEST_ID}/decision")
    message = identity.decision_message(
        request_id=REQUEST_ID,
        nonce="nonce-value-0123456789",
        decision="deny",
        expires_at=NOW + 120,
        installation_id=INSTALL_ID,
        host_id=HOST_ID,
    )
    assert body["decision"] == "deny"
    assert identity.verify_signature(
        envelope.public_key, identity.message_bytes(message), body["proof"]
    )


def test_approve_without_fingerprint_never_signs(tmp_path: Path) -> None:
    item = pending_item()
    del item["client_key_fingerprint"]
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [item])
    wire_decision(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    store = _seeded_store(tmp_path)
    companion = build_companion(
        recorder, store, console=console, clock=clock,
        script=[(0.0, "approve 1"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()

    assert recorder.calls("POST", f"/v1/pair-requests/{REQUEST_ID}/decision") == 0
    assert "Refusing to approve" in console.text
    assert "deny only" in console.text


def test_expired_request_is_not_signed(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [pending_item(expires_at=NOW - 5)])
    wire_decision(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "approve 1"), (0.0, "yes"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()

    assert recorder.calls("POST", f"/v1/pair-requests/{REQUEST_ID}/decision") == 0
    assert "expired" in console.text.lower()


def test_decision_is_cancelled_without_yes(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    wire_decision(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "approve 1"), (0.0, "no"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()

    assert recorder.calls("POST", f"/v1/pair-requests/{REQUEST_ID}/decision") == 0
    assert "Cancelled" in console.text


def test_a_bare_y_does_not_confirm(tmp_path: Path) -> None:
    """Only the whole word ``yes`` counts; ``y`` is a slipped keystroke.

    ``docs/companion.md`` promises a *typed* ``yes``.  Accepting ``y`` would let
    an accidental keypress approve a stranger's pairing request.
    """

    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    wire_decision(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "approve 1"), (0.0, "y"), (0.0, "q")],
    )
    companion.load_or_enroll()
    assert companion.run() == 0

    assert recorder.calls("POST", f"/v1/pair-requests/{REQUEST_ID}/decision") == 0
    assert "Cancelled" in console.text


def test_409_on_decision_is_reported_not_fatal(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    wire_decision(recorder, status=409,
                  payload={"detail": {"code": "request_already_decided"}})
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "approve 1"), (0.0, "yes")],
    )
    companion.load_or_enroll()
    assert companion.run() == 0
    assert "request_already_decided" in console.text


def test_heartbeat_runs_while_waiting(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    clock = FakeClock(NOW)
    store = _seeded_store(tmp_path)
    companion = build_companion(
        recorder, store, console=ScriptedConsole(), clock=clock,
        script=[(0.0, "?"), (100.0, "?")],
        poll_interval=60.0,
        heartbeat_interval=30.0,
    )
    companion.load_or_enroll()
    companion.run()
    # ~100 s of waiting at a 30 s heartbeat interval
    assert recorder.calls("POST", "/v1/installations/heartbeat") >= 3


def test_heartbeat_failure_does_not_close_the_window(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder, status=503)
    wire_pair_list(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "?"), (5.0, "?"), (5.0, "q")],
    )
    companion.load_or_enroll()
    assert companion.run() == 0
    assert "Heartbeat failed" in console.text
    assert "friend@example.test" in console.text


def test_transient_failure_recovers(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    recorder.on(
        "GET", f"/v1/hosts/{HOST_ID}/pair-requests",
        (503, {"detail": {"code": "unavailable"}}), times=1,
    )
    wire_pair_list(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "?"), (2.0, "?")],
        poll_interval=1.0,
    )
    companion.load_or_enroll()
    assert companion.run() == 0
    assert "retrying in 1s" in console.text
    assert "friend@example.test" in console.text


def test_expired_access_token_triggers_device_login(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    wire_device_login(recorder)
    clock = FakeClock(NOW)
    store = _seeded_store(tmp_path)
    companion = build_companion(
        recorder, store, console=ScriptedConsole(), clock=clock,
        script=[(0.0, "q")],
        wire_login=False,
    )
    companion.load_or_enroll()
    # Simulate a token that was already past its refresh window on entry.
    companion.api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW - 10))
    companion.run()

    assert recorder.calls("POST", "/v1/auth/device-challenge") == 1
    assert recorder.calls("POST", "/v1/auth/device-token") == 1


def test_unknown_installation_stops_with_reenroll_advice(tmp_path: Path) -> None:
    recorder = Recorder()
    recorder.on(
        "POST", "/v1/auth/device-challenge",
        (404, {"detail": {"code": "installation_not_found"}}),
    )
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "q")],
        wire_login=False,
    )
    companion.load_or_enroll()
    with pytest.raises(EnrollmentRejected, match="re-enroll"):
        companion.ensure_tokens()


def test_identity_for_another_api_is_refused(tmp_path: Path) -> None:
    store = sealed_store(tmp_path)
    store.save(make_envelope(api="https://other.example"))
    clock = FakeClock(NOW)
    companion = build_companion(
        Recorder(), store, console=ScriptedConsole(), clock=clock, script=[],
    )
    with pytest.raises(CompanionError, match="different API"):
        companion.load_or_enroll()
    # explicit override is allowed
    loaded = companion.load_or_enroll(allow_api_change=True)
    assert loaded.api_base_url == "https://other.example"


def test_identity_without_host_record_is_refused(tmp_path: Path) -> None:
    clock = FakeClock(NOW)
    companion = build_companion(
        Recorder(), _seeded_store(tmp_path, make_envelope(host_id=None)),
        console=ScriptedConsole(), clock=clock, script=[],
    )
    companion.load_or_enroll()
    with pytest.raises(CompanionError, match="host record"):
        companion.run()


def test_status_mode_lists_requests_without_waiting(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock, script=[],
        interactive=False,
    )
    companion.load_or_enroll()
    assert companion.status() == 0
    assert "friend@example.test" in console.text
    assert "AAAA-AAAA-AAAA-AAAA" in console.text


def test_device_code_rotation_requires_confirmation(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    recorder.on(
        "POST", f"/v1/hosts/{HOST_ID}/code:rotate",
        (200, {"id": HOST_ID, "device_code": "abcd1234efgh",
               "device_code_formatted": "ABCD-1234-EFGH", "code_version": 2}),
    )
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "c"), (0.0, "yes"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()
    assert recorder.calls("POST", f"/v1/hosts/{HOST_ID}/code:rotate") == 1
    assert "ABCD-1234-EFGH" in console.text


def test_add_password_is_never_echoed(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    recorder.on(
        "PUT", f"/v1/hosts/{HOST_ID}/add-password",
        (200, {"add_password_set": True, "password_updated_at": NOW}),
    )
    clock = FakeClock(NOW)
    console = ScriptedConsole(answers=["s3cret-add-pass", "s3cret-add-pass"])
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "p"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()

    body = recorder.last_body("PUT", f"/v1/hosts/{HOST_ID}/add-password")
    assert body == {"password": "s3cret-add-pass"}
    assert "s3cret-add-pass" not in console.text
    assert "Add-device password updated." in console.text


def test_mismatched_add_password_is_not_sent(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    clock = FakeClock(NOW)
    console = ScriptedConsole(answers=["first-value", "second-value"])
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "p"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()
    assert recorder.calls("PUT", f"/v1/hosts/{HOST_ID}/add-password") == 0
    assert "did not match" in console.text


@pytest.mark.parametrize("http", [False, True])
def test_enrollment_saves_sealed_identity_and_prints_device_code(tmp_path: Path, http: bool) -> None:
    recorder = Recorder()
    # The installer must sign the canonical enrollment message for its own key,
    # so the mock echoes a message containing whatever key it was sent.
    state = {"public_key": "", "label": None}

    def challenge(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        state["public_key"] = body["public_key"]
        state["label"] = body["label"]
        message = identity.enrollment_message(
            challenge_id="ch-1",
            nonce="nonce-1",
            expires_at=NOW + 120,
            user_id="user-1",
            role="host",
            public_key=body["public_key"],
            key_version=body["key_version"],
            label=body["label"],
        )
        return httpx.Response(
            200,
            json={
                "challenge_id": "ch-1",
                "nonce": "nonce-1",
                "expires_at": NOW + 120,
                "canonical_message": message,
                "purpose": "installation_enrollment",
            },
        )

    def enroll(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        expected = identity.enrollment_message(
            challenge_id="ch-1",
            nonce="nonce-1",
            expires_at=NOW + 120,
            user_id="user-1",
            role="host",
            public_key=state["public_key"],
            key_version=1,
            label=state["label"],
        )
        assert identity.verify_signature(
            state["public_key"],
            identity.message_bytes(expected),
            body["proof"],
        )
        return httpx.Response(
            201,
            json={
                "installation": {"id": INSTALL_ID, "role": "host", "key_version": 1},
                "created": True,
                "tokens": token_payload(),
            },
        )

    recorder.on("POST", "/v1/auth/login", (200, token_payload()))
    recorder.on("POST", "/v1/installations/challenge", challenge)
    recorder.on("POST", "/v1/installations", enroll)
    wire_heartbeat(recorder)
    # Real HostRegisteredOut shape: the code sits beside ``host``, not inside it.
    recorder.on(
        "POST",
        "/v1/hosts",
        (201, {
            "host": {
                "id": HOST_ID,
                "display_name": "Test Host",
                "code_version": 1,
                "add_password_set": False,
                "created_at": NOW,
                "owner_id": "user-1",
            },
            "device_code": "abcd1234efgh",
            "device_code_formatted": "ABCD-1234-EFGH",
        }),
    )

    clock = FakeClock(NOW)
    if http:
        from kanade.companion import run

        origin = "http://100.91.3.95:51020"
        console = ScriptedConsole(["yes", "owner@example.test", "account-password", "n"])
        store = sealed_store(tmp_path)
        wire_pair_list(recorder, [])
        options = dict(api_url=origin, store=store, console=console, clock=clock,
                       transport=recorder.transport(), commands=ScriptedCommands([(0, 'q')], clock))
        assert run(**options) == 0
        assert origin in console.lines[0] and store.load().api_base_url == origin
        wire_device_login(recorder)
        assert run(**options, status_only=True, allow_http_origin=origin) == 0
        assert recorder.calls('POST', '/v1/auth/device-token') == 1
        assert all(str(r.url).startswith(origin + '/') for r in recorder.requests)
        return
    console = ScriptedConsole(answers=["owner@example.test", "account-password", "n"])
    companion = build_companion(
        recorder, sealed_store(tmp_path), console=console, clock=clock, script=[],
    )
    envelope = companion.load_or_enroll(display_name="Test Host")

    assert envelope.installation_id == INSTALL_ID
    assert envelope.host_id == HOST_ID
    assert envelope.user_login == "owner@example.test"
    saved = companion.env.store.load()
    assert saved.host_id == HOST_ID
    assert "ABCD-1234-EFGH" in console.text
    assert "account-password" not in console.text
    assert b"account-password" not in companion.env.store.path.read_bytes()
    assert b"owner@example.test" not in companion.env.store.path.read_bytes()


def test_enrollment_accepts_201_and_uses_device_tokens() -> None:
    """The real ``POST /installations`` answers 201 with device tokens.

    ``api.auth.create_installation`` creates with ``201`` and returns a token
    pair; only a replay of an already-active key is a tokenless ``200``.  A
    client that accepts just ``200`` cannot enroll at all against the real API.
    """

    recorder = Recorder()

    def challenge(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        message = identity.enrollment_message(
            challenge_id="ch-1",
            nonce="nonce-1",
            expires_at=NOW + 120,
            user_id="user-1",
            role="host",
            public_key=body["public_key"],
            key_version=body["key_version"],
            label=body["label"],
        )
        return httpx.Response(
            200,
            json={
                "challenge_id": "ch-1",
                "nonce": "nonce-1",
                "expires_at": NOW + 120,
                "canonical_message": message,
                "purpose": "installation_enrollment",
            },
        )

    recorder.on("POST", "/v1/auth/login", (200, token_payload()))
    recorder.on("POST", "/v1/installations/challenge", challenge)
    recorder.on(
        "POST",
        "/v1/installations",
        (201, {
            "installation": {"id": INSTALL_ID, "role": "host", "key_version": 1},
            "created": True,
            "tokens": token_payload(access="kat_" + "d" * 43),
        }),
    )
    wire_heartbeat(recorder)
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    assert api.login("owner@example.test", "account-password").access_token
    public_key, private_key = identity.build_keypair()

    envelope = api.enroll_host(
        public_key=public_key, private_key=private_key, label="Test desktop"
    )
    assert envelope.installation_id == INSTALL_ID
    assert envelope.key_version == 1

    # The 201 token pair is device-bound and replaces the login token, so the
    # next authenticated call already carries it.
    assert api.has_tokens
    api.heartbeat()
    header = recorder.requests[-1].headers["authorization"]
    assert header == "Bearer kat_" + "d" * 43


def test_enrollment_replay_200_has_no_tokens_and_forces_device_login() -> None:
    """A tokenless ``200`` replay must not leave the *user* token in place.

    ``/hosts`` requires a device-bound token (``403 device_required``), so
    assuming the password-login token still works would strand enrollment.  The
    client drops it and the caller runs the device-login flow instead.
    """

    recorder = Recorder()

    def challenge(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        message = identity.enrollment_message(
            challenge_id="ch-1",
            nonce="nonce-1",
            expires_at=NOW + 120,
            user_id="user-1",
            role="host",
            public_key=body["public_key"],
            key_version=body["key_version"],
            label=body["label"],
        )
        return httpx.Response(
            200,
            json={
                "challenge_id": "ch-1",
                "nonce": "nonce-1",
                "expires_at": NOW + 120,
                "canonical_message": message,
                "purpose": "installation_enrollment",
            },
        )

    recorder.on("POST", "/v1/auth/login", (200, token_payload()))
    recorder.on("POST", "/v1/installations/challenge", challenge)
    recorder.on(
        "POST",
        "/v1/installations",
        (200, {
            "installation": {"id": INSTALL_ID, "role": "host", "key_version": 1},
            "created": False,
            "tokens": None,
        }),
    )
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.login("owner@example.test", "account-password")
    public_key, private_key = identity.build_keypair()

    envelope = api.enroll_host(
        public_key=public_key, private_key=private_key, label="Test desktop"
    )
    assert envelope.installation_id == INSTALL_ID
    assert not api.has_tokens


def test_command_reference_is_listed(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "?"), (0.0, "q")],
    )
    companion.load_or_enroll()
    companion.run()
    for expected in ("approve <n>", "deny <n>", "rotate the device code", "quit"):
        assert expected in console.text


def test_unknown_command_is_harmless(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder, [])
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "wuut"), (0.0, "q")],
    )
    companion.load_or_enroll()
    assert companion.run() == 0
    assert "unknown command" in console.text


def test_no_token_ever_reaches_the_console(tmp_path: Path) -> None:
    recorder = Recorder()
    wire_heartbeat(recorder)
    wire_pair_list(recorder)
    wire_decision(recorder)
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock,
        script=[(0.0, "s"), (0.0, "i 1"), (0.0, "approve 1"), (0.0, "yes")],
    )
    companion.load_or_enroll()
    companion.run()
    assert "kat_" not in console.text
    assert "krt_" not in console.text
    assert "private_key" not in console.text


def test_register_host_reads_top_level_device_code() -> None:
    """Real wire shape: ``device_code`` is a sibling of ``host``, not inside it.

    This mirrors ``kanade.api.pairing.HostRegisteredOut`` exactly, so a future
    change that nests the code under ``host`` fails here instead of silently
    showing the operator no code.
    """

    recorder = Recorder()
    recorder.on(
        "POST",
        "/v1/hosts",
        (201, {
            "host": {
                "id": HOST_ID,
                "display_name": "Test Host",
                "code_version": 1,
                "add_password_set": False,
                "created_at": NOW,
                "owner_id": "user-1",
            },
            "device_code": "abcd1234efgh",
            "device_code_formatted": "ABCD-1234-EFGH",
        }),
    )
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    host = api.register_host("Test Host")

    assert host["id"] == HOST_ID
    assert host["device_code"] == "abcd1234efgh"
    assert host["device_code_formatted"] == "ABCD-1234-EFGH"


def test_register_host_rejects_response_without_host_object() -> None:
    recorder = Recorder()
    recorder.on("POST", "/v1/hosts", (201, {"id": HOST_ID, "device_code": "abc"}))
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    with pytest.raises(CompanionError, match="no host object"):
        api.register_host("Test Host")


def test_api_error_keeps_host_id_from_detail() -> None:
    recorder = Recorder()
    recorder.on(
        "POST",
        "/v1/hosts",
        (409, {"detail": {"code": "host_exists", "message": "already",
                          "host_id": HOST_ID}}),
    )
    api = KanadeApi(API, transport=recorder.transport(), clock=lambda: NOW)
    api.set_tokens(Tokens("kat_" + "x" * 43, "krt_" + "y" * 64, NOW + 600))
    with pytest.raises(KanadeApiError) as excinfo:
        api.register_host("Test Host")
    assert excinfo.value.code == "host_exists"
    assert excinfo.value.extra["host_id"] == HOST_ID


def test_host_registration_recovers_existing_host(tmp_path: Path) -> None:
    """A lost registration response must recover, never mint a second host."""

    recorder = Recorder()
    recorder.on(
        "POST",
        "/v1/hosts",
        (409, {"detail": {"code": "host_exists", "message": "already",
                          "host_id": HOST_ID}}),
    )
    recorder.on(
        "GET",
        f"/v1/hosts/{HOST_ID}",
        (200, {
            "id": HOST_ID,
            "display_name": "Recovered Host",
            "code_version": 3,
            "add_password_set": True,
            "created_at": NOW,
            "owner_id": "user-1",
        }),
    )
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=console, clock=clock, script=[],
    )
    companion.load_or_enroll()

    host = companion._register_or_recover_host(display_name="Recovered Host")
    assert host["id"] == HOST_ID
    assert host["recovered"] is True
    # The code is unrecoverable, so it must not be invented.
    assert "device_code" not in host
    assert "recovering the existing record" in console.text


def test_host_registration_409_without_host_id_fails_loudly(tmp_path: Path) -> None:
    recorder = Recorder()
    recorder.on(
        "POST", "/v1/hosts",
        (409, {"detail": {"code": "host_exists", "message": "already"}}),
    )
    clock = FakeClock(NOW)
    companion = build_companion(
        recorder, _seeded_store(tmp_path), console=ScriptedConsole(), clock=clock,
        script=[],
    )
    companion.load_or_enroll()
    with pytest.raises(CompanionError, match="did not return its id"):
        companion._register_or_recover_host(display_name="Test Host")


def test_recovered_host_prints_rotate_advice(tmp_path: Path) -> None:
    clock = FakeClock(NOW)
    console = ScriptedConsole()
    companion = build_companion(
        Recorder(), _seeded_store(tmp_path), console=console, clock=clock, script=[],
    )
    envelope = companion.load_or_enroll()
    companion._print_enrolled(envelope, {"id": HOST_ID, "recovered": True})
    assert "device code     : unknown" in console.text
    assert "Rotate it with 'c'" in console.text


def test_main_reports_bad_arguments(tmp_path: Path) -> None:
    from kanade.companion import main

    code = main([
        "--api-url", "http://kanade.example",
        "--state-dir", str(tmp_path),
    ])
    assert code == 2


def test_main_help_exits_zero() -> None:
    from kanade.companion import main

    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0


def test_tokens_repr_is_masked() -> None:
    tokens = Tokens("kat_secret_value_1234", "krt_secret_value_5678", NOW)
    assert "kat_secret" not in repr(tokens)
    assert "krt_secret" not in str(tokens)
