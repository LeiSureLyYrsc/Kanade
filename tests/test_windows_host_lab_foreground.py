"""Focused integration test: the foreground run loop against the real orchestrator.

``HostLabRun`` is exercised with the **real** ``HostSessionOrchestrator``, the
**real** ``SidecarTransport`` and the **real** test-double sidecar process, plus a
synthetic control plane.  Nothing here uses PostgreSQL, the network, a real
Foundation instance, or the production CLI path.

Proven:

* the real transport consumes the child's ``channel`` and refuses when the child
  never produced one;
* ``authorize`` is sent at exactly ``floor(lease_deadline * 1000)``;
* a successful renewal forwards a strictly later floor deadline through the real
  ``SidecarTransport.renew``;
* ``OfferRefused`` / ``HostRunFailed`` release the prestarted sidecar;
* the CLI's manifest loader refuses every widening attempt and never echoes a
  value.

Not proven: real TLS, a real Foundation instance, the Go child binary.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kanade import windows_host_lab as lab  # noqa: E402
from kanade import windows_sidecar_process as sc  # noqa: E402
from kanade.security import identity as sec_identity  # noqa: E402
from kanade.windows_host_session import (  # noqa: E402
    HostSessionOrchestrator,
    HostSessionPolicy,
    HostRunFailed,
    OfferRefused,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32", reason="the REM-2 lane is Windows-only"
)

ROOT = r"D:\tmp\opencode-temp\rem2-tests"
REAL_PYTHON = getattr(sys, "_base_executable", sys.executable)


def test_active_presence_carries_due_time_and_retries_without_lease_calls(monkeypatch):
    from kanade.companion import KanadeTransportError

    now = 25.0
    events = []

    class Stop:
        def wait(self, delay):
            nonlocal now
            now += delay
            return now > 90

    class PresenceOnly:
        def heartbeat(self):
            events.append(("heartbeat", now))
            if now == 60:
                raise KanadeTransportError("offline")

        def close(self):
            events.append(("close", now))

    def login(manifest, envelope):
        events.append(("login+heartbeat", now))
        return PresenceOnly()

    monkeypatch.setattr(lab, "_login_control", login)
    lab._active_presence(None, None, 30, lambda: now, Stop())
    assert events == [("login+heartbeat", 30), ("heartbeat", 60),
                      ("heartbeat", 90), ("close", 120)]


def test_active_presence_io_does_not_block_supervision(monkeypatch):
    started = threading.Event()
    release = threading.Event()
    owner = []

    class Client:
        def close(self):
            owner.append(threading.get_ident())

    def login(manifest, envelope):
        owner.append(threading.get_ident())
        started.set()
        assert release.wait(3)
        return Client()

    monkeypatch.setattr(lab, "_login_control", login)
    with lab._presence_during_run(None, None, 0, time.monotonic):
        try:
            assert started.wait(3)
            assert owner != [threading.get_ident()]
        finally:
            release.set()
    assert len(owner) == 2 and owner[0] == owner[1]

SESSION_ID = str(uuid.UUID(int=0x11111111111141118111111111111111))
CLIENT_INSTALLATION = str(uuid.UUID(int=0x22222222222242228222222222222222))
HOST_INSTALLATION = str(uuid.UUID(int=0x33333333333343338333333333333333))
HOST_ID = str(uuid.UUID(int=0x44444444444444448444444444444444))
PEER_KEY = bytes(range(32))

_FIXTURE_CONFIG = os.path.join(ROOT, "sunshine_fixture.conf")
_FIXTURE_CONFIG_SHA = ""


def _sha(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _b64(raw: bytes) -> str:
    import base64

    return base64.b64encode(raw).decode("ascii")


def _ensure_fixture_config() -> None:
    """A mandatory-encryption config for the manifest default (no secret)."""

    global _FIXTURE_CONFIG_SHA
    Path(ROOT).mkdir(parents=True, exist_ok=True)
    if not os.path.exists(_FIXTURE_CONFIG):
        with open(_FIXTURE_CONFIG, "w", encoding="utf-8") as handle:
            handle.write("lan_encryption_mode = 2\n")
    _FIXTURE_CONFIG_SHA = _sha(_FIXTURE_CONFIG)


# --------------------------------------------------------------------------- #
# Synthetic control plane
# --------------------------------------------------------------------------- #


class SyntheticControl:
    """One offered session, then an active lease that can be renewed.

    It tracks a real state machine so the orchestrator sees a server that can
    genuinely reject a second accept or refuse a stale renewal.
    """

    def __init__(self, *, window: int = 90) -> None:
        self.calls: list[str] = []
        self.state = "offered"
        self.server_time = 900
        self.lease_until = 900 + window
        self.host_activated = False
        self.client_activated = True
        self.closed = False
        self.closed_reason: Optional[str] = None

    def view_session_id(self) -> str:
        return SESSION_ID

    # -- reads ---------------------------------------------------------- #
    def _view(self, *, state: Optional[str] = None):
        from kanade.windows_host_session import SessionView

        return SessionView(
            session_id=SESSION_ID,
            grant_id=str(uuid.UUID(int=0x55555555555545558555555555555555)),
            host_id=HOST_ID,
            host_installation_id=HOST_INSTALLATION,
            client_installation_id=CLIENT_INSTALLATION,
            host_key_version=1,
            client_key_version=1,
            state=state or self.state,
            offered_until=self.server_time + 60,
            lease_until=self.lease_until,
            closed_reason=self.closed_reason,
            server_time=self.server_time,
        )

    def _activation(self):
        from kanade.windows_host_session import ActivationState

        def side(active: bool):
            return {
                "activated": active,
                "activated_at": self.server_time - 5 if active else None,
            }

        return ActivationState.from_payload(
            {
                "host": side(self.host_activated),
                "client": side(self.client_activated),
                "both_activated": self.host_activated and self.client_activated,
            },
            server_time=self.server_time,
        )

    def _state(self):
        from kanade.windows_host_session import SessionState

        return SessionState(
            view=self._view(), role="host", activation=self._activation()
        )

    def read_session_view(self, session_id: str):
        self.calls.append("read_session_view")
        return self._view()

    def read_current_session(self):
        return self._view()

    def read_session_state(self, session_id: str):
        self.calls.append("read_session_state")
        return self._state()

    def read_current_state(self):
        return self._state()

    # -- writes ---------------------------------------------------------- #
    def accept(self, session_id: str):
        from kanade.windows_host_session import Acceptance

        self.calls.append("accept")
        self.state = "active"
        return Acceptance(
            view=self._view(state="active"),
            ticket="ticket-for-the-integration-test",
            role="host",
            ticket_expires_at=self.server_time + 60,
        )

    def mint_ticket(self, session_id: str):
        from kanade.windows_host_session import TicketGrant

        self.calls.append("mint_ticket")
        return TicketGrant(
            session_id=SESSION_ID,
            ticket="ticket-2",
            role="host",
            expires_at=self.server_time + 60,
        )

    def activate(self, session_id: str, *, ticket, channel_binding, proof):
        self.calls.append("activate")
        self.host_activated = True
        return self._state()

    def renew(self, session_id: str):
        self.calls.append("renew")
        self.server_time += 60
        self.lease_until = self.server_time + 90
        return self._view(state="active")

    def close_session(self, session_id: str) -> None:
        self.calls.append("close_session")
        self.closed = True
        self.closed_reason = "closed"
        self.state = "closed"


class FixedSidecar:
    """Provenance double for the orchestrator's own Foundation gate."""

    def __init__(self, pin: str) -> None:
        self._pin = pin

    def status(self):
        from kanade.windows_host_lab import _DuckProvenance

        return _DuckProvenance(
            verification="verified",
            ready=True,
            foundation_pin_sha256=self._pin,
            bind_host="127.0.0.1",
            bind_ports=(47989, 47984, 48010, 47998, 47999, 48000),
        )


class FixedRuntime:
    def available(self) -> bool:
        return True


class ProvenanceBridge:
    """The orchestrator's ``sidecar`` seam: only ``status()`` is used.

    Provenance is *declared* in this synthetic scene and never derived from the
    child, because a real attestation cannot come from a string.
    """

    def __init__(self, host: sc.SidecarHost, pin: str) -> None:
        self._host = host
        self._status = FixedSidecar(pin)

    def status(self):
        return self._status.status()

    @property
    def host(self) -> sc.SidecarHost:
        return self._host


# --------------------------------------------------------------------------- #
# Real sidecar child (test double)
# --------------------------------------------------------------------------- #

DOUBLE_SOURCE = '''\
import sys
sys.path.insert(0, {tests!r})
import rem2_child_double as double

class Hooks:
    def on_prepared(self, start, deadline_ms):
        pass
    def on_channel(self, start, deadline_ms):
        return bytes(range(32, 64))
    def on_authorize(self, deadline_ms):
        return True
    def on_renew(self, deadline_ms):
        pass
    def on_stop(self, reason):
        pass

if __name__ == "__main__":
    raise SystemExit(double.run_child(sys.argv[1:], Hooks()))
'''


@pytest.fixture
def double_child() -> str:
    root = Path(ROOT)
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"integ_{uuid.uuid4().hex[:8]}.py"
    path.write_text(
        DOUBLE_SOURCE.format(tests=str(Path(__file__).resolve().parent)),
        encoding="utf-8",
    )
    return str(path)


def _real_sidecar(
    double_child: str, *, session_id: str, run_id: Optional[str] = None
) -> sc.SidecarHost:
    env = {k: v for k, v in os.environ.items() if k in sc.ALLOWED_ENV_KEYS}
    spec = sc.SpawnSpec(
        executable=REAL_PYTHON,
        expected_sha256=_sha(REAL_PYTHON),
        frozen_args=("-B", double_child),
        working_directory=ROOT,
        environment=env,
        pipe_token=uuid.uuid4().hex,
        auxiliary=(sc.PinnedFile(double_child, _sha(double_child)),),
    )
    return sc.SidecarHost(
        spec,
        session_id=session_id,
        run_id=run_id or str(uuid.uuid4()),
        local_endpoint="127.0.0.1:51998",
        peer_endpoint="127.0.0.1:51999",
        local_seed=bytes(32),
        peer_key=PEER_KEY,
        clock=sc.SystemTicks(),
    )


# --------------------------------------------------------------------------- #
# Manifest fixtures
# --------------------------------------------------------------------------- #


def _manifest_payload(**overrides) -> dict:
    _ensure_fixture_config()
    payload = {
        "version": 1,
        "api_url": "https://kanade.test.invalid",
        "ca_bundle": None,
        "state_dir": os.path.join(ROOT, "state"),
        "client_installation_id": CLIENT_INSTALLATION,
        "client_key_fingerprint": sec_identity.public_key_fingerprint(_b64(PEER_KEY)).lower(),
        "client_key_version": 1,
        "foundation_pin_sha256": "b" * 64,
        "foundation_executable": REAL_PYTHON,
        "foundation_executable_sha256": _sha(REAL_PYTHON),
        "foundation_config": _FIXTURE_CONFIG,
        "foundation_config_sha256": _FIXTURE_CONFIG_SHA,
        "transport_executable": REAL_PYTHON,
        "transport_sha256": _sha(REAL_PYTHON),
        "transport_args": [],
        "transport_workdir": ROOT,
        "transport_auxiliary": [],
        "local_endpoint": "127.0.0.1:51998",
        "peer_endpoint": "127.0.0.1:51999",
        "peer_installation_id": CLIENT_INSTALLATION,
        "peer_key": _b64(PEER_KEY),
    }
    payload.update(overrides)
    return payload


def _write_manifest(payload: dict) -> str:
    root = Path(ROOT)
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"manifest_{uuid.uuid4().hex[:8]}.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _identity():
    from kanade.companion import IdentityEnvelope

    return IdentityEnvelope(
        installation_id=HOST_INSTALLATION,
        public_key=_b64(bytes(32)),
        private_key=_b64(bytes([1] * 32)),
        api_base_url="https://kanade.test.invalid",
        created_at=1,
        key_version=1,
        host_id=HOST_ID,
    )


def _compose(double_child: str, *, control=None, pin: str = "b" * 64):
    """Compose the real ``SidecarTransport`` over the real child double."""

    from kanade.windows_sidecar_process import SidecarTransport

    control = control or SyntheticControl()
    host = _real_sidecar(double_child, session_id=SESSION_ID)
    bridge = ProvenanceBridge(host, pin)
    transport = SidecarTransport(
        host,
        peer_installation_id=CLIENT_INSTALLATION,
        peer_key_fingerprint=sec_identity.public_key_fingerprint(_b64(PEER_KEY)),
    )
    run = lab.HostLabRun(
        policy=lab._policy_from(lab.load_manifest(_write_manifest(_manifest_payload()))),
        identity=_identity(),
        control=control,
        transport=transport,
        sidecar=host,
        provenance=bridge,
        runtime=FixedRuntime(),
        orchestrator_factory=HostSessionOrchestrator,
        stdout=open(os.devnull, "w"),
        poll_seconds=0.05,
        renew_seconds=0.2,
    )
    return control, host, transport, run


# --------------------------------------------------------------------------- #
# Manifest refusals
# --------------------------------------------------------------------------- #


class TestManifestRefusals:
    def test_rejects_unknown_key(self) -> None:
        payload = _manifest_payload()
        payload["token"] = "secret"
        with pytest.raises(lab.LabError) as caught:
            lab.load_manifest(_write_manifest(payload))
        assert caught.value.reason == "manifest_invalid"

    def test_rejects_missing_key(self) -> None:
        payload = _manifest_payload()
        payload.pop("peer_endpoint")
        with pytest.raises(lab.LabError) as caught:
            lab.load_manifest(_write_manifest(payload))
        assert caught.value.reason == "manifest_invalid"

    def test_rejects_duplicate_key(self) -> None:
        root = Path(ROOT)
        root.mkdir(parents=True, exist_ok=True)
        target = root / f"dup_{uuid.uuid4().hex[:8]}.json"
        target.write_text(
            json.dumps(_manifest_payload())[:-1] + ',"version":1}', encoding="utf-8"
        )
        with pytest.raises(lab.LabError) as caught:
            lab.load_manifest(str(target))
        assert caught.value.reason == "manifest_invalid"

    @pytest.mark.parametrize(
        "overrides",
        [
            {"api_url": "http://kanade.test.invalid"},
            {"api_url": "https://user:pw@kanade.test.invalid"},
            {"api_url": "https://kanade.test.invalid/v1"},
            {"api_url": "https://kanade.test.invalid?x=1"},
            {"local_endpoint": "kanade.test.invalid:51998"},
            {"local_endpoint": "127.0.0.1:47990"},
            {"peer_endpoint": "127.0.0.1:48001"},
            {"peer_endpoint": "0.0.0.0:51999"},
            {"foundation_pin_sha256": "not-a-digest"},
            {"peer_key": _b64(bytes(8))},
            {"version": 2},
            {"version": True},
        ],
    )
    def test_rejects_widening_attempts(self, overrides: dict) -> None:
        with pytest.raises(lab.LabError):
            lab.load_manifest(_write_manifest(_manifest_payload(**overrides)))

    def test_rejects_unreadable_path(self) -> None:
        with pytest.raises(lab.LabError) as caught:
            lab.load_manifest(os.path.join(ROOT, "missing.json"))
        assert caught.value.reason == "manifest_unreadable"

    def test_error_text_never_echoes_a_value(self) -> None:
        with pytest.raises(lab.LabError) as caught:
            lab.load_manifest(
                _write_manifest(_manifest_payload(api_url="http://10.1.2.3:8000"))
            )
        assert "10.1.2.3" not in str(caught.value)


# --------------------------------------------------------------------------- #
# Real orchestrator + real transport + real child
# --------------------------------------------------------------------------- #


class TestForegroundLoop:
    def test_begin_authorizes_at_the_floor_deadline(self, double_child: str) -> None:
        control, host, transport, run = _compose(double_child)
        try:
            status = run.begin(SESSION_ID, run_id=host.run_id)
            assert transport.verified() is not None
            assert control.calls[0] == "read_session_view"
            assert "accept" in control.calls
            assert host.exporter == bytes(range(32, 64))
            assert status.state.value == "ready"
            assert host.state == "ready"
            deadline = run._orchestrator.lease_deadline
            assert deadline is not None
            assert run._authorized == int(float(deadline) * 1000.0)
        finally:
            run.release()
        assert host.state == "closed"

    def test_renew_forwards_through_the_real_transport(
        self, double_child: str
    ) -> None:
        control, host, transport, run = _compose(double_child)
        try:
            run.begin(SESSION_ID, run_id=host.run_id)
            assert host.state == "ready"
            first = host.deadline_ms
            assert first is not None
            time.sleep(0.05)  # GetTickCount64 must advance past the accept request.
            assert run.maybe_renew(time.monotonic()) is True
            assert "renew" in control.calls
            second = host.deadline_ms
            assert second is not None and second > first, "deadline must extend"
            assert second == lab.authorize_deadline_ms(
                float(run._orchestrator.lease_deadline)
            )
        finally:
            run.release()

    def test_renew_is_rate_limited(self, double_child: str) -> None:
        control, host, transport, run = _compose(double_child)
        try:
            run.begin(SESSION_ID, run_id=host.run_id)
            run._last_renewed = 1000.0
            assert run.maybe_renew(1000.0) is False
            time.sleep(0.05)
            assert run.maybe_renew(1001.0) is True
            before = control.calls.count("renew")
            assert run.maybe_renew(1001.05) is False
            assert control.calls.count("renew") == before
        finally:
            run.release()

    def test_callback_refuses_a_foreign_connection(self, double_child: str) -> None:
        control, host, transport, run = _compose(double_child)
        try:
            run.begin(SESSION_ID, run_id=host.run_id)
            before = run._authorized
            with pytest.raises(lab.LabRefused) as caught:
                run.start_data_plane(
                    type(
                        "Ctx",
                        (),
                        {"connection_id": "some-other", "lease_deadline": 12.5},
                    )()
                )
            assert caught.value.reason == "channel_mismatch"
            assert run._authorized == before, "a refused callback must not authorize"
        finally:
            run.release()

    def test_callback_refuses_without_a_verified_channel(
        self, double_child: str
    ) -> None:
        control, host, transport, run = _compose(double_child)
        try:
            run.begin(SESSION_ID, run_id=host.run_id)
            transport.release()  # the transport no longer reports a channel
            with pytest.raises(lab.LabRefused) as caught:
                run.start_data_plane(
                    type(
                        "Ctx",
                        (),
                        {
                            "connection_id": transport._connection_id,
                            "lease_deadline": 12.5,
                        },
                    )()
                )
            assert caught.value.reason in (
                "channel_unverified",
                "exporter_mismatch",
            )
        finally:
            run.release()

    def test_offer_refused_releases_the_prestarted_child(
        self, double_child: str
    ) -> None:
        control = SyntheticControl()
        control.state = "closed"
        control.closed_reason = "closed"
        control, host, transport, run = _compose(double_child, control=control)
        with pytest.raises((OfferRefused, HostRunFailed)):
            run.begin(SESSION_ID, run_id=host.run_id)
        assert host.state == "closed"
        assert host.child_pid is None
        assert transport.verified() is None
        assert "accept" not in control.calls

    def test_run_loop_returns_closed_when_the_child_dies(
        self, double_child: str
    ) -> None:
        control, host, transport, run = _compose(double_child)
        killer = threading.Timer(
            0.6, lambda: host._process and sc.win32.terminate_process(host._process.hprocess)
        )
        killer.start()
        try:
            final = run.run(
                SESSION_ID, run_id=host.run_id, clock=time.monotonic, sleep=time.sleep
            )
        finally:
            killer.cancel()
            run.release()
        assert final == "closed"
        assert host.state == "closed"

    def test_sidecar_death_fails_the_run_closed(self, double_child: str) -> None:
        control, host, transport, run = _compose(double_child)
        try:
            run.begin(SESSION_ID, run_id=host.run_id)
            assert host._process is not None
            sc.win32.terminate_process(host._process.hprocess)
            sc.win32.wait_handle(host._process.hprocess, 5000)
            assert run.step() == "closed"
        finally:
            run.release()

    def test_authorize_deadline_is_the_floor_of_seconds(self) -> None:
        assert lab.authorize_deadline_ms(90.0) == 90_000
        assert lab.authorize_deadline_ms(12.3456) == 12_345
        assert lab.authorize_deadline_ms(0.001) == 1

    @pytest.mark.parametrize("value", [0, -1.0, None, "12", True])
    def test_authorize_deadline_refuses_bad_input(self, value: object) -> None:
        with pytest.raises(lab.LabRefused):
            lab.authorize_deadline_ms(value)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# CLI surface
# --------------------------------------------------------------------------- #


class TestCli:
    def test_help_needs_no_manifest(self, capsys) -> None:
        assert lab.main(["--help"]) == 0
        assert "--config" in capsys.readouterr().out

    @pytest.mark.parametrize(
        "argv",
        [[], ["--config"], ["--config", "a", "b"], ["--run"], ["-c", "x"]],
    )
    def test_refuses_any_other_shape(self, argv: list[str], capsys) -> None:
        assert lab.main(argv) == 2
        assert "--config" in capsys.readouterr().err

    def test_missing_manifest_is_a_clean_refusal(self, capsys) -> None:
        assert lab.main(["--config", os.path.join(ROOT, "none.json")]) == 2
        assert "manifest_unreadable" in capsys.readouterr().err

    def test_preflight_reports_the_foundation_blocker(self, capsys) -> None:
        config = Path(ROOT) / f"sunshine_{uuid.uuid4().hex[:8]}.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("lan_encryption_mode = 2\n", encoding="utf-8")
        code = lab.main(
            [
                "--config",
                _write_manifest(
                    _manifest_payload(
                        foundation_config=str(config),
                        foundation_config_sha256=_sha(str(config)),
                    )
                ),
            ]
        )
        out = capsys.readouterr().out
        assert code in (3, 4)
        assert "foundation_instance_provenance" in out

    def test_preflight_flags_a_non_mandatory_config(self, capsys) -> None:
        config = Path(ROOT) / f"sunshine_{uuid.uuid4().hex[:8]}.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("port = 47989\n", encoding="utf-8")
        code = lab.main(
            [
                "--config",
                _write_manifest(
                    _manifest_payload(
                        foundation_config=str(config),
                        foundation_config_sha256=_sha(str(config)),
                    )
                ),
            ]
        )
        out = capsys.readouterr().out
        assert code == 3
        assert "FAIL foundation_config" in out
        assert "lan_encryption_absent" in out


# --------------------------------------------------------------------------- #
# Production wiring: every path must refuse before it touches anything real
# --------------------------------------------------------------------------- #


class TestProductionWiring:
    def test_host_identity_acl_is_verified_by_open_handle(self) -> None:
        from kanade.companion import _Win32

        directory = Path(ROOT)
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / (uuid.uuid4().hex + ".fixture")
        target.write_bytes(b"synthetic ACL only, not an identity")
        try:
            _Win32.load()
            _Win32.restrict_file_to_current_user(target)
            handle = sc.win32.open_pinned_file(str(target))
            try:
                assert sc.win32.has_private_file_acl(handle)
            finally:
                sc.win32.close_handle(handle)
        finally:
            target.unlink()

    def test_owned_child_job_exits_without_touching_other_processes(self, double_child: str) -> None:
        child = sc.win32.create_process_suspended(
            REAL_PYTHON, f'"{REAL_PYTHON}" -B "{double_child}"',
            working_directory=ROOT, environment={"SystemRoot": os.environ["SystemRoot"]},
        )
        try:
            job = sc.win32.kill_on_close_job(child)
            sc.win32.close_handle(job)
            assert sc.win32.wait_handle(child.hprocess, 5000) == 0
            assert sc.win32.process_exit_code(child.hprocess) is not None
        finally:
            sc.win32.terminate_process(child.hprocess)
            child.close()

    def test_portable_launch_input_rejects_config_overrides(self, monkeypatch) -> None:
        from dataclasses import replace

        manifest = lab.load_manifest(_write_manifest(_manifest_payload()))
        root = Path(ROOT) / "portable"
        monkeypatch.setattr(lab, "_PORTABLE_ROOT", root)
        manifest = replace(manifest, foundation_executable=str(root / "test" / "sunshine.exe"),
                           foundation_config=str(root / "test" / "config" / "sunshine.conf"),
                           foundation_pin_sha256=manifest.foundation_executable_sha256)
        fixture = "\n".join(f"{key} = {value}" for key, value in lab._REQUIRED_LAB_CONFIG.items())
        config = lab.parse_foundation_config(manifest.foundation_config, fixture)
        assert lab._check_portable_inputs(manifest, config) == root / "test"
        for extra in ("stun_servers = service.test", "pkey = other", "global_prep_cmd = []"):
            bad = lab.parse_foundation_config(manifest.foundation_config, fixture + "\n" + extra)
            with pytest.raises(lab.LabRefused):
                lab._check_portable_inputs(manifest, bad)

    def test_run_refuses_before_any_network_or_spawn(self) -> None:
        manifest = lab.load_manifest(_write_manifest(_manifest_payload()))
        calls: list[str] = []

        def spy_open_control_plane(*_a, **_kw):
            calls.append("open_control_plane")
            raise AssertionError("must not be reached")

        def spy_compose(*_a, **_kw):
            calls.append("compose_run")
            raise AssertionError("must not be reached")

        original_control, original_compose = lab.open_control_plane, lab.compose_run
        lab.open_control_plane = spy_open_control_plane
        lab.compose_run = spy_compose
        try:
            code = lab.run_host_session(manifest, stdout=open(os.devnull, "w"))
        finally:
            lab.open_control_plane = original_control
            lab.compose_run = original_compose
        assert calls == [], "the isolation gate must refuse first"
        assert code == 4

    def test_isolation_gate_names_a_blocker(self) -> None:
        manifest = lab.load_manifest(_write_manifest(_manifest_payload()))
        with pytest.raises(lab.LabRefused) as caught:
            lab.require_isolation_ready(manifest)
        assert caught.value.reason in (
            "foundation_port_group_busy",
            "foundation_isolation_unavailable",
        )

    def test_open_control_plane_refuses_without_a_sealed_identity(self) -> None:
        manifest = lab.load_manifest(
            _write_manifest(_manifest_payload(state_dir=os.path.join(ROOT, "no-state")))
        )
        with pytest.raises(lab.LabRefused) as caught:
            lab.open_control_plane(manifest)
        assert caught.value.reason == "identity_not_sealed"

    def test_open_sidecar_refuses_bad_key_material(self) -> None:
        manifest = lab.load_manifest(_write_manifest(_manifest_payload()))
        envelope = _identity()
        tampered = type(envelope)(
            installation_id=envelope.installation_id,
            public_key=envelope.public_key,
            private_key=_b64(bytes(8)),
            api_base_url=envelope.api_base_url,
            created_at=envelope.created_at,
            key_version=envelope.key_version,
            host_id=envelope.host_id,
        )
        with pytest.raises(lab.LabRefused) as caught:
            lab.open_sidecar(
                manifest, session_id=SESSION_ID, run_id=str(uuid.uuid4()), envelope=tampered
            )
        assert caught.value.reason == "key_material_invalid"

    def test_open_sidecar_binds_the_supplied_session_not_the_manifest(self) -> None:
        """The sidecar must bind the authoritative session id it is handed."""

        manifest = lab.load_manifest(_write_manifest(_manifest_payload()))
        host = lab.open_sidecar(
            manifest,
            session_id=SESSION_ID,
            run_id=str(uuid.uuid4()),
            envelope=_identity(),
        )
        try:
            assert host.session_id == SESSION_ID
            assert host.session_id != manifest.client_installation_id
        finally:
            host.stop("test")

    def test_child_environment_is_whitelisted(self) -> None:
        env = lab._child_environment()
        assert set(env) <= set(sc.ALLOWED_ENV_KEYS)
        assert "KANADE_TOKEN" not in env
