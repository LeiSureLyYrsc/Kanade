"""Offline tests for the REM-2 host sidecar process lane.

What these prove
----------------
* the fixed frame schema (length bounds, exact key sets, UUID4 ids, canonical
  digests, endpoints, error codes) and every refusal path;
* executable provenance: pin mismatch, reparse refusal, image identity and the
  fact that the pinned bytes cannot be replaced while held;
* the staged order ``start -> prepared -> channel -> authorize -> ready`` and
  that ``authorize`` cannot precede a channel;
* the lease gate: absolute ``GetTickCount64`` deadlines, no backwards move, no
  cap overflow, expiry without any control-plane call;
* independent teardown on pipe loss, child exit and explicit stop.

What these do **not** prove
---------------------------
No real transport, no TLS, no GamePorts, no Foundation instance, no network, no
dual-machine path.  The child in these tests is a generated stub that speaks the
same protocol with local-only hooks; Linux cannot run any of it, so the module
tests skip there.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import sys
import uuid

import pytest
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "src"))

from kanade import windows_sidecar_process as sc  # noqa: E402

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
import rem2_child_double as double  # noqa: E402

pytestmark = pytest.mark.skipif(
    not sc.win32.IS_WINDOWS, reason="the REM-2 sidecar lane is Windows-only"
)

#: The venv ``python.exe`` is a launcher shim that re-execs the base interpreter,
#: so the real pipe server would be a grandchild -- which the PID gate must
#: refuse.  Tests therefore spawn the real image, exactly as production must.
REAL_PYTHON = getattr(sys, "_base_executable", sys.executable)


def _sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


STUB_SOURCE = '''\
import sys
sys.path.insert(0, {tests!r})
import rem2_child_double as double

class Hooks:
    def __init__(self):
        self.seen = []

    def on_prepared(self, start, deadline_ms):
        assert len(start.local_seed) == 32
        assert len(start.peer_key) == 32
        assert start.local.endswith(":51998"), start.local
        assert start.peer.endswith(":51999"), start.peer
        self.seen.append("prepared")

    def on_channel(self, start, deadline_ms):
        return bytes(range(32))

    def on_authorize(self, deadline_ms):
        return True

    def on_renew(self, deadline_ms):
        pass

    def on_stop(self, reason):
        pass

if __name__ == "__main__":
    raise SystemExit(double.run_child(sys.argv[1:], Hooks()))
'''

REFUSING_STUB = '''\
import sys
sys.path.insert(0, {tests!r})
import rem2_child_double as double

class Hooks:
    def on_prepared(self, start, deadline_ms):
        raise RuntimeError("refused")
    def on_channel(self, start, deadline_ms):
        raise AssertionError("channel must not be reached")
    def on_authorize(self, deadline_ms):
        return False
    def on_renew(self, deadline_ms):
        pass
    def on_stop(self, reason):
        pass

if __name__ == "__main__":
    raise SystemExit(double.run_child(sys.argv[1:], Hooks()))
'''

NO_GROUP_STUB = '''\
import sys
sys.path.insert(0, {tests!r})
import rem2_child_double as double

class Hooks:
    def on_prepared(self, start, deadline_ms):
        pass
    def on_channel(self, start, deadline_ms):
        return bytes(range(32))
    def on_authorize(self, deadline_ms):
        return False
    def on_renew(self, deadline_ms):
        pass
    def on_stop(self, reason):
        pass

if __name__ == "__main__":
    raise SystemExit(double.run_child(sys.argv[1:], Hooks()))
'''


@pytest.fixture
def stub_child():
    """A generated stub child in the approved D: scratch root.

    Deliberately not pytest's ``tmp_path``: the child's working directory is the
    file's directory, and a spawned image holding a pytest temp directory open
    makes pytest's own cleanup fail on Windows.
    """

    from pathlib import Path

    root = Path(r"D:\tmp\opencode-temp\rem2-tests")
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"stub_{uuid.uuid4().hex[:8]}.py"
    source = STUB_SOURCE.format(tests=str(Path(__file__).resolve().parent))
    path.write_text(source, encoding="utf-8")
    return str(path)


def _spec(stub: str, **overrides) -> sc.SpawnSpec:
    env = {k: v for k, v in os.environ.items() if k in sc.ALLOWED_ENV_KEYS}
    base = dict(
        executable=REAL_PYTHON,
        expected_sha256=_sha256_file(REAL_PYTHON),
        frozen_args=("-B", stub),
        working_directory=os.path.dirname(stub),
        environment=env,
        pipe_token=uuid.uuid4().hex,
        auxiliary=(sc.PinnedFile(stub, _sha256_file(stub)),),
    )
    base.update(overrides)
    return sc.SpawnSpec(**base)


def _clock() -> sc.ManualTicks:
    # Anchored at the real tick counter: production parent and child share the
    # ``GetTickCount64`` domain, and a fake clock must start inside it.
    return sc.ManualTicks(sc.SystemTicks().ticks_ms())


def _host(stub: str, clock=None, **overrides) -> sc.SidecarHost:
    return sc.SidecarHost(
        _spec(stub, **{k: v for k, v in overrides.items() if k == "pipe_token"}),
        session_id=str(uuid.uuid4()),
        run_id=str(uuid.uuid4()),
        local_endpoint="127.0.0.1:51998",
        peer_endpoint="127.0.0.1:51999",
        local_seed=bytes(32),
        peer_key=bytes([7]) * 32,
        clock=clock or _clock(),
    )


# --------------------------------------------------------------------------- #
# Frame schema
# --------------------------------------------------------------------------- #


class TestFrameSchema:
    def test_roundtrip_is_length_prefixed_json(self) -> None:
        message = {
            "version": 1,
            "session_id": str(uuid.uuid4()),
            "run_id": str(uuid.uuid4()),
            "type": "prepared",
        }
        frame = sc.encode_frame(message)
        assert int.from_bytes(frame[:4], "little") == len(frame) - 4
        assert sc.decode_frame(frame[4:]) == message

    def test_length_bounds_are_enforced(self) -> None:
        with pytest.raises(sc.ProtocolError):
            sc.decode_frame(b"")
        with pytest.raises(sc.ProtocolError):
            sc.decode_frame(b"x" * (sc.MAX_FRAME_BYTES + 1))

    def test_oversized_message_cannot_be_encoded(self) -> None:
        with pytest.raises(sc.ProtocolError):
            sc.encode_frame(
                {
                    "version": 1,
                    "session_id": str(uuid.uuid4()),
                    "run_id": str(uuid.uuid4()),
                    "type": "prepared",
                    "pad": "x" * (sc.MAX_FRAME_BYTES + 10),
                }
            )

    def test_ids_must_be_canonical_uuid4(self) -> None:
        base = {"version": 1, "type": "prepared"}
        for bad in (
            {"session_id": "not-a-uuid", "run_id": str(uuid.uuid4())},
            {"session_id": str(uuid.uuid4()).upper(), "run_id": str(uuid.uuid4())},
            {"session_id": str(uuid.uuid1()), "run_id": str(uuid.uuid4())},
            {"session_id": str(uuid.uuid4())},
        ):
            with pytest.raises(sc.ProtocolError):
                sc.validate_message({**base, **bad}, direction="child")

    def test_version_is_strict(self) -> None:
        message = {
            "session_id": str(uuid.uuid4()),
            "run_id": str(uuid.uuid4()),
            "type": "prepared",
        }
        for version in (True, 1.0, "1", 2):
            with pytest.raises(sc.ProtocolError):
                sc.validate_message({**message, "version": version}, direction="child")

    def test_extra_and_missing_keys_are_refused(self) -> None:
        message = {
            "version": 1,
            "session_id": str(uuid.uuid4()),
            "run_id": str(uuid.uuid4()),
            "type": "prepared",
        }
        with pytest.raises(sc.ProtocolError):
            sc.validate_message({**message, "extra": 1}, direction="child")
        trimmed = dict(message)
        del trimmed["run_id"]
        with pytest.raises(sc.ProtocolError):
            sc.validate_message(trimmed, direction="child")

    def test_direction_is_enforced(self) -> None:
        child_frame = {
            "version": 1,
            "session_id": str(uuid.uuid4()),
            "run_id": str(uuid.uuid4()),
            "type": "queued",
        }
        with pytest.raises(sc.ProtocolError):
            sc.validate_message(child_frame, direction="child")
        prepared = {
            "version": 1,
            "session_id": str(uuid.uuid4()),
            "run_id": str(uuid.uuid4()),
            "type": "prepared",
        }
        with pytest.raises(sc.ProtocolError):
            sc.validate_message(prepared, direction="parent")


class TestEndpoints:
    @pytest.mark.parametrize(
        "value",
        [
            "127.0.0.1:51998",
            "192.0.2.10:1",
            "10.0.0.5:65535",
        ],
    )
    def test_accepts_canonical_ipv4(self, value: str) -> None:
        assert sc.parse_endpoint(value) == value

    @pytest.mark.parametrize(
        "value",
        [
            "localhost:51998",
            "127.0.0.1",
            "127.0.0.1:",
            "[::1]:51998",
            "127.0.0.1:051998",
            "127.0.0.1:47990",  # management
            "127.0.0.1:48001",  # microphone
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "256.1.1.1:51998",
            "0.0.0.0:51998",  # unspecified, refused by the Go parser
            "239.1.1.1:51998",  # multicast, refused by the Go parser
            "",
        ],
    )
    def test_refuses_anything_else(self, value: str) -> None:
        with pytest.raises(sc.SidecarRefused) as caught:
            sc.parse_endpoint(value)
        assert caught.value.reason == "endpoint_invalid"

    def test_pipe_token_shape(self) -> None:
        assert sc.pipe_path_for_token("a" * 32) == "\\\\.\\pipe\\Kanade-REM2-" + "a" * 32
        for bad in ("A" * 32, "a" * 31, "a" * 33, "../" + "a" * 29, ""):
            with pytest.raises(sc.SidecarRefused):
                sc.pipe_path_for_token(bad)


# --------------------------------------------------------------------------- #
# Executable provenance
# --------------------------------------------------------------------------- #


class TestExecutableProvenance:
    def test_pin_mismatch_refuses_before_spawn(self, stub_child: str) -> None:
        host = _host(stub_child, pipe_token=uuid.uuid4().hex)
        host.spec = sc.SpawnSpec(
            executable=host.spec.executable,
            expected_sha256="0" * 64,
            frozen_args=host.spec.frozen_args,
            working_directory=host.spec.working_directory,
            environment=host.spec.environment,
            pipe_token=host.spec.pipe_token,
            auxiliary=host.spec.auxiliary,
        )
        with pytest.raises(sc.SidecarRefused) as caught:
            host.prepare()
        assert caught.value.reason == "executable_hash_mismatch"
        assert host.child_pid is None

    def test_auxiliary_pin_mismatch_refuses(self, stub_child: str) -> None:
        spec = _spec(stub_child, auxiliary=(sc.PinnedFile(stub_child, "0" * 64),))
        host = sc.SidecarHost(
            spec,
            session_id=str(uuid.uuid4()),
            run_id=str(uuid.uuid4()),
            local_endpoint="127.0.0.1:51998",
            peer_endpoint="127.0.0.1:51999",
            local_seed=bytes(32),
            peer_key=bytes([7]) * 32,
            clock=_clock(),
        )
        with pytest.raises(sc.SidecarRefused) as caught:
            host.prepare()
        assert caught.value.reason == "auxiliary_hash_mismatch"
        assert host.child_pid is None

    def test_reparse_point_is_refused(self) -> None:
        from pathlib import Path

        root = Path(r"D:\tmp\opencode-temp\rem2-tests")
        root.mkdir(parents=True, exist_ok=True)
        real = root / f"real_{uuid.uuid4().hex[:8]}"
        link = root / f"link_{uuid.uuid4().hex[:8]}"
        real.mkdir()
        result = os.system(f'cmd /c mklink /J "{link}" "{real}" >nul 2>&1')
        if result != 0 or not link.exists():
            pytest.skip("junction creation is unavailable in this environment")
        try:
            with pytest.raises(Exception):
                sc.win32.open_pinned_file(str(link))
        finally:
            os.system(f'cmd /c rmdir "{link}" >nul 2>&1')
            os.system(f'cmd /c rmdir "{real}" >nul 2>&1')

    def test_pinned_handle_blocks_replacement(self, stub_child: str) -> None:
        from kanade import _win32_rem2 as win32

        handle = win32.open_pinned_file(stub_child)
        try:
            replacement = stub_child + ".replacement"
            with open(replacement, "wb") as fh:
                fh.write(b"tampered")
            with pytest.raises(OSError):
                os.replace(replacement, stub_child)
            os.unlink(replacement)
        finally:
            win32.close_handle(handle)

    def test_hash_is_of_the_pinned_bytes(self, stub_child: str) -> None:
        from kanade import _win32_rem2 as win32

        handle = win32.open_pinned_file(stub_child)
        try:
            assert win32.hash_handle(handle) == _sha256_file(stub_child)
        finally:
            win32.close_handle(handle)

    def test_launcher_shim_is_caught_by_the_pid_gate(self, stub_child: str) -> None:
        """The venv ``python.exe`` re-execs: the pipe server is a grandchild.

        The gate must refuse rather than accept a process whose loaded image was
        never verified.  This is the exact failure the PIN check exists for.
        """

        shim = sys.executable
        if os.path.normcase(shim) == os.path.normcase(REAL_PYTHON):
            pytest.skip("this interpreter is not a launcher shim")
        spec = _spec(
            stub_child,
            executable=shim,
            expected_sha256=_sha256_file(shim),
        )
        host = sc.SidecarHost(
            spec,
            session_id=str(uuid.uuid4()),
            run_id=str(uuid.uuid4()),
            local_endpoint="127.0.0.1:51998",
            peer_endpoint="127.0.0.1:51999",
            local_seed=bytes(32),
            peer_key=bytes([7]) * 32,
            clock=_clock(),
            child_start_timeout_ms=2500,
        )
        with pytest.raises(sc.SidecarRefused):
            host.prepare()
        assert host.state == "closed"


# --------------------------------------------------------------------------- #
# Staged protocol
# --------------------------------------------------------------------------- #


class TestStagedProtocol:
    def test_full_flow_reaches_ready(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            assert host.state == "prepared"
            assert host.child_pid is not None
            exporter = host.await_channel(expect=bytes(range(32)))
            assert exporter == bytes(range(32))
            assert host.state == "channel"
            host.authorize(clock.ticks_ms() + 30_000)
            assert host.state == "ready"
            assert host.deadline_ms == clock.ticks_ms() + 30_000
        finally:
            host.stop("parent_stop")
        assert host.state == "closed"

    def test_authorize_requires_a_channel(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        try:
            host.prepare()
            with pytest.raises(sc.SidecarRefused) as caught:
                host.authorize(host.deadline_ms or 0)
            assert caught.value.reason == "state_invalid"
        finally:
            host.stop("parent_stop")

    def test_await_channel_refuses_a_different_exporter(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        try:
            host.prepare()
            with pytest.raises(sc.SidecarRefused) as caught:
                host.await_channel(expect=bytes(32))
            assert caught.value.reason == "exporter_mismatch"
        finally:
            host.stop("parent_stop")
        assert host.state == "closed"

    def test_child_refusal_surfaces_a_fixed_code(self) -> None:
        from pathlib import Path

        root = Path(r"D:\tmp\opencode-temp\rem2-tests")
        root.mkdir(parents=True, exist_ok=True)
        stub = root / f"refuse_{uuid.uuid4().hex[:8]}.py"
        stub.write_text(
            REFUSING_STUB.format(tests=str(Path(__file__).resolve().parent)),
            encoding="utf-8",
        )
        host = _host(str(stub), clock=_clock())
        try:
            with pytest.raises(sc.SidecarRefused) as caught:
                host.prepare()
            # No error frame exists: a refusal is the child's exit code.
            assert caught.value.reason == "child_exited"
            assert caught.value.detail == "engine"
        finally:
            host.stop("parent_stop")

    def test_missing_port_group_refuses_ready(self) -> None:
        from pathlib import Path

        root = Path(r"D:\tmp\opencode-temp\rem2-tests")
        root.mkdir(parents=True, exist_ok=True)
        stub = root / f"nogroup_{uuid.uuid4().hex[:8]}.py"
        stub.write_text(
            NO_GROUP_STUB.format(tests=str(Path(__file__).resolve().parent)),
            encoding="utf-8",
        )
        clock = _clock()
        host = _host(str(stub), clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            with pytest.raises(sc.SidecarRefused):
                host.authorize(clock.ticks_ms() + 30_000)
            assert host.state == "closed"
        finally:
            host.stop("parent_stop")


# --------------------------------------------------------------------------- #
# Lease gate
# --------------------------------------------------------------------------- #


class TestLeaseGate:
    def test_deadline_in_the_past_is_refused(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            with pytest.raises(sc.SidecarRefused) as caught:
                host.authorize(clock.ticks_ms())
            assert caught.value.reason == "lease_expired"
        finally:
            host.stop("parent_stop")

    def test_deadline_beyond_the_local_cap_is_refused(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            with pytest.raises(sc.SidecarRefused) as caught:
                host.authorize(clock.ticks_ms() + sc.DEFAULT_MAX_LEASE_MS + 1)
            assert caught.value.reason == "lease_invalid"
        finally:
            host.stop("parent_stop")

    def test_renew_never_moves_backwards(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 60_000)
            first = host.deadline_ms
            assert first is not None
            clock.advance(1_000)
            with pytest.raises(sc.SidecarRefused) as caught:
                host.renew(first - 1_000)
            assert caught.value.reason == "lease_stale"
        finally:
            host.stop("parent_stop")

    def test_expiry_closes_without_any_control_call(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        pid = None
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 5_000)
            pid = host.child_pid
            clock.advance(5_000)
            assert host.poll() == "closed"
            assert host.failure == "lease_expired"
            assert host.deadline_ms is None
        finally:
            host.stop("parent_stop")
        assert pid is not None
        assert host.child_pid is None


# --------------------------------------------------------------------------- #
# Independent teardown
# --------------------------------------------------------------------------- #


class TestTeardown:
    def test_stop_terminates_the_child(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        host.prepare()
        host.await_channel(expect=bytes(range(32)))
        host.authorize(clock.ticks_ms() + 30_000)
        pid = host.child_pid
        host.stop("parent_stop")
        assert host.state == "closed"
        assert host.child_pid is None
        assert pid is not None

    def test_child_exit_is_detected_without_a_frame(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 30_000)
            assert host._process is not None
            sc.win32.terminate_process(host._process.hprocess)
            sc.win32.wait_handle(host._process.hprocess, 5000)
            assert host.poll() == "closed"
            assert host.failure is not None
            assert host.failure.startswith("child_exited")
        finally:
            host.stop("parent_stop")

    def test_stop_is_idempotent(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        host.prepare()
        host.stop("parent_stop")
        host.stop("parent_stop")
        assert host.state == "closed"

    def test_context_manager_closes(self, stub_child: str) -> None:
        with _host(stub_child, clock=_clock()) as host:
            host.prepare()
            assert host.child_pid is not None
        assert host.state == "closed"


class TestGuardDuringBlockingCalls:
    def test_guard_returns_the_value(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 30_000)
            assert host.guard(lambda: "done") == "done"
        finally:
            host.stop("parent_stop")

    def test_guard_propagates_the_calls_exception(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 30_000)

            def boom() -> None:
                raise RuntimeError("control plane said no")

            with pytest.raises(RuntimeError):
                host.guard(boom)
        finally:
            host.stop("parent_stop")

    def test_guard_detects_child_exit_while_the_call_blocks(self, stub_child: str) -> None:
        """A synchronous HTTP call must not hide a dead child for its duration."""

        clock = _clock()
        host = _host(stub_child, clock=clock)
        import threading

        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 30_000)
            assert host._process is not None
            killer = threading.Timer(
                0.2, lambda: sc.win32.terminate_process(host._process.hprocess)
            )
            killer.start()
            with pytest.raises(sc.SidecarRefused) as caught:
                host.guard(lambda: __import__("time").sleep(3))
            assert caught.value.reason == "supervision_failed"
            assert host.state == "closed"
        finally:
            host.stop("parent_stop")

    def test_guard_detects_local_expiry_while_the_call_blocks(
        self, stub_child: str
    ) -> None:
        """The parent's own deadline is enforced even mid-call.

        The worker advances the *parent's* clock past the authorized deadline
        while the child is still healthy, so the only reason to close is the
        local gate -- not a child exit.
        """

        clock = _clock()
        host = _host(stub_child, clock=clock)
        import time as _time

        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + sc.DEFAULT_MAX_LEASE_MS)

            def slow() -> None:
                clock.advance(sc.DEFAULT_MAX_LEASE_MS + 1)
                _time.sleep(0.4)

            with pytest.raises(sc.SidecarRefused) as caught:
                host.guard(slow)
            assert caught.value.reason == "supervision_failed"
            assert host.state == "closed"
            assert host.failure == "lease_expired"
        finally:
            host.stop("parent_stop")


# --------------------------------------------------------------------------- #
# Spawn spec hardening
# --------------------------------------------------------------------------- #


class TestSpawnSpec:
    def test_secret_bearing_environment_is_refused(self, stub_child: str) -> None:
        with pytest.raises(ValueError):
            _spec(stub_child, environment={"KANADE_TOKEN": "x"})

    def test_bad_pin_shape_is_refused(self, stub_child: str) -> None:
        with pytest.raises(ValueError):
            _spec(stub_child, expected_sha256="NOT-A-DIGEST")

    def test_bad_pipe_token_is_refused(self, stub_child: str) -> None:
        with pytest.raises(sc.SidecarRefused):
            _spec(stub_child, pipe_token="zz")


# --------------------------------------------------------------------------- #
# Child argv
# --------------------------------------------------------------------------- #

class TestChildDoubleArgv:
    """The test double enforces the same sealed command line as the Go child."""

    def test_accepts_the_fixed_form(self) -> None:
        token, pid = double._parse_argv(["--pipe", "a" * 32, "--parent-pid", "4321"])
        assert token == "a" * 32 and pid == 4321

    @pytest.mark.parametrize(
        "argv",
        [
            [],
            ["--pipe", "a" * 32],
            ["--pipe", "a" * 32, "--parent-pid"],
            ["--pipe", "a" * 32, "--parent-pid", "0"],
            ["--pipe", "A" * 32, "--parent-pid", "1"],
            ["--parent-pid", "1", "--pipe", "a" * 32],
            ["--pipe", "a" * 32, "--parent-pid", "1", "extra"],
        ],
    )
    def test_refuses_anything_else(self, argv: list[str]) -> None:
        with pytest.raises(SystemExit) as caught:
            double._parse_argv(argv)
        assert caught.value.code == double.EXIT_USAGE


class TestChildLeaseAuthority:
    """The child releases the group on its own deadline, without the parent."""

    def test_child_releases_when_its_own_deadline_passes(self) -> None:
        from pathlib import Path

        root = Path(r"D:\tmp\opencode-temp\rem2-tests")
        root.mkdir(parents=True, exist_ok=True)
        marker = root / ("release_" + uuid.uuid4().hex[:8] + ".txt")
        stub = root / ("lease_" + uuid.uuid4().hex[:8] + ".py")
        tests_dir = str(Path(__file__).resolve().parent)
        source = [
            "import sys",
            "sys.path.insert(0, " + repr(tests_dir) + ")",
            "import rem2_child_double as double",
            "MARKER = " + repr(str(marker)),
            "class Hooks:",
            "    def on_prepared(self, start, deadline_ms):",
            "        pass",
            "    def on_channel(self, start, deadline_ms):",
            "        return bytes(range(32))",
            "    def on_authorize(self, deadline_ms):",
            "        return True",
            "    def on_renew(self, deadline_ms):",
            "        pass",
            "    def on_stop(self, reason):",
            "        open(MARKER, 'a', encoding='utf-8').write(reason + '\\n')",
            "if __name__ == '__main__':",
            "    raise SystemExit(double.run_child(sys.argv[1:], Hooks()))",
        ]
        stub.write_text("\n".join(source) + "\n", encoding="utf-8")

        host = _host(str(stub), clock=_clock())
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            import time as _time

            host.authorize(sc.SystemTicks().ticks_ms() + 600)
            _time.sleep(2.0)
            assert marker.exists(), "the child never released its group"
            reasons = marker.read_text(encoding="utf-8").split()
            assert "lease_expired" in reasons or "child_exit" in reasons
        finally:
            host.stop("parent_stop")


# --------------------------------------------------------------------------- #
# Binding to the host-control seam (fakes only: no HTTPS, no DB)
# --------------------------------------------------------------------------- #


class TestTransportBinding:
    """``SidecarTransport`` against the real ``TransportSession`` shape.

    The host-control lane owns ``VerifiedChannel``; these fakes assert the
    structural contract (field names and types) without importing that module, so
    neither writer's file is coupled to the other's internals.
    """

    def _transport(self, stub_child: str, **kwargs) -> "sc.SidecarTransport":
        clock = _clock()
        host = _host(stub_child, clock=clock)
        kwargs.setdefault("peer_installation_id", str(uuid.uuid4()))
        kwargs.setdefault("peer_key_fingerprint", "a" * 64)
        return sc.SidecarTransport(host, clock=clock, **kwargs)

    def test_establish_returns_the_structural_channel(self, stub_child: str) -> None:
        transport = self._transport(stub_child)
        try:
            channel = transport.establish(
                session_id=transport._host.session_id,
                run_id=transport._host.run_id,
            )
            for field in (
                "session_id",
                "run_id",
                "connection_id",
                "exporter",
                "peer_verified",
                "generation",
                "peer_installation_id",
                "peer_key_fingerprint",
                "peer_role",
            ):
                assert hasattr(channel, field), field
            assert channel.exporter == bytes(range(32))
            assert channel.peer_verified is True
            assert transport.verified() is channel
            assert sc.exporters_match(transport._host, channel) is True
        finally:
            transport.release()
        assert transport.verified() is None

    def test_establish_refuses_a_foreign_session(self, stub_child: str) -> None:
        transport = self._transport(stub_child)
        try:
            with pytest.raises(sc.SidecarRefused) as caught:
                transport.establish(
                    session_id=str(uuid.uuid4()),
                    run_id=transport._host.run_id,
                )
            assert caught.value.reason == "state_invalid"
        finally:
            transport.release()

    def test_exporters_match_is_false_for_a_different_digest(
        self, stub_child: str
    ) -> None:
        transport = self._transport(stub_child)
        try:
            channel = transport.establish(
                session_id=transport._host.session_id,
                run_id=transport._host.run_id,
            )

            class FakeChannel:
                exporter = bytes(32)

            assert sc.exporters_match(transport._host, FakeChannel()) is False
            assert sc.exporters_match(transport._host, channel) is True
        finally:
            transport.release()

    def test_release_is_idempotent_and_stops_the_host(self, stub_child: str) -> None:
        transport = self._transport(stub_child)
        transport.establish(
            session_id=transport._host.session_id, run_id=transport._host.run_id
        )
        transport.release()
        transport.release()
        assert transport._host.state == "closed"
        assert transport.verified() is None

    def test_peer_fingerprint_must_be_a_digest(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        try:
            with pytest.raises(sc.SidecarRefused):
                sc.SidecarTransport(
                    host,
                    peer_installation_id=str(uuid.uuid4()),
                    peer_key_fingerprint="not-a-digest",
                )
        finally:
            host.stop("parent_stop")

    def test_verified_is_none_after_the_child_dies(self, stub_child: str) -> None:
        transport = self._transport(stub_child)
        try:
            transport.establish(
                session_id=transport._host.session_id, run_id=transport._host.run_id
            )
            assert transport.verified() is not None
            assert transport._host._process is not None
            sc.win32.terminate_process(transport._host._process.hprocess)
            sc.win32.wait_handle(transport._host._process.hprocess, 5000)
            assert transport.verified() is None
        finally:
            transport.release()

class TestSidecarSessionRelease:
    """A prestarted sidecar must be released on every failure path.

    The host-control lane starts the sidecar before it accepts an offer, so a
    later ``OfferRefused`` or ``HostRunFailed`` would otherwise leak a live child
    holding a pipe (and, after ``authorize``, a port group).
    """

    def test_releases_on_offer_refused(self, stub_child: str) -> None:
        class OfferRefused(Exception):
            pass

        host = _host(stub_child, clock=_clock())
        with pytest.raises(OfferRefused):
            with sc.SidecarSession(host) as session:
                session.prepare()
                assert host.child_pid is not None
                raise OfferRefused("offer refused")
        assert host.state == "closed"
        assert host.child_pid is None

    def test_releases_on_host_run_failed(self, stub_child: str) -> None:
        class HostRunFailed(Exception):
            pass

        clock = _clock()
        host = _host(stub_child, clock=clock)
        with pytest.raises(HostRunFailed):
            with sc.SidecarSession(host) as session:
                session.prepare()
                transport = session.transport(
                    peer_installation_id=str(uuid.uuid4()),
                    peer_key_fingerprint="b" * 64,
                )
                transport.establish(session_id=host.session_id, run_id=host.run_id)
                host.authorize(clock.ticks_ms() + 30_000)
                assert host.state == "ready"
                raise HostRunFailed("both activations never arrived")
        assert host.state == "closed"

    def test_releases_on_a_normal_exit_too(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        with sc.SidecarSession(host) as session:
            session.prepare()
        assert host.state == "closed"

    def test_release_is_idempotent(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        session = sc.SidecarSession(host)
        session.prepare()
        session.release()
        session.release()
        assert host.state == "closed"

    def test_session_exposes_the_bound_ids(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        try:
            session = sc.SidecarSession(host)
            assert session.session_id == host.session_id
            assert session.run_id == host.run_id
        finally:
            host.stop("parent_stop")

    def test_transport_is_bound_to_the_session(self, stub_child: str) -> None:
        host = _host(stub_child, clock=_clock())
        with sc.SidecarSession(host) as session:
            transport = session.transport(
                peer_installation_id=str(uuid.uuid4()),
                peer_key_fingerprint="c" * 64,
            )
            channel = transport.establish(
                session_id=session.session_id, run_id=session.run_id
            )
            assert channel.session_id == session.session_id
            assert channel.run_id == session.run_id
        assert host.state == "closed"

class TestGoParity:
    """Rules the Go child enforces that the parent must match exactly.

    A disagreement here is not cosmetic: a value this side accepts and sends is
    then refused on the wire, which turns a clear local refusal into a confusing
    child exit.
    """

    def test_duplicate_json_key_is_refused(self) -> None:
        good = (
            b'{"version":1,"session_id":"%s","run_id":"%s","type":"prepared"}' % (
                str(uuid.uuid4()).encode(),
                str(uuid.uuid4()).encode(),
            )
        )
        assert sc.decode_frame(good)["type"] == "prepared"
        duplicated = good[:-1] + b',"type":"prepared"}'
        with pytest.raises(sc.ProtocolError) as caught:
            sc.decode_frame(duplicated)
        assert "repeats a key" in caught.value.detail

    def test_renewal_must_strictly_extend(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 60_000)
            current = host.deadline_ms
            assert current is not None
            with pytest.raises(sc.SidecarRefused) as caught:
                host.renew(current)  # equal is not an extension
            assert caught.value.reason == "lease_stale"
        finally:
            host.stop("parent_stop")

    def test_renewal_accepted_when_later(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            first = clock.ticks_ms() + 30_000
            host.authorize(first)
            extended = clock.ticks_ms() + 60_000
            assert host.renew(extended) == extended
            assert host.deadline_ms == extended
        finally:
            host.stop("parent_stop")

    def test_renewal_beyond_the_cap_is_refused(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 30_000)
            with pytest.raises(sc.SidecarRefused) as caught:
                host.renew(clock.ticks_ms() + sc.DEFAULT_MAX_LEASE_MS + 1)
            assert caught.value.reason == "lease_invalid"
        finally:
            host.stop("parent_stop")

    def test_authorize_is_refused_after_ready(self, stub_child: str) -> None:
        clock = _clock()
        host = _host(stub_child, clock=clock)
        try:
            host.prepare()
            host.await_channel(expect=bytes(range(32)))
            host.authorize(clock.ticks_ms() + 30_000)
            with pytest.raises(sc.SidecarRefused) as caught:
                host.authorize(clock.ticks_ms() + 30_000)
            assert caught.value.reason == "state_invalid"
        finally:
            host.stop("parent_stop")
