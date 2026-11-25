"""Offline tests for the REM-2 Foundation provenance gate.

The point of these tests is that a *string* can never produce a verified report.
They prove:

* ``lan_encryption_mode`` must be present and exactly ``2``; absence fails (the
  locked Foundation defaults it to ``NEVER`` for loopback, ``config.cpp:554`` +
  ``network.cpp:269-275``), as do ``0``, ``1``, out-of-range, duplicate and
  non-integer values;
* config parsing follows Foundation's ``key = value`` / ``#`` comment rules and
  refuses ambiguity instead of guessing;
* a shifted base port cannot move a stream onto ``47990``/``48001``;
* file-only inspection is always reported as *unverified* with a blocker, never
  as verified;
* a full verify requires kernel image identity from a process this process
  spawned -- and that is exercised with our own stub, never a real Foundation.

No Foundation binary is executed here.  ``verify_spawned_foundation`` is driven
against a spawned Python stub whose image identity stands in for Foundation's, so
the *gate logic* is proven without touching any running Sunshine instance.
"""

from __future__ import annotations

import hashlib
import os
import sys
import uuid

import pytest

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "src"))

from kanade import _win32_rem2 as win32  # noqa: E402
from kanade import windows_host_lab as lab  # noqa: E402
from kanade import windows_sidecar_process as sc  # noqa: E402

pytestmark = pytest.mark.skipif(
    not win32.IS_WINDOWS, reason="the REM-2 Foundation gate is Windows-only"
)

REAL_PYTHON = getattr(sys, "_base_executable", sys.executable)
ROOT = r"D:\tmp\opencode-temp\rem2-tests"


def _sha(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _write_config(text: str) -> str:
    from pathlib import Path

    root = Path(ROOT)
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"sunshine_{uuid.uuid4().hex[:8]}.conf"
    path.write_text(text, encoding="utf-8")
    return str(path)


# --------------------------------------------------------------------------- #
# Config parsing
# --------------------------------------------------------------------------- #


class TestConfigParsing:
    def test_explicit_mandatory_is_accepted(self) -> None:
        path = _write_config("lan_encryption_mode = 2\n")
        config = lab.parse_foundation_config(path, "# comment\nlan_encryption_mode = 2\n")
        assert config.lan_encryption_mode == lab.ENCRYPTION_MODE_MANDATORY
        assert config.lan_encryption_mandatory
        lab.require_lan_encryption_mandatory(config)

    @pytest.mark.parametrize(
        ("text", "reason"),
        [
            ("port = 47989\n", "lan_encryption_absent"),
            ("lan_encryption_mode = 0\n", "lan_encryption_disabled"),
            ("lan_encryption_mode = 1\n", "lan_encryption_optional"),
            ("lan_encryption_mode = 3\n", "config_invalid"),
            ("lan_encryption_mode = true\n", "config_invalid"),
            ("lan_encryption_mode =\n", "config_invalid"),
            ("lan_encryption_mode = 2\nlan_encryption_mode = 0\n", "config_ambiguous"),
        ],
    )
    def test_anything_but_mandatory_is_refused(self, text: str, reason: str) -> None:
        with pytest.raises(lab.FoundationRefused) as caught:
            config = lab.parse_foundation_config("sunshine.conf", text)
            lab.require_lan_encryption_mandatory(config)
        assert caught.value.reason == reason

    def test_absent_key_refusal_explains_the_default(self) -> None:
        config = lab.parse_foundation_config("sunshine.conf", "port = 47989\n")
        assert config.lan_encryption_mode is None
        with pytest.raises(lab.FoundationRefused) as caught:
            lab.require_lan_encryption_mandatory(config)
        assert caught.value.reason == "lan_encryption_absent"
        assert "NEVER" in caught.value.detail

    def test_comments_and_whitespace_are_ignored(self) -> None:
        text = "# lan_encryption_mode = 0\n; also ignored\n  lan_encryption_mode=2  \n"
        config = lab.parse_foundation_config("sunshine.conf", text)
        assert config.lan_encryption_mode == 2

    def test_default_base_port(self) -> None:
        config = lab.parse_foundation_config("sunshine.conf", "lan_encryption_mode = 2\n")
        assert config.base_port == lab.BASE_PORT_DEFAULT
        assert config.stream_ports == lab.FOUNDATION_GAMESTREAM_PORTS

    def test_shifted_base_port_keeps_the_group(self) -> None:
        config = lab.parse_foundation_config(
            "sunshine.conf", "port = 48000\nlan_encryption_mode = 2\n"
        )
        assert config.stream_ports == (48000, 47995, 48021, 48009, 48010, 48011)

    def test_port_colliding_with_a_reserved_port_is_refused(self) -> None:
        # 47990 is the management port itself; 47991/47980/48006 would push
        # 48001 (microphone) into the group via different offsets.
        for base in (47990, 47991, 47980, 48006):
            with pytest.raises(lab.FoundationRefused) as caught:
                lab.parse_foundation_config(
                    "sunshine.conf", f"port = {base}\nlan_encryption_mode = 2\n"
                )
            assert caught.value.reason == "config_invalid"

    def test_management_and_microphone_are_never_in_the_group(self) -> None:
        config = lab.parse_foundation_config("sunshine.conf", "lan_encryption_mode = 2\n")
        assert lab.FOUNDATION_MANAGEMENT_PORT not in config.stream_ports
        assert lab.FOUNDATION_MICROPHONE_PORT not in config.stream_ports

    def test_base_port_out_of_range_is_refused(self) -> None:
        for base in (1028, 65515):
            with pytest.raises(lab.FoundationRefused):
                lab.parse_foundation_config(
                    "sunshine.conf", f"port = {base}\nlan_encryption_mode = 2\n"
                )


# --------------------------------------------------------------------------- #
# File-only inspection
# --------------------------------------------------------------------------- #


class TestFileOnlyInspection:
    def test_never_reports_verified_without_a_process(self) -> None:
        path = _write_config("lan_encryption_mode = 2\n")
        report = lab.inspect_foundation_files(path)
        assert report.verified is False
        assert report.ready is False
        assert report.attachment == "unverified_no_process_access"
        assert any(b.code == "instance_not_attested" for b in report.blockers)

    def test_reports_the_config_problem_as_a_blocker(self) -> None:
        path = _write_config("port = 47989\n")
        report = lab.inspect_foundation_files(path)
        codes = {b.code for b in report.blockers}
        assert "lan_encryption_absent" in codes
        assert report.verified is False

    def test_pin_mismatch_raises(self) -> None:
        path = _write_config("lan_encryption_mode = 2\n")
        with pytest.raises(lab.FoundationRefused) as caught:
            lab.inspect_foundation_files(path, expected_config_sha256="0" * 64)
        assert caught.value.reason == "config_hash_mismatch"

    def test_duck_provenance_says_unverified(self) -> None:
        path = _write_config("lan_encryption_mode = 2\n")
        report = lab.inspect_foundation_files(path)
        duck = report.sidecar_provenance()
        assert duck.verification == "unverified"
        assert duck.ready is False
        assert duck.bind_host == "127.0.0.1"
        assert tuple(duck.bind_ports) == lab.FOUNDATION_GAMESTREAM_PORTS


# --------------------------------------------------------------------------- #
# Spawned-instance verification (stub stands in for Foundation)
# --------------------------------------------------------------------------- #


class TestSpawnedVerification:
    def _spawn(self, config_path: str):
        """Spawn a real stub image and open the config, as a caller must.

        The handle is opened *before* the spawn and held, which is the only way
        to claim the exact bytes were pinned for the instance.  Nothing here
        touches a real Foundation process.
        """

        handle = win32.open_pinned_file(config_path)
        env = {k: v for k, v in os.environ.items() if k in sc.ALLOWED_ENV_KEYS}
        try:
            process = win32.create_process_suspended(
                REAL_PYTHON,
                f'"{REAL_PYTHON}" -B -c "import time; time.sleep(20)"',
                working_directory=ROOT,
                environment=env,
            )
        except BaseException:
            win32.close_handle(handle)
            raise
        return process, [handle]

    def test_verified_requires_kernel_image_identity(self) -> None:
        config = _write_config("lan_encryption_mode = 2\n")
        process, handles = self._spawn(config)
        try:
            report = lab.verify_spawned_foundation(
                process,
                executable_path=REAL_PYTHON,
                expected_executable_sha256=_sha(REAL_PYTHON),
                config_path=config,
                expected_config_sha256=_sha(config),
                config_handles=handles,
            )
            assert report.verified is True
            assert report.attachment == "verified_spawned"
            assert report.config is not None and report.config.lan_encryption_mandatory
            duck = report.sidecar_provenance()
            assert duck.verification == "verified"
            assert duck.ready is True
        finally:
            win32.terminate_process(process.hprocess)
            win32.wait_handle(process.hprocess, 5000)
            process.close()
            for held in handles:
                win32.close_handle(held)


    def test_wrong_executable_pin_is_refused(self) -> None:
        config = _write_config("lan_encryption_mode = 2\n")
        process, handles = self._spawn(config)
        try:
            with pytest.raises(lab.FoundationRefused) as caught:
                lab.verify_spawned_foundation(
                    process,
                    executable_path=REAL_PYTHON,
                    expected_executable_sha256="0" * 64,
                    config_path=config,
                    expected_config_sha256=_sha(config),
                    config_handles=handles,
                )
            assert caught.value.reason == "executable_hash_mismatch"
        finally:
            win32.terminate_process(process.hprocess)
            win32.wait_handle(process.hprocess, 5000)
            process.close()
            for held in handles:
                win32.close_handle(held)

    def test_wrong_config_pin_is_refused(self) -> None:
        config = _write_config("lan_encryption_mode = 2\n")
        process, handles = self._spawn(config)
        try:
            with pytest.raises(lab.FoundationRefused) as caught:
                lab.verify_spawned_foundation(
                    process,
                    executable_path=REAL_PYTHON,
                    expected_executable_sha256=_sha(REAL_PYTHON),
                    config_path=config,
                    expected_config_sha256="0" * 64,
                    config_handles=handles,
                )
            assert caught.value.reason == "config_hash_mismatch"
        finally:
            win32.terminate_process(process.hprocess)
            win32.wait_handle(process.hprocess, 5000)
            process.close()
            for held in handles:
                win32.close_handle(held)

    def test_unencrypted_config_is_refused_even_when_spawned(self) -> None:
        config = _write_config("port = 47989\n")
        process, handles = self._spawn(config)
        try:
            with pytest.raises(lab.FoundationRefused) as caught:
                lab.verify_spawned_foundation(
                    process,
                    executable_path=REAL_PYTHON,
                    expected_executable_sha256=_sha(REAL_PYTHON),
                    config_path=config,
                    expected_config_sha256=_sha(config),
                    config_handles=handles,
                )
            assert caught.value.reason == "lan_encryption_absent"
        finally:
            win32.terminate_process(process.hprocess)
            win32.wait_handle(process.hprocess, 5000)
            process.close()
            for held in handles:
                win32.close_handle(held)

    def test_a_different_process_image_is_refused(self) -> None:
        """A spawned stub whose image is *not* the executable we pin in the check."""

        config = _write_config("lan_encryption_mode = 2\n")
        other = getattr(sys, "executable", REAL_PYTHON)
        process, handles = self._spawn(config)
        try:
            # Pin a *different* real image than the one that was spawned.
            alternative = other if os.path.normcase(other) != os.path.normcase(REAL_PYTHON) else REAL_PYTHON
            with pytest.raises(lab.FoundationRefused) as caught:
                lab.verify_spawned_foundation(
                    process,
                    executable_path=alternative,
                    expected_executable_sha256=_sha(alternative),
                    config_path=config,
                    expected_config_sha256=_sha(config),
                    config_handles=handles,
                )
            assert caught.value.reason in ("image_mismatch", "executable_hash_mismatch")
        finally:
            win32.terminate_process(process.hprocess)
            win32.wait_handle(process.hprocess, 5000)
            process.close()
            for held in handles:
                win32.close_handle(held)


class TestFoundationStartupListeners:
    """Synthetic listener-query evidence only; no services or sockets are used."""

    class _Instance:
        class _Child:
            pid = 4242

        child = _Child()

        @staticmethod
        def status():
            return None

    @staticmethod
    def _run(monkeypatch, stdout: str = "", *, error=None, instance=None) -> None:
        import subprocess

        clock = iter((1.0, 1.1, 1.2, 1.3, 22.0))
        monkeypatch.setattr(lab.time, "monotonic", lambda: next(clock))
        monkeypatch.setattr(lab.time, "sleep", lambda _seconds: None)

        def fake_run(*_args, **_kwargs):
            if error is not None:
                raise error
            return subprocess.CompletedProcess([], 0, stdout, "")

        monkeypatch.setattr(subprocess, "run", fake_run)
        lab._wait_for_foundation(instance or TestFoundationStartupListeners._Instance())

    @staticmethod
    def _tcp() -> str:
        return ("TCP,47984,127.0.0.1,4242\nTCP,47989,127.0.0.1,4242\n"
                "TCP,48010,127.0.0.1,4242\n")

    def test_idle_startup_accepts_all_udp_endpoints_absent(self, monkeypatch) -> None:
        self._run(monkeypatch, self._tcp())

    def test_owned_loopback_udp_endpoints_are_accepted(self, monkeypatch) -> None:
        self._run(monkeypatch, self._tcp() + "UDP,47998,127.0.0.1,4242\n")

    @pytest.mark.parametrize("ip,pid", [("127.0.0.1", 8888), ("0.0.0.0", 4242)])
    def test_foreign_or_wildcard_udp_endpoint_refused(self, monkeypatch, ip, pid) -> None:
        stdout = self._tcp() + f"UDP,47998,{ip},{pid}\n"
        with pytest.raises(lab.LabRefused) as caught:
            self._run(monkeypatch, stdout)
        assert caught.value.reason == "foundation_udp_endpoint_not_owned"

    @pytest.mark.parametrize("stdout,reason", [
        ("TCP,47984,127.0.0.1,4242\nUDP,nope,127.0.0.1,4242\n",
         "foundation_listener_evidence_malformed"),
        ("TCP,47984,127.0.0.1,4242\nTCP,47984,127.0.0.1,4242\n",
         "foundation_listener_evidence_ambiguous"),
    ])
    def test_malformed_or_duplicate_query_output_refused(self, monkeypatch, stdout, reason) -> None:
        with pytest.raises(lab.LabRefused) as caught:
            self._run(monkeypatch, stdout)
        assert caught.value.reason == reason

    def test_failed_query_refused(self, monkeypatch) -> None:
        import subprocess

        with pytest.raises(lab.LabRefused) as caught:
            self._run(monkeypatch, error=subprocess.CalledProcessError(1, "powershell"))
        assert caught.value.reason == "foundation_listener_evidence_unavailable"

    def test_exact_tcp_listener_set_is_required(self, monkeypatch) -> None:
        import subprocess

        clock = iter((1.0, 1.1, 1.2, 22.0))
        monkeypatch.setattr(lab.time, "monotonic", lambda: next(clock))
        monkeypatch.setattr(lab.time, "sleep", lambda _seconds: None)
        monkeypatch.setattr(subprocess, "run", lambda *_a, **_k:
                            subprocess.CompletedProcess([], 0,
                                "TCP,47984,127.0.0.1,4242\n", ""))
        with pytest.raises(lab.LabRefused) as caught:
            lab._wait_for_foundation(self._Instance())
        assert caught.value.reason == "foundation_listener_timeout"


# --------------------------------------------------------------------------- #
# Constants that the rest of the lane relies on
# --------------------------------------------------------------------------- #


class TestLockedConstants:
    def test_encryption_modes_match_foundation(self) -> None:
        assert lab.ENCRYPTION_MODE_NEVER == 0
        assert lab.ENCRYPTION_MODE_OPPORTUNISTIC == 1
        assert lab.ENCRYPTION_MODE_MANDATORY == 2
        assert lab.LAN_ENCRYPTION_REQUIRED == 2

    def test_gamestream_group_matches_the_sidecar_lane(self) -> None:
        assert lab.FOUNDATION_GAMESTREAM_PORTS == (47989, 47984, 48010, 47998, 47999, 48000)

    def test_locked_commit_is_recorded(self) -> None:
        assert lab.FOUNDATION_LOCKED_COMMIT == "83438ebc1b4c3ba5a57ee91f5bd57c83d0822cdb"
