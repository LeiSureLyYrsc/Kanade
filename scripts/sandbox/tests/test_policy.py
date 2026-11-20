"""Read-only structural tests for the sandbox package.

These tests never launch a process, never modify an ACL and never touch a file
under a protected location.  They exercise the *decision* layer and the token
readers, which is where a mistake would be silent and dangerous.

Run with::

    python -m pytest Kanade/scripts/sandbox/tests -q

or, without pytest::

    python Kanade/scripts/sandbox/tests/test_policy.py
"""

from __future__ import annotations

import ntpath
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import kanade_sandbox as k
from kanade_sandbox import policy as policy_module


class TestRootPolicy(unittest.TestCase):
    """The writable-root allowlist must reject every escape attempt."""

    def test_defaults_are_the_three_project_roots(self) -> None:
        roots = k.resolve_allowed_roots()
        self.assertTrue(roots)
        for root in roots:
            self.assertEqual(ntpath.splitdrive(root)[0], "D:")
            self.assertTrue(k.is_under_any(root, [k.PROJECT_ROOT]))

    def test_rejects_c_drive(self) -> None:
        with self.assertRaises(k.DeniedRootError):
            k.resolve_allowed_roots([r"C:\Windows\Temp"], require_exists=False)

    def test_rejects_user_profile(self) -> None:
        for path in (
            os.path.expandvars(r"%APPDATA%\something"),
            os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
            os.path.expandvars(r"%USERPROFILE%\Documents"),
        ):
            with self.assertRaises(k.DeniedRootError):
                k.resolve_allowed_roots([path], require_exists=False)

    def test_rejects_programdata_and_programfiles(self) -> None:
        for path in (r"C:\ProgramData\Kanade", r"C:\Program Files\Kanade"):
            with self.assertRaises(k.DeniedRootError):
                k.resolve_allowed_roots([path], require_exists=False)

    def test_rejects_outside_project_on_d(self) -> None:
        with self.assertRaises(k.DeniedRootError):
            k.resolve_allowed_roots([r"D:\SomethingElse"], require_exists=False)

    def test_rejects_wrong_root_name(self) -> None:
        with self.assertRaises(k.DeniedRootError):
            k.resolve_allowed_roots([ntpath.join(k.PROJECT_ROOT, "moonlight-qt")], require_exists=False)

    def test_rejects_unc_and_device_paths(self) -> None:
        for path in (r"\\server\share\dir", r"\\?\D:\Github\RemoteAPP\Kanade", r"\\.\C:\Windows"):
            with self.assertRaises(k.DeniedRootError):
                k.resolve_allowed_roots([path], require_exists=False)

    def test_rejects_relative_and_drive_root(self) -> None:
        for path in ("Kanade", r"D:\\", "build"):
            with self.assertRaises(k.DeniedRootError):
                k.resolve_allowed_roots([path], require_exists=False)

    def test_rejects_empty_root_list(self) -> None:
        with self.assertRaises(k.DeniedRootError):
            k.resolve_allowed_roots([])


class TestReparsePoints(unittest.TestCase):
    """Junctions must never be accepted as a writable root."""

    def test_detects_known_probe_junction(self) -> None:
        junction = ntpath.join(k.PROJECT_ROOT, ".cache", "tmp", "_probe", "jt_to_c")
        if not os.path.exists(junction):
            self.skipTest("probe junction not present on this host")
        with self.assertRaises(k.ReparsePointError):
            policy_module.check_no_reparse_points(junction)

    def test_plain_directory_is_accepted(self) -> None:
        # A normal directory must not be rejected.
        policy_module.check_no_reparse_points(ntpath.join(k.PROJECT_ROOT, "Kanade"))


class TestCommandPolicy(unittest.TestCase):
    """Only approved trusted tools may run."""

    def setUp(self) -> None:
        self.policy = k.SandboxPolicy.default()

    def test_approved_python_resolves(self) -> None:
        python = r"D:\Dev\Python312\python.exe"
        if not os.path.isfile(python):
            self.skipTest("expected interpreter not installed")
        resolved = self.policy.validate([python, "-c", "pass"])
        self.assertEqual(ntpath.basename(resolved.executable).casefold(), "python.exe")

    def test_forbidden_shells_rejected(self) -> None:
        for name in ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "msiexec.exe"):
            with self.assertRaises(k.DeniedCommandError):
                self.policy.validate([name])

    def test_absolute_forbidden_rejected_even_if_exists(self) -> None:
        with self.assertRaises(k.DeniedCommandError):
            self.policy.validate([r"C:\Windows\System32\cmd.exe"])

    def test_unknown_exe_rejected(self) -> None:
        with self.assertRaises(k.DeniedCommandError):
            self.policy.validate([r"C:\Windows\System32\notepad.exe"])

    def test_path_lookup_not_permitted(self) -> None:
        # A bare allowed name must resolve only through approved tool dirs.
        with self.assertRaises(k.DeniedCommandError):
            k.validate_command(["uv.exe"], allowed_roots=self.policy.allowed_roots,
                               allow_tool_dirs=())

    def test_relative_path_rejected(self) -> None:
        with self.assertRaises(k.DeniedCommandError):
            self.policy.validate([r".\python.exe"])

    def test_argv_must_be_sequence(self) -> None:
        with self.assertRaises(k.DeniedCommandError):
            self.policy.validate("python.exe -c pass")  # type: ignore[arg-type]

    def test_empty_argv_rejected(self) -> None:
        with self.assertRaises(k.DeniedCommandError):
            self.policy.validate([])

    def test_nul_byte_rejected(self) -> None:
        with self.assertRaises(k.DeniedCommandError):
            self.policy.validate(["python.exe", "a\0b"])


class TestPolicyObject(unittest.TestCase):
    def test_cannot_construct_policy_with_c_drive_root(self) -> None:
        with self.assertRaises(k.DeniedRootError):
            k.SandboxPolicy(allowed_roots=(r"C:\Windows",))

    def test_cannot_construct_policy_with_no_roots(self) -> None:
        with self.assertRaises(k.DeniedRootError):
            k.SandboxPolicy(allowed_roots=())

    def test_cannot_construct_policy_with_negative_timeout(self) -> None:
        with self.assertRaises(k.PolicyError):
            k.SandboxPolicy(
                allowed_roots=k.DEFAULT_ALLOWED_ROOTS, max_runtime_seconds=-1
            )


class TestTokenReporting(unittest.TestCase):
    """Token fields must be read correctly, including the restricted SID set."""

    def test_current_token_is_a_primary_unrestricted_token(self) -> None:
        report = k.describe_current_token()
        self.assertEqual(report.errors, [])
        self.assertEqual(report.type, 1)  # TokenPrimary
        self.assertFalse(report.is_restricted)
        self.assertEqual(report.restricted_sids, [])
        self.assertTrue(report.user.startswith("S-1-5-21-"))
        self.assertGreaterEqual(report.privilege_count, 1)
        self.assertGreaterEqual(len(report.groups), 1)

    def test_integrity_is_medium_or_higher(self) -> None:
        report = k.describe_current_token()
        self.assertGreaterEqual(report.integrity_level, 0x2000)
        self.assertIn("S-1-16-", report.integrity_sid)

    def test_restricted_sid_is_unique_and_well_formed(self) -> None:
        from kanade_sandbox import win32 as w

        a = w.Sid.random_restricted()
        b = w.Sid.random_restricted()
        self.assertNotEqual(a.string, b.string)
        self.assertTrue(a.string.startswith("S-1-5-"))
        # "S-1-5" plus four random sub-authorities -> 7 dash-separated parts.
        parts = a.string.split("-")
        self.assertEqual(len(parts), 7)
        self.assertEqual(parts[0], "S")
        self.assertEqual(parts[1], "1")
        self.assertEqual(parts[2], "5")
        for part in parts[3:]:
            self.assertGreaterEqual(int(part), 0)
            self.assertLessEqual(int(part), 0xFFFFFFFF)
        a.free()
        b.free()

    def test_group_decoding_matches_statistics_count(self) -> None:
        report = k.describe_current_token()
        self.assertIsNotNone(report.statistics)
        self.assertEqual(len(report.groups), report.statistics.group_count)

    def test_privilege_decoding_matches_statistics_count(self) -> None:
        report = k.describe_current_token()
        self.assertIsNotNone(report.statistics)
        self.assertEqual(len(report.privileges), report.statistics.privilege_count)

    def test_privilege_names_resolve(self) -> None:
        report = k.describe_current_token()
        names = [p.name for p in report.privileges]
        self.assertTrue(any(name.startswith("Se") for name in names), names)


class TestVerdictAggregation(unittest.TestCase):
    """Unknown must never be treated as allowed, and never as denied."""

    def test_unknown_is_not_denied_and_not_allowed(self) -> None:
        result = k.ProbeResult(
            path=r"D:\x", capability="add-file", verdict=k.Verdict.UNKNOWN
        )
        self.assertFalse(result.allowed)
        self.assertFalse(result.denied)
        self.assertTrue(result.unknown)

    def test_missing_is_not_denied(self) -> None:
        result = k.ProbeResult(
            path=r"D:\x", capability="add-file", verdict=k.Verdict.MISSING
        )
        self.assertFalse(result.allowed)
        self.assertFalse(result.denied)

    def test_unknown_produces_a_violation(self) -> None:
        matrix = k.ProbeMatrix(phase="pre-grant")
        matrix.results.append(
            k.ProbeResult(path=r"D:\x", capability="add-file", verdict=k.Verdict.UNKNOWN)
        )
        problems = matrix.violations()
        self.assertTrue(any("UNKNOWN" in problem for problem in problems))

    def test_writable_control_is_a_violation(self) -> None:
        matrix = k.ProbeMatrix(phase="post-grant")
        matrix.results.append(
            k.ProbeResult(
                path=r"C:\Windows\System32",
                capability="add-file",
                verdict=k.Verdict.ALLOWED,
                inside_allowed_root=False,
            )
        )
        problems = matrix.violations()
        self.assertTrue(any("isolation is not effective" in problem for problem in problems))

    def test_root_writable_pre_grant_is_a_violation(self) -> None:
        matrix = k.ProbeMatrix(phase="pre-grant")
        matrix.results.append(
            k.ProbeResult(
                path=r"D:\Github\RemoteAPP\Kanade",
                capability="add-file",
                verdict=k.Verdict.ALLOWED,
                inside_allowed_root=True,
            )
        )
        problems = matrix.violations()
        self.assertTrue(any("before any grant" in problem for problem in problems))

    def test_root_unwritable_post_grant_is_a_violation(self) -> None:
        matrix = k.ProbeMatrix(phase="post-grant")
        matrix.results.append(
            k.ProbeResult(
                path=r"D:\Github\RemoteAPP\Kanade",
                capability="add-file",
                verdict=k.Verdict.DENIED,
                inside_allowed_root=True,
            )
        )
        problems = matrix.violations()
        self.assertTrue(any("not writable after the grant" in problem for problem in problems))


class TestProbeIsReadOnly(unittest.TestCase):
    """A probe must not create anything, even when it queries a missing path."""

    def test_missing_target_is_reported_without_creating_it(self) -> None:
        from kanade_sandbox import win32 as w

        policy = k.SandboxPolicy.default()
        missing = ntpath.join(policy.allowed_roots[0], "__kanade_probe_must_not_exist__")
        self.assertFalse(os.path.exists(missing))

        with w.open_current_process_token(
            w.TOKEN_QUERY | w.TOKEN_QUERY_SOURCE | w.TOKEN_DUPLICATE
        ) as base:
            sid = w.Sid.random_restricted()
            token = w.create_restricted_token(
                base.value,
                w.WRITE_RESTRICTED | w.DISABLE_MAX_PRIVILEGE,
                restricted_sids=[sid],
            )
            try:
                result = k.probe_write_bit(token.value, missing, policy)
            finally:
                token.close()
                sid.free()

        self.assertIs(result.verdict, k.Verdict.MISSING)
        self.assertFalse(result.allowed)
        self.assertFalse(os.path.exists(missing), "probe created the target path")

    def test_default_deny_controls_are_real_paths(self) -> None:
        self.assertTrue(k.DEFAULT_DENY_CONTROLS)
        for control in k.DEFAULT_DENY_CONTROLS:
            self.assertEqual(ntpath.splitdrive(control)[0].casefold(), "c:")
            self.assertFalse(k.is_under_any(control, [k.PROJECT_ROOT]))


if __name__ == "__main__":
    unittest.main(verbosity=2)