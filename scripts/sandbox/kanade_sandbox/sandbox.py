"""The sandbox itself: restricted token, granted ACLs, launch, and cleanup.

Security model
--------------
The sandbox does **not** impersonate anyone and does **not** run as another user.
It derives a *restricted version of the current process's own primary token* with:

* ``WRITE_RESTRICTED``      -- every write access check must additionally be
                               satisfied by one of the restricted SIDs, and
* ``DISABLE_MAX_PRIVILEGE``  -- all privileges are disabled so no privilege can
                               satisfy an access check.

A single, freshly-generated random SID (``S-1-5-<160 random bits>``) is placed in
the restricted SID list.  Nothing else is.  Write access therefore succeeds in
exactly the places where an ACE grants that specific SID -- which means the
control is *additive and explicit*, not a blocklist: a directory the sandbox was
not explicitly granted is unwritable no matter what inherited ACL it carries.

Because the SID is random per run, the grant cannot collide with an existing
account, and a stale ACL left behind by a crash grants access to nobody.

Cleanup
-------
Every granted directory is snapshotted (DACL copied into Python memory) before it
is modified, and the exact previous DACL is re-applied on exit -- success, error,
or signal.  A stale-SID sweep is also provided for the crash case.

Fail-closed
-----------
Any condition that could weaken the guarantee raises :class:`SandboxUnavailable`
*instead of* launching:

* the restricted token must report a non-empty restricted SID list and
  ``TokenHasRestrictions``;
* the token must have no enabled privileges;
* a probe must show each allowed root writable by that token and at least one
  denied control path unwritable;
* ``CreateProcessAsUserW`` failure is fatal, never silently downgraded to
  ``CreateProcessW`` (which would drop the restricted token entirely).
"""

from __future__ import annotations

import ctypes
import dataclasses
import ntpath
import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Final, Sequence

from . import win32 as w
from .policy import PROJECT_ROOT, DeniedRootError, ResolvedCommand, SandboxPolicy
from .tokens import TOKEN_QUERY_ACCESS, TokenReport, describe_process_token, describe_token

#: Environment variables passed to the child by default.  Deliberately minimal:
#: no user profile paths, no ``PATH`` inheritance, no proxy or token variables.
DEFAULT_ENV: Final = {
    "SystemRoot": r"C:\Windows",
    "SystemDrive": "C:",
    "windir": r"C:\Windows",
    "PATHEXT": ".COM;.EXE;.BAT;.CMD",
    "TEMP": ntpath.join(PROJECT_ROOT, ".cache", "tmp"),
    "TMP": ntpath.join(PROJECT_ROOT, ".cache", "tmp"),
}

#: Variables that must never be forwarded into a sandboxed child.
ENV_DENYLIST: Final = frozenset(
    {
        "PATH",
        "PSModulePath",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "SSH_AUTH_SOCK",
        "GIT_ASKPASS",
        "NODE_OPTIONS",
    }
)


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class SandboxError(Exception):
    """Base class for sandbox failures."""


class SandboxUnavailable(SandboxError):
    """The sandbox could not be established; nothing was launched."""


class SandboxViolation(SandboxError):
    """A post-construction invariant did not hold; the run was aborted."""


# --------------------------------------------------------------------------- #
# Result
# --------------------------------------------------------------------------- #


@dataclass
class SandboxResult:
    """Outcome of one sandboxed run."""

    command: ResolvedCommand
    policy: SandboxPolicy
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    restricted_sid: str
    child_pid: int = 0
    timed_out: bool = False
    token_before: TokenReport | None = None
    child_token: TokenReport | None = None
    grants: list[dict] = field(default_factory=list)
    restored: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    verification: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    def to_dict(self) -> dict:
        return {
            "command": self.command.to_dict(),
            "policy": self.policy.to_dict(),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_seconds": self.duration_seconds,
            "restricted_sid": self.restricted_sid,
            "child_pid": self.child_pid,
            "timed_out": self.timed_out,
            "ok": self.ok,
            "token_before": self.token_before.to_dict() if self.token_before else None,
            "child_token": self.child_token.to_dict() if self.child_token else None,
            "grants": list(self.grants),
            "restored": list(self.restored),
            "notes": list(self.notes),
            "verification": dict(self.verification),
        }

    def summary(self) -> str:
        status = "OK" if self.ok else ("TIMEOUT" if self.timed_out else "FAILED")
        return (
            f"{status} exit={self.exit_code} in {self.duration_seconds:.2f}s "
            f"restricted_sid={self.restricted_sid} "
            f"grants={len(self.grants)} restored={len(self.restored)}"
        )


# --------------------------------------------------------------------------- #
# Token construction
# --------------------------------------------------------------------------- #


@dataclass
class RestrictedToken:
    """A restricted derivative of this process's token, plus its random SID.

    Two handles are retained:

    * ``handle`` -- the raw result of ``CreateRestrictedToken``, used to read the
      restricted fields;
    * ``launch_handle`` -- a duplicate carrying ``TOKEN_ASSIGN_PRIMARY``.

    The duplicate exists because ``CreateRestrictedToken`` returns a handle whose
    granted access does not include ``TOKEN_ASSIGN_PRIMARY``, so passing it
    straight to ``CreateProcessAsUserW`` fails with ``ERROR_ACCESS_DENIED`` even
    though the token itself is legal to launch.  ``DuplicateTokenEx`` on our own
    restricted token is safe and does not widen anything -- it re-grants rights on
    a token this process already owns.
    """

    handle: w.Handle
    launch_handle: w.Handle
    sid: w.Sid
    report: TokenReport

    @property
    def sid_string(self) -> str:
        return self.sid.string

    def close(self) -> None:
        self.launch_handle.close()
        self.handle.close()
        self.sid.free()

    def __enter__(self) -> "RestrictedToken":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


#: ``DISABLE_MAX_PRIVILEGE`` disables every privilege *except*
#: ``SeChangeNotifyPrivilege``, which Windows deliberately keeps enabled.  It is
#: the traverse-checking bypass and cannot satisfy any write access check, so
#: tolerating it is required for the sandbox to work at all.  Any other enabled
#: privilege is a hard failure.
TOLERATED_ENABLED_PRIVILEGES: Final = frozenset({"SeChangeNotifyPrivilege"})

#: Privileges that would let the sandbox escape its own token restriction.
FORBIDDEN_ENABLED_PRIVILEGES: Final = frozenset(
    {
        "SeAssignPrimaryTokenPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
        "SeDebugPrivilege",
        "SeImpersonatePrivilege",
        "SeCreateTokenPrivilege",
        "SeLoadDriverPrivilege",
        "SeTcbPrivilege",
        "SeSecurityPrivilege",
        "SeRelabelPrivilege",
        "SeSyncAgentPrivilege",
        "SeEnableDelegationPrivilege",
        "SeManageVolumePrivilege",
    }
)


def verify_restricted_token(report: TokenReport, expected_sid: str) -> list[str]:
    """Return the list of security problems with ``report`` (empty == good).

    Split out from :func:`build_restricted_token` so the exact same checks can be
    applied to an already-running child via :func:`describe_process_token`.
    """
    problems: list[str] = []

    if report.restricted_sids != [expected_sid]:
        problems.append(
            f"restricted SID set is {report.restricted_sids!r}, "
            f"expected [{expected_sid!r}]"
        )
    if not report.has_restrictions:
        problems.append(
            "TokenHasRestrictions is not set (WRITE_RESTRICTED did not take effect)"
        )
    if not report.is_restricted:
        problems.append("TokenIsRestricted is not set")
    if report.type != w.TokenPrimary:
        problems.append(f"token type is {report.type}, expected a primary token")
    if report.elevated:
        problems.append("token reports elevated=true; refusing to run")

    for privilege in report.privileges:
        name = privilege.name
        if privilege.enabled and name in FORBIDDEN_ENABLED_PRIVILEGES:
            problems.append(f"privilege {name} is enabled and must not be")
        if privilege.enabled and name not in TOLERATED_ENABLED_PRIVILEGES:
            problems.append(
                f"privilege {name} is enabled but is not in the tolerated set "
                f"({sorted(TOLERATED_ENABLED_PRIVILEGES)})"
            )
        if name in FORBIDDEN_ENABLED_PRIVILEGES and not privilege.removed:
            # Present-but-disabled is tolerable; present-and-removed is better.
            continue

    return problems


def build_restricted_token(base_token) -> RestrictedToken:
    """Build the write-restricted token and verify its security properties.

    Raises :class:`SandboxUnavailable` if the result does not look restricted.
    """
    sid = w.Sid.random_restricted()
    try:
        handle = w.create_restricted_token(
            base_token,
            w.WRITE_RESTRICTED | w.DISABLE_MAX_PRIVILEGE,
            restricted_sids=[sid],
        )
    except w.Win32Error as exc:
        sid.free()
        raise SandboxUnavailable(f"CreateRestrictedToken failed: {exc}") from exc

    try:
        report = describe_token(handle.value)
    except w.Win32Error as exc:
        handle.close()
        sid.free()
        raise SandboxUnavailable(f"cannot read restricted token: {exc}") from exc

    problems = verify_restricted_token(report, sid.string)
    if problems:
        handle.close()
        sid.free()
        raise SandboxUnavailable(
            "restricted token failed verification: " + "; ".join(problems)
        )

    # CreateRestrictedToken's returned handle does not carry TOKEN_ASSIGN_PRIMARY,
    # which CreateProcessAsUserW checks even on the "restricted version of the
    # caller's own token" path.  Duplicate our own token to obtain that right; the
    # resulting token is byte-for-byte the same restricted token.
    try:
        launch_handle = w.duplicate_token_ex(
            handle.value,
            w.TOKEN_ASSIGN_PRIMARY
            | w.TOKEN_DUPLICATE
            | w.TOKEN_QUERY
            | w.TOKEN_QUERY_SOURCE,
            impersonation_level=w.SecurityImpersonation,
            token_type=w.TokenPrimary,
        )
    except w.Win32Error as exc:
        handle.close()
        sid.free()
        raise SandboxUnavailable(
            f"cannot duplicate restricted token for launch: {exc}"
        ) from exc

    # Confirm the duplicate is still the same restricted token.
    try:
        launch_report = describe_token(launch_handle.value)
    except w.Win32Error as exc:
        launch_handle.close()
        handle.close()
        sid.free()
        raise SandboxUnavailable(f"cannot read launch token: {exc}") from exc

    launch_problems = verify_restricted_token(launch_report, sid.string)
    if launch_problems:
        launch_handle.close()
        handle.close()
        sid.free()
        raise SandboxUnavailable(
            "launch token failed verification: " + "; ".join(launch_problems)
        )

    return RestrictedToken(
        handle=handle, launch_handle=launch_handle, sid=sid, report=report
    )


# --------------------------------------------------------------------------- #
# Grant / restore
# --------------------------------------------------------------------------- #


@dataclass
class Grant:
    """One directory granted to the sandbox SID, with its pre-change snapshot."""

    path: str
    access_mask: int
    inherit: int
    snapshot: w.SecurityInfo

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "access_mask": self.access_mask,
            "inherit": self.inherit,
            "protected_before": self.snapshot.protected,
            "sddl_before": self.snapshot.sddl,
        }


class GrantSet:
    """Applies grants and guarantees restoration, even on failure.

    Usage::

        grants = GrantSet(token.sid)
        grants.apply(roots)
        try:
            ...
        finally:
            grants.restore()
    """

    def __init__(self, sid: w.Sid, *, access_mask: int = w.DIRECTORY_MODIFY) -> None:
        self.sid = sid
        self.access_mask = access_mask
        self._grants: list[Grant] = []
        self._restored: list[dict] = []
        self._restored_paths: set[str] = set()

    def apply(self, paths: Sequence[str]) -> list[Grant]:
        try:
            for path in paths:
                before = w.read_security_info(path)
                snapshot = w.grant_sid_on_object(
                    path,
                    self.sid,
                    access_mask=self.access_mask,
                    inherit=w.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                )
                self._grants.append(
                    Grant(
                        path=path,
                        access_mask=self.access_mask,
                        inherit=w.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                        snapshot=snapshot,
                    )
                )
                # Verify the grant actually landed.
                after = w.read_security_info(path)
                if not after.has_sid(self.sid.string):
                    raise SandboxViolation(
                        f"grant did not appear on {path!r} after SetNamedSecurityInfoW"
                    )
                if after.protected != before.protected:
                    raise SandboxViolation(
                        f"grant changed the DACL protection state of {path!r} "
                        f"({before.protected} -> {after.protected})"
                    )
        except Exception:
            self.restore()
            raise
        return list(self._grants)

    def restore(self) -> list[dict]:
        results: list[dict] = []
        for grant in reversed(self._grants):
            if grant.path in self._restored_paths:
                continue
            try:
                w.restore_security_info(grant.snapshot)
                self._restored_paths.add(grant.path)
                results.append({"path": grant.path, "restored": True})
            except w.Win32Error as exc:
                results.append(
                    {"path": grant.path, "restored": False, "error": str(exc)}
                )
        self._restored.extend(results)
        return results

    @property
    def applied(self) -> list[Grant]:
        return list(self._grants)

    @property
    def restored(self) -> list[dict]:
        return list(self._restored)

    def to_dict(self) -> dict:
        return {
            "applied": [grant.to_dict() for grant in self._grants],
            "restored": list(self._restored),
        }


def sweep_stale_sid(roots: Sequence[str], sid_string: str) -> list[str]:
    """Remove leftover ACEs for ``sid_string`` (crash recovery).

    Only touches ACLs that actually reference the SID, so a clean system is left
    byte-identical.
    """
    cleaned: list[str] = []
    for root in roots:
        try:
            if w.revoke_sid_from_object(root, sid_string):
                cleaned.append(root)
        except w.Win32Error:
            continue
    return cleaned


# --------------------------------------------------------------------------- #
# Child process
# --------------------------------------------------------------------------- #


def _build_environment(policy: SandboxPolicy) -> w.EnvironmentBlock:
    variables = dict(DEFAULT_ENV)
    if policy.inherit_environment:
        for key, value in os.environ.items():
            if key.upper() in {name.upper() for name in ENV_DENYLIST}:
                continue
            variables.setdefault(key, value)
    for key in policy.env_allowlist:
        if key in os.environ:
            variables[key] = os.environ[key]
    return w.EnvironmentBlock(variables)


def _read_all(handle: w.Handle, limit: int = 4 * 1024 * 1024) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        data = w.read_file(handle.value, 65536)
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def run_sandboxed(
    argv: Sequence[str],
    *,
    policy: SandboxPolicy | None = None,
    timeout: float | None = None,
    env_extra: dict[str, str] | None = None,
    deny_controls: Sequence[str] | None = None,
) -> SandboxResult:
    """Run one trusted command inside the D-only sandbox.

    Refuses (raising :class:`SandboxUnavailable` or :class:`SandboxViolation`)
    rather than running unsandboxed if any part of the sandbox cannot be
    established or verified.

    ``argv`` is validated against the trusted-tool allowlist before any token is
    created, so an unapproved command never reaches ``CreateProcess``.

    ``deny_controls`` adds extra directories (beyond
    :data:`probe.DEFAULT_DENY_CONTROLS`) that must remain unwritable.
    """
    active_policy = policy or SandboxPolicy.default()
    limit = float(timeout if timeout is not None else active_policy.max_runtime_seconds)
    if limit <= 0:
        raise SandboxUnavailable("timeout must be positive")

    # 1. Validate the command before touching any privilege.
    command = active_policy.validate(argv)

    notes: list[str] = []

    # 2. Open our own token and derive the restricted token.
    try:
        base_token = w.open_current_process_token(TOKEN_QUERY_ACCESS)
    except w.Win32Error as exc:
        raise SandboxUnavailable(f"cannot open own process token: {exc}") from exc

    try:
        token = build_restricted_token(base_token.value)
    finally:
        base_token.close()

    try:
        # 3. Prove the token cannot write anywhere yet.  Probing happens against
        #    the *restricted* token via the kernel, on existing directories only;
        #    nothing is created.  Unknown verdicts are violations, not passes.
        from .probe import build_matrix

        # An empty sequence must mean "use the defaults", never "probe nothing":
        # otherwise the C: deny controls silently disappear from verification.
        explicit_controls = tuple(deny_controls) if deny_controls else None
        pre = build_matrix(
            token.handle.value,
            active_policy,
            phase="pre-grant",
            deny_controls=explicit_controls,
        )
        pre_problems = pre.violations()
        if pre_problems:
            raise SandboxViolation(
                "pre-grant verification failed: " + "; ".join(pre_problems)
            )
        if not pre.control_results():
            raise SandboxViolation(
                "pre-grant verification had no deny controls to check; refusing to run"
            )
        notes.append(
            f"pre-grant: {len(pre.root_results())} root(s) + "
            f"{len(pre.control_results())} control(s) probed with FILE_ADD_FILE; "
            "all denied, no unknowns"
        )

        # 4. Grant the allowed roots to the random SID.
        grants = GrantSet(token.sid)
        grants.apply(active_policy.allowed_roots)
        notes.append(f"granted {len(grants.applied)} root(s) to {token.sid_string}")

        try:
            # 5. Post-grant verification: every root writable, every control still
            #    denied, no unknowns.
            post = build_matrix(
                token.handle.value,
                active_policy,
                phase="post-grant",
                deny_controls=explicit_controls,
            )
            post_problems = post.violations()
            if post_problems:
                raise SandboxViolation(
                    "post-grant verification failed: " + "; ".join(post_problems)
                )
            notes.append(
                f"post-grant: {len(post.root_results())} root(s) writable, "
                f"{len(post.control_results())} control(s) denied"
            )
            # 6. Launch.  The exception is captured rather than propagated so the
            #    granted ACLs are always restored *and* recorded on the result.
            result: SandboxResult | None = None
            launch_error: BaseException | None = None
            try:
                result = _launch(
                    token,
                    command,
                    active_policy,
                    limit,
                    env_extra=env_extra,
                )
            except BaseException as exc:  # noqa: BLE001 - re-raised after cleanup
                launch_error = exc

            restore_records = grants.restore()
            failed = [item for item in restore_records if not item["restored"]]

            if launch_error is not None:
                if failed:
                    raise SandboxViolation(
                        "launch failed AND ACL restore failed: "
                        + "; ".join(f"{i['path']}: {i['error']}" for i in failed)
                        + f" (launch error: {launch_error})"
                    ) from launch_error
                raise launch_error

            if failed:
                raise SandboxViolation(
                    "failed to restore ACLs: "
                    + "; ".join(f"{item['path']}: {item['error']}" for item in failed)
                )

            assert result is not None
            result.grants = [grant.to_dict() for grant in grants.applied]
            result.restored = restore_records
            result.notes.extend(notes)
            result.verification = {
                "pre_grant": pre.to_dict(),
                "post_grant": post.to_dict(),
            }
            return result
        finally:
            # Runs for every exit path: success, verification failure, launch
            # failure, or an exception during post-grant probing.
            if grants.applied and not grants.restored:
                grants.restore()
    finally:
        token.close()


def _launch(
    token: RestrictedToken,
    command: ResolvedCommand,
    policy: SandboxPolicy,
    timeout: float,
    *,
    env_extra: dict[str, str] | None = None,
) -> SandboxResult:
    """Create the sandboxed process, capture output, enforce the timeout."""
    started = time.monotonic()

    environment = _build_environment(policy)
    if env_extra:
        merged = dict(environment.variables)
        for key, value in env_extra.items():
            if key.upper() in {name.upper() for name in ENV_DENYLIST}:
                raise SandboxUnavailable(f"env_extra may not set {key!r}")
            merged[key] = value
        environment = w.EnvironmentBlock(merged)

    stdout_read, stdout_write = w.create_pipe(inheritable=True)
    stderr_read, stderr_write = w.create_pipe(inheritable=True)
    # Only the child's ends may be inherited.
    w.set_handle_inherit(stdout_read.value, False)
    w.set_handle_inherit(stderr_read.value, False)

    startup = w.STARTUPINFOW()
    startup.dwFlags = w.STARTF_USESTDHANDLES | w.STARTF_USESHOWWINDOW | w.STARTF_FORCEOFFFEEDBACK
    startup.wShowWindow = w.SW_HIDE
    startup.hStdOutput = stdout_write.value
    startup.hStdError = stderr_write.value
    startup.hStdInput = None

    job = None
    pi = None

    # DETACHED_PROCESS is required: without it a console-attached child fails
    # during DLL initialisation under a write-restricted token (verified on this
    # host: cmd.exe and python.exe both exit STATUS_DLL_INIT_FAILED).  A detached
    # process has no console, which is what this sandbox wants anyway since output
    # is captured through inherited pipes.
    base_flags = (
        w.CREATE_UNICODE_ENVIRONMENT
        | w.DETACHED_PROCESS
        | w.CREATE_NO_WINDOW
        | w.CREATE_SUSPENDED
    )
    try:
        try:
            pi = w.create_process_as_user(
                token.launch_handle.value,
                command.executable,
                command.command_line,
                environment=environment.ptr,
                creation_flags=base_flags | w.CREATE_BREAKAWAY_FROM_JOB,
                startup_info=startup,
                inherit_handles=True,
            )
        except w.Win32Error as exc:
            # CREATE_BREAKAWAY_FROM_JOB fails when the caller is not itself in a
            # job.  Retry without it.  Any other failure is fatal: there is
            # deliberately no fallback to an unrestricted process creation.
            if exc.code != w.ERROR_ACCESS_DENIED:
                raise SandboxUnavailable(f"CreateProcessAsUserW failed: {exc}") from exc
            try:
                pi = w.create_process_as_user(
                    token.launch_handle.value,
                    command.executable,
                    command.command_line,
                    environment=environment.ptr,
                    creation_flags=base_flags,
                    startup_info=startup,
                    inherit_handles=True,
                )
            except w.Win32Error as inner:
                raise SandboxUnavailable(
                    f"CreateProcessAsUserW failed: {inner}"
                ) from inner
    finally:
        # The parent must not hold the child's write ends, or reads never see EOF.
        stdout_write.close()
        stderr_write.close()

    process_handle = w.Handle(pi.hProcess, "process")
    thread_handle = w.Handle(pi.hThread, "thread")
    child_pid = int(pi.dwProcessId)

    try:
        # Audit the child's token while it is suspended: this proves the
        # restriction survived process creation.
        child_report = None
        try:
            child_report = describe_process_token(child_pid)
        except w.Win32Error as exc:
            raise SandboxViolation(
                f"cannot audit the child token (pid {child_pid}): {exc}"
            ) from exc

        if child_report.restricted_sids != [token.sid_string]:
            raise SandboxViolation(
                "child token restricted SIDs "
                f"{child_report.restricted_sids!r} != [{token.sid_string!r}]"
            )
        child_problems = verify_restricted_token(child_report, token.sid_string)
        if child_problems:
            raise SandboxViolation(
                "child token failed verification: " + "; ".join(child_problems)
            )

        try:
            job = w.create_kill_on_close_job()
            w.assign_process_to_job(job.value, process_handle.value)
            job_note = "child confined to a kill-on-close job object"
        except w.Win32Error as exc:
            # Not fatal: the restricted token is the security boundary, the job is
            # only orphan cleanup.  But say so.
            job = None
            job_note = f"job object unavailable ({exc}); orphan cleanup is best effort"

        # Resume the primary thread.
        try:
            resume_thread(thread_handle.value)
        except w.Win32Error as exc:
            w.terminate_process(process_handle.value)
            raise SandboxUnavailable(f"ResumeThread failed: {exc}") from exc

        timeout_ms = int(min(timeout, 2_147_483.0) * 1000)
        wait_result = w.wait_for_single_object(process_handle.value, timeout_ms)
        timed_out = wait_result == w.WAIT_TIMEOUT

        if timed_out:
            w.terminate_process(process_handle.value, 1)
            w.wait_for_single_object(process_handle.value, 5000)

        exit_code = w.get_exit_code_process(process_handle.value)

        stdout_raw = _read_all(stdout_read)
        stderr_raw = _read_all(stderr_read)

        duration = time.monotonic() - started
        return SandboxResult(
            command=command,
            policy=policy,
            exit_code=int(exit_code),
            stdout=_decode(stdout_raw),
            stderr=_decode(stderr_raw),
            duration_seconds=duration,
            restricted_sid=token.sid_string,
            child_pid=child_pid,
            timed_out=timed_out,
            token_before=token.report,
            child_token=child_report,
            notes=[job_note],
        )
    finally:
        if job is not None:
            w.terminate_job(job.value)
            job.close()
        thread_handle.close()
        process_handle.close()
        stdout_read.close()
        stderr_read.close()


# --------------------------------------------------------------------------- #
# Thread resume (declared here to keep win32 surface minimal)
# --------------------------------------------------------------------------- #

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.ResumeThread.argtypes = [w.HANDLE]
_kernel32.ResumeThread.restype = w.DWORD


def resume_thread(thread_handle) -> int:
    """Resume a ``CREATE_SUSPENDED`` thread.  ``0xFFFFFFFF`` means failure."""
    result = int(_kernel32.ResumeThread(thread_handle))
    if result == 0xFFFFFFFF:
        raise w.Win32Error("ResumeThread", ctypes.get_last_error())
    return result