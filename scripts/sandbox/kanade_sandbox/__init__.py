"""Kanade M1 trusted-tool sandbox (D-drive only, environment-config independent).

The sandbox derives a *write-restricted* version of the current process token with
a fresh random restricted SID, grants that SID modify access on an explicit
allowlist of existing directories under ``D:\\Github\\RemoteAPP``, runs one
approved command, then restores every ACL it touched.

Quick start::

    from kanade_sandbox import SandboxPolicy, run_sandboxed

    policy = SandboxPolicy.default()          # Kanade, .cache, build
    result = run_sandboxed(
        [r"D:\\Dev\\Python312\\python.exe", "-c", "import os; print(os.getcwd())"],
        policy=policy,
        timeout=60,
    )
    print(result.summary(), result.stdout, result.stderr)

Diagnostics (read-only, no writes anywhere)::

    from kanade_sandbox import describe_current_token, probe_access
    print(describe_current_token().to_dict())

See ``README.md`` for the full contract and the security argument.
"""

from __future__ import annotations

from .policy import (
    ALLOWED_COMMAND_BASENAMES,
    ALLOWED_ROOT_NAMES,
    BUILD_DRIVE,
    DEFAULT_ALLOWED_ROOTS,
    PROJECT_ROOT,
    DeniedCommandError,
    DeniedRootError,
    PolicyError,
    ReparsePointError,
    ResolvedCommand,
    SandboxPolicy,
    is_under_any,
    resolve_allowed_roots,
    validate_command,
)
from .probe import (
    DEFAULT_DENY_CONTROLS,
    WRITE_BIT,
    ProbeMatrix,
    ProbeReport,
    ProbeResult,
    Verdict,
    build_matrix,
    probe_access,
    probe_matrix,
    probe_write_bit,
)
from .sandbox import (
    DEFAULT_ENV,
    ENV_DENYLIST,
    TOLERATED_ENABLED_PRIVILEGES,
    Grant,
    GrantSet,
    RestrictedToken,
    SandboxError,
    SandboxResult,
    SandboxUnavailable,
    SandboxViolation,
    build_restricted_token,
    resume_thread,
    run_sandboxed,
    sweep_stale_sid,
    verify_restricted_token,
)
from .tokens import (
    GroupEntry,
    PrivilegeEntry,
    TokenReport,
    TokenStatistics,
    describe_current_token,
    describe_process_token,
    describe_token,
    integrity_level_name,
    token_default_dacl_entries,
    token_groups,
    token_integrity_level,
    token_integrity_sid,
    token_privileges,
    token_restricted_sids,
)

__all__ = [
    # policy
    "ALLOWED_COMMAND_BASENAMES",
    "ALLOWED_ROOT_NAMES",
    "BUILD_DRIVE",
    "DEFAULT_ALLOWED_ROOTS",
    "PROJECT_ROOT",
    "DeniedCommandError",
    "DeniedRootError",
    "PolicyError",
    "ReparsePointError",
    "ResolvedCommand",
    "SandboxPolicy",
    "is_under_any",
    "resolve_allowed_roots",
    "validate_command",
    # probes
    "DEFAULT_DENY_CONTROLS",
    "WRITE_BIT",
    "ProbeMatrix",
    "ProbeReport",
    "ProbeResult",
    "Verdict",
    "build_matrix",
    "probe_access",
    "probe_matrix",
    "probe_write_bit",
    # sandbox
    "DEFAULT_ENV",
    "ENV_DENYLIST",
    "TOLERATED_ENABLED_PRIVILEGES",
    "Grant",
    "GrantSet",
    "RestrictedToken",
    "SandboxError",
    "SandboxResult",
    "SandboxUnavailable",
    "SandboxViolation",
    "build_restricted_token",
    "resume_thread",
    "run_sandboxed",
    "sweep_stale_sid",
    "verify_restricted_token",
    # tokens
    "GroupEntry",
    "PrivilegeEntry",
    "TokenReport",
    "TokenStatistics",
    "describe_current_token",
    "describe_process_token",
    "describe_token",
    "integrity_level_name",
    "token_default_dacl_entries",
    "token_groups",
    "token_integrity_level",
    "token_integrity_sid",
    "token_privileges",
    "token_restricted_sids",
]

__version__ = "1.0.0"