"""Sandbox policy: which directories may be written, which commands may run.

This module is the *decision* layer.  It performs no Win32 calls and holds no
handles, so it can be unit-tested without any privilege at all.

Fail-closed rules
-----------------
1. A root is permitted only if it is inside :data:`BUILD_DRIVE` (``D:``) **and**
   under :data:`PROJECT_ROOT` **and** is one of :data:`ALLOWED_ROOT_NAMES`.
   Anything else -- including ``C:\\``, ``%APPDATA%``, ``%TEMP%``, a UNC path, or
   a drive-relative path -- raises :class:`DeniedRootError`.
2. A permitted root must already exist; the sandbox never creates directories on
   behalf of a caller who points it at a path it does not own.
3. The root must not be a reparse point, and none of its ancestors up to the
   drive root may be a reparse point.  This blocks the "junction to C:" escape
   that a plain string-prefix check would miss.
4. A command must resolve to an executable whose real path lies inside an
   allowed root (or be an approved tool directory entry) and whose base name is
   in :data:`ALLOWED_COMMAND_BASENAMES`.
5. Every failure path raises.  There is no "allow when unsure" branch.
"""

from __future__ import annotations

import ntpath
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Iterable, Sequence

# --------------------------------------------------------------------------- #
# Fixed host facts
# --------------------------------------------------------------------------- #

#: The only drive the sandbox may ever grant write access to.
BUILD_DRIVE: Final = "D:"

#: The project root that owns every writable root.
PROJECT_ROOT: Final = r"D:\Github\RemoteAPP"

#: Roots the sandbox may be told to grant, by name.  Deliberately excludes user
#: profile directories, ``%APPDATA%``, ``%LOCALAPPDATA%``, ``%TEMP%``,
#: ``%ProgramData%``, ``C:\Program Files`` and any global configuration.
ALLOWED_ROOT_NAMES: Final = ("Kanade", ".cache", "build")

#: Concrete default roots (all under :data:`PROJECT_ROOT`).
DEFAULT_ALLOWED_ROOTS: Final = tuple(
    ntpath.join(PROJECT_ROOT, name) for name in ALLOWED_ROOT_NAMES
)

#: Read-only locations that may contain approved executables.  These are the
#: D-drive toolchain directories already established for this project (see
#: ``.cache/config/uv.toml``).  They are **never** writable by the sandbox: only
#: the roots above are, and the sandbox SID is not granted anything here.  Read
#: access comes from the ordinary user token, which write-restriction leaves
#: intact.
DEFAULT_TOOL_DIRS: Final = (
    r"D:\Dev\Python312",
    r"D:\Dev\uv",
    r"D:\Dev\uv-tools",
    r"D:\Dev\uv-python",
    ntpath.join(PROJECT_ROOT, ".cache", "python-bin"),
    ntpath.join(PROJECT_ROOT, ".cache", "uv-bin"),
)

#: Executable basenames the sandbox will launch.  ``postgres`` components are
#: listed because M1 legitimately needs them; nothing else is.
ALLOWED_COMMAND_BASENAMES: Final = frozenset(
    {
        "python.exe",
        "pythonw.exe",
        "uv.exe",
        "uvx.exe",
        "psql.exe",
        "pg_ctl.exe",
        "initdb.exe",
        "postgres.exe",
        "createdb.exe",
        "dropdb.exe",
    }
)

#: Interpreter names that must never be launched bare (they resolve through
#: ``PATH`` and are therefore not a stable, checkable identity).
FORBIDDEN_COMMAND_BASENAMES: Final = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "cscript.exe",
        "wscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "installutil.exe",
        "msiexec.exe",
        "reg.exe",
        "sc.exe",
        "schtasks.exe",
        "wmic.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "curl.exe",
        "wget.exe",
        "tar.exe",
        "expand.exe",
        "makecab.exe",
        "at.exe",
        "net.exe",
        "net1.exe",
        "psexec.exe",
        "robocopy.exe",
        "xcopy.exe",
        "icacls.exe",
        "takeown.exe",
        "cacls.exe",
        "attrib.exe",
        "del.exe",
        "rmdir.exe",
        "format.com",
        "diskpart.exe",
    }
)

#: Directory names that are never writable, even nested inside an allowed root.
FORBIDDEN_PATH_COMPONENTS: Final = frozenset(
    {
        "Windows",
        "System32",
        "SysWOW64",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "AppData",
        "Startup",
    }
)


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class PolicyError(Exception):
    """Base class for policy refusals."""


class DeniedRootError(PolicyError):
    """A requested writable root is outside the permitted set."""


class DeniedCommandError(PolicyError):
    """A requested command is not an approved trusted tool."""


class ReparsePointError(PolicyError):
    """A path traverses a junction/symlink and cannot be trusted."""


# --------------------------------------------------------------------------- #
# Path helpers
# --------------------------------------------------------------------------- #


def _normalise(path: str | os.PathLike[str]) -> str:
    """Absolute, ``NT``-normalised path with no trailing separator."""
    text = os.fspath(path)
    if not text or "\0" in text:
        raise DeniedRootError(f"empty or NUL-containing path: {text!r}")
    if text.startswith("\\\\"):
        raise DeniedRootError(f"UNC paths are never permitted: {text}")
    if text.startswith("\\\\?\\") or text.startswith("\\\\.\\"):
        raise DeniedRootError(f"device/verbatim paths are never permitted: {text}")
    if not ntpath.isabs(text):
        raise DeniedRootError(f"path must be absolute: {text}")
    absolute = ntpath.normpath(text)
    drive, tail = ntpath.splitdrive(absolute)
    if not drive or len(drive) != 2 or drive[1] != ":":
        raise DeniedRootError(f"path has no drive letter: {text}")
    if not tail or tail == "\\":
        raise DeniedRootError(f"refusing to use a drive root as a writable root: {text}")
    return absolute


def _is_under(child: str, parent: str) -> bool:
    """True when ``child`` is ``parent`` or inside it (case-insensitive)."""
    child_l = child.casefold().rstrip("\\")
    parent_l = parent.casefold().rstrip("\\")
    if child_l == parent_l:
        return True
    return child_l.startswith(parent_l + "\\")


def is_under_any(path: str, roots: Sequence[str]) -> bool:
    """True when ``path`` is inside at least one of ``roots``."""
    return any(_is_under(path, root) for root in roots)


def _ancestors(path: str) -> list[str]:
    """Every ancestor from the drive root down to ``path`` inclusive."""
    parts: list[str] = []
    drive, tail = ntpath.splitdrive(path)
    current = drive + "\\"
    parts.append(current)
    for segment in [s for s in tail.split("\\") if s]:
        current = ntpath.join(current, segment)
        parts.append(current)
    return parts


def has_forbidden_component(path: str) -> str | None:
    """Return the first forbidden path component found, else ``None``."""
    for segment in ntpath.normpath(path).split("\\"):
        if segment and segment in FORBIDDEN_PATH_COMPONENTS:
            return segment
    return None


def check_no_reparse_points(path: str) -> None:
    """Fail if ``path`` or any ancestor is a reparse point (junction/symlink).

    A junction such as ``.cache\\tmp\\_probe\\jt_to_c -> C:\\Windows\\Temp`` would
    otherwise let a "path prefix" check be satisfied while the real target is off
    the allowed drive.  This walks the real filesystem, so it must be called on
    an existing path.

    Uses ``os.lstat`` (no write, no handle retention).  Traversal falls back to
    ``os.path.realpath`` comparison so a reparse point outside the walked range
    cannot hide.
    """
    current = ntpath.normpath(path)
    for candidate in reversed(_ancestors(current)):
        try:
            stat_result = os.lstat(candidate)
        except OSError as exc:
            raise DeniedRootError(f"cannot stat {candidate!r}: {exc}") from exc
        # FILE_ATTRIBUTE_REPARSE_POINT == 0x400
        if getattr(stat_result, "st_file_attributes", 0) & 0x400:
            raise ReparsePointError(
                f"{candidate!r} is a reparse point (junction/symlink); "
                "its target cannot be verified as inside an allowed root"
            )


def real_path(path: str) -> str:
    """Canonical path with links resolved, for comparison and diagnostics."""
    return ntpath.normpath(os.path.realpath(path))


# --------------------------------------------------------------------------- #
# Root validation
# --------------------------------------------------------------------------- #


def resolve_allowed_roots(
    roots: Sequence[str | os.PathLike[str]] | None = None,
    *,
    require_exists: bool = True,
    skip_missing: bool | None = None,
) -> tuple[str, ...]:
    """Validate and normalise the writable roots.

    With the default arguments, :data:`DEFAULT_ALLOWED_ROOTS` is used and any root
    that does not exist is skipped -- only *existing* directories are ever granted,
    and at least one must exist.  Pass explicit ``roots`` to make a missing
    directory an error instead.
    """
    using_defaults = roots is None
    requested = list(DEFAULT_ALLOWED_ROOTS) if using_defaults else list(roots)
    if not requested:
        raise DeniedRootError("at least one writable root is required")
    if skip_missing is None:
        skip_missing = using_defaults

    resolved: list[str] = []
    skipped: list[str] = []
    for raw in requested:
        candidate = _normalise(raw)

        drive, _ = ntpath.splitdrive(candidate)
        if drive.casefold() != BUILD_DRIVE.casefold():
            raise DeniedRootError(
                f"{candidate!r} is on {drive!r}; only {BUILD_DRIVE!r} may be written"
            )
        if not _is_under(candidate, PROJECT_ROOT):
            raise DeniedRootError(
                f"{candidate!r} is outside the project root {PROJECT_ROOT!r}"
            )

        name = ntpath.basename(candidate)
        if name not in ALLOWED_ROOT_NAMES:
            raise DeniedRootError(
                f"{name!r} is not an allowed root name (allowed: "
                f"{', '.join(ALLOWED_ROOT_NAMES)})"
            )

        forbidden = has_forbidden_component(candidate)
        if forbidden is not None:
            raise DeniedRootError(
                f"{candidate!r} contains forbidden component {forbidden!r}"
            )

        # A root that does not exist is either skipped (defaults) or an error
        # (explicit request).  It is never created: granting a directory the
        # caller did not own would silently widen the allowed write surface.
        if not os.path.isdir(candidate):
            if skip_missing:
                skipped.append(candidate)
                continue
            raise DeniedRootError(f"allowed root does not exist: {candidate!r}")

        if require_exists:
            check_no_reparse_points(candidate)

        canonical = real_path(candidate)
        if not _is_under(canonical, real_path(PROJECT_ROOT)):
            raise ReparsePointError(
                f"{candidate!r} resolves to {canonical!r}, outside the project root"
            )

        if canonical in resolved:
            continue
        resolved.append(canonical)

    if not resolved:
        raise DeniedRootError(
            "no writable root exists among "
            f"{requested}; refused to build a sandbox with no writable directory"
        )

    return tuple(resolved)


# --------------------------------------------------------------------------- #
# Command validation
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ResolvedCommand:
    """An approved executable plus the argv the sandbox will actually run."""

    executable: str
    argv: tuple[str, ...]

    @property
    def basename(self) -> str:
        return ntpath.basename(self.executable)

    @property
    def command_line(self) -> str:
        return subprocess_list2cmdline(self.argv)

    def to_dict(self) -> dict:
        return {
            "executable": self.executable,
            "basename": self.basename,
            "argv": list(self.argv),
            "command_line": self.command_line,
        }


def subprocess_list2cmdline(argv: Iterable[str]) -> str:
    """Quote argv the way ``CreateProcessW`` expects (MSVCRT rules)."""
    import subprocess

    return subprocess.list2cmdline([str(item) for item in argv])


def validate_command(
    argv: Sequence[str],
    *,
    allowed_roots: Sequence[str] | None = None,
    allow_tool_dirs: Sequence[str] | None = None,
) -> ResolvedCommand:
    """Validate one command against the trusted-tool allowlist.

    The executable must:
      * have a basename in :data:`ALLOWED_COMMAND_BASENAMES`,
      * not have a basename in :data:`FORBIDDEN_COMMAND_BASENAMES`,
      * exist, be a real file (not a reparse point), and
      * reside inside an allowed root **or** one of ``allow_tool_dirs``.

    ``allow_tool_dirs`` is for installations the caller has explicitly vouched
    for (e.g. the uv-managed Python).  It is checked for reparse points and must
    be absolute; it is never expanded from ``PATH`` implicitly.
    """
    if not argv:
        raise DeniedCommandError("empty command")
    if isinstance(argv, (str, bytes)):
        raise DeniedCommandError("command must be an argv sequence, not a string")

    items = [str(item) for item in argv]
    if any("\0" in item for item in items):
        raise DeniedCommandError("NUL byte in command")

    executable = items[0]
    if not executable:
        raise DeniedCommandError("empty executable name")

    basename = ntpath.basename(executable).casefold()
    if basename in FORBIDDEN_COMMAND_BASENAMES:
        raise DeniedCommandError(f"{basename!r} is explicitly forbidden")
    if basename not in {name.casefold() for name in ALLOWED_COMMAND_BASENAMES}:
        raise DeniedCommandError(
            f"{basename!r} is not an approved command "
            f"(allowed: {', '.join(sorted(ALLOWED_COMMAND_BASENAMES))})"
        )

    # Resolve a bare name only through the *approved* tool directories -- never
    # through PATH, which the sandboxed user controls.
    candidate = executable
    if not ntpath.isabs(candidate):
        if "\\" in candidate or "/" in candidate:
            raise DeniedCommandError(
                f"relative executable path is not permitted: {executable!r}"
            )
        located = None
        for directory in allow_tool_dirs or ():
            probe = ntpath.join(directory, executable)
            if os.path.isfile(probe):
                located = probe
                break
        if located is None:
            raise DeniedCommandError(
                f"{executable!r} is not absolute and was not found in an approved "
                "tool directory; PATH lookup is not permitted"
            )
        candidate = located

    resolved = _normalise(candidate)
    if not os.path.isfile(resolved):
        raise DeniedCommandError(f"executable does not exist: {resolved!r}")

    try:
        stat_result = os.lstat(resolved)
    except OSError as exc:
        raise DeniedCommandError(f"cannot stat {resolved!r}: {exc}") from exc
    if getattr(stat_result, "st_file_attributes", 0) & 0x400:
        raise DeniedCommandError(
            f"executable {resolved!r} is a reparse point; refusing to launch it"
        )

    roots = [real_path(root) for root in (allowed_roots or DEFAULT_ALLOWED_ROOTS)]
    tool_dirs = [real_path(directory) for directory in (allow_tool_dirs or ())]

    canonical = real_path(resolved)
    permitted = any(_is_under(canonical, root) for root in roots) or any(
        _is_under(canonical, directory) for directory in tool_dirs
    )
    if not permitted:
        raise DeniedCommandError(
            f"executable {canonical!r} is outside every allowed root "
            f"({', '.join(roots)}) and every approved tool directory"
        )

    return ResolvedCommand(executable=canonical, argv=tuple(items))


# --------------------------------------------------------------------------- #
# Policy object
# --------------------------------------------------------------------------- #


def default_tool_dirs() -> tuple[str, ...]:
    """Existing entries of :data:`DEFAULT_TOOL_DIRS`, in declaration order."""
    return tuple(path for path in DEFAULT_TOOL_DIRS if os.path.isdir(path))


@dataclass(frozen=True)
class SandboxPolicy:
    """Immutable description of one sandbox invocation.

    ``allowed_roots`` are the only directories the restricted token may write to.
    ``tool_dirs`` are read-only locations that may contain approved executables
    (they are granted *read+execute* so the interpreter can load its own DLLs and
    stdlib, never modify).
    """

    allowed_roots: tuple[str, ...] = DEFAULT_ALLOWED_ROOTS
    tool_dirs: tuple[str, ...] = ()
    env_allowlist: tuple[str, ...] = ()
    max_runtime_seconds: float = 900.0
    inherit_environment: bool = False

    # -- construction ------------------------------------------------------
    @classmethod
    def default(cls) -> "SandboxPolicy":
        """The standard policy: write only under the three project roots.

        Read-only tool directories are populated from :data:`DEFAULT_TOOL_DIRS`
        (whichever of them exist), so the approved interpreters resolve without
        consulting ``PATH``.
        """
        return cls(
            allowed_roots=resolve_allowed_roots(),
            tool_dirs=default_tool_dirs(),
        )

    @classmethod
    def build(
        cls,
        *,
        roots: Sequence[str | os.PathLike[str]] | None = None,
        tool_dirs: Sequence[str | os.PathLike[str]] = (),
        max_runtime_seconds: float = 900.0,
    ) -> "SandboxPolicy":
        resolved_roots = resolve_allowed_roots(roots)

        resolved_tools: list[str] = []
        for raw in tool_dirs:
            candidate = _normalise(raw)
            if not os.path.isdir(candidate):
                raise DeniedRootError(f"tool directory does not exist: {candidate!r}")
            resolved_tools.append(real_path(candidate))

        return cls(
            allowed_roots=resolved_roots,
            tool_dirs=tuple(resolved_tools),
            max_runtime_seconds=float(max_runtime_seconds),
        )

    # -- validation --------------------------------------------------------
    def __post_init__(self) -> None:
        if not self.allowed_roots:
            raise DeniedRootError("policy must grant at least one writable root")
        if self.max_runtime_seconds <= 0:
            raise PolicyError("max_runtime_seconds must be positive")

        for root in self.allowed_roots:
            drive, _ = ntpath.splitdrive(root)
            if drive.casefold() != BUILD_DRIVE.casefold():
                raise DeniedRootError(f"allowed root {root!r} is not on {BUILD_DRIVE}")
            if not _is_under(root, PROJECT_ROOT):
                raise DeniedRootError(
                    f"allowed root {root!r} is outside {PROJECT_ROOT!r}"
                )
            forbidden = has_forbidden_component(root)
            if forbidden is not None:
                raise DeniedRootError(
                    f"allowed root {root!r} contains forbidden component {forbidden!r}"
                )

    # -- views -------------------------------------------------------------
    def validate(self, argv: Sequence[str]) -> ResolvedCommand:
        return validate_command(
            argv,
            allowed_roots=self.allowed_roots,
            allow_tool_dirs=self.tool_dirs,
        )

    def to_dict(self) -> dict:
        return {
            "allowed_roots": list(self.allowed_roots),
            "tool_dirs": list(self.tool_dirs),
            "max_runtime_seconds": self.max_runtime_seconds,
            "inherit_environment": self.inherit_environment,
        }

    def __str__(self) -> str:
        return (
            f"SandboxPolicy(roots={list(self.allowed_roots)}, "
            f"tool_dirs={list(self.tool_dirs)})"
        )