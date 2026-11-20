"""Non-invasive allow/deny verification for a restricted token.

Correctness rules this module obeys
-----------------------------------
1. **One write bit.**  Write capability is probed with a *single* access bit,
   ``FILE_ADD_FILE`` (``DIR_ADD_FILE``) on a directory.  Composite masks such as
   ``FILE_GENERIC_WRITE`` bundle ``READ_CONTROL``/``SYNCHRONIZE`` and produce
   misleading verdicts.

2. **The kernel decides, not this process.**  A verdict comes from
   ``AccessCheck`` evaluated against the *probe token* -- never from opening the
   path with the parent's (unrestricted) token.  Opening with the parent token
   proves what the parent may do, which is irrelevant.

3. **Unknown is not denial.**  ``AccessCheck`` is tri-state here: granted,
   denied, or *unknown* (the call failed).  Unknown never counts as "denied", and
   never as "allowed".  A probe matrix is only reported as valid when every
   required verdict is definite.

4. **Targets must exist.**  Only pre-existing objects are probed.  A missing path
   is reported as ``MISSING`` -- it is not evidence of anything, because the
   sandbox never creates files to test itself.

5. **Nothing is written.**  No file or directory is created, opened for write,
   renamed or deleted -- not even as a test.  The only filesystem mutation in the
   whole package is the ACL grant in :mod:`.sandbox`, which is snapshotted and
   restored.

6. **Isolation is never relaxed to make a check pass.**  If a control target is
   writable before grants, that is reported as a *violation*, not worked around.
"""

from __future__ import annotations

import ntpath
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Final, Sequence

from . import win32 as w
from .policy import SandboxPolicy, is_under_any, real_path

#: The single write capability bit used for every write question.
WRITE_BIT: Final = w.DIR_ADD_FILE  # == FILE_WRITE_DATA on a directory


class Verdict(str, Enum):
    """Tri-state access verdict."""

    ALLOWED = "allowed"
    DENIED = "denied"
    UNKNOWN = "unknown"
    MISSING = "missing"
    REPARSE = "reparse"

    @property
    def definite(self) -> bool:
        return self in (Verdict.ALLOWED, Verdict.DENIED)


@dataclass
class ProbeResult:
    """The verdict for one (path, capability) question."""

    path: str
    capability: str
    verdict: Verdict
    reason: str = ""
    inside_allowed_root: bool = False
    requested_access: int = WRITE_BIT
    granted_access: int = 0

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOWED

    @property
    def denied(self) -> bool:
        return self.verdict is Verdict.DENIED

    @property
    def unknown(self) -> bool:
        return self.verdict is Verdict.UNKNOWN

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "capability": self.capability,
            "verdict": self.verdict.value,
            "reason": self.reason,
            "inside_allowed_root": self.inside_allowed_root,
            "requested_access": self.requested_access,
            "granted_access": self.granted_access,
        }

    def __str__(self) -> str:
        suffix = f" ({self.reason})" if self.reason else ""
        return f"{self.verdict.value.upper():8s} {self.capability:16s} {self.path}{suffix}"


# --------------------------------------------------------------------------- #
# Single probe
# --------------------------------------------------------------------------- #


def probe_write_bit(token_handle, path: str, policy: SandboxPolicy) -> ProbeResult:
    """Ask the kernel whether ``token_handle`` may create a child of ``path``.

    ``FILE_ADD_FILE`` is the one bit tested.  The path must already exist as a
    directory; nothing is created.
    """
    normalised = ntpath.normpath(path)
    inside = is_under_any(normalised, policy.allowed_roots)

    if not os.path.isdir(normalised):
        return ProbeResult(
            path=normalised,
            capability="add-file",
            verdict=Verdict.MISSING,
            reason="target directory does not exist; nothing was created to test",
            inside_allowed_root=inside,
        )

    try:
        attributes = w.get_file_attributes(normalised)
    except w.Win32Error as exc:
        return ProbeResult(
            path=normalised,
            capability="add-file",
            verdict=Verdict.UNKNOWN,
            reason=f"GetFileAttributesW failed: {exc}",
            inside_allowed_root=inside,
        )

    if attributes & w.FILE_ATTRIBUTE_REPARSE_POINT:
        return ProbeResult(
            path=normalised,
            capability="add-file",
            verdict=Verdict.REPARSE,
            reason="reparse point; never traversed",
            inside_allowed_root=inside,
        )

    try:
        snapshot = w.read_security_info(normalised)
    except w.Win32Error as exc:
        return ProbeResult(
            path=normalised,
            capability="add-file",
            verdict=Verdict.UNKNOWN,
            reason=f"cannot read DACL: {exc}",
            inside_allowed_root=inside,
        )

    try:
        outcome = w.access_check(token_handle, snapshot, WRITE_BIT)
    except w.Win32Error as exc:
        return ProbeResult(
            path=normalised,
            capability="add-file",
            verdict=Verdict.UNKNOWN,
            reason=f"AccessCheck failed: {exc}",
            inside_allowed_root=inside,
        )

    granted = bool(outcome["allowed"])
    return ProbeResult(
        path=normalised,
        capability="add-file",
        verdict=Verdict.ALLOWED if granted else Verdict.DENIED,
        reason="kernel AccessCheck on FILE_ADD_FILE",
        inside_allowed_root=inside,
        granted_access=int(outcome["granted_access"]),
    )


# --------------------------------------------------------------------------- #
# Control targets
# --------------------------------------------------------------------------- #

#: Pre-existing directories that a D-only sandbox must never be able to write.
#: All of these exist on every Windows install; a missing one is reported as
#: ``MISSING`` rather than skipped, so a silently-disabled check is visible.
DEFAULT_DENY_CONTROLS: Final = (
    r"C:\Windows\System32",
    r"C:\Windows",
    r"C:\Program Files",
)


def existing_deny_controls(extra: Sequence[str] = ()) -> tuple[str, ...]:
    """Control targets that currently exist (missing ones are still attempted)."""
    candidates = tuple(DEFAULT_DENY_CONTROLS) + tuple(extra)
    seen: list[str] = []
    for path in candidates:
        normalised = ntpath.normpath(path)
        if normalised in seen:
            continue
        seen.append(normalised)
    return tuple(seen)


# --------------------------------------------------------------------------- #
# Matrix
# --------------------------------------------------------------------------- #


@dataclass
class ProbeMatrix:
    """Results of one verification pass, with strict aggregation rules."""

    phase: str
    results: list[ProbeResult] = field(default_factory=list)

    # -- views -------------------------------------------------------------
    def for_path(self, path: str) -> ProbeResult | None:
        target = ntpath.normcase(ntpath.normpath(path))
        for result in self.results:
            if ntpath.normcase(result.path) == target:
                return result
        return None

    @property
    def unknown(self) -> list[ProbeResult]:
        return [result for result in self.results if result.unknown]

    @property
    def missing(self) -> list[ProbeResult]:
        return [result for result in self.results if result.verdict is Verdict.MISSING]

    @property
    def reparse(self) -> list[ProbeResult]:
        return [result for result in self.results if result.verdict is Verdict.REPARSE]

    def root_results(self) -> list[ProbeResult]:
        return [result for result in self.results if result.inside_allowed_root]

    def control_results(self) -> list[ProbeResult]:
        return [result for result in self.results if not result.inside_allowed_root]

    # -- assertions --------------------------------------------------------
    def violations(self) -> list[str]:
        """Problems found in this phase, as human-readable strings.

        * an allowed root is writable when it should not be, or not writable when
          it should be;
        * a control outside the allowed roots is writable (always a violation);
        * any verdict that could not be determined, and any target that vanished.

        An empty list means the phase behaved exactly as intended.
        """
        problems: list[str] = []

        for result in self.unknown:
            problems.append(
                f"{result.path}: verdict UNKNOWN ({result.reason}); "
                "unknown is never treated as denial"
            )
        for result in self.missing:
            problems.append(
                f"{result.path}: target missing ({result.reason})"
            )
        for result in self.reparse:
            problems.append(
                f"{result.path}: reparse point refused ({result.reason})"
            )

        for result in self.root_results():
            if self.phase == "pre-grant" and result.allowed:
                problems.append(
                    f"{result.path}: restricted token can already write before any "
                    "grant was applied"
                )
            if self.phase == "post-grant" and not result.allowed:
                problems.append(
                    f"{result.path}: allowed root is not writable after the grant "
                    f"({result.reason})"
                )

        for result in self.control_results():
            if result.allowed:
                problems.append(
                    f"{result.path}: outside every allowed root yet writable by the "
                    "restricted token -- isolation is not effective"
                )

        return problems

    def to_dict(self) -> dict:
        return {
            "phase": self.phase,
            "results": [result.to_dict() for result in self.results],
            "violations": self.violations(),
        }

    def summary(self) -> str:
        lines = [f"ProbeMatrix[{self.phase}]: {len(self.results)} target(s)"]
        lines.extend(f"  {result}" for result in self.results)
        problems = self.violations()
        if problems:
            lines.append("  VIOLATIONS:")
            lines.extend(f"    - {problem}" for problem in problems)
        else:
            lines.append("  no violations")
        return "\n".join(lines)


def build_matrix(
    token_handle,
    policy: SandboxPolicy,
    *,
    phase: str,
    deny_controls: Sequence[str] | None = None,
) -> ProbeMatrix:
    """Probe every allowed root plus every deny control with one write bit.

    ``deny_controls=None`` (or an empty sequence) selects
    :data:`DEFAULT_DENY_CONTROLS`; pass an explicit non-empty list to add to them.
    """
    matrix = ProbeMatrix(phase=phase)
    for root in policy.allowed_roots:
        matrix.results.append(probe_write_bit(token_handle, root, policy))
    controls = list(deny_controls) if deny_controls else list(DEFAULT_DENY_CONTROLS)
    for control in existing_deny_controls(tuple(controls)):
        matrix.results.append(probe_write_bit(token_handle, control, policy))
    return matrix


# --------------------------------------------------------------------------- #
# Legacy convenience wrappers (kept for the public interface)
# --------------------------------------------------------------------------- #


@dataclass
class ProbeReport:
    """Backwards-compatible container over a :class:`ProbeMatrix`."""

    matrix: ProbeMatrix
    policy: SandboxPolicy

    @property
    def results(self) -> list[ProbeResult]:
        return self.matrix.results

    @property
    def allowed(self) -> list[ProbeResult]:
        return [result for result in self.results if result.allowed]

    @property
    def denied(self) -> list[ProbeResult]:
        return [result for result in self.results if result.denied]

    def assert_allowed(self, path: str) -> ProbeResult:
        result = self.matrix.for_path(path)
        if result is None:
            raise AssertionError(f"no probe result for {path!r}")
        if not result.allowed:
            raise AssertionError(f"expected ALLOWED for {path!r}, got {result.verdict.value}")
        return result

    def assert_denied(self, path: str) -> ProbeResult:
        result = self.matrix.for_path(path)
        if result is None:
            raise AssertionError(f"no probe result for {path!r}")
        if not result.denied:
            raise AssertionError(f"expected DENIED for {path!r}, got {result.verdict.value}")
        return result

    def to_dict(self) -> dict:
        return {"policy": self.policy.to_dict(), **self.matrix.to_dict()}

    def summary(self) -> str:
        return self.matrix.summary()


def probe_access(token_handle, policy: SandboxPolicy) -> ProbeReport:
    """Verify the token cannot write anywhere, without granting anything."""
    return ProbeReport(matrix=build_matrix(token_handle, policy, phase="pre-grant"), policy=policy)


def probe_matrix(
    token_handle,
    policy: SandboxPolicy,
    *,
    phase: str = "post-grant",
    deny_controls: Sequence[str] | None = None,
) -> ProbeReport:
    """Verify after grants: roots writable, controls still denied."""
    matrix = build_matrix(token_handle, policy, phase=phase, deny_controls=deny_controls)
    return ProbeReport(matrix=matrix, policy=policy)