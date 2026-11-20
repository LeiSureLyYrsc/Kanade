"""Read-only decoding of Windows token fields.

Pure inspection: every function calls ``GetTokenInformation`` and unpacks the
returned bytes.  Nothing is modified, no privilege is adjusted, no handle is
written through.

Why the decoders are hand-written
---------------------------------
``GetTokenInformation`` returns variable-length structures whose SID payloads are
stored **inline**, immediately after a fixed header.  Getting an offset wrong does
not raise -- it silently returns a plausible-looking SID -- and the entire safety
argument of this sandbox rests on correctly reporting the restricted SID set.  So
each layout below was derived from live data and is asserted in
``tests/test_token_fields.py``.

Verified layouts (Windows 10/11 x64, this host)
-----------------------------------------------
``TOKEN_USER`` / ``TOKEN_INTEGRITY_LEVEL`` (both are ``SID_AND_ATTRIBUTES``)::

    offset 0   : PSID  (points one past... in practice into the same buffer)
    offset 8   : DWORD Attributes
    offset 12  : padding
    offset 16  : SID (inline: rev, subauth_count, authority[6], subauth[])

``TOKEN_GROUPS``::

    offset 0   : DWORD GroupCount
    offset 8   : SID_AND_ATTRIBUTES[GroupCount], stride 16
                 each: PSID at +0 (into the buffer), DWORD attributes at +8

``TOKEN_RESTRICTED_SIDS`` is the same shape as ``TOKEN_GROUPS`` (despite the
name, it *does* carry a leading count on current Windows builds)::

    offset 0   : DWORD count
    offset 8   : SID_AND_ATTRIBUTES[count], stride 16

``TOKEN_PRIVILEGES``::

    offset 0   : DWORD PrivilegeCount
    offset 4   : LUID_AND_ATTRIBUTES[PrivilegeCount], stride 12
                 each: LUID (low @+0, high @+4), DWORD attributes @+8

``TOKEN_STATISTICS`` (56 bytes)::

    @0 TokenId, @8 AuthenticationId, @16 ExpirationTime,
    @24 TokenType, @28 ImpersonationLevel,
    @32 DynamicCharged, @36 DynamicAvailable,
    @40 GroupCount, @44 PrivilegeCount, @48 ModifiedId

Lifetime note
-------------
Several structures store *pointers into the OS-returned buffer*
(``TOKEN_GROUPS``, ``TOKEN_RESTRICTED_SIDS``).  Copying ``buf.raw`` into a Python
``bytes`` object frees that memory and leaves dangling pointers, so those
decoders keep the live ``ctypes`` buffer alive for the duration of decoding and
copy the SID *strings* out before releasing it.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from typing import Final

from . import win32 as w

_PTR: Final = ctypes.sizeof(ctypes.c_void_p)
_SID_AND_ATTRIBUTES_STRIDE: Final = 16  # PSID(8) + DWORD(4) + pad(4)
_INLINE_SID_OFFSET: Final = 16  # header is PSID + DWORD + pad
_GROUP_ARRAY_OFFSET: Final = 8  # DWORD count + pad
_PRIVILEGE_ARRAY_OFFSET: Final = 4
_LUID_AND_ATTRIBUTES_STRIDE: Final = 12

#: Access rights needed to read every field below.  ``TOKEN_QUERY_SOURCE`` is
#: required for ``TokenSource`` and ``TOKEN_DUPLICATE`` lets callers derive a
#: restricted token from the handle afterwards.
TOKEN_QUERY_ACCESS: Final = w.TOKEN_QUERY | w.TOKEN_QUERY_SOURCE | w.TOKEN_DUPLICATE


# --------------------------------------------------------------------------- #
# Buffer helpers
# --------------------------------------------------------------------------- #


class _TokenBuffer:
    """Owns a live ``GetTokenInformation`` buffer.

    Keeping the ``ctypes`` buffer alive is mandatory: ``TOKEN_GROUPS`` and
    ``TOKEN_RESTRICTED_SIDS`` store pointers *into* this allocation.
    """

    __slots__ = ("handle", "_buf", "_size_field", "_used")

    def __init__(self, token_handle, info_class: int) -> None:
        size = w.DWORD(0)
        w._advapi32.GetTokenInformation(token_handle, info_class, None, 0, ctypes.byref(size))
        reported = int(size.value)
        if reported == 0:
            raise w.Win32Error(
                "GetTokenInformation(size)", w._last_error(), f"class={info_class}"
            )

        # Some classes (notably ``TokenElevation``) demand a buffer of *exactly*
        # the reported size and fail with ERROR_BAD_LENGTH when given more, while
        # others under-report and need slack.  So: try the exact size first, then
        # grow only if the call genuinely needs more.
        attempt_size = reported
        last_code = 0
        for _ in range(5):
            buf = ctypes.create_string_buffer(attempt_size)
            written = w.DWORD(attempt_size)
            if w._advapi32.GetTokenInformation(
                token_handle, info_class, buf, attempt_size, ctypes.byref(written)
            ):
                self._buf = buf
                self._size_field = written
                self._used = int(written.value)
                self.handle = token_handle
                return
            last_code = w._last_error()
            if last_code != w.ERROR_INSUFFICIENT_BUFFER:
                break
            attempt_size = max(int(written.value), attempt_size * 2, attempt_size + 32)

        raise w.Win32Error("GetTokenInformation", last_code, f"class={info_class}")

    @property
    def address(self) -> int:
        return ctypes.addressof(self._buf)

    @property
    def size(self) -> int:
        return self._used

    def dword(self, offset: int) -> int:
        return int.from_bytes(self._buf.raw[offset : offset + 4], "little")

    def qword(self, offset: int) -> int:
        return int.from_bytes(self._buf.raw[offset : offset + 8], "little")

    def sid_pointer(self, offset: int) -> str:
        pointer = self.qword(offset)
        if not pointer:
            return ""
        try:
            return w.sid_to_string(ctypes.c_void_p(pointer))
        except w.Win32Error:
            return ""

    def inline_sid(self, offset: int) -> str:
        """Decode a SID stored inline at ``offset`` (rev, count, auth, subauth[])."""
        address = self.address + offset
        count = ctypes.cast(address + 1, ctypes.POINTER(ctypes.c_ubyte))[0]
        end = offset + 8 + 4 * count
        if end > self._used:
            return ""
        try:
            return w.sid_to_string(ctypes.c_void_p(address))
        except w.Win32Error:
            return ""


def _read(token_handle, info_class: int) -> _TokenBuffer:
    return _TokenBuffer(token_handle, info_class)


# --------------------------------------------------------------------------- #
# Identity
# --------------------------------------------------------------------------- #


def token_user(token_handle) -> str:
    """The token's user SID (``TokenUser``)."""
    with_user = _read(token_handle, w.TokenUser)
    sid = with_user.inline_sid(_INLINE_SID_OFFSET)
    if sid:
        return sid
    # Defensive fallback for builds that store a real pointer instead.
    return with_user.sid_pointer(0)


def token_owner(token_handle) -> str:
    """The token's default owner SID (``TokenOwner``)."""
    with_owner = _read(token_handle, w.TokenOwner)
    sid = with_owner.inline_sid(_INLINE_SID_OFFSET)
    return sid or with_owner.sid_pointer(0)


# --------------------------------------------------------------------------- #
# Groups
# --------------------------------------------------------------------------- #

SE_GROUP_MANDATORY: Final = 0x00000001
SE_GROUP_ENABLED_BY_DEFAULT: Final = 0x00000002
SE_GROUP_ENABLED: Final = 0x00000004
SE_GROUP_OWNER: Final = 0x00000008
SE_GROUP_USE_FOR_DENY_ONLY: Final = 0x00000010
SE_GROUP_INTEGRITY: Final = 0x00000020
SE_GROUP_INTEGRITY_ENABLED: Final = 0x00000040
SE_GROUP_LOGON_ID: Final = 0xC0000000
SE_GROUP_RESOURCE: Final = 0x20000000


@dataclass(frozen=True)
class GroupEntry:
    sid: str
    attributes: int

    @property
    def enabled(self) -> bool:
        return bool(self.attributes & SE_GROUP_ENABLED) and not self.deny_only

    @property
    def deny_only(self) -> bool:
        return bool(self.attributes & SE_GROUP_USE_FOR_DENY_ONLY)

    @property
    def mandatory(self) -> bool:
        return bool(self.attributes & SE_GROUP_MANDATORY)

    @property
    def integrity(self) -> bool:
        return bool(self.attributes & SE_GROUP_INTEGRITY)

    @property
    def logon_sid(self) -> bool:
        return bool(self.attributes & SE_GROUP_LOGON_ID)

    def to_dict(self) -> dict:
        return {
            "sid": self.sid,
            "attributes": self.attributes,
            "enabled": self.enabled,
            "deny_only": self.deny_only,
            "integrity": self.integrity,
            "logon_sid": self.logon_sid,
        }


def token_groups(token_handle) -> list[GroupEntry]:
    """All groups (``TokenGroups``), including deny-only and integrity entries."""
    buffer = _read(token_handle, w.TokenGroups)
    count = buffer.dword(0)
    entries: list[GroupEntry] = []
    for index in range(count):
        offset = _GROUP_ARRAY_OFFSET + index * _SID_AND_ATTRIBUTES_STRIDE
        if offset + _SID_AND_ATTRIBUTES_STRIDE > buffer.size:
            break
        sid = buffer.sid_pointer(offset)
        if not sid:
            continue
        entries.append(GroupEntry(sid, buffer.dword(offset + _PTR)))
    return entries


def token_group_sids(token_handle) -> list[str]:
    return [entry.sid for entry in token_groups(token_handle)]


# --------------------------------------------------------------------------- #
# Privileges
# --------------------------------------------------------------------------- #

SE_PRIVILEGE_ENABLED_BY_DEFAULT: Final = 0x00000001
SE_PRIVILEGE_ENABLED: Final = 0x00000002
SE_PRIVILEGE_REMOVED: Final = 0x00000004
SE_PRIVILEGE_USED_FOR_ACCESS: Final = 0x80000000


@dataclass(frozen=True)
class PrivilegeEntry:
    name: str
    luid_low: int
    luid_high: int
    attributes: int

    @property
    def enabled(self) -> bool:
        return bool(self.attributes & SE_PRIVILEGE_ENABLED)

    @property
    def enabled_by_default(self) -> bool:
        return bool(self.attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT)

    @property
    def removed(self) -> bool:
        return bool(self.attributes & SE_PRIVILEGE_REMOVED)

    @property
    def luid(self) -> int:
        return (self.luid_high << 32) | self.luid_low

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "luid": self.luid,
            "attributes": self.attributes,
            "enabled": self.enabled,
            "removed": self.removed,
        }


def token_privileges(token_handle) -> list[PrivilegeEntry]:
    """Privileges present in the token (``TokenPrivileges``), with names."""
    buffer = _read(token_handle, w.TokenPrivileges)
    count = buffer.dword(0)
    entries: list[PrivilegeEntry] = []
    for index in range(count):
        offset = _PRIVILEGE_ARRAY_OFFSET + index * _LUID_AND_ATTRIBUTES_STRIDE
        if offset + _LUID_AND_ATTRIBUTES_STRIDE > buffer.size:
            break
        low = buffer.dword(offset)
        high = int.from_bytes(buffer._buf.raw[offset + 4 : offset + 8], "little", signed=True)
        attributes = buffer.dword(offset + 8)
        entries.append(
            PrivilegeEntry(
                name=w.privilege_name(low & 0xFFFFFFFF, high) or f"LUID(0x{(high << 32) | low:016X})",
                luid_low=low,
                luid_high=high,
                attributes=attributes,
            )
        )
    return entries


# --------------------------------------------------------------------------- #
# Restricted SIDs -- the WRITE_RESTRICTED gate
# --------------------------------------------------------------------------- #


def token_restricted_sids(token_handle) -> list[str]:
    """Restricted SIDs (``TokenRestrictedSids``).

    This is the single most important field for the sandbox.  With
    ``WRITE_RESTRICTED`` set, every *write* access check must be satisfied by one
    of these SIDs **in addition to** the normal token check.  An empty list here
    means write restriction is not in force, and the sandbox must refuse to run.

    Layout (verified): ``DWORD count`` then ``SID_AND_ATTRIBUTES[count]``.  The
    pointers refer into the live OS buffer, so SIDs are copied to strings before
    this function returns and the buffer is released.
    """
    buffer = _read(token_handle, w.TokenRestrictedSids)
    if buffer.size < _GROUP_ARRAY_OFFSET:
        return []
    count = buffer.dword(0)
    sids: list[str] = []
    for index in range(count):
        offset = _GROUP_ARRAY_OFFSET + index * _SID_AND_ATTRIBUTES_STRIDE
        if offset + _SID_AND_ATTRIBUTES_STRIDE > buffer.size:
            break
        sid = buffer.sid_pointer(offset)
        if sid:
            sids.append(sid)
    return sids


# --------------------------------------------------------------------------- #
# Scalar / small fields
# --------------------------------------------------------------------------- #


def token_type(token_handle) -> int:
    """``TokenPrimary`` (1) or ``TokenImpersonation`` (2)."""
    return _read(token_handle, w.TokenType).dword(0)


def token_session_id(token_handle) -> int:
    return _read(token_handle, w.TokenSessionId).dword(0)


def token_is_restricted(token_handle) -> bool:
    """``TokenIsRestricted``: 1 when built by ``CreateRestrictedToken``."""
    return bool(_read(token_handle, w.TokenIsRestricted).dword(0))


def token_has_restrictions(token_handle) -> bool:
    """``TokenHasRestrictions``: set by ``WRITE_RESTRICTED``."""
    return bool(_read(token_handle, w.TokenHasRestrictions).dword(0))


def token_sandbox_inert(token_handle) -> bool:
    """``TokenSandBoxInert``: set by ``SANDBOX_INERT``."""
    return bool(_read(token_handle, w.TokenSandBoxInert).dword(0))


def token_elevation_type(token_handle) -> int:
    return _read(token_handle, w.TokenElevationType).dword(0)


def token_elevation(token_handle) -> bool:
    return bool(_read(token_handle, w.TokenElevation).dword(0))


def token_is_appcontainer(token_handle) -> bool:
    return bool(_read(token_handle, w.TokenIsAppContainer).dword(0))


def token_virtualization_enabled(token_handle) -> bool:
    return bool(_read(token_handle, w.TokenVirtualizationEnabled).dword(0))


def token_elevation_type_name(value: int) -> str:
    return {
        w.TokenElevationTypeDefault: "default",
        w.TokenElevationTypeFull: "full",
        w.TokenElevationTypeLimited: "limited",
    }.get(value, f"unknown({value})")


def token_source(token_handle) -> str:
    """``TokenSource`` -- the ``"User32"``-style 8-byte creator tag."""
    buffer = _read(token_handle, w.TokenSource)
    raw = buffer._buf.raw[:8]
    return raw.split(b"\0", 1)[0].decode("ascii", errors="replace")


# --------------------------------------------------------------------------- #
# Integrity level
# --------------------------------------------------------------------------- #


def token_integrity_sid(token_handle) -> str:
    """Integrity level SID (``TokenIntegrityLevel``, e.g. ``S-1-16-8192``)."""
    buffer = _read(token_handle, w.TokenIntegrityLevel)
    return buffer.inline_sid(_INLINE_SID_OFFSET)


def token_integrity_level(token_handle) -> int:
    """Numeric RID of the integrity SID (``0x2000`` = medium, ``-1`` unknown)."""
    sid = token_integrity_sid(token_handle)
    if not sid:
        return -1
    try:
        return int(sid.rsplit("-", 1)[-1])
    except ValueError:
        return -1


def integrity_level_name(level: int) -> str:
    if level < 0:
        return "unknown"
    return w.TokenIntegrityLevelNames.get(level, f"unknown(0x{level:04X})")


# --------------------------------------------------------------------------- #
# Statistics
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TokenStatistics:
    token_id: int
    authentication_id: int
    expiration_time: int
    token_type: int
    impersonation_level: int
    dynamic_charged: int
    dynamic_available: int
    group_count: int
    privilege_count: int
    modified_id: int

    def to_dict(self) -> dict:
        return {
            "token_id": self.token_id,
            "authentication_id": self.authentication_id,
            "expiration_time": self.expiration_time,
            "token_type": self.token_type,
            "impersonation_level": self.impersonation_level,
            "dynamic_charged": self.dynamic_charged,
            "dynamic_available": self.dynamic_available,
            "group_count": self.group_count,
            "privilege_count": self.privilege_count,
            "modified_id": self.modified_id,
        }


def token_statistics(token_handle) -> TokenStatistics:
    buffer = _read(token_handle, w.TokenStatistics)
    return TokenStatistics(
        token_id=buffer.qword(0),
        authentication_id=buffer.qword(8),
        expiration_time=buffer.qword(16),
        token_type=buffer.dword(24),
        impersonation_level=buffer.dword(28),
        dynamic_charged=buffer.dword(32),
        dynamic_available=buffer.dword(36),
        group_count=buffer.dword(40),
        privilege_count=buffer.dword(44),
        modified_id=buffer.qword(48),
    )


# --------------------------------------------------------------------------- #
# Default DACL (what children inherit if none is supplied)
# --------------------------------------------------------------------------- #


def token_default_dacl_entries(token_handle) -> list[w.AclEntry]:
    """Decoded default DACL.  Read-only: the ACL is inspected, never applied."""
    buffer = _read(token_handle, w.TokenDefaultDacl)
    acl_pointer = buffer.qword(0)
    if not acl_pointer:
        return []
    return w.decode_acl(ctypes.c_void_p(acl_pointer))


def token_default_dacl_sddl(token_handle) -> str:
    entries = token_default_dacl_entries(token_handle)
    return ";".join(f"(type={e.ace_type},mask=0x{e.mask:08X},{e.sid})" for e in entries)


# --------------------------------------------------------------------------- #
# Aggregate report
# --------------------------------------------------------------------------- #


@dataclass
class TokenReport:
    """Complete snapshot of a token's security-relevant fields."""

    user: str = ""
    owner: str = ""
    groups: list[GroupEntry] = field(default_factory=list)
    privileges: list[PrivilegeEntry] = field(default_factory=list)
    restricted_sids: list[str] = field(default_factory=list)
    is_restricted: bool = False
    has_restrictions: bool = False
    sandbox_inert: bool = False
    elevation_type: int = 0
    elevated: bool = False
    integrity_sid: str = ""
    integrity_level: int = -1
    session_id: int = -1
    type: int = 0
    is_appcontainer: bool = False
    virtualization_enabled: bool = False
    source: str = ""
    statistics: TokenStatistics | None = None
    default_dacl: str = ""
    errors: list[str] = field(default_factory=list)

    # -- derived views -----------------------------------------------------
    @property
    def group_sids(self) -> list[str]:
        return [group.sid for group in self.groups]

    @property
    def enabled_privileges(self) -> list[PrivilegeEntry]:
        return [entry for entry in self.privileges if entry.enabled]

    @property
    def privilege_count(self) -> int:
        return len(self.privileges)

    @property
    def enabled_privilege_count(self) -> int:
        return len(self.enabled_privileges)

    @property
    def write_restricted(self) -> bool:
        """True only when the token really carries a write-restriction SID set."""
        return bool(self.restricted_sids) and self.has_restrictions

    @property
    def deny_only_sids(self) -> list[str]:
        return [group.sid for group in self.groups if group.deny_only]

    def has_group(self, sid: str) -> bool:
        return any(group.sid == sid for group in self.groups)

    def to_dict(self) -> dict:
        return {
            "user": self.user,
            "owner": self.owner,
            "groups": [group.to_dict() for group in self.groups],
            "group_count": len(self.groups),
            "deny_only_sids": self.deny_only_sids,
            "privileges": [entry.to_dict() for entry in self.privileges],
            "privilege_count": self.privilege_count,
            "enabled_privilege_count": self.enabled_privilege_count,
            "restricted_sids": list(self.restricted_sids),
            "is_restricted": self.is_restricted,
            "has_restrictions": self.has_restrictions,
            "write_restricted": self.write_restricted,
            "sandbox_inert": self.sandbox_inert,
            "elevation_type": self.elevation_type,
            "elevation_type_name": token_elevation_type_name(self.elevation_type),
            "elevated": self.elevated,
            "integrity_sid": self.integrity_sid,
            "integrity_level": self.integrity_level,
            "integrity_level_name": integrity_level_name(self.integrity_level),
            "session_id": self.session_id,
            "token_type": self.type,
            "is_appcontainer": self.is_appcontainer,
            "virtualization_enabled": self.virtualization_enabled,
            "source": self.source,
            "statistics": self.statistics.to_dict() if self.statistics else None,
            "default_dacl": self.default_dacl,
            "errors": list(self.errors),
        }

    def summary(self) -> str:
        """One-line human summary for logs and diagnostics."""
        return (
            f"user={self.user} integrity={integrity_level_name(self.integrity_level)} "
            f"restricted={self.is_restricted} write_restricted={self.write_restricted} "
            f"restricted_sids={len(self.restricted_sids)} "
            f"privileges={self.privilege_count}/{self.enabled_privilege_count} enabled"
        )


def describe_token(token_handle) -> TokenReport:
    """Build a :class:`TokenReport`.

    Optional fields degrade into :attr:`TokenReport.errors` instead of raising, so
    a partially-readable token still yields a truthful partial report.  Fields
    that gate security decisions (identity, restriction state, restricted SIDs)
    are *not* optional: if they fail, the error is recorded and the corresponding
    value stays at its fail-closed default.
    """
    report = TokenReport()

    def attempt(label: str, function) -> object | None:
        try:
            return function(token_handle)
        except (w.Win32Error, OSError) as exc:
            report.errors.append(f"{label}: {exc}")
            return None

    report.user = attempt("user", token_user) or ""
    report.owner = attempt("owner", token_owner) or ""
    report.groups = attempt("groups", token_groups) or []
    report.privileges = attempt("privileges", token_privileges) or []
    # Security-critical: a failure here must leave the list empty (fail closed).
    report.restricted_sids = attempt("restricted_sids", token_restricted_sids) or []
    report.is_restricted = bool(attempt("is_restricted", token_is_restricted))
    report.has_restrictions = bool(attempt("has_restrictions", token_has_restrictions))
    report.sandbox_inert = bool(attempt("sandbox_inert", token_sandbox_inert))
    report.elevation_type = attempt("elevation_type", token_elevation_type) or 0
    report.elevated = bool(attempt("elevation", token_elevation))
    report.integrity_sid = attempt("integrity_sid", token_integrity_sid) or ""
    report.integrity_level = attempt("integrity_level", token_integrity_level)
    if report.integrity_level is None:
        report.integrity_level = -1
    report.session_id = attempt("session_id", token_session_id) or -1
    report.type = attempt("token_type", token_type) or 0
    report.is_appcontainer = bool(attempt("is_appcontainer", token_is_appcontainer))
    report.virtualization_enabled = bool(
        attempt("virtualization_enabled", token_virtualization_enabled)
    )
    report.source = attempt("source", token_source) or ""
    report.statistics = attempt("statistics", token_statistics)
    report.default_dacl = attempt("default_dacl", token_default_dacl_sddl) or ""
    return report


def describe_current_token() -> TokenReport:
    """Describe this process's own token, read-only."""
    with w.open_current_process_token(TOKEN_QUERY_ACCESS) as token:
        return describe_token(token.value)


def describe_process_token(pid: int) -> TokenReport:
    """Describe another process's token, read-only (used to audit children)."""
    with w.open_process(pid, 0x1000) as process:  # PROCESS_QUERY_LIMITED_INFORMATION
        with w.open_process_token(process.value, TOKEN_QUERY_ACCESS) as token:
            return describe_token(token.value)