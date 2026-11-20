"""Minimal, dependency-free Win32 bindings for the Kanade D-only sandbox.

Only the Python 3.12 standard library (``ctypes``) is used.  The surface here is
deliberately small: everything the sandbox needs and nothing else, so the
privileged code path stays auditable.

Hard rules honoured by this module
----------------------------------
* No impersonation API is bound at all (no ``LogonUser``, no
  ``ImpersonateLoggedOnUser``, no ``SetThreadToken``, no ``CreateProcessWithLogonW``).
  The sandbox never assumes another user's identity.
* Nothing in this module writes file data.  Write-intent questions are answered
  with ``AccessCheck`` or with ``CreateFileW`` calls that request write access to
  an *existing* object and close the handle immediately without writing.
* Every failure raises :class:`Win32Error` carrying the symbolic API name and the
  raw ``GetLastError`` code.  "Denied" is never conflated with "broken".
* Handles are wrapped in :class:`Handle` so ``CloseHandle`` cannot be skipped and
  double-close is impossible.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import uuid
from typing import Final

# --------------------------------------------------------------------------- #
# Token access rights
# --------------------------------------------------------------------------- #

TOKEN_ASSIGN_PRIMARY: Final = 0x0001
TOKEN_DUPLICATE: Final = 0x0002
TOKEN_IMPERSONATE: Final = 0x0004
TOKEN_QUERY: Final = 0x0008
TOKEN_QUERY_SOURCE: Final = 0x0010
TOKEN_ADJUST_PRIVILEGES: Final = 0x0020
TOKEN_ADJUST_GROUPS: Final = 0x0040
TOKEN_ADJUST_DEFAULT: Final = 0x0080
TOKEN_ADJUST_SESSIONID: Final = 0x0100
TOKEN_ALL_ACCESS: Final = 0x000F01FF

# --------------------------------------------------------------------------- #
# CreateRestrictedToken flags
# --------------------------------------------------------------------------- #

DISABLE_MAX_PRIVILEGE: Final = 0x01
SANDBOX_INERT: Final = 0x02
LUA_TOKEN: Final = 0x04
WRITE_RESTRICTED: Final = 0x08

# --------------------------------------------------------------------------- #
# Process creation
# --------------------------------------------------------------------------- #

CREATE_SUSPENDED: Final = 0x00000004
CREATE_UNICODE_ENVIRONMENT: Final = 0x00000400
CREATE_NO_WINDOW: Final = 0x08000000
EXTENDED_STARTUPINFO_PRESENT: Final = 0x00080000
CREATE_BREAKAWAY_FROM_JOB: Final = 0x01000000
DETACHED_PROCESS: Final = 0x00000008
CREATE_NEW_CONSOLE: Final = 0x00000010

STARTF_USESTDHANDLES: Final = 0x00000100
STARTF_USESHOWWINDOW: Final = 0x00000001
STARTF_FORCEOFFFEEDBACK: Final = 0x00000080
SW_HIDE: Final = 0

# --------------------------------------------------------------------------- #
# SECURITY_IMPERSONATION_LEVEL / TOKEN_TYPE / TOKEN_INFORMATION_CLASS
# --------------------------------------------------------------------------- #

SecurityAnonymous: Final = 0
SecurityIdentification: Final = 1
SecurityImpersonation: Final = 2
SecurityDelegation: Final = 3

TokenPrimary: Final = 1
TokenImpersonation: Final = 2

# NOTE: these follow winnt.h *including* the reserved ``TokenSessionReference``
# (14).  Omitting it shifts every later class by one and silently returns the
# wrong structure -- which would have made ``TokenHasRestrictions`` report
# "no restrictions" for a restricted token.  Each value below that the sandbox
# relies on was verified empirically against live token data (see
# tests/test_token_fields.py), never taken on faith from a header listing.
TokenUser: Final = 1
TokenGroups: Final = 2
TokenPrivileges: Final = 3
TokenOwner: Final = 4
TokenPrimaryGroup: Final = 5
TokenDefaultDacl: Final = 6
TokenSource: Final = 7
TokenType: Final = 8
TokenImpersonationLevel: Final = 9
TokenStatistics: Final = 10
TokenRestrictedSids: Final = 11
TokenSessionId: Final = 12
TokenGroupsAndPrivileges: Final = 13
TokenSessionReference: Final = 14
TokenSandBoxInert: Final = 15
TokenAuditPolicy: Final = 16
TokenOrigin: Final = 17
TokenElevationType: Final = 18
TokenLinkedToken: Final = 19
TokenElevation: Final = 20
TokenHasRestrictions: Final = 21
TokenAccessInformation: Final = 22
TokenVirtualizationAllowed: Final = 23
TokenVirtualizationEnabled: Final = 24
TokenIntegrityLevel: Final = 25
TokenUIAccess: Final = 26
TokenMandatoryPolicy: Final = 27
TokenLogonSid: Final = 28
TokenIsAppContainer: Final = 29
TokenCapabilities: Final = 30
TokenAppContainerSid: Final = 31
TokenIsRestricted: Final = 40
TokenProcessTrustLevel: Final = 41

TokenElevationTypeDefault: Final = 1
TokenElevationTypeFull: Final = 2
TokenElevationTypeLimited: Final = 3

TokenIntegrityLevelNames: Final = {
    0x0000: "Untrusted",
    0x1000: "Low",
    0x2000: "Medium",
    0x2100: "MediumPlus",
    0x3000: "High",
    0x4000: "System",
    0x5000: "Protected",
}

# --------------------------------------------------------------------------- #
# SECURITY_INFORMATION
# --------------------------------------------------------------------------- #

OWNER_SECURITY_INFORMATION: Final = 0x00000001
GROUP_SECURITY_INFORMATION: Final = 0x00000002
DACL_SECURITY_INFORMATION: Final = 0x00000004
SACL_SECURITY_INFORMATION: Final = 0x00000008
LABEL_SECURITY_INFORMATION: Final = 0x00000010
UNPROTECTED_DACL_SECURITY_INFORMATION: Final = 0x20000000
PROTECTED_DACL_SECURITY_INFORMATION: Final = 0x80000000

SE_DACL_PRESENT: Final = 0x0004
SE_DACL_PROTECTED: Final = 0x1000
SE_DACL_AUTO_INHERITED: Final = 0x0400
SE_DACL_DEFAULTED: Final = 0x0008

# --------------------------------------------------------------------------- #
# ACE
# --------------------------------------------------------------------------- #

ACCESS_ALLOWED_ACE_TYPE: Final = 0
ACCESS_DENIED_ACE_TYPE: Final = 1
ACCESS_ALLOWED_OBJECT_ACE_TYPE: Final = 5
ACCESS_DENIED_OBJECT_ACE_TYPE: Final = 6

OBJECT_INHERIT_ACE: Final = 0x01
CONTAINER_INHERIT_ACE: Final = 0x02
NO_PROPAGATE_INHERIT_ACE: Final = 0x04
INHERIT_ONLY_ACE: Final = 0x08
INHERITED_ACE: Final = 0x10
SUCCESSFUL_ACCESS_ACE_FLAG: Final = 0x40
FAILED_ACCESS_ACE_FLAG: Final = 0x80

SUB_CONTAINERS_AND_OBJECTS_INHERIT: Final = (
    CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
)

# --------------------------------------------------------------------------- #
# ACCESS_MODE (EXPLICIT_ACCESS)
# --------------------------------------------------------------------------- #

NOT_USED_ACCESS: Final = 0
GRANT_ACCESS: Final = 1
SET_ACCESS: Final = 2
DENY_ACCESS: Final = 3
REVOKE_ACCESS: Final = 4

TRUSTEE_IS_SID: Final = 0
TRUSTEE_IS_UNKNOWN: Final = 0

# --------------------------------------------------------------------------- #
# Access masks
# --------------------------------------------------------------------------- #

DELETE: Final = 0x00010000
READ_CONTROL: Final = 0x00020000
WRITE_DAC: Final = 0x00040000
WRITE_OWNER: Final = 0x00080000
SYNCHRONIZE: Final = 0x00100000
STANDARD_RIGHTS_REQUIRED: Final = 0x000F0000

GENERIC_READ: Final = 0x80000000
GENERIC_WRITE: Final = 0x40000000
GENERIC_EXECUTE: Final = 0x20000000
GENERIC_ALL: Final = 0x10000000

FILE_READ_DATA: Final = 0x0001
FILE_WRITE_DATA: Final = 0x0002
FILE_APPEND_DATA: Final = 0x0004
FILE_READ_EA: Final = 0x0008
FILE_WRITE_EA: Final = 0x0010
FILE_EXECUTE: Final = 0x0020
FILE_DELETE_CHILD: Final = 0x0040
FILE_READ_ATTRIBUTES: Final = 0x0080
FILE_WRITE_ATTRIBUTES: Final = 0x0100
FILE_ALL_ACCESS: Final = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1FF

# Directory aliases (same bits, different names)
DIR_TRAVERSE: Final = FILE_EXECUTE
DIR_LIST: Final = FILE_READ_DATA
DIR_ADD_FILE: Final = FILE_WRITE_DATA
DIR_ADD_SUBDIRECTORY: Final = FILE_APPEND_DATA

FILE_GENERIC_READ: Final = (
    STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA
)
FILE_GENERIC_WRITE: Final = (
    STANDARD_RIGHTS_REQUIRED
    | SYNCHRONIZE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_ATTRIBUTES
    | FILE_WRITE_EA
)
FILE_GENERIC_EXECUTE: Final = (
    STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_EXECUTE | FILE_READ_EA
)

# "Modify" for a directory: create/delete children, write attributes, delete self.
DIRECTORY_MODIFY: Final = (
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD
)

# --------------------------------------------------------------------------- #
# CreateFile
# --------------------------------------------------------------------------- #

FILE_SHARE_READ: Final = 0x00000001
FILE_SHARE_WRITE: Final = 0x00000002
FILE_SHARE_DELETE: Final = 0x00000004
FILE_SHARE_ALL: Final = 0x7

CREATE_NEW: Final = 1
CREATE_ALWAYS: Final = 2
OPEN_EXISTING: Final = 3
OPEN_ALWAYS: Final = 4
TRUNCATE_EXISTING: Final = 5

FILE_FLAG_BACKUP_SEMANTICS: Final = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT: Final = 0x00200000
FILE_FLAG_OPEN_NO_RECALL: Final = 0x00100000
FILE_ATTRIBUTE_DIRECTORY: Final = 0x00000010
FILE_ATTRIBUTE_READONLY: Final = 0x00000001
FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x00000400
INVALID_HANDLE_VALUE: Final = ctypes.c_void_p(-1).value
INVALID_FILE_ATTRIBUTES: Final = 0xFFFFFFFF

# --------------------------------------------------------------------------- #
# Job objects
# --------------------------------------------------------------------------- #

JobObjectExtendedLimitInformation: Final = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Final = 0x00002000
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: Final = 0x00000400
JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Final = 0x00000008

# --------------------------------------------------------------------------- #
# Error codes
# --------------------------------------------------------------------------- #

ERROR_SUCCESS: Final = 0
ERROR_INVALID_FUNCTION: Final = 1
ERROR_INVALID_HANDLE: Final = 2
ERROR_ACCESS_DENIED: Final = 5
ERROR_INVALID_PARAMETER: Final = 87
ERROR_BROKEN_PIPE: Final = 109
ERROR_CALL_NOT_IMPLEMENTED: Final = 120
ERROR_SEM_TIMEOUT: Final = 121
ERROR_INSUFFICIENT_BUFFER: Final = 122
ERROR_BAD_PATHNAME: Final = 161
ERROR_BAD_ARGUMENTS: Final = 160
ERROR_PRIVILEGE_NOT_HELD: Final = 1314
ERROR_ALREADY_EXISTS: Final = 183
ERROR_PIPE_CONNECTED: Final = 535
ERROR_FILE_NOT_FOUND: Final = 2
ERROR_PATH_NOT_FOUND: Final = 3
WAIT_TIMEOUT: Final = 0x102
WAIT_OBJECT_0: Final = 0
WAIT_FAILED: Final = 0xFFFFFFFF

# --------------------------------------------------------------------------- #
# SID constants
# --------------------------------------------------------------------------- #

WIN_WORLD_SID: Final = "S-1-1-0"
WIN_LOCAL_SID: Final = "S-1-2-0"
WIN_NETWORK_SID: Final = "S-1-5-2"
WIN_AUTHENTICATED_USERS_SID: Final = "S-1-5-11"
WIN_USERS_SID: Final = "S-1-5-32-545"
WIN_ADMIN_SID: Final = "S-1-5-32-544"
WIN_SYSTEM_SID: Final = "S-1-5-18"

SDDL_REVISION_1: Final = 1

# Restriction SID prefix.  ``S-1-5`` is the NT authority; the remaining four
# sub-authorities are 160 random bits, so a generated SID can never collide with
# a real account, a well-known SID, or another sandbox instance on any host.
RESTRICTED_SID_PREFIX: Final = "S-1-5"

# --------------------------------------------------------------------------- #
# Types
# --------------------------------------------------------------------------- #

LPWSTR = wintypes.LPWSTR
LPCWSTR = wintypes.LPCWSTR
DWORD = wintypes.DWORD
BOOL = wintypes.BOOL
HANDLE = wintypes.HANDLE
LPVOID = wintypes.LPVOID


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", DWORD),
        ("lpSecurityDescriptor", LPVOID),
        ("bInheritHandle", BOOL),
    ]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", LPVOID), ("Attributes", DWORD)]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", DWORD), ("HighPart", wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


class ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", wintypes.BYTE),
        ("AceFlags", wintypes.BYTE),
        ("AceSize", wintypes.WORD),
    ]


class TRUSTEE_W(ctypes.Structure):
    _fields_ = [
        ("pMultipleTrustee", LPVOID),
        ("MultipleTrusteeOperation", ctypes.c_int),
        ("TrusteeForm", ctypes.c_int),
        ("TrusteeType", ctypes.c_int),
        ("ptstrName", LPWSTR),
    ]


class EXPLICIT_ACCESS_W(ctypes.Structure):
    _fields_ = [
        ("grfAccessPermissions", DWORD),
        ("grfAccessMode", ctypes.c_int),
        ("grfInheritance", DWORD),
        ("Trustee", TRUSTEE_W),
    ]


class GENERIC_MAPPING(ctypes.Structure):
    _fields_ = [
        ("GenericRead", DWORD),
        ("GenericWrite", DWORD),
        ("GenericExecute", DWORD),
        ("GenericAll", DWORD),
    ]


class PRIVILEGE_SET(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", DWORD),
        ("Control", DWORD),
        ("Privilege", LUID_AND_ATTRIBUTES * 1),
    ]


FILE_GENERIC_MAPPING = GENERIC_MAPPING(
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS
)


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", DWORD),
        ("lpReserved", LPWSTR),
        ("lpDesktop", LPWSTR),
        ("lpTitle", LPWSTR),
        ("dwX", DWORD),
        ("dwY", DWORD),
        ("dwXSize", DWORD),
        ("dwYSize", DWORD),
        ("dwXCountChars", DWORD),
        ("dwYCountChars", DWORD),
        ("dwFillAttribute", DWORD),
        ("dwFlags", DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
        ("hStdInput", HANDLE),
        ("hStdOutput", HANDLE),
        ("hStdError", HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", HANDLE),
        ("hThread", HANDLE),
        ("dwProcessId", DWORD),
        ("dwThreadId", DWORD),
    ]


class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", DWORD),
        ("nFileSizeHigh", DWORD),
        ("nFileSizeLow", DWORD),
        ("nNumberOfLinks", DWORD),
        ("nFileIndexHigh", DWORD),
        ("nFileIndexLow", DWORD),
    ]


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", DWORD),
        ("AclBytesInUse", DWORD),
        ("AclBytesFree", DWORD),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", DWORD),
        ("SchedulingClass", DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class Win32Error(OSError):
    """A Win32 call failed; carries the symbolic API name and raw error code."""

    def __init__(self, function: str, code: int, detail: str = "") -> None:
        self.function = function
        self.code = code
        self.detail = detail
        try:
            formatted = ctypes.FormatError(code).strip()
        except Exception:  # pragma: no cover - FormatError is best effort
            formatted = ""
        message = f"{function} failed with Win32 error {code}"
        if formatted:
            message += f" ({formatted})"
        if detail:
            message += f": {detail}"
        super().__init__(code, message)
        self.winerror = code

    @property
    def denied(self) -> bool:
        return self.code == ERROR_ACCESS_DENIED


def _last_error() -> int:
    return ctypes.get_last_error()


def _check(result, function: str, detail: str = "") -> int:
    if not result:
        raise Win32Error(function, _last_error(), detail)
    return result


# --------------------------------------------------------------------------- #
# DLL objects
# --------------------------------------------------------------------------- #

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_userenv = ctypes.WinDLL("userenv", use_last_error=True)


# --------------------------------------------------------------------------- #
# Handle wrapper
# --------------------------------------------------------------------------- #


class Handle:
    """RAII wrapper for a Win32 ``HANDLE``; close is idempotent."""

    __slots__ = ("_handle", "_kind", "_closed")

    def __init__(self, handle, kind: str = "handle") -> None:
        self._handle = handle
        self._kind = kind
        self._closed = False

    @property
    def value(self):
        return self._handle

    @property
    def valid(self) -> bool:
        return (
            not self._closed
            and self._handle is not None
            and self._handle != 0
            and self._handle != INVALID_HANDLE_VALUE
        )

    @property
    def kind(self) -> str:
        return self._kind

    def detach(self):
        handle, self._handle = self._handle, None
        self._closed = True
        return handle

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        handle, self._handle = self._handle, None
        if handle is None or handle == 0 or handle == INVALID_HANDLE_VALUE:
            return
        _kernel32.CloseHandle(HANDLE(handle))

    def __enter__(self) -> "Handle":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def __del__(self) -> None:  # pragma: no cover - interpreter shutdown
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        return f"<Handle {self._kind} {self._handle!r} {state}>"


# --------------------------------------------------------------------------- #
# SID
# --------------------------------------------------------------------------- #


class Sid:
    """Owned SID buffer (freed with ``LocalFree``)."""

    __slots__ = ("_ptr", "_raw", "_string")

    def __init__(self, sid_string: str) -> None:
        raw = LPVOID()
        _check(
            _advapi32.ConvertStringSidToSidW(sid_string, ctypes.byref(raw)),
            "ConvertStringSidToSidW",
            sid_string,
        )
        self._raw = raw
        self._ptr = ctypes.cast(raw, ctypes.c_void_p)
        self._string = sid_string

    @classmethod
    def random_restricted(cls) -> "Sid":
        """A fresh, unguessable restricted SID: ``S-1-5-<4x random u32>``."""
        value = uuid.uuid4().int
        parts = [(value >> (32 * n)) & 0xFFFFFFFF for n in (3, 2, 1, 0)]
        return cls(RESTRICTED_SID_PREFIX + "-" + "-".join(str(p) for p in parts))

    @property
    def ptr(self) -> ctypes.c_void_p:
        if self._ptr is None:
            raise Win32Error("Sid.ptr", ERROR_INVALID_HANDLE, "SID already freed")
        return self._ptr

    @property
    def string(self) -> str:
        return self._string

    @property
    def length(self) -> int:
        return int(_advapi32.GetLengthSid(self.ptr))

    def free(self) -> None:
        if self._raw:
            _kernel32.LocalFree(self._raw)
            self._raw = None
            self._ptr = None

    def __enter__(self) -> "Sid":
        return self

    def __exit__(self, *_exc) -> None:
        self.free()

    def __del__(self) -> None:  # pragma: no cover
        try:
            self.free()
        except Exception:
            pass

    def __repr__(self) -> str:
        return f"<Sid {self._string}>"


def sid_to_string(sid_ptr) -> str:
    out = LPWSTR()
    _check(_advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)), "ConvertSidToStringSidW")
    try:
        return out.value or ""
    finally:
        _kernel32.LocalFree(ctypes.cast(out, ctypes.c_void_p))


def equal_sid(a, b) -> bool:
    return bool(_advapi32.EqualSid(a, b))


def privilege_name(low: int, high: int) -> str:
    """Translate a LUID back to its ``SeXxxPrivilege`` name.

    Only usable for LUIDs the local system knows; unknown LUIDs (e.g. synthetic
    ones on a restricted token) return ``""``.
    """
    luid = LUID(LowPart=DWORD(low & 0xFFFFFFFF), HighPart=wintypes.LONG(high))
    size = DWORD(0)
    _advapi32.LookupPrivilegeNameW(None, ctypes.byref(luid), None, ctypes.byref(size))
    if size.value == 0:
        return ""
    buf = ctypes.create_unicode_buffer(size.value + 1)
    if not _advapi32.LookupPrivilegeNameW(None, ctypes.byref(luid), buf, ctypes.byref(size)):
        return ""
    return buf.value


# --------------------------------------------------------------------------- #
# kernel32: process / thread / handle
# --------------------------------------------------------------------------- #

_kernel32.CloseHandle.argtypes = [HANDLE]
_kernel32.CloseHandle.restype = BOOL

_kernel32.GetCurrentProcess.argtypes = []
_kernel32.GetCurrentProcess.restype = HANDLE

_kernel32.GetCurrentProcessId.argtypes = []
_kernel32.GetCurrentProcessId.restype = DWORD

_kernel32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
_kernel32.OpenProcess.restype = HANDLE

_kernel32.GetExitCodeProcess.argtypes = [HANDLE, ctypes.POINTER(DWORD)]
_kernel32.GetExitCodeProcess.restype = BOOL

_kernel32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
_kernel32.WaitForSingleObject.restype = DWORD

_kernel32.TerminateProcess.argtypes = [HANDLE, ctypes.c_uint]
_kernel32.TerminateProcess.restype = BOOL

_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p

_kernel32.CreatePipe.argtypes = [
    ctypes.POINTER(HANDLE),
    ctypes.POINTER(HANDLE),
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    DWORD,
]
_kernel32.CreatePipe.restype = BOOL

_kernel32.SetHandleInformation.argtypes = [HANDLE, DWORD, DWORD]
_kernel32.SetHandleInformation.restype = BOOL
HANDLE_FLAG_INHERIT: Final = 0x1

_kernel32.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD), ctypes.c_void_p]
_kernel32.ReadFile.restype = BOOL

_kernel32.CreateFileW.argtypes = [
    LPCWSTR,
    DWORD,
    DWORD,
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    DWORD,
    DWORD,
    HANDLE,
]
_kernel32.CreateFileW.restype = HANDLE

_kernel32.GetFileInformationByHandle.argtypes = [HANDLE, ctypes.POINTER(BY_HANDLE_FILE_INFORMATION)]
_kernel32.GetFileInformationByHandle.restype = BOOL

_kernel32.GetFileAttributesW.argtypes = [LPCWSTR]
_kernel32.GetFileAttributesW.restype = DWORD

_kernel32.GetFinalPathNameByHandleW.argtypes = [HANDLE, LPWSTR, DWORD, DWORD]
_kernel32.GetFinalPathNameByHandleW.restype = DWORD
VOLUME_NAME_DOS: Final = 0x0
FILE_NAME_NORMALIZED: Final = 0x0

_kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, LPCWSTR]
_kernel32.CreateJobObjectW.restype = HANDLE

_kernel32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
_kernel32.AssignProcessToJobObject.restype = BOOL

_kernel32.SetInformationJobObject.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD]
_kernel32.SetInformationJobObject.restype = BOOL

_kernel32.TerminateJobObject.argtypes = [HANDLE, ctypes.c_uint]
_kernel32.TerminateJobObject.restype = BOOL


def current_process_handle() -> HANDLE:
    return _kernel32.GetCurrentProcess()


def current_process_id() -> int:
    return int(_kernel32.GetCurrentProcessId())


def open_process(pid: int, access: int = 0x1000) -> Handle:
    raw = _kernel32.OpenProcess(DWORD(access), False, DWORD(pid))
    if not raw:
        raise Win32Error("OpenProcess", _last_error(), f"pid={pid} access=0x{access:08X}")
    return Handle(raw, "process")


def wait_for_single_object(handle, milliseconds: int = 0xFFFFFFFF) -> int:
    return int(_kernel32.WaitForSingleObject(handle, DWORD(milliseconds)))


def get_exit_code_process(handle) -> int:
    code = DWORD()
    _check(_kernel32.GetExitCodeProcess(handle, ctypes.byref(code)), "GetExitCodeProcess")
    return int(code.value)


def terminate_process(handle, exit_code: int = 1) -> None:
    _check(_kernel32.TerminateProcess(handle, DWORD(exit_code)), "TerminateProcess")


def create_pipe(inheritable: bool = True) -> tuple[Handle, Handle]:
    """Create an anonymous pipe; returns ``(read, write)``."""
    read_raw = HANDLE()
    write_raw = HANDLE()
    sa = SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
    sa.lpSecurityDescriptor = None
    sa.bInheritHandle = 1 if inheritable else 0
    _check(
        _kernel32.CreatePipe(ctypes.byref(read_raw), ctypes.byref(write_raw), ctypes.byref(sa), 0),
        "CreatePipe",
    )
    return Handle(read_raw.value, "pipe-read"), Handle(write_raw.value, "pipe-write")


def set_handle_inherit(handle, inherit: bool) -> None:
    _check(
        _kernel32.SetHandleInformation(handle, DWORD(HANDLE_FLAG_INHERIT), DWORD(HANDLE_FLAG_INHERIT if inherit else 0)),
        "SetHandleInformation",
    )


def read_file(handle, size: int = 65536) -> bytes:
    """Read up to ``size`` bytes; returns ``b''`` on a closed pipe."""
    buf = ctypes.create_string_buffer(size)
    read = DWORD()
    if not _kernel32.ReadFile(handle, buf, DWORD(size), ctypes.byref(read), None):
        code = _last_error()
        if code in (ERROR_BROKEN_PIPE, ERROR_SEM_TIMEOUT):
            return b""
        raise Win32Error("ReadFile", code)
    return buf.raw[: read.value]


# --------------------------------------------------------------------------- #
# Job object (child-tree containment)
# --------------------------------------------------------------------------- #


def create_kill_on_close_job(name: str | None = None) -> Handle:
    raw = _kernel32.CreateJobObjectW(None, name)
    if not raw:
        raise Win32Error("CreateJobObjectW", _last_error())
    job = Handle(raw, "job")
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
    )
    if not _kernel32.SetInformationJobObject(
        job.value,
        JobObjectExtendedLimitInformation,
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        code = _last_error()
        job.close()
        raise Win32Error("SetInformationJobObject", code)
    return job


def assign_process_to_job(job, process_handle) -> None:
    _check(_kernel32.AssignProcessToJobObject(job, process_handle), "AssignProcessToJobObject")


def terminate_job(job, exit_code: int = 1) -> None:
    _kernel32.TerminateJobObject(job, DWORD(exit_code))


# --------------------------------------------------------------------------- #
# advapi32: tokens
# --------------------------------------------------------------------------- #

_advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
_advapi32.OpenProcessToken.restype = BOOL

_advapi32.GetTokenInformation.argtypes = [
    HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    DWORD,
    ctypes.POINTER(DWORD),
]
_advapi32.GetTokenInformation.restype = BOOL

_advapi32.DuplicateTokenEx.argtypes = [
    HANDLE,
    DWORD,
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(HANDLE),
]
_advapi32.DuplicateTokenEx.restype = BOOL

_advapi32.CreateRestrictedToken.argtypes = [
    HANDLE,
    DWORD,
    DWORD,
    ctypes.c_void_p,
    DWORD,
    ctypes.c_void_p,
    DWORD,
    ctypes.c_void_p,
    ctypes.POINTER(HANDLE),
]
_advapi32.CreateRestrictedToken.restype = BOOL

_advapi32.CreateProcessAsUserW.argtypes = [
    HANDLE,
    LPCWSTR,
    LPWSTR,
    ctypes.c_void_p,
    ctypes.c_void_p,
    BOOL,
    DWORD,
    ctypes.c_void_p,
    LPCWSTR,
    ctypes.c_void_p,
    ctypes.POINTER(PROCESS_INFORMATION),
]
_advapi32.CreateProcessAsUserW.restype = BOOL

_advapi32.AccessCheck.argtypes = [
    ctypes.c_void_p,
    HANDLE,
    DWORD,
    GENERIC_MAPPING,
    ctypes.c_void_p,
    ctypes.POINTER(DWORD),
    ctypes.POINTER(DWORD),
    ctypes.POINTER(BOOL),
]
_advapi32.AccessCheck.restype = BOOL

_advapi32.ConvertStringSidToSidW.argtypes = [LPCWSTR, ctypes.POINTER(LPVOID)]
_advapi32.ConvertStringSidToSidW.restype = BOOL

_advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(LPWSTR)]
_advapi32.ConvertSidToStringSidW.restype = BOOL

_advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
_advapi32.GetLengthSid.restype = DWORD

_advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_advapi32.EqualSid.restype = BOOL

_advapi32.LookupPrivilegeNameW.argtypes = [LPCWSTR, ctypes.POINTER(LUID), LPWSTR, ctypes.POINTER(DWORD)]
_advapi32.LookupPrivilegeNameW.restype = BOOL

_advapi32.GetAce.argtypes = [ctypes.c_void_p, DWORD, ctypes.POINTER(ctypes.c_void_p)]
_advapi32.GetAce.restype = BOOL

_advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, DWORD, ctypes.c_int]
_advapi32.GetAclInformation.restype = BOOL

_advapi32.GetNamedSecurityInfoW.argtypes = [
    LPCWSTR,
    ctypes.c_int,
    DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
]
_advapi32.GetNamedSecurityInfoW.restype = DWORD

_advapi32.SetNamedSecurityInfoW.argtypes = [
    LPWSTR,
    ctypes.c_int,
    DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
_advapi32.SetNamedSecurityInfoW.restype = DWORD
_advapi32.SetEntriesInAclW.argtypes = [
    DWORD,
    ctypes.POINTER(EXPLICIT_ACCESS_W),
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_void_p),
]
_advapi32.SetEntriesInAclW.restype = DWORD

_advapi32.GetSecurityDescriptorDacl.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(BOOL),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(BOOL),
]
_advapi32.GetSecurityDescriptorDacl.restype = BOOL

_advapi32.GetSecurityDescriptorControl.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.WORD),
    ctypes.POINTER(DWORD),
]
_advapi32.GetSecurityDescriptorControl.restype = BOOL

_advapi32.GetSecurityDescriptorLength.argtypes = [ctypes.c_void_p]
_advapi32.GetSecurityDescriptorLength.restype = DWORD

_advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
    ctypes.c_void_p,
    DWORD,
    DWORD,
    ctypes.POINTER(LPWSTR),
    ctypes.POINTER(DWORD),
]
_advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = BOOL

_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    LPCWSTR,
    DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_ulong),
]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = BOOL

SE_FILE_OBJECT: Final = 1


def open_process_token(process_handle, access: int = TOKEN_QUERY) -> Handle:
    raw = HANDLE()
    _check(
        _advapi32.OpenProcessToken(process_handle, DWORD(access), ctypes.byref(raw)),
        "OpenProcessToken",
        f"access=0x{access:08X}",
    )
    return Handle(raw.value, "token")


def open_current_process_token(access: int = TOKEN_QUERY) -> Handle:
    return open_process_token(current_process_handle(), access)


def get_token_information(token_handle, info_class: int) -> bytes:
    """Raw bytes of one ``TOKEN_INFORMATION_CLASS`` (trailing padding included)."""
    size = DWORD(0)
    _advapi32.GetTokenInformation(token_handle, info_class, None, 0, ctypes.byref(size))
    code = _last_error()
    if size.value == 0:
        raise Win32Error("GetTokenInformation(size)", code, f"class={info_class}")
    buf = ctypes.create_string_buffer(size.value)
    _check(
        _advapi32.GetTokenInformation(token_handle, info_class, buf, DWORD(size.value), ctypes.byref(size)),
        "GetTokenInformation",
        f"class={info_class}",
    )
    return buf.raw[: size.value]


def duplicate_token_ex(
    existing_token,
    desired_access: int,
    impersonation_level: int = SecurityImpersonation,
    token_type: int = TokenPrimary,
) -> Handle:
    raw = HANDLE()
    _check(
        _advapi32.DuplicateTokenEx(
            existing_token,
            DWORD(desired_access),
            None,
            impersonation_level,
            token_type,
            ctypes.byref(raw),
        ),
        "DuplicateTokenEx",
    )
    return Handle(raw.value, "token")


def create_restricted_token(
    base_token,
    flags: int,
    *,
    sids_to_disable: list | None = None,
    restricted_sids: list | None = None,
) -> Handle:
    """``CreateRestrictedToken`` with correct array marshalling.

    ``sids_to_disable`` / ``restricted_sids`` are ``Sid`` objects whose lifetime
    must outlive the call (the caller keeps them alive).
    """
    disable = list(sids_to_disable or [])
    restrict = list(restricted_sids or [])
    if not restrict:
        raise Win32Error("CreateRestrictedToken", ERROR_INVALID_PARAMETER, "restricted_sids must be non-empty")

    disable_arr = None
    if disable:
        disable_arr = (SID_AND_ATTRIBUTES * len(disable))()
        for index, sid in enumerate(disable):
            disable_arr[index].Sid = sid.ptr
            disable_arr[index].Attributes = 0

    restrict_arr = (SID_AND_ATTRIBUTES * len(restrict))()
    for index, sid in enumerate(restrict):
        restrict_arr[index].Sid = sid.ptr
        restrict_arr[index].Attributes = 0

    raw = HANDLE()
    _check(
        _advapi32.CreateRestrictedToken(
            base_token,
            DWORD(flags),
            DWORD(len(disable)),
            ctypes.cast(disable_arr, ctypes.c_void_p) if disable_arr is not None else None,
            DWORD(0),  # privileges to delete: DISABLE_MAX_PRIVILEGE covers it
            None,
            DWORD(len(restrict)),
            ctypes.cast(restrict_arr, ctypes.c_void_p),
            ctypes.byref(raw),
        ),
        "CreateRestrictedToken",
        f"flags=0x{flags:02X} disable={len(disable)} restrict={len(restrict)}",
    )
    return Handle(raw.value, "restricted-token")


def create_process_as_user(
    token_handle,
    application_name: str,
    command_line: str,
    *,
    environment: ctypes.c_void_p | None = None,
    creation_flags: int = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
    startup_info: STARTUPINFOW | None = None,
    inherit_handles: bool = False,
) -> PROCESS_INFORMATION:
    """``CreateProcessAsUserW`` with a restricted current token.

    The caller must **not** hold ``SeAssignPrimaryTokenPrivilege`` for this to be
    legal: Windows permits this call without that privilege precisely because the
    token is a restricted derivative of the caller's own primary token.
    """
    si = startup_info if startup_info is not None else STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    cmd_buf = ctypes.create_unicode_buffer(command_line)
    app_buf = application_name or None
    pi = PROCESS_INFORMATION()
    ok = _advapi32.CreateProcessAsUserW(
        token_handle,
        app_buf,
        cmd_buf,
        None,
        None,
        1 if inherit_handles else 0,
        DWORD(creation_flags),
        environment,
        None,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not ok:
        raise Win32Error("CreateProcessAsUserW", _last_error(), command_line)
    return pi


# --------------------------------------------------------------------------- #
# advapi32: ACL / security descriptors (read-mostly)
# --------------------------------------------------------------------------- #


class AclEntry:
    """One ACE of an existing DACL, decoded for diagnostics."""

    __slots__ = ("ace_type", "ace_flags", "mask", "sid")

    def __init__(self, ace_type: int, ace_flags: int, mask: int, sid: str) -> None:
        self.ace_type = ace_type
        self.ace_flags = ace_flags
        self.mask = mask
        self.sid = sid

    @property
    def inherited(self) -> bool:
        return bool(self.ace_flags & INHERITED_ACE)

    @property
    def inherit_only(self) -> bool:
        return bool(self.ace_flags & INHERIT_ONLY_ACE)

    def to_dict(self) -> dict:
        return {
            "type": self.ace_type,
            "flags": self.ace_flags,
            "mask": self.mask,
            "sid": self.sid,
            "inherited": self.inherited,
        }

    def __repr__(self) -> str:
        return f"<Ace type={self.ace_type} flags=0x{self.ace_flags:02X} mask=0x{self.mask:08X} {self.sid}>"


def decode_acl(acl_ptr) -> list[AclEntry]:
    """Decode every ACE of an existing ACL (raises on malformed ACLs)."""
    if not acl_ptr:
        return []
    info = _ACL_SIZE_INFORMATION()
    _check(
        _advapi32.GetAclInformation(acl_ptr, ctypes.byref(info), ctypes.sizeof(info), 2),
        "GetAclInformation",
    )
    entries: list[AclEntry] = []
    for index in range(info.AceCount):
        ace_ptr = ctypes.c_void_p()
        if not _advapi32.GetAce(acl_ptr, DWORD(index), ctypes.byref(ace_ptr)):
            raise Win32Error("GetAce", _last_error(), f"index={index}")
        header = ctypes.cast(ace_ptr, ctypes.POINTER(ACE_HEADER)).contents
        if header.AceType not in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE):
            entries.append(AclEntry(header.AceType, header.AceFlags, 0, ""))
            continue
        mask_off = ctypes.sizeof(ACE_HEADER)
        mask = DWORD.from_buffer_copy(
            ctypes.string_at(ctypes.addressof(header) + mask_off, ctypes.sizeof(DWORD))
        ).value
        sid_ptr = ctypes.c_void_p(ctypes.addressof(header) + mask_off + ctypes.sizeof(DWORD))
        entries.append(AclEntry(header.AceType, header.AceFlags, mask, sid_to_string(sid_ptr)))
    return entries


class SecurityInfo:
    """Snapshot of an object's DACL, restorable verbatim.

    The descriptor is copied into Python-owned memory at capture time, so the
    snapshot stays valid after the OS buffer is freed and can be re-applied even
    if the object's ACL later changes.
    """

    __slots__ = (
        "path",
        "control",
        "sd_bytes",
        "sddl",
        "protected",
        "dacl_present",
        "_sd_buf",
        "_dacl_entries",
    )

    def __init__(self, path: str) -> None:
        self.path = path
        dacl = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = _advapi32.GetNamedSecurityInfoW(
            path,
            SE_FILE_OBJECT,
            # Owner and group are requested together with the DACL because
            # ``AccessCheck`` rejects a descriptor that lacks them with
            # ERROR_INVALID_SECURITY_DESCR.  Retrieving them is a pure read.
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(sd),
        )
        if rc != ERROR_SUCCESS:
            raise Win32Error("GetNamedSecurityInfoW", rc, path)

        control = wintypes.WORD()
        revision = DWORD()
        try:
            _check(
                _advapi32.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(revision)),
                "GetSecurityDescriptorControl",
                path,
            )
            self.control = int(control.value)
            length = int(_advapi32.GetSecurityDescriptorLength(sd))
            self.sd_bytes = ctypes.string_at(sd, length)

            sddl_ptr = LPWSTR()
            sddl_len = DWORD()
            if _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                ctypes.byref(sddl_ptr),
                ctypes.byref(sddl_len),
            ):
                try:
                    self.sddl = sddl_ptr.value or ""
                finally:
                    _kernel32.LocalFree(ctypes.cast(sddl_ptr, ctypes.c_void_p))
            else:
                self.sddl = ""
            dacl_entries = decode_acl(dacl)
        finally:
            if sd:
                _kernel32.LocalFree(sd)

        self.protected = bool(self.control & SE_DACL_PROTECTED)
        self.dacl_present = bool(self.control & SE_DACL_PRESENT)
        self._dacl_entries = dacl_entries
        # Owned copy of the self-relative descriptor for later re-application.
        self._sd_buf = ctypes.create_string_buffer(self.sd_bytes, len(self.sd_bytes))

    def entries(self) -> list["AclEntry"]:
        return list(self._dacl_entries)

    def has_sid(self, sid_string: str) -> bool:
        return any(entry.sid == sid_string for entry in self._dacl_entries)

    def protection_flag(self) -> int:
        return (
            PROTECTED_DACL_SECURITY_INFORMATION
            if self.protected
            else UNPROTECTED_DACL_SECURITY_INFORMATION
        )

    def dacl_only_flag(self) -> int:
        """Security-info flags that rewrite only the DACL (never owner/group)."""
        return DACL_SECURITY_INFORMATION | self.protection_flag()

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "protected": self.protected,
            "control": self.control,
            "sddl": self.sddl,
            "entries": [entry.to_dict() for entry in self._dacl_entries],
        }


def read_security_info(path: str) -> SecurityInfo:
    return SecurityInfo(path)


def dacl_only_flag(snapshot: SecurityInfo) -> int:
    """Security-info flags that rewrite only the DACL of ``snapshot.path``.

    Owner and group are deliberately never included: passing
    ``OWNER_SECURITY_INFORMATION`` would make ``SetNamedSecurityInfoW`` rewrite
    ownership, which this package must never do implicitly.
    """
    return DACL_SECURITY_INFORMATION | snapshot.protection_flag()


def _dacl_of(snapshot: SecurityInfo) -> ctypes.c_void_p:
    """The DACL pointer inside a captured snapshot's owned descriptor."""
    present = BOOL()
    dacl = ctypes.c_void_p()
    defaulted = BOOL()
    _check(
        _advapi32.GetSecurityDescriptorDacl(
            ctypes.cast(snapshot._sd_buf, ctypes.c_void_p),
            ctypes.byref(present),
            ctypes.byref(dacl),
            ctypes.byref(defaulted),
        ),
        "GetSecurityDescriptorDacl",
        snapshot.path,
    )
    return dacl if present.value else ctypes.c_void_p()


def grant_sid_on_object(
    path: str,
    sid: Sid,
    access_mask: int = DIRECTORY_MODIFY,
    inherit: int = SUB_CONTAINERS_AND_OBJECTS_INHERIT,
) -> SecurityInfo:
    """Append an allow-ACE for ``sid`` to the *existing* DACL of ``path``.

    The pre-existing DACL (explicit *and* inherited ACEs) is preserved and the
    object's DACL protection state is left untouched.  ``GRANT_ACCESS`` is used so
    that re-granting an already-present SID can only widen, never narrow, rights.

    Returns the captured pre-change snapshot so the caller can restore it exactly.
    This is the only mutating call in the package.
    """
    snapshot = SecurityInfo(path)
    old_dacl = _dacl_of(snapshot)

    ea = EXPLICIT_ACCESS_W()
    ea.grfAccessPermissions = access_mask
    ea.grfAccessMode = GRANT_ACCESS
    ea.grfInheritance = inherit
    ea.Trustee.pMultipleTrustee = None
    ea.Trustee.MultipleTrusteeOperation = 0
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN
    ea.Trustee.ptstrName = ctypes.cast(sid.ptr, LPWSTR)

    new_acl = ctypes.c_void_p()
    rc = _advapi32.SetEntriesInAclW(1, ctypes.byref(ea), old_dacl, ctypes.byref(new_acl))
    if rc != ERROR_SUCCESS:
        raise Win32Error("SetEntriesInAclW(grant)", rc, path)
    try:
        rc = _advapi32.SetNamedSecurityInfoW(
            path,
            SE_FILE_OBJECT,
            dacl_only_flag(snapshot),
            None,      # psidOwner -- never rewritten
            None,      # psidGroup -- never rewritten
            new_acl,   # pDacl
            None,      # pSacl
            None,      # pSecurityDescriptor
        )
        if rc != ERROR_SUCCESS:
            raise Win32Error("SetNamedSecurityInfoW(grant)", rc, path)
    finally:
        if new_acl:
            _kernel32.LocalFree(new_acl)
    return snapshot


def restore_security_info(snapshot: SecurityInfo) -> None:
    """Re-apply exactly the DACL captured in ``snapshot`` for ``snapshot.path``."""
    present = BOOL()
    dacl = ctypes.c_void_p()
    defaulted = BOOL()
    _check(
        _advapi32.GetSecurityDescriptorDacl(
            ctypes.cast(snapshot._sd_buf, ctypes.c_void_p),
            ctypes.byref(present),
            ctypes.byref(dacl),
            ctypes.byref(defaulted),
        ),
        "GetSecurityDescriptorDacl",
        snapshot.path,
    )
    rc = _advapi32.SetNamedSecurityInfoW(
        snapshot.path,
        SE_FILE_OBJECT,
        dacl_only_flag(snapshot),
        None,  # psidOwner -- never rewritten
        None,  # psidGroup -- never rewritten
        dacl if present.value else None,  # pDacl
        None,  # pSacl
        None,  # pSecurityDescriptor
    )
    if rc != ERROR_SUCCESS:
        raise Win32Error("SetNamedSecurityInfoW(restore)", rc, snapshot.path)


def sd_from_sddl(sddl: str) -> ctypes.c_void_p:
    sd = ctypes.c_void_p()
    _check(
        _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, ctypes.byref(sd), None
        ),
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        sddl,
    )
    return sd


def revoke_sid_from_object(path: str, sid_string: str) -> bool:
    """Remove every ACE referencing ``sid_string`` from ``path``'s DACL.

    Only used by crash recovery, where the pre-change snapshot is unavailable.
    Returns ``True`` if an ACE was removed.
    """
    snapshot = SecurityInfo(path)
    if not snapshot.has_sid(sid_string):
        return False
    old_dacl = _dacl_of(snapshot)

    ea = EXPLICIT_ACCESS_W()
    ea.grfAccessPermissions = 0
    ea.grfAccessMode = REVOKE_ACCESS
    ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT
    ea.Trustee.pMultipleTrustee = None
    ea.Trustee.MultipleTrusteeOperation = 0
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN
    with Sid(sid_string) as sid:
        ea.Trustee.ptstrName = ctypes.cast(sid.ptr, LPWSTR)
        new_acl = ctypes.c_void_p()
        rc = _advapi32.SetEntriesInAclW(1, ctypes.byref(ea), old_dacl, ctypes.byref(new_acl))
        if rc != ERROR_SUCCESS:
            raise Win32Error("SetEntriesInAclW(revoke)", rc, path)
        try:
            rc = _advapi32.SetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                dacl_only_flag(snapshot),
                None,  # psidOwner -- never rewritten
                None,  # psidGroup -- never rewritten
                new_acl,  # pDacl
                None,  # pSacl
                None,  # pSecurityDescriptor
            )
            if rc != ERROR_SUCCESS:
                raise Win32Error("SetNamedSecurityInfoW(revoke)", rc, path)
        finally:
            if new_acl:
                _kernel32.LocalFree(new_acl)
    return True


# --------------------------------------------------------------------------- #
# AccessCheck (non-invasive write-intent probe)
# --------------------------------------------------------------------------- #


def access_check(token_handle, snapshot: SecurityInfo, desired_access: int) -> dict:
    """Ask the ACL engine whether ``token`` may use ``desired_access``.

    Nothing is opened and nothing is written: this is a pure decision by
    ``AccessCheck`` against the captured DACL.  ``AccessCheck`` honours restricted
    SIDs, so for a write-restricted token it is a conservative predictor of the
    kernel's real check.

    ``AccessCheck`` requires an **impersonation** token (a primary token yields
    ``ERROR_NO_IMPERSONATION_TOKEN``), so a read-only impersonation duplicate is
    created for the duration of the call and closed immediately.  Duplicating a
    token does not impersonate anyone and does not change this thread's identity.
    """
    impersonation = duplicate_token_ex(
        token_handle,
        TOKEN_QUERY,
        impersonation_level=SecurityImpersonation,
        token_type=TokenImpersonation,
    )
    try:
        return _access_check_with_impersonation(impersonation.value, snapshot, desired_access)
    finally:
        impersonation.close()


def _access_check_with_impersonation(token_handle, snapshot: SecurityInfo, desired_access: int) -> dict:
    sd_buf = ctypes.create_string_buffer(snapshot.sd_bytes, len(snapshot.sd_bytes))
    sd_ptr = ctypes.cast(sd_buf, ctypes.c_void_p)

    privilege_entries = 1
    while True:
        privilege_size = ctypes.sizeof(PRIVILEGE_SET) + 12 * (privilege_entries - 1)
        privilege_set = ctypes.create_string_buffer(privilege_size, 0)
        privilege_len = DWORD(privilege_size)
        granted = DWORD(0)
        status = BOOL(0)
        ok = _advapi32.AccessCheck(
            sd_ptr,
            token_handle,
            DWORD(desired_access),
            FILE_GENERIC_MAPPING,
            ctypes.cast(privilege_set, ctypes.c_void_p),
            ctypes.byref(privilege_len),
            ctypes.byref(granted),
            ctypes.byref(status),
        )
        if ok:
            break
        code = _last_error()
        if code == ERROR_INSUFFICIENT_BUFFER and privilege_entries < 64:
            privilege_entries = max(privilege_entries * 2, privilege_len.value // 12 + 1)
            continue
        raise Win32Error("AccessCheck", code, snapshot.path)

    return {
        "path": snapshot.path,
        "desired_access": desired_access,
        "granted_access": int(granted.value),
        # ``True`` only when the kernel explicitly said yes.  ``AccessCheck`` sets
        # ``AccessStatus`` to FALSE for a definitive denial, so this is a real
        # three-way answer: True / False, with any *error* raised instead.
        "allowed": bool(status.value),
        "privileges_consulted": int(privilege_len.value // 12),
    }


def try_access_check(token_handle, snapshot: SecurityInfo, desired_access: int) -> bool | None:
    """``AccessCheck`` that distinguishes denial from failure.

    Returns ``True`` (granted), ``False`` (denied), or ``None`` (the check itself
    failed).  Callers must treat ``None`` as *unknown* -- never as granted.
    """
    try:
        return bool(access_check(token_handle, snapshot, desired_access)["allowed"])
    except Win32Error:
        return None


# --------------------------------------------------------------------------- #
# File objects: read-only inspection and write-intent probes
# --------------------------------------------------------------------------- #


def path_exists(path: str) -> bool:
    return _kernel32.GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES


def get_file_attributes(path: str) -> int:
    attrs = _kernel32.GetFileAttributesW(path)
    if attrs == INVALID_FILE_ATTRIBUTES:
        raise Win32Error("GetFileAttributesW", _last_error(), path)
    return int(attrs)


def open_object(
    path: str,
    access: int,
    *,
    directory: bool = False,
    follow_reparse: bool = False,
) -> Handle:
    """Open an existing object with exactly ``access``; caller closes the handle.

    ``access`` is used verbatim -- callers pass control/attribute rights for
    inspection, or write-intent rights when proving that a write *would* be
    denied.  No data is ever written through the returned handle.
    """
    flags = 0
    if directory:
        flags |= FILE_FLAG_BACKUP_SEMANTICS
    if not follow_reparse:
        flags |= FILE_FLAG_OPEN_REPARSE_POINT
    raw = _kernel32.CreateFileW(
        path,
        DWORD(access),
        DWORD(FILE_SHARE_ALL),
        None,
        DWORD(OPEN_EXISTING),
        DWORD(flags),
        None,
    )
    if not raw or raw == INVALID_HANDLE_VALUE:
        raise Win32Error("CreateFileW", _last_error(), f"{path} access=0x{access:08X}")
    return Handle(raw, "file")


def try_open(path: str, access: int, *, directory: bool = False, follow_reparse: bool = False) -> tuple[bool, int]:
    """Try to open ``path`` with ``access``; returns ``(opened, error_code)``.

    The handle (if any) is closed immediately.  Used to prove write-intent
    outcomes without performing any write.
    """
    try:
        handle = open_object(path, access, directory=directory, follow_reparse=follow_reparse)
    except Win32Error as exc:
        return False, exc.code
    handle.close()
    return True, ERROR_SUCCESS


def canonical_path(handle) -> str:
    """Final (symlink/junction-resolved) DOS path for an open handle."""
    size = 512
    while size <= 32768:
        buf = ctypes.create_unicode_buffer(size)
        written = _kernel32.GetFinalPathNameByHandleW(handle, buf, size, VOLUME_NAME_DOS)
        if written == 0:
            raise Win32Error("GetFinalPathNameByHandleW", _last_error())
        if written < size:
            return buf.value
        size = written + 1
    raise Win32Error("GetFinalPathNameByHandleW", ERROR_INSUFFICIENT_BUFFER)


def file_identity(handle) -> dict:
    info = BY_HANDLE_FILE_INFORMATION()
    _check(_kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)), "GetFileInformationByHandle")
    return {
        "attributes": int(info.dwFileAttributes),
        "is_directory": bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
        "is_reparse_point": bool(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
        "links": int(info.nNumberOfLinks),
        "volume": int(info.dwVolumeSerialNumber),
        "file_index": (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow),
        "size": (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow),
    }


# --------------------------------------------------------------------------- #
# Environment block
# --------------------------------------------------------------------------- #

_userenv.CreateEnvironmentBlock.argtypes = [ctypes.POINTER(ctypes.c_void_p), HANDLE, BOOL]
_userenv.CreateEnvironmentBlock.restype = BOOL

_userenv.DestroyEnvironmentBlock.argtypes = [ctypes.c_void_p]
_userenv.DestroyEnvironmentBlock.restype = BOOL


class EnvironmentBlock:
    """Owned ``CREATE_UNICODE_ENVIRONMENT`` block built from an explicit mapping."""

    __slots__ = ("_buf", "_ptr", "variables")

    def __init__(self, variables: dict[str, str]) -> None:
        cleaned: dict[str, str] = {}
        for key, value in variables.items():
            if not key or "=" in key or "\0" in key:
                raise Win32Error("EnvironmentBlock", ERROR_INVALID_PARAMETER, f"bad name {key!r}")
            text = str(value)
            if "\0" in text:
                raise Win32Error("EnvironmentBlock", ERROR_INVALID_PARAMETER, f"NUL in value for {key}")
            cleaned[key] = text
        self.variables = dict(cleaned)
        items = sorted(cleaned.items(), key=lambda kv: kv[0].upper())
        text = "".join(f"{key}={value}\0" for key, value in items) + "\0"
        self._buf = ctypes.create_unicode_buffer(text, len(text))
        self._ptr = ctypes.cast(self._buf, ctypes.c_void_p)

    @property
    def ptr(self) -> ctypes.c_void_p:
        return self._ptr

    def __len__(self) -> int:
        return len(self.variables)