"""Audited Win32 bindings for the REM-2 host-sidecar lane (stdlib ``ctypes`` only).

This module is deliberately small and dumb: every function wraps one Win32 call
with explicit ``argtypes``/``restype`` and returns plain Python values.  It holds
no policy.  The policy lives in :mod:`kanade.windows_sidecar_process` (IPC and
process supervision) and :mod:`kanade.windows_host_lab` (provenance gates).

Design notes
------------
* **Executable pinning.**  :func:`open_pinned_file` opens a file with
  ``GENERIC_READ`` and ``FILE_SHARE_READ`` only, refuses a reparse point, and
  refuses a handle whose kernel final path differs from the requested path.  The
  resulting handle therefore denies write and delete sharing, so another process
  cannot rewrite or replace the bytes behind it while the caller holds it.
  :func:`hash_handle` hashes exactly those pinned bytes.  Combined with
  :func:`create_process_suspended` + :func:`process_image_identity`, the caller
  can prove the child's loaded image is the file it hashed instead of hashing one
  path and executing another.
* **Ancestor pinning.**  :func:`pin_ancestors` opens every parent directory with
  ``FILE_FLAG_OPEN_REPARSE_POINT`` and ``FILE_SHARE_READ | FILE_SHARE_WRITE`` but
  *without* ``FILE_SHARE_DELETE``: a junction or directory swap on the way to the
  binary is either detected or blocked for the lifetime of the handles.
* **No writes.**  No function in this module opens the approved executable for
  writing.  Children get ``\\\\.\\NUL`` as their three standard handles, so a
  chatty child cannot leak frame content to the console or to a log.
* **Pipes.**  The server side (the sidecar child) creates the named pipe with a
  protected current-user-only DACL and ``PIPE_REJECT_REMOTE_CLIENTS``.  The
  client side (this process) opens it without sharing, and can ask the kernel
  which process owns the server end (:func:`pipe_server_pid`) before any secret
  is written.

Nothing here is imported or bound on non-Windows platforms: the module stays
importable but empty, and callers raise their own refusal.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import sys
from typing import Optional

__all__ = [
    "ERROR_ALREADY_EXISTS",
    "ERROR_BROKEN_PIPE",
    "ERROR_FILE_NOT_FOUND",
    "ERROR_IO_PENDING",
    "ERROR_OPERATION_ABORTED",
    "ERROR_PIPE_BUSY",
    "ERROR_PIPE_CONNECTED",
    "ERROR_PIPE_NOT_CONNECTED",
    "ERROR_SEM_TIMEOUT",
    "FileIdentity",
    "IS_WINDOWS",
    "Overlapped",
    "WAIT_OBJECT_0",
    "WAIT_TIMEOUT",
    "cancel_io",
    "close_handle",
    "connect_pipe_client",
    "create_event",
    "create_pipe_server",
    "create_process_suspended",
    "final_path",
    "hash_handle",
    "issue_read",
    "issue_write",
    "last_error",
    "open_pinned_file",
    "overlapped_result",
    "parent_process_watch",
    "pin_ancestors",
    "pipe_client_pid",
    "pipe_server_pid",
    "process_exit_code",
    "process_id",
    "process_image_identity",
    "process_image_path",
    "reset_event",
    "resume_thread",
    "terminate_process",
    "try_finish_read",
    "valid_handle",
    "wait_any",
    "wait_handle",
]

IS_WINDOWS: bool = sys.platform == "win32"

#: Well-known Win32 status codes used by the callers.
ERROR_FILE_NOT_FOUND = 2
ERROR_SEM_TIMEOUT = 121
ERROR_ALREADY_EXISTS = 183
ERROR_PIPE_BUSY = 231
ERROR_PIPE_CONNECTED = 535
ERROR_PIPE_NOT_CONNECTED = 233
ERROR_OPERATION_ABORTED = 995
ERROR_IO_PENDING = 997
ERROR_BROKEN_PIPE = 109

WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
WAIT_FAILED = 0xFFFFFFFF

#: ``(1 << bits) - 1`` for the pointer width: the Win32 ``INVALID_HANDLE_VALUE``.
_INVALID = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1


def valid_handle(handle: object) -> bool:
    """True when ``handle`` is a usable Win32 handle value."""

    if handle is None:
        return False
    if isinstance(handle, int):
        return handle not in (0, _INVALID)
    try:
        value = int(handle)  # type: ignore[arg-type]
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return False
    return value not in (0, _INVALID)


def last_error() -> int:
    if not IS_WINDOWS:  # pragma: no cover - defensive
        return 0
    return ctypes.get_last_error()


def wait_handle(handle: object, milliseconds: int) -> int:
    """``WaitForSingleObject``; returns the raw wait result."""

    return int(_lib().k32.WaitForSingleObject(handle, int(milliseconds)))


def wait_any(handles: list[object], milliseconds: int) -> int:
    """``WaitForMultipleObjects`` (wait-any); returns the raw result."""

    count = len(handles)
    if not 1 <= count <= 64:
        raise ValueError("wait_any needs 1..64 handles")
    array = (ctypes.c_void_p * count)(*[ctypes.c_void_p(int(h)) for h in handles])
    return int(_lib().k32.WaitForMultipleObjects(count, array, False, int(milliseconds)))


# --------------------------------------------------------------------------- #
# Lazy library binding
# --------------------------------------------------------------------------- #


class _Bindings:
    """One-time ``argtypes``/``restype`` setup."""

    def __init__(self) -> None:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self.wintypes = wintypes
        self.k32 = k32
        self.advapi32 = advapi32

        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.GetFileInformationByHandle.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
        ]
        k32.GetFileInformationByHandle.restype = wintypes.BOOL
        k32.GetFinalPathNameByHandleW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        k32.SetFilePointerEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong),
            wintypes.DWORD,
        ]
        k32.SetFilePointerEx.restype = wintypes.BOOL
        k32.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(_OVERLAPPED),
        ]
        k32.ReadFile.restype = wintypes.BOOL
        k32.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(_OVERLAPPED),
        ]
        k32.WriteFile.restype = wintypes.BOOL
        k32.GetOverlappedResult.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_OVERLAPPED),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ]
        k32.GetOverlappedResult.restype = wintypes.BOOL
        k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)]
        k32.CancelIoEx.restype = wintypes.BOOL
        k32.CreateEventW.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.ResetEvent.argtypes = [wintypes.HANDLE]
        k32.ResetEvent.restype = wintypes.BOOL
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.WaitForMultipleObjects.argtypes = [
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        k32.WaitForMultipleObjects.restype = wintypes.DWORD

        k32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        k32.CreateNamedPipeW.restype = wintypes.HANDLE
        k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.ConnectNamedPipe.restype = wintypes.BOOL
        k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        k32.DisconnectNamedPipe.restype = wintypes.BOOL
        k32.GetNamedPipeServerProcessId.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.ULONG),
        ]
        k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
        k32.GetNamedPipeClientProcessId.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.ULONG),
        ]
        k32.GetNamedPipeClientProcessId.restype = wintypes.BOOL

        k32.CreateProcessW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(_STARTUPINFOW),
            ctypes.POINTER(_PROCESS_INFORMATION),
        ]
        k32.CreateProcessW.restype = wintypes.BOOL
        k32.GetProcessId.argtypes = [wintypes.HANDLE]
        k32.GetProcessId.restype = wintypes.DWORD
        k32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.ResumeThread.argtypes = [wintypes.HANDLE]
        k32.ResumeThread.restype = wintypes.DWORD
        k32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE

        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        advapi32.InitializeSecurityDescriptor.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        advapi32.InitializeSecurityDescriptor.restype = wintypes.BOOL
        advapi32.SetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            ctypes.c_void_p,
            wintypes.BOOL,
        ]
        advapi32.SetSecurityDescriptorDacl.restype = wintypes.BOOL
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]


class _FILETIME(ctypes.Structure):
    # Two DWORDs, not a c_uint64: a 64-bit member would be 8-byte aligned inside
    # BY_HANDLE_FILE_INFORMATION and shift every following field.
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", ctypes.c_uint32),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", ctypes.c_uint32),
        ("nFileSizeHigh", ctypes.c_uint32),
        ("nFileSizeLow", ctypes.c_uint32),
        ("nNumberOfLinks", ctypes.c_uint32),
        ("nFileIndexHigh", ctypes.c_uint32),
        ("nFileIndexLow", ctypes.c_uint32),
    ]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("lpReserved", ctypes.c_void_p),
        ("lpDesktop", ctypes.c_void_p),
        ("lpTitle", ctypes.c_void_p),
        ("dwX", ctypes.c_uint32),
        ("dwY", ctypes.c_uint32),
        ("dwXSize", ctypes.c_uint32),
        ("dwYSize", ctypes.c_uint32),
        ("dwXCountChars", ctypes.c_uint32),
        ("dwYCountChars", ctypes.c_uint32),
        ("dwFillAttribute", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint32),
        ("dwThreadId", ctypes.c_uint32),
    ]


Overlapped = _OVERLAPPED

_BINDINGS: Optional[_Bindings] = None


def _lib() -> _Bindings:
    global _BINDINGS
    if not IS_WINDOWS:  # pragma: no cover - defensive
        raise RuntimeError("Win32 bindings are only available on Windows")
    if _BINDINGS is None:
        _BINDINGS = _Bindings()
    return _BINDINGS


# --------------------------------------------------------------------------- #
# File pinning
# --------------------------------------------------------------------------- #

_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3


class FileIdentity:
    """Kernel identity of one open file (volume serial + file index + size)."""

    __slots__ = ("volume_serial", "file_index", "size", "attributes")

    def __init__(self, volume_serial: int, file_index: int, size: int, attributes: int):
        self.volume_serial = int(volume_serial)
        self.file_index = int(file_index)
        self.size = int(size)
        self.attributes = int(attributes)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FileIdentity) and (
            self.volume_serial,
            self.file_index,
            self.size,
        ) == (other.volume_serial, other.file_index, other.size)

    def __hash__(self) -> int:
        return hash((self.volume_serial, self.file_index, self.size))

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return (
            f"FileIdentity(volume={self.volume_serial:#x}, "
            f"index={self.file_index:#x}, size={self.size})"
        )


def _file_information(handle: object) -> FileIdentity:
    lib = _lib()
    info = _BY_HANDLE_FILE_INFORMATION()
    if not lib.k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise _win_error("GetFileInformationByHandle")
    return FileIdentity(
        info.dwVolumeSerialNumber,
        (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow),
        (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow),
        info.dwFileAttributes,
    )


class _WinError(RuntimeError):
    def __init__(self, operation: str, code: int):
        self.operation = operation
        self.code = int(code)
        super().__init__(f"{operation} failed (win32 error {self.code})")


def _win_error(operation: str) -> _WinError:
    return _WinError(operation, last_error())


def final_path(handle: object) -> str:
    """Kernel final path of an open handle, with the ``\\\\?\\`` prefix stripped."""

    lib = _lib()
    size = int(lib.k32.GetFinalPathNameByHandleW(handle, None, 0, 0))
    if size <= 0:
        raise _win_error("GetFinalPathNameByHandleW")
    buffer = ctypes.create_unicode_buffer(size + 1)
    written = int(
        lib.k32.GetFinalPathNameByHandleW(handle, buffer, size + 1, 0)
    )
    if written <= 0:
        raise _win_error("GetFinalPathNameByHandleW")
    resolved = buffer.value
    for prefix in ("\\\\?\\UNC\\", "\\\\?\\", "\\\\.\\"):
        if resolved.startswith(prefix):
            resolved = resolved[len(prefix):]
            break
    return resolved


def open_pinned_file(path: str) -> object:
    """Open a regular file read-only, refusing reparse points and path aliases.

    The handle is opened with ``FILE_SHARE_READ`` only: while it is held, no
    other process can obtain write or delete access to the same file, so the
    bytes hashed by :func:`hash_handle` cannot change before the caller spawns
    the child that must load them.
    """

    lib = _lib()
    handle = lib.k32.CreateFileW(
        str(path),
        0x80000000,  # GENERIC_READ
        _FILE_SHARE_READ,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_SEQUENTIAL_SCAN,
        None,
    )
    if not valid_handle(handle):
        raise _win_error("CreateFileW")
    try:
        identity = _file_information(handle)
        if identity.attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise _Refused("reparse_point")
        if identity.attributes & _FILE_ATTRIBUTE_DIRECTORY:
            raise _Refused("not_a_file")
        if os.path.normcase(final_path(handle)) != os.path.normcase(str(path)):
            raise _Refused("path_alias")
        return handle
    except BaseException:
        close_handle(handle)
        raise


class _Refused(RuntimeError):
    """A hardening check refused the object; callers translate the reason."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def hash_handle(handle: object) -> str:
    """SHA-256 of the pinned file's bytes, read from the handle itself.

    Leaves the file pointer at end of file; callers that read again after hashing
    must :func:`rewind_handle` first.
    """

    lib = _lib()
    digest = hashlib.sha256()
    buffer = ctypes.create_string_buffer(1024 * 1024)
    while True:
        read = lib.wintypes.DWORD(0)
        ok = lib.k32.ReadFile(
            handle, buffer, len(buffer), ctypes.byref(read), None
        )
        if not ok:
            raise _win_error("ReadFile")
        if read.value == 0:
            return digest.hexdigest()
        digest.update(buffer.raw[: read.value])


def rewind_handle(handle: object) -> None:
    """Reset a file handle's pointer to offset 0."""

    lib = _lib()
    distance = ctypes.c_longlong(0)
    new_position = ctypes.c_longlong(0)
    if not lib.k32.SetFilePointerEx(
        handle, distance, ctypes.byref(new_position), 0  # FILE_BEGIN
    ):
        raise _win_error("SetFilePointerEx")


def file_identity(handle: object) -> FileIdentity:
    return _file_information(handle)


def pin_ancestors(path: str) -> list[object]:
    """Open every ancestor directory non-reparse, without delete sharing.

    Returns the handles; the caller must close them.  A path that is itself a
    reparse point, or whose ancestor chain contains one, is refused by the
    caller after inspecting the returned attributes.
    """

    lib = _lib()
    from pathlib import PureWindowsPath

    target = PureWindowsPath(str(path))
    handles: list[object] = []
    try:
        for parent in reversed(target.parents):
            handle = lib.k32.CreateFileW(
                str(parent),
                _FILE_READ_ATTRIBUTES,
                _FILE_SHARE_READ,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if not valid_handle(handle):
                raise _win_error("CreateFileW(directory)")
            handles.append(handle)
            if _file_information(handle).attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise _Refused("ancestor_reparse_point")
            if os.path.normcase(final_path(handle)) != os.path.normcase(str(parent)):
                raise _Refused("ancestor_path_alias")
        return handles
    except BaseException:
        for handle in handles:
            close_handle(handle)
        raise


def ancestors_unchanged(handles: list[object], path: str) -> bool:
    """Re-check that every pinned ancestor still resolves to the same path."""

    from pathlib import PureWindowsPath

    parents = list(reversed(PureWindowsPath(str(path)).parents))
    if len(parents) != len(handles):
        return False
    for handle, parent in zip(handles, parents):
        try:
            if _file_information(handle).attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                return False
            if os.path.normcase(final_path(handle)) != os.path.normcase(str(parent)):
                return False
        except _WinError:
            return False
    return True


def close_handle(handle: object) -> None:
    if valid_handle(handle):
        _lib().k32.CloseHandle(handle)


# --------------------------------------------------------------------------- #
# Processes
# --------------------------------------------------------------------------- #

_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_STARTF_USESTDHANDLES = 0x00000100
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_TERMINATE = 0x0001
_SYNCHRONIZE = 0x00100000
_STILL_ACTIVE = 259


class SpawnedProcess:
    """Owned process + thread handles (the thread handle is closed on resume)."""

    __slots__ = ("hprocess", "hthread", "pid")

    def __init__(self, hprocess: object, hthread: object, pid: int):
        self.hprocess = hprocess
        self.hthread = hthread
        self.pid = int(pid)

    def close(self) -> None:
        if valid_handle(self.hthread):
            close_handle(self.hthread)
            self.hthread = None
        if valid_handle(self.hprocess):
            close_handle(self.hprocess)
            self.hprocess = None


def _nul_handles() -> tuple[list[object], _SECURITY_ATTRIBUTES]:
    """Three inheritable ``\\\\.\\NUL`` handles: the child can never print."""

    lib = _lib()
    attributes = _SECURITY_ATTRIBUTES(
        ctypes.sizeof(_SECURITY_ATTRIBUTES), None, 1
    )
    handles: list[object] = []
    for _ in range(3):
        handle = lib.k32.CreateFileW(
            "\\\\.\\NUL",
            0xC0000000,  # GENERIC_READ | GENERIC_WRITE
            _FILE_SHARE_READ | _FILE_SHARE_WRITE,
            ctypes.byref(attributes),
            _OPEN_EXISTING,
            0,
            None,
        )
        if not valid_handle(handle):
            for opened in handles:
                close_handle(opened)
            raise _win_error("CreateFileW(NUL)")
        handles.append(handle)
    return handles, attributes


def create_process_suspended(
    executable: str,
    command_line: str,
    *,
    working_directory: str,
    environment: dict[str, str],
) -> SpawnedProcess:
    """``CreateProcessW`` with a full image path, suspended, no console.

    ``lpApplicationName`` is the pinned path itself (never a bare name searched
    on ``PATH``), the working directory is the approved directory (never the
    process CWD), and the child's standard handles are ``NUL`` so nothing the
    child prints can reach a console or a log.
    """

    lib = _lib()
    nul_handles, attributes = _nul_handles()
    try:
        startup = _STARTUPINFOW()
        startup.cb = ctypes.sizeof(_STARTUPINFOW)
        startup.dwFlags = _STARTF_USESTDHANDLES
        startup.hStdInput = int(nul_handles[0])
        startup.hStdOutput = int(nul_handles[1])
        startup.hStdError = int(nul_handles[2])
        info = _PROCESS_INFORMATION()
        block = "".join(f"{key}={value}\0" for key, value in sorted(environment.items()))
        block += "\0"
        ok = lib.k32.CreateProcessW(
            str(executable),
            ctypes.create_unicode_buffer(command_line),
            None,
            None,
            True,  # inherit only the three NUL handles (ours are not inheritable)
            _CREATE_SUSPENDED | _CREATE_UNICODE_ENVIRONMENT | _CREATE_NO_WINDOW,
            ctypes.create_unicode_buffer(block),
            str(working_directory),
            ctypes.byref(startup),
            ctypes.byref(info),
        )
        if not ok:
            raise _win_error("CreateProcessW")
        return SpawnedProcess(info.hProcess, info.hThread, int(info.dwProcessId))
    finally:
        for handle in nul_handles:
            close_handle(handle)


def process_id(hprocess: object) -> int:
    return int(_lib().k32.GetProcessId(hprocess))


def process_image_path(hprocess: object) -> str:
    lib = _lib()
    size = lib.wintypes.DWORD(2048)
    buffer = ctypes.create_unicode_buffer(size.value)
    if not lib.k32.QueryFullProcessImageNameW(
        hprocess, 0, buffer, ctypes.byref(size)
    ):
        raise _win_error("QueryFullProcessImageNameW")
    return buffer.value


def process_image_identity(hprocess: object) -> tuple[str, FileIdentity]:
    """Final path and kernel identity of the image a process actually loaded."""

    path = process_image_path(hprocess)
    handle = open_pinned_file(path)
    try:
        return path, _file_information(handle)
    finally:
        close_handle(handle)


def process_exit_code(hprocess: object) -> Optional[int]:
    """Exit code, or ``None`` while the process is still running."""

    lib = _lib()
    if int(lib.k32.WaitForSingleObject(hprocess, 0)) != WAIT_OBJECT_0:
        return None
    code = lib.wintypes.DWORD(0)
    if not lib.k32.GetExitCodeProcess(hprocess, ctypes.byref(code)):
        raise _win_error("GetExitCodeProcess")
    return int(code.value)


def terminate_process(hprocess: object, code: int = 1) -> bool:
    return bool(_lib().k32.TerminateProcess(hprocess, int(code)))


def resume_thread(hthread: object) -> None:
    if int(_lib().k32.ResumeThread(hthread)) == 0xFFFFFFFF:
        raise _win_error("ResumeThread")


def kill_on_close_job(process: SpawnedProcess) -> object:
    """Contain only our suspended child and its descendants, never attach by PID."""
    lib = _lib()
    w = lib.wintypes
    create = lib.k32.CreateJobObjectW
    create.argtypes, create.restype = [ctypes.c_void_p, w.LPCWSTR], w.HANDLE
    set_info = lib.k32.SetInformationJobObject
    set_info.argtypes, set_info.restype = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD], w.BOOL
    assign = lib.k32.AssignProcessToJobObject
    assign.argtypes, assign.restype = [w.HANDLE, w.HANDLE], w.BOOL

    class Basic(ctypes.Structure):
        _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                    ("flags", w.DWORD), ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t),
                    ("process_count", w.DWORD), ("affinity", ctypes.c_size_t),
                    ("priority", w.DWORD), ("scheduling", w.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("basic", Basic), ("io", ctypes.c_uint64 * 6),
                    ("memory_limits", ctypes.c_size_t * 4)]

    job = create(None, None)
    if not valid_handle(job):
        raise _win_error("CreateJobObjectW")
    limits = Extended()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not set_info(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) or not assign(job, process.hprocess):
        error = _win_error("contain child process")
        close_handle(job)
        raise error
    return job


def parent_process_watch(pid: int) -> object:
    """A ``SYNCHRONIZE`` handle that signals when the parent process exits."""

    if type(pid) is not int or pid <= 0:
        raise ValueError("parent pid must be a positive integer")
    handle = _lib().k32.OpenProcess(_SYNCHRONIZE, False, pid)
    if not valid_handle(handle):
        raise _win_error("OpenProcess")
    return handle


# --------------------------------------------------------------------------- #
# Named pipes
# --------------------------------------------------------------------------- #

_PIPE_ACCESS_DUPLEX = 0x00000003
_FILE_FLAG_OVERLAPPED = 0x40000000
_PIPE_TYPE_BYTE = 0x00000000
_PIPE_READMODE_BYTE = 0x00000000
_PIPE_WAIT = 0x00000000
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008


def _current_user_sid_string() -> str:
    """The current process token's user SID as ``S-1-5-...``."""

    lib = _lib()
    advapi32 = lib.advapi32
    k32 = lib.k32
    wintypes = lib.wintypes

    TOKEN_QUERY = 0x0008
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise _win_error("OpenProcessToken")
    try:
        size = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if size.value == 0:
            raise _win_error("GetTokenInformation(size)")
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(
            token, 1, buffer, size.value, ctypes.byref(size)
        ):
            raise _win_error("GetTokenInformation")
        # TOKEN_USER starts with a SID_AND_ATTRIBUTES { PSID Sid; DWORD };
        # on x64 the 4 byte attribute field is followed by 4 bytes of padding.
        sid_pointer = ctypes.c_void_p.from_buffer(buffer).value
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
            raise _win_error("ConvertSidToStringSidW")
        try:
            return text.value or ""
        finally:
            k32.LocalFree(text)
    finally:
        close_handle(token)


def _current_user_security_descriptor() -> tuple[object, object]:
    """A protected DACL granting only the current user, as an SD pointer."""

    lib = _lib()
    sid = _current_user_sid_string()
    if not sid:
        raise _win_error("ConvertSidToStringSidW")
    sddl = f"D:P(A;;GA;;;{sid})"
    descriptor = ctypes.c_void_p()
    size = lib.wintypes.ULONG(0)
    ok = lib.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), ctypes.byref(size)
    )
    if not ok or not descriptor.value:
        raise _win_error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    return descriptor, size


def has_private_file_acl(handle: object) -> bool:
    """Verify the DACL of the same open file, not a second pathname lookup."""
    lib = _lib()
    w = lib.wintypes
    ptr = ctypes.c_void_p
    get = lib.advapi32.GetSecurityInfo
    get.argtypes = [w.HANDLE, ctypes.c_int, w.DWORD] + [ctypes.POINTER(ptr)] * 5
    get.restype = w.DWORD
    get_ace = lib.advapi32.GetAce
    get_ace.argtypes, get_ace.restype = [ptr, w.DWORD, ctypes.POINTER(ptr)], w.BOOL
    equal = lib.advapi32.EqualSid
    equal.argtypes, equal.restype = [ptr, ptr], w.BOOL
    convert = lib.advapi32.ConvertStringSidToSidW
    convert.argtypes, convert.restype = [w.LPCWSTR, ctypes.POINTER(ptr)], w.BOOL

    class Acl(ctypes.Structure):
        _fields_ = [("revision", ctypes.c_ubyte), ("reserved", ctypes.c_ubyte),
                    ("size", w.WORD), ("count", w.WORD), ("reserved2", w.WORD)]

    owner, acl, sd, current = ptr(), ptr(), ptr(), ptr()
    try:
        if not convert(_current_user_sid_string(), ctypes.byref(current)):
            return False
        if get(handle, 1, 5, ctypes.byref(owner), None, ctypes.byref(acl), None,
               ctypes.byref(sd)) or not (owner and acl and sd):
            return False
        if not equal(owner, current):
            return False
        info = ctypes.cast(acl, ctypes.POINTER(Acl)).contents
        if not 0 < info.count <= 16:
            return False
        for i in range(info.count):
            ace = ptr()
            if not get_ace(acl, i, ctypes.byref(ace)) or not ace:
                return False
            header = ctypes.string_at(ace, 4)
            if header[0] != 0 or int.from_bytes(header[2:], "little") < 16:
                return False  # reject object/callback grants as well as deny/unknown ACEs
            if not equal(ptr(ace.value + 8), current):
                return False
        return True
    finally:
        for value in (sd, current):
            if value:
                lib.k32.LocalFree(value)


def create_pipe_server(
    pipe_path: str,
    *,
    overlapped: bool = True,
    max_instances: int = 1,
    buffer_bytes: int = 8192,
) -> object:
    """Create a first pipe instance: current-user DACL, remote clients rejected."""

    lib = _lib()
    descriptor, _size = _current_user_security_descriptor()
    attributes = _SECURITY_ATTRIBUTES(
        ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, 0
    )
    mode = _PIPE_TYPE_BYTE | _PIPE_READMODE_BYTE | _PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS
    try:
        handle = lib.k32.CreateNamedPipeW(
            str(pipe_path),
            _PIPE_ACCESS_DUPLEX | (_FILE_FLAG_OVERLAPPED if overlapped else 0),
            mode,
            max_instances,
            buffer_bytes,
            buffer_bytes,
            0,
            ctypes.byref(attributes),
        )
    finally:
        lib.k32.LocalFree(descriptor)
    if not valid_handle(handle):
        raise _win_error("CreateNamedPipeW")
    return handle


def connect_pipe_client(pipe_path: str) -> object:
    """Client end, no sharing, overlapped, byte mode."""

    lib = _lib()
    handle = lib.k32.CreateFileW(
        str(pipe_path),
        0xC0000000,  # GENERIC_READ | GENERIC_WRITE
        0,  # no sharing: a second client cannot attach
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OVERLAPPED,
        None,
    )
    if not valid_handle(handle):
        raise _win_error("CreateFileW(pipe)")
    return handle


def pipe_server_pid(pipe: object) -> Optional[int]:
    lib = _lib()
    pid = lib.wintypes.ULONG(0)
    if not lib.k32.GetNamedPipeServerProcessId(pipe, ctypes.byref(pid)):
        return None
    return int(pid.value)


def pipe_client_pid(pipe: object) -> Optional[int]:
    lib = _lib()
    pid = lib.wintypes.ULONG(0)
    if not lib.k32.GetNamedPipeClientProcessId(pipe, ctypes.byref(pid)):
        return None
    return int(pid.value)


def create_event(manual_reset: bool = True) -> object:
    handle = _lib().k32.CreateEventW(None, bool(manual_reset), False, None)
    if not valid_handle(handle):
        raise _win_error("CreateEventW")
    return handle


def reset_event(handle: object) -> None:
    if not _lib().k32.ResetEvent(handle):
        raise _win_error("ResetEvent")


def cancel_io(pipe: object, overlapped: object) -> bool:
    return bool(_lib().k32.CancelIoEx(pipe, overlapped))


def issue_read(
    handle: object, buffer: ctypes.Array, length: int, overlapped: object
) -> int:
    """Issue ``ReadFile``; returns bytes when complete, ``-1`` when pending."""

    lib = _lib()
    read = lib.wintypes.DWORD(0)
    ok = lib.k32.ReadFile(
        handle, buffer, int(length), ctypes.byref(read), overlapped
    )
    if ok:
        return int(read.value)
    code = last_error()
    if code == ERROR_IO_PENDING:
        return -1
    raise _WinError("ReadFile", code)


def issue_write(
    handle: object, buffer: ctypes.Array, length: int, overlapped: object
) -> int:
    """Issue ``WriteFile``; returns bytes when complete, ``-1`` when pending."""

    lib = _lib()
    written = lib.wintypes.DWORD(0)
    ok = lib.k32.WriteFile(
        handle, buffer, int(length), ctypes.byref(written), overlapped
    )
    if ok:
        return int(written.value)
    code = last_error()
    if code == ERROR_IO_PENDING:
        return -1
    raise _WinError("WriteFile", code)


def overlapped_result(
    handle: object, overlapped: object
) -> tuple[bool, int, int]:
    """``(completed, error_code, bytes)`` for one overlapped operation."""

    lib = _lib()
    transferred = lib.wintypes.DWORD(0)
    ok = lib.k32.GetOverlappedResult(
        handle, overlapped, ctypes.byref(transferred), False
    )
    if ok:
        return True, 0, int(transferred.value)
    return False, last_error(), int(transferred.value)


def try_finish_read(
    handle: object, overlapped: object, event: object
) -> Optional[tuple[bool, int, int]]:
    """Non-blocking completion check: ``None`` when still pending."""

    if int(wait_handle(event, 0)) != WAIT_OBJECT_0:
        return None
    return overlapped_result(handle, overlapped)
