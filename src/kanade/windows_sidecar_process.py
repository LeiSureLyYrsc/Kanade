"""REM-2 host-sidecar process supervision and fixed IPC schema (generic interface).

Scope
-----
This module is the transport-agnostic half of the Windows online host path:

* it spawns one fixed child process from a **pre-approved, hash-pinned
  executable** (never a bare name, never a shell), keeps every ancestor
  directory pinned for the process lifetime, and refuses to continue unless the
  child's loaded image is byte-identical to the file it hashed;
* it speaks exactly one framed protocol over ``\\\\.\\pipe\\Kanade-REM2-<token>``;
* it enforces its own monotonic lease gate and closes the pipe, the process and
  the lease independently of the peer.

It does **not** implement the data plane, choose a transport, open a GameStream
port or touch the network.  The transport child is the Go program
``agents/windows/transport/cmd/kanade-sidecar``; this module never runs a Python
child of its own and has no mock fallback.  Integration with
``HostSessionOrchestrator`` / ``TransportSession`` is done here through
:class:`SidecarTransport`.

Staged interface (agreed order)
-------------------------------
The parent must **not** drive the whole exchange in one call.  The agreed
sequence is::

    prepare()            spawn pinned child -> start -> prepared
    begin()              (host-control lane: accept + establish TLS; no maps)
    await_channel()      child ``channel`` frame -> exporter, compared with the
                         exporter of the established connection
    ...                  (host-control lane: both API confirmations)
    authorize(deadline)  -> child acquires the real port group -> ``ready``
    renew(deadline)      after each **successful** API renewal only
    poll()               bounded supervision: child exit / pipe loss / expiry
    stop(reason)         independent teardown of pipe, process and lease

``deadline_ms`` values are **absolute** ``GetTickCount64`` milliseconds supplied
by the caller (the same suspend-aware clock the host-control lane uses for
``lease_deadline``).  This module never derives a lease from the peer, never
extends one on its own, and refuses a deadline that is in the past, beyond the
configured local cap, or earlier than the previous authorization.

Wire format
-----------
``4-byte little-endian length`` (1..8192) followed by UTF-8 JSON whose object has
exactly the documented keys, including ``version: 1`` and UUID4
``session_id`` / ``run_id``.  Unknown keys, missing keys, a second spelling of a
digest or a non-canonical UUID are protocol violations and stop the run.

======================  ========  =============================================
type                    sender    extra keys
======================  ========  =============================================
``start``               parent    ``role`` (``"host"``), ``local``, ``peer``,
                                  ``local_seed``, ``peer_key``
``prepared``            child     --
``channel``             child     ``exporter`` (base64, 32 raw bytes)
``authorize``           parent    ``deadline_ms`` (absolute ticks)
``renew``               parent    ``deadline_ms`` (absolute ticks)
``ready``               child     --
``stop``                parent    --
======================  ========  =============================================

There is **no ``error`` frame**: the Go child reports a refusal by exiting with a
fixed classification (``2`` usage, ``3`` pipe, ``4`` peer pid, ``5`` protocol,
``6`` handshake, ``7`` engine, ``8`` parent exit, ``9`` lease expired, ``10``
stopped, ``11`` authorize timeout) plus at most one fixed stderr token.  The
parent reports such a refusal as ``child_exited`` with that code and never
invents an error payload.

``local`` / ``peer`` are canonical dotted-quad IPv4 literals with an explicit
port (``"192.0.2.10:51998"``): no hostnames, no IPv6, no leading zeros, no
default port.  The TCP management port ``47990`` and the microphone UDP port
``48001`` are refused as endpoints anywhere in this lane.

Secrets
-------
``local_seed`` (the host installation key seed) travels **only** inside the
``start`` frame, after the parent has verified from the kernel that the pipe's
server end belongs to the child it spawned.  Nothing secret appears in argv,
environment variables or logs; every refusal reason is a fixed enum token.

Child side
----------
There is no child implementation in this module.  The producer is the Go program
``agents/windows/transport/cmd/kanade-sidecar``: it creates the pipe with a
protected current-user DACL and ``PIPE_REJECT_REMOTE_CLIENTS``, verifies the
connected client is the parent PID, drives the same staged protocol, owns its own
absolute deadline and prints at most one fixed classification token.

``tests/rem2_child_double.py`` is a test-only double of that process; it is never
imported by product code.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hmac
import json
import os
import re
import struct
import sys
import uuid
from dataclasses import dataclass
from typing import Callable, Mapping, Optional, Protocol, Sequence

from . import _win32_rem2 as win32

__all__ = [
    "ALLOWED_ENV_KEYS",
    "CHILD_EXIT_CODES",
    "CHILD_IDLE_SLICE_MS",
    "ChannelView",
    "DEFAULT_CHILD_START_TIMEOUT_MS",
    "DEFAULT_HANDSHAKE_TIMEOUT_MS",
    "DEFAULT_MAX_LEASE_MS",
    "DEFAULT_STOP_TIMEOUT_MS",
    "FORBIDDEN_PORTS",
    "MAX_FRAME_BYTES",
    "PIPE_NAME_PREFIX",
    "PIPE_TOKEN_RE",
    "PinnedFile",
    "ProtocolError",
    "SidecarError",
    "SidecarEvent",
    "SidecarHost",
    "SidecarRefused",
    "SidecarSession",
    "SidecarTransport",
    "SpawnSpec",
    "SystemTicks",
    "ManualTicks",
    "TickClock",
    "decode_frame",
    "encode_frame",
    "exporters_match",
    "format_endpoint",
    "parse_endpoint",
    "pipe_path_for_token",
    "validate_message",
]

#: ``4-byte`` length prefix bounds; 0 is a protocol violation, as is > 8192.
MAX_FRAME_BYTES = 8192
MIN_FRAME_BYTES = 1

#: The child pipe is ``\\.\pipe\Kanade-REM2-<32 lowercase hex>``.
PIPE_NAME_PREFIX = "Kanade-REM2-"
PIPE_TOKEN_RE = re.compile(r"[0-9a-f]{32}")

#: Never used as a sidecar endpoint in this lane (management / microphone).
FORBIDDEN_PORTS = frozenset({47990, 48001})

#: Bounds for *supervision* waits (wall-clock milliseconds), never for leases.
DEFAULT_CHILD_START_TIMEOUT_MS = 5000
DEFAULT_HANDSHAKE_TIMEOUT_MS = 15000
DEFAULT_STOP_TIMEOUT_MS = 3000

#: Longest single blocking slice in the child's post-authorize loop.  The child
#: wakes at least this often to re-check its own lease deadline, so a lost
#: parent cannot leave the group mapped past the authorized instant.
CHILD_IDLE_SLICE_MS = 512

#: Hard local lease cap; a caller-supplied deadline may never exceed it.
DEFAULT_MAX_LEASE_MS = 90_000

#: Exit classifications of the Go child (``app.ExitCode``).  The parent uses them
#: to report *why* a refusal happened, without ever inventing an error frame.
CHILD_EXIT_CODES: Mapping[int, str] = {
    0: "ok",
    2: "usage",
    3: "pipe",
    4: "peer_pid",
    5: "protocol",
    6: "handshake",
    7: "engine",
    8: "parent_exit",
    9: "lease_expired",
    10: "stopped",
    11: "authorize_timeout",
}

#: Environment keys a sidecar may receive.  Nothing else is forwarded, so no
#: token, seed, password or ticket can be smuggled through the environment.
ALLOWED_ENV_KEYS = frozenset(
    {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH", "PYTHONPATH"}
)

_PARENT_ONLY = frozenset({"start", "authorize", "renew", "stop"})
_CHILD_ONLY = frozenset({"prepared", "channel", "ready"})

_COMMON_KEYS = frozenset({"version", "session_id", "run_id", "type"})
_MESSAGE_KEYS: Mapping[str, frozenset[str]] = {
    "start": frozenset({"role", "local", "peer", "local_seed", "peer_key"}),
    "authorize": frozenset({"deadline_ms"}),
    "renew": frozenset({"deadline_ms"}),
    "channel": frozenset({"exporter"}),
    "prepared": frozenset(),
    "ready": frozenset(),
    "stop": frozenset(),
}

_IPV4_RE = re.compile(
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
)
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class SidecarError(Exception):
    """Base class for expected sidecar failures (all fail closed)."""


class SidecarRefused(SidecarError):
    """The run was refused or stopped; ``reason`` is a fixed safe token."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(reason if not detail else f"{reason}: {detail}")


class ProtocolError(SidecarRefused):
    """A frame violated the fixed schema; the run is stopped, never retried."""

    def __init__(self, reason: str) -> None:
        super().__init__("protocol_violation", reason)


# --------------------------------------------------------------------------- #
# Clocks
# --------------------------------------------------------------------------- #


class TickClock(Protocol):
    """Absolute millisecond clock.  Suspend-aware; never wall-clock time."""

    def ticks_ms(self) -> int: ...


class SystemTicks:
    """``GetTickCount64``: the clock the sidecar lease authority must use."""

    def __init__(self) -> None:
        if win32.IS_WINDOWS:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ticks = kernel32.GetTickCount64
            ticks.argtypes = []
            ticks.restype = ctypes.c_uint64
            self._now: Callable[[], int] = lambda: int(ticks())
        else:  # pragma: no cover - production is Windows
            import time

            self._now = lambda: int(time.monotonic() * 1000.0)

    def ticks_ms(self) -> int:
        return int(self._now())


class ManualTicks:
    """Test clock: explicit, monotonic, integer milliseconds."""

    def __init__(self, start_ms: int = 1_000) -> None:
        self._now = int(start_ms)

    def ticks_ms(self) -> int:
        return self._now

    def advance(self, milliseconds: int) -> int:
        if milliseconds < 0:
            raise ValueError("a monotonic clock never moves backwards")
        self._now += int(milliseconds)
        return self._now


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #


def parse_endpoint(value: object) -> str:
    """Validate one fixed IPv4 ``host:port`` literal and return it canonically.

    Refuses hostnames, IPv6, leading zeros, implicit ports, out-of-range ports,
    the unspecified address, multicast, and the two ports this lane must never
    use.  The rules mirror the Go child's ``parseAddr`` exactly, so a value this
    side accepts is never refused on the wire (and vice versa).
    """

    if not isinstance(value, str) or not value:
        raise SidecarRefused("endpoint_invalid", "an endpoint string is required")
    host, sep, port_text = value.rpartition(":")
    if not sep or not host or not port_text:
        raise SidecarRefused("endpoint_invalid", "an endpoint needs host:port")
    if not _IPV4_RE.fullmatch(host):
        raise SidecarRefused("endpoint_invalid", "only canonical dotted-quad IPv4")
    octets = [int(part) for part in host.split(".")]
    if octets[0] == 0:
        raise SidecarRefused("endpoint_invalid", "the unspecified address is refused")
    if 224 <= octets[0] <= 239:
        raise SidecarRefused("endpoint_invalid", "multicast addresses are refused")
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port_text):
        raise SidecarRefused("endpoint_invalid", "port must be a canonical integer")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise SidecarRefused("endpoint_invalid", "port is out of range")
    if port in FORBIDDEN_PORTS:
        raise SidecarRefused("endpoint_invalid", "port is not allowed in this lane")
    return f"{host}:{port}"


def format_endpoint(host: str, port: int) -> str:
    return parse_endpoint(f"{host}:{port}")


def pipe_path_for_token(token: object) -> str:
    """``\\\\.\\pipe\\Kanade-REM2-<token>`` for exactly 32 lowercase hex chars."""

    if not isinstance(token, str) or not PIPE_TOKEN_RE.fullmatch(token):
        raise SidecarRefused(
            "pipe_token_invalid", "the pipe token must be 32 lowercase hex characters"
        )
    return rf"\\.\pipe\{PIPE_NAME_PREFIX}{token}"


# --------------------------------------------------------------------------- #
# Frames
# --------------------------------------------------------------------------- #


def encode_frame(document: Mapping[str, object]) -> bytes:
    """Encode one frame: 4-byte LE length + compact UTF-8 JSON object."""

    if not isinstance(document, Mapping):
        raise ProtocolError("a frame must be a JSON object")
    payload = json.dumps(
        dict(document), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    if not MIN_FRAME_BYTES <= len(payload) <= MAX_FRAME_BYTES:
        raise ProtocolError("frame length is outside 1..8192 bytes")
    return struct.pack("<I", len(payload)) + payload


def _uuid4(value: object) -> str:
    if not isinstance(value, str):
        raise ProtocolError("session_id and run_id must be UUID4 strings")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ProtocolError("session_id and run_id must be UUID4 strings") from exc
    if parsed.version != 4 or str(parsed) != value:
        raise ProtocolError("session_id and run_id must be canonical UUID4 strings")
    return value


def _raw32(value: object, *, what: str) -> bytes:
    """Strict canonical standard-base64 of exactly 32 raw bytes."""

    if not isinstance(value, str) or not value:
        raise ProtocolError(f"{what} must be base64 of 32 raw bytes")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError(f"{what} must be base64 of 32 raw bytes") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != value:
        raise ProtocolError(f"{what} must be canonical base64 of 32 raw bytes")
    return raw


def validate_message(document: object, *, direction: str) -> dict:
    """Validate one decoded object against the fixed schema.

    ``direction`` is ``"parent"`` (frames this process sends) or ``"child"``
    (frames it accepts).  Exactly the documented keys are allowed: a missing
    key, an extra key, ``version != 1``, a non-UUID4 id or a non-canonical
    digest is a protocol violation.
    """

    if not isinstance(document, dict):
        raise ProtocolError("a frame must be a JSON object")
    keys = frozenset(document)
    if not _COMMON_KEYS <= keys:
        raise ProtocolError("a frame is missing a required key")
    message_type = document.get("type")
    if not isinstance(message_type, str) or message_type not in _MESSAGE_KEYS:
        raise ProtocolError("unknown frame type")
    allowed = _PARENT_ONLY if direction == "parent" else _CHILD_ONLY
    if message_type not in allowed:
        raise ProtocolError("frame type is not allowed in this direction")
    if keys != _COMMON_KEYS | _MESSAGE_KEYS[message_type]:
        raise ProtocolError("a frame has an unexpected key set")
    if type(document.get("version")) is not int or document.get("version") != 1:
        raise ProtocolError("only protocol version 1 exists")
    _uuid4(document.get("session_id"))
    _uuid4(document.get("run_id"))

    if message_type == "start":
        if document.get("role") != "host":
            raise ProtocolError("only the host role may start this sidecar")
        local = parse_endpoint(document.get("local"))
        peer = parse_endpoint(document.get("peer"))
        if local == peer:
            raise ProtocolError("local and peer must be different endpoints")
        _raw32(document.get("local_seed"), what="local_seed")
        _raw32(document.get("peer_key"), what="peer_key")
    elif message_type in ("authorize", "renew"):
        deadline = document.get("deadline_ms")
        if type(deadline) is not int or deadline <= 0 or deadline >= 2**63:
            raise ProtocolError("deadline_ms must be a positive absolute tick count")
    elif message_type == "channel":
        _raw32(document.get("exporter"), what="exporter")
    return dict(document)


def _reject_duplicates(pairs: list) -> dict:
    """``json`` hook: a duplicate key is a violation, never a silent merge.

    The Go child refuses a second spelling of a key (``duplicate_field``); the
    Python side must behave identically or a peer could smuggle one value past a
    parser here and a different value past the parser there.
    """

    seen: dict = {}
    for key, value in pairs:
        if key in seen:
            raise ProtocolError("a frame repeats a key")
        seen[key] = value
    return seen


def decode_frame(payload: bytes) -> dict:
    """Decode one already length-checked payload (duplicates refused)."""

    if not MIN_FRAME_BYTES <= len(payload) <= MAX_FRAME_BYTES:
        raise ProtocolError("frame length is outside 1..8192 bytes")
    try:
        document = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_reject_duplicates
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("frame is not UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise ProtocolError("a frame must be a JSON object")
    return document


# --------------------------------------------------------------------------- #
# Spawn specification
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PinnedFile:
    """An extra file (hook module, config) that must match its pin exactly."""

    path: str
    sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path:
            raise ValueError("a pinned file path is required")
        if not _SHA256_RE.fullmatch(str(self.sha256).strip().lower()):
            raise ValueError("a pinned file sha256 is 64 lowercase hex characters")
        object.__setattr__(self, "sha256", str(self.sha256).strip().lower())


@dataclass(frozen=True)
class SpawnSpec:
    """Everything the parent needs to spawn exactly one approved child.

    ``frozen_args`` are part of the approved invocation (for example
    ``("--child",)``); only ``--pipe <token> --parent-pid <pid>`` are appended at
    spawn time.  ``expected_sha256`` is the operator pin of the approved
    executable's bytes.  ``environment`` may carry only :data:`ALLOWED_ENV_KEYS`.

    ``auxiliary`` pins every other file the child is *expected to load* (a hook
    module, a bridge script).  Each is opened, hashed and held without write or
    delete sharing for the process lifetime, so the bytes the child loads cannot
    change behind the pin.  Only the executable's image identity is proven from
    the kernel; auxiliary files are pinned but not proven loaded.
    """

    executable: str
    expected_sha256: str
    frozen_args: tuple[str, ...]
    working_directory: str
    environment: Mapping[str, str]
    pipe_token: str
    auxiliary: tuple[PinnedFile, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.executable, str) or not self.executable:
            raise ValueError("an approved executable path is required")
        if not _SHA256_RE.fullmatch(str(self.expected_sha256).strip().lower()):
            raise ValueError("expected_sha256 must be 64 lowercase hex characters")
        if not isinstance(self.frozen_args, tuple) or not all(
            isinstance(arg, str) and "\0" not in arg for arg in self.frozen_args
        ):
            raise ValueError("frozen_args must be a tuple of strings")
        if not isinstance(self.working_directory, str) or not self.working_directory:
            raise ValueError("a working directory is required")
        extra = set(self.environment) - ALLOWED_ENV_KEYS
        if extra:
            raise ValueError("the environment carries no secret-bearing keys")
        object.__setattr__(
            self, "expected_sha256", str(self.expected_sha256).strip().lower()
        )
        if not isinstance(self.auxiliary, tuple):
            raise ValueError("auxiliary must be a tuple of PinnedFile entries")
        pipe_path_for_token(self.pipe_token)  # validates

    @property
    def pipe_path(self) -> str:
        return pipe_path_for_token(self.pipe_token)


def _quote_windows_arg(value: str) -> str:
    """Quote one ``CreateProcessW`` command-line argument (MSVCRT rules)."""

    if value and not re.search(r'[\s"]', value):
        return value
    out = ['"']
    backslashes = 0
    for char in value:
        if char == "\\":
            backslashes += 1
            continue
        if char == '"':
            out.append("\\" * (backslashes * 2 + 1))
            out.append('"')
        else:
            out.append("\\" * backslashes)
            out.append(char)
        backslashes = 0
    out.append("\\" * (backslashes * 2))
    out.append('"')
    return "".join(out)


@dataclass(frozen=True)
class SidecarEvent:
    """One secret-free supervision event (for diagnostics and tests)."""

    kind: str
    detail: str = ""


# --------------------------------------------------------------------------- #
# Parent
# --------------------------------------------------------------------------- #


class SidecarHost:
    """Owns one child process, one pipe and one local lease gate.

    One instance is single-use.  Every failure path calls :meth:`stop` with a
    fixed reason; the pipe, the process and the lease are released independently.
    """

    def __init__(
        self,
        spec: SpawnSpec,
        *,
        session_id: str,
        run_id: str,
        local_endpoint: str,
        peer_endpoint: str,
        local_seed: bytes,
        peer_key: bytes,
        clock: Optional[TickClock] = None,
        max_lease_ms: int = DEFAULT_MAX_LEASE_MS,
        child_start_timeout_ms: int = DEFAULT_CHILD_START_TIMEOUT_MS,
        handshake_timeout_ms: int = DEFAULT_HANDSHAKE_TIMEOUT_MS,
        stop_timeout_ms: int = DEFAULT_STOP_TIMEOUT_MS,
    ) -> None:
        _uuid4(session_id)
        _uuid4(run_id)
        if not isinstance(local_seed, (bytes, bytearray)) or len(local_seed) != 32:
            raise SidecarRefused("key_invalid", "the Ed25519 seed is 32 raw bytes")
        if not isinstance(peer_key, (bytes, bytearray)) or len(peer_key) != 32:
            raise SidecarRefused("key_invalid", "the peer key is 32 raw bytes")
        if type(max_lease_ms) is not int or not 1 <= max_lease_ms <= DEFAULT_MAX_LEASE_MS:
            raise SidecarRefused("lease_invalid", "the local lease cap is out of range")
        self.spec = spec
        self.session_id = session_id
        self.run_id = run_id
        self.local_endpoint = parse_endpoint(local_endpoint)
        self.peer_endpoint = parse_endpoint(peer_endpoint)
        self._seed = bytes(local_seed)
        self._peer_key = bytes(peer_key)
        self._clock = clock or SystemTicks()
        self._max_lease = int(max_lease_ms)
        self._start_timeout = int(child_start_timeout_ms)
        self._handshake_timeout = int(handshake_timeout_ms)
        self._stop_timeout = int(stop_timeout_ms)

        self._process: Optional[win32.SpawnedProcess] = None
        self._executable_handle: Optional[object] = None
        self._auxiliary_handles: list[object] = []
        self._ancestors: list[object] = []
        self._pipe: Optional[object] = None
        self._read_event: Optional[object] = None
        self._write_event: Optional[object] = None
        self._read_ov: Optional[object] = None
        self._write_ov: Optional[object] = None
        self._read_buffer: Optional[object] = None
        self._read_pending = False
        self._stream = bytearray()
        self._inbox: list[dict] = []

        self._state = "created"
        self._failure: Optional[str] = None
        self._deadline_ms: Optional[int] = None
        self._last_authorized: Optional[int] = None
        self._events: list[SidecarEvent] = []
        self._exporter: Optional[bytes] = None

    # -- introspection ------------------------------------------------------ #

    @property
    def state(self) -> str:
        return self._state

    @property
    def failure(self) -> Optional[str]:
        return self._failure

    @property
    def deadline_ms(self) -> Optional[int]:
        """The last absolute tick count this parent authorized, if any."""

        return self._deadline_ms

    @property
    def exporter(self) -> Optional[bytes]:
        return self._exporter

    @property
    def child_pid(self) -> Optional[int]:
        return self._process.pid if self._process is not None else None

    @property
    def events(self) -> tuple[SidecarEvent, ...]:
        return tuple(self._events)

    def _note(self, kind: str, detail: str = "") -> None:
        self._events.append(SidecarEvent(kind, detail))

    # -- stage 1: spawn + prepared ------------------------------------------ #

    def prepare(self) -> None:
        """Spawn the pinned child, send ``start`` and wait for ``prepared``.

        Contains the seed, so every check that precedes the ``start`` frame is
        a hard gate.  Any failure stops the run and raises.
        """

        if self._state != "created":
            raise SidecarRefused("state_invalid", "prepare is single-use")
        try:
            self._spawn_pinned()
            deadline = self._clock.ticks_ms() + self._start_timeout
            self._open_pipe(deadline)
            self._send_start(deadline)
            self._expect("prepared", deadline)
            self._state = "prepared"
            self._note("prepared")
        except BaseException as exc:
            self._refuse_from(exc)
            raise

    def _spawn_pinned(self) -> None:
        try:
            handle = win32.open_pinned_file(self.spec.executable)
        except win32._Refused as exc:
            raise SidecarRefused("executable_refused", exc.reason) from exc
        except win32._WinError as exc:
            raise SidecarRefused("executable_unavailable", str(exc.code)) from exc
        self._executable_handle = handle
        try:
            digest = win32.hash_handle(handle)
            if not hmac.compare_digest(digest, self.spec.expected_sha256):
                raise SidecarRefused("executable_hash_mismatch")
            try:
                self._ancestors = win32.pin_ancestors(self.spec.executable)
            except win32._Refused as exc:
                raise SidecarRefused("executable_refused", exc.reason) from exc
            except win32._WinError as exc:
                raise SidecarRefused("executable_unavailable", str(exc.code)) from exc
            self._note("executable_pinned", digest[:16])
            self._pin_auxiliary()
            argv = [
                "--pipe",
                self.spec.pipe_token,
                "--parent-pid",
                str(os.getpid()),
            ]
            command_line = " ".join(
                [_quote_windows_arg(self.spec.executable)]
                + [_quote_windows_arg(arg) for arg in (*self.spec.frozen_args, *argv)]
            )
            try:
                process = win32.create_process_suspended(
                    self.spec.executable,
                    command_line,
                    working_directory=self.spec.working_directory,
                    environment=dict(self.spec.environment),
                )
            except win32._WinError as exc:
                raise SidecarRefused("spawn_failed", str(exc.code)) from exc
        except BaseException:
            self._close_executable_pins()
            raise
        self._process = process
        self._verify_child_image(handle)
        if not win32.ancestors_unchanged(self._ancestors, self.spec.executable):
            raise SidecarRefused("executable_path_changed")
        win32.resume_thread(process.hthread)
        win32.close_handle(process.hthread)
        process.hthread = None
        self._note("spawned", f"pid={process.pid}")

    def _pin_auxiliary(self) -> None:
        """Open, verify and retain every auxiliary pin before the spawn."""

        for entry in self.spec.auxiliary:
            try:
                handle = win32.open_pinned_file(entry.path)
            except win32._Refused as exc:
                raise SidecarRefused("auxiliary_refused", exc.reason) from exc
            except win32._WinError as exc:
                raise SidecarRefused("auxiliary_unavailable", str(exc.code)) from exc
            self._auxiliary_handles.append(handle)
            if not hmac.compare_digest(win32.hash_handle(handle), entry.sha256):
                raise SidecarRefused("auxiliary_hash_mismatch")
        if self.spec.auxiliary:
            self._note("auxiliary_pinned", str(len(self.spec.auxiliary)))

    def _verify_child_image(self, pinned: object) -> None:
        """The child's loaded image must be the exact pinned file identity."""

        try:
            path, identity = win32.process_image_identity(self._process.hprocess)
        except (win32._WinError, win32._Refused) as exc:
            raise SidecarRefused("child_image_unverified", str(exc)) from exc
        if identity != win32.file_identity(pinned):
            raise SidecarRefused("child_image_mismatch")
        if os.path.normcase(path) != os.path.normcase(win32.final_path(pinned)):
            raise SidecarRefused("child_image_mismatch")

    def _open_pipe(self, deadline_ms: int) -> None:
        """Connect to the child pipe, verifying the kernel server PID first."""

        pid = self._require_child_pid()
        last = 0
        while True:
            try:
                pipe = win32.connect_pipe_client(self.spec.pipe_path)
            except win32._WinError as exc:
                last = exc.code
                pipe = None
            if pipe is not None:
                server = win32.pipe_server_pid(pipe)
                if server != pid:
                    win32.close_handle(pipe)
                    raise SidecarRefused(
                        "pipe_server_pid_mismatch",
                        f"expected {pid}, kernel reports {server}",
                    )
                self._pipe = pipe
                self._read_event = win32.create_event()
                self._write_event = win32.create_event()
                self._read_ov = win32.Overlapped()
                self._read_ov.hEvent = int(self._read_event)
                self._write_ov = win32.Overlapped()
                self._write_ov.hEvent = int(self._write_event)
                self._read_buffer = ctypes.create_string_buffer(MAX_FRAME_BYTES + 4)
                self._note("pipe_connected", f"server_pid={server}")
                return
            self._require_child_alive()
            if self._clock.ticks_ms() >= deadline_ms:
                raise SidecarRefused("pipe_unavailable", f"last error {last}")
            _sleep_ms(5)

    def _send_start(self, deadline_ms: int) -> None:
        # Re-check immediately before the frame that carries the seed: a pipe
        # re-created by a different server process must never receive it.
        assert self._pipe is not None
        if win32.pipe_server_pid(self._pipe) != self._require_child_pid():
            raise SidecarRefused("pipe_server_pid_mismatch")
        self._send(
            {
                "version": 1,
                "session_id": self.session_id,
                "run_id": self.run_id,
                "type": "start",
                "role": "host",
                "local": self.local_endpoint,
                "peer": self.peer_endpoint,
                "local_seed": base64.b64encode(self._seed).decode("ascii"),
                "peer_key": base64.b64encode(self._peer_key).decode("ascii"),
            },
            deadline_ms,
        )
        self._note("start_sent")

    # -- stage 2: channel ---------------------------------------------------- #

    def await_channel(
        self, *, expect: Optional[bytes] = None, timeout_ms: Optional[int] = None
    ) -> bytes:
        """Wait for the child's ``channel`` frame and return the raw exporter.

        The caller owns the TLS establishment; ``expect`` is the exporter from
        :class:`kanade.windows_host_session.VerifiedChannel` and must match
        byte-for-byte, because a mismatch would mean the activation proof binds
        a connection nobody proved.
        """

        self._require_state("prepared", "await_channel")
        deadline = self._clock.ticks_ms() + (
            self._handshake_timeout if timeout_ms is None else int(timeout_ms)
        )
        try:
            message = self._expect("channel", deadline)
            exporter = _raw32(message["exporter"], what="exporter")
            if expect is not None:
                if not isinstance(expect, (bytes, bytearray)) or len(expect) != 32:
                    raise SidecarRefused("exporter_invalid")
                if not hmac.compare_digest(bytes(expect), exporter):
                    raise SidecarRefused("exporter_mismatch")
            self._exporter = exporter
            self._state = "channel"
            self._note("channel", exporter.hex()[:16])
            return exporter
        except BaseException as exc:
            self._refuse_from(exc)
            raise

    # -- stage 3: authorize -> ready ---------------------------------------- #

    def authorize(self, deadline_ms: int) -> None:
        """Send ``authorize`` and wait for ``ready`` (real group acquired)."""

        self._require_state("channel", "authorize")
        try:
            effective = self._validate_deadline(deadline_ms, renewing=False)
            now = self._clock.ticks_ms()
            self._send(
                {
                    "version": 1,
                    "session_id": self.session_id,
                    "run_id": self.run_id,
                    "type": "authorize",
                    "deadline_ms": effective,
                },
                now + self._handshake_timeout,
            )
            self._deadline_ms = effective
            self._last_authorized = effective
            self._note("authorize_sent", str(effective))
            self._expect("ready", now + self._handshake_timeout)
            self._state = "ready"
            self._note("child_ready")
        except BaseException as exc:
            self._refuse_from(exc)
            raise

    def renew(self, deadline_ms: int) -> int:
        """Send one ``renew`` with the caller's post-renewal absolute deadline.

        Only called after a **successful** control-plane renewal; an unknown or
        failed renewal must not reach this method.  The deadline never moves
        backwards and never exceeds the local cap.
        """

        self._require_state("ready", "renew")
        now = self._clock.ticks_ms()
        if self._deadline_ms is not None and now >= self._deadline_ms:
            self.stop("lease_expired")
            raise SidecarRefused("lease_expired")
        try:
            effective = self._validate_deadline(deadline_ms, renewing=True)
            self._send(
                {
                    "version": 1,
                    "session_id": self.session_id,
                    "run_id": self.run_id,
                    "type": "renew",
                    "deadline_ms": effective,
                },
                now + self._handshake_timeout,
            )
            self._deadline_ms = effective
            self._last_authorized = effective
            self._note("renew_sent", str(effective))
            return effective
        except BaseException as exc:
            self._refuse_from(exc)
            raise

    def _validate_deadline(self, deadline_ms: object, *, renewing: bool) -> int:
        if type(deadline_ms) is not int or deadline_ms <= 0 or deadline_ms >= 2**63:
            raise SidecarRefused(
                "lease_invalid", "deadline_ms must be a positive absolute tick count"
            )
        now = self._clock.ticks_ms()
        if deadline_ms <= now:
            raise SidecarRefused("lease_expired", "the deadline is already in the past")
        if deadline_ms > now + self._max_lease:
            raise SidecarRefused(
                "lease_invalid", "the deadline exceeds the local monotonic cap"
            )
        if self._last_authorized is not None:
            # The Go child requires a renewal to be *strictly* later than the old
            # deadline; sending an equal one would be refused on the wire.
            if renewing and deadline_ms <= self._last_authorized:
                raise SidecarRefused("lease_stale", "a renewal must extend the deadline")
            if deadline_ms < self._last_authorized:
                raise SidecarRefused("lease_stale", "a deadline never moves backwards")
        return int(deadline_ms)

    # -- supervision --------------------------------------------------------- #

    def poll(self) -> str:
        """One bounded, non-blocking supervision step.

        Detects child exit, pipe loss, an unsolicited frame and local lease
        expiry without depending on any control-plane call.  Safe to call while
        the caller is inside a synchronous HTTPS request.
        """

        if self._state not in ("prepared", "channel", "ready"):
            return self._state
        if self._deadline_ms is not None and self._clock.ticks_ms() >= self._deadline_ms:
            self.stop("lease_expired")
            return self._state
        if self._process is not None and win32.process_exit_code(
            self._process.hprocess
        ) is not None:
            self._fail(self._exit_label())
            return self._state
        try:
            message = self._try_receive()
        except ProtocolError as exc:
            self._fail(f"protocol_violation:{exc.detail}")
            return self._state
        except SidecarRefused:
            self._fail(self._exit_label())
            return self._state
        if message is not None:
            if self._state == "prepared" and message["type"] == "channel":
                # The channel arrived before await_channel; buffer is consumed by
                # the same inbox, so nothing is lost -- treat it as progress.
                self._inbox.insert(0, message)
            else:
                self._fail("protocol_violation:unexpected_frame")
        return self._state

    def _fail(self, reason: str) -> None:
        self.stop(reason)

    def _exit_label(self) -> str:
        """``child_exited:<classification>`` for a dead child, else the raw reason."""

        process = self._process
        if process is None:
            return "child_exited"
        try:
            code = win32.process_exit_code(process.hprocess)
        except win32._WinError:  # pragma: no cover - defensive
            return "child_exited"
        if code is None:
            return "pipe_lost"
        return "child_exited:" + CHILD_EXIT_CODES.get(code, f"exit_{code}")

    def guard(self, call: Callable[[], object]) -> object:
        """Run one blocking call while supervision keeps watching.

        The caller may be inside a synchronous HTTPS control-plane request that
        can block for seconds.  While that call runs on a **worker thread**, this
        method keeps polling the child, the pipe and the local lease in bounded
        slices; the first failure tears everything down and the worker result is
        discarded.  Exceptions from ``call`` propagate unchanged.

        Only pipe/process/lease state is touched on this thread -- never shared
        control-plane objects -- so there is no cross-thread mutation.
        """

        if not callable(call):
            raise SidecarRefused("internal", "guard needs a callable")
        import threading

        outcome: dict[str, object] = {}

        def runner() -> None:
            try:
                outcome["value"] = call()
            except BaseException as exc:  # noqa: BLE001 - re-raised below
                outcome["error"] = exc

        worker = threading.Thread(target=runner, name="rem2-guard", daemon=True)
        worker.start()
        while worker.is_alive():
            if self.poll() not in ("prepared", "channel", "ready"):
                worker.join(self._stop_timeout / 1000.0)
                raise SidecarRefused("supervision_failed", str(self._failure or ""))
            worker.join(0.05)
        if "error" in outcome:
            raise outcome["error"]  # type: ignore[misc]
        return outcome.get("value")

    # -- teardown ------------------------------------------------------------ #

    def stop(self, reason: str = "parent_stop") -> None:
        """Idempotent, independent teardown of the frame, pipe, process and lease."""

        if self._state in ("stopped", "closed"):
            return
        self._state = "stopped"
        self._failure = None if reason == "parent_stop" else str(reason)
        if self._pipe is not None and self._write_ov is not None and reason == "parent_stop":
            try:
                deadline = self._clock.ticks_ms() + min(self._stop_timeout, 500)
                self._send(
                    {
                        "version": 1,
                        "session_id": self.session_id,
                        "run_id": self.run_id,
                        "type": "stop",
                    },
                    deadline,
                )
                self._note("stop_sent")
            except (SidecarRefused, win32._WinError, OSError):
                pass
        self._close_pipe()
        self._terminate_child()
        self._close_executable_pins()
        self._deadline_ms = None
        self._state = "closed"
        self._note("closed", str(reason))

    def _terminate_child(self) -> None:
        process = self._process
        if process is None:
            return
        try:
            if win32.process_exit_code(process.hprocess) is None:
                win32.terminate_process(process.hprocess)
                win32.wait_handle(process.hprocess, self._stop_timeout)
        except win32._WinError:  # pragma: no cover - defensive
            pass
        finally:
            process.close()
            self._process = None

    def _close_pipe(self) -> None:
        if self._pipe is not None:
            if self._read_pending and self._read_ov is not None:
                win32.cancel_io(self._pipe, self._read_ov)
                self._read_pending = False
            win32.close_handle(self._pipe)
            self._pipe = None
        self._read_ov = None
        self._write_ov = None
        self._read_buffer = None
        self._stream.clear()
        self._inbox.clear()
        for name in ("_read_event", "_write_event"):
            handle = getattr(self, name)
            if handle is not None:
                win32.close_handle(handle)
                setattr(self, name, None)

    def _close_executable_pins(self) -> None:
        for handle in self._ancestors:
            win32.close_handle(handle)
        self._ancestors = []
        for handle in self._auxiliary_handles:
            win32.close_handle(handle)
        self._auxiliary_handles = []
        if self._executable_handle is not None:
            win32.close_handle(self._executable_handle)
            self._executable_handle = None

    def __enter__(self) -> "SidecarHost":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop("context_exit")

    def _refuse_from(self, exc: BaseException) -> None:
        if isinstance(exc, SidecarRefused):
            self.stop(exc.reason if exc.reason != "protocol_violation" else "protocol_violation")
        else:
            self.stop("internal")

    # -- internals ----------------------------------------------------------- #

    def _require_state(self, expected: str, action: str) -> None:
        if self._state != expected:
            raise SidecarRefused(
                "state_invalid", f"{action} needs a {expected} run, not {self._state}"
            )

    def _require_child_pid(self) -> int:
        if self._process is None:
            raise SidecarRefused("child_missing")
        return self._process.pid

    def _require_child_alive(self) -> None:
        if self._process is None:
            raise SidecarRefused("child_missing")
        if win32.process_exit_code(self._process.hprocess) is not None:
            raise SidecarRefused("child_exited")

    def _wait(self, deadline_ms: int) -> None:
        """Wait for pipe input or child exit, bounded by the deadline."""

        remaining = deadline_ms - self._clock.ticks_ms()
        if remaining <= 0:
            raise SidecarRefused("timeout")
        assert self._read_event is not None
        handles = [self._read_event]
        if self._process is not None:
            handles.append(self._process.hprocess)
        result = win32.wait_any(handles, remaining)
        if result == win32.WAIT_OBJECT_0:
            return
        if result == win32.WAIT_OBJECT_0 + 1:
            raise SidecarRefused("child_exited")
        if result == win32.WAIT_TIMEOUT:
            raise SidecarRefused("timeout")
        raise SidecarRefused("wait_failed")

    def _expect(self, expected: str, deadline_ms: int) -> dict:
        try:
            message = self._receive(deadline_ms)
        except SidecarRefused as exc:
            if exc.reason in ("pipe_lost", "pipe_closed", "child_exited", "timeout"):
                raise self._child_failure(exc) from exc
            raise
        if message["type"] != expected:
            raise ProtocolError(f"expected {expected}")
        return message

    def _child_failure(self, cause: SidecarRefused) -> SidecarRefused:
        """Translate a link failure into the child's own exit classification.

        The Go child never sends an ``error`` frame: a refusal is an exit code.
        Reporting that code is what lets a caller distinguish "the transport
        refused the handshake" from "the pipe broke", without ever inventing an
        error payload or reading anything the child printed.

        A pipe can break a few milliseconds before the process is reaped, so this
        waits briefly (bounded by the stop timeout) for the exit status rather
        than racing it.
        """

        process = self._process
        if process is None:
            return cause
        try:
            code = win32.process_exit_code(process.hprocess)
            if code is None:
                if win32.wait_handle(process.hprocess, min(self._stop_timeout, 1000)) != win32.WAIT_OBJECT_0:
                    return cause
                code = win32.process_exit_code(process.hprocess)
        except win32._WinError:  # pragma: no cover - defensive
            return cause
        if code is None:
            return cause
        label = CHILD_EXIT_CODES.get(code, f"exit_{code}")
        return SidecarRefused("child_exited", label)

    def _send(self, document: Mapping[str, object], deadline_ms: int) -> None:
        validate_message(dict(document), direction="parent")
        payload = encode_frame(document)
        if self._pipe is None or self._write_ov is None or self._write_event is None:
            raise SidecarRefused("pipe_closed")
        buffer = ctypes.create_string_buffer(payload, len(payload))
        sent = 0
        while sent < len(payload):
            win32.reset_event(self._write_event)
            pointer = ctypes.cast(ctypes.byref(buffer, sent), ctypes.c_void_p)
            written = _issue_write(
                self._pipe, pointer, len(payload) - sent, self._write_ov
            )
            if written < 0:
                self._wait_write(deadline_ms)
                completed, code, written = win32.overlapped_result(
                    self._pipe, self._write_ov
                )
                if not completed:
                    raise SidecarRefused("pipe_lost", f"write error {code}")
            if written <= 0:
                raise SidecarRefused("pipe_lost", "write made no progress")
            sent += written

    def _wait_write(self, deadline_ms: int) -> None:
        remaining = deadline_ms - self._clock.ticks_ms()
        if remaining <= 0:
            raise SidecarRefused("timeout")
        assert self._write_event is not None
        handles = [self._write_event]
        if self._process is not None:
            handles.append(self._process.hprocess)
        result = win32.wait_any(handles, remaining)
        if result == win32.WAIT_OBJECT_0:
            return
        if result == win32.WAIT_OBJECT_0 + 1:
            raise SidecarRefused("child_exited")
        if result == win32.WAIT_TIMEOUT:
            raise SidecarRefused("timeout")
        raise SidecarRefused("wait_failed")

    def _receive(self, deadline_ms: int) -> dict:
        """Block (bounded, child-aware) until exactly one validated frame."""

        while True:
            if self._inbox:
                return self._inbox.pop(0)
            if self._pipe is None:
                raise SidecarRefused("pipe_closed")
            if not self._read_pending:
                self._start_read()
                if self._inbox:
                    return self._inbox.pop(0)
                continue
            self._wait(deadline_ms)
            self._finish_read()

    def _try_receive(self) -> Optional[dict]:
        """Non-blocking: one buffered frame if available, else ``None``."""

        if self._inbox:
            return self._inbox.pop(0)
        if self._pipe is None:
            raise SidecarRefused("pipe_closed")
        if not self._read_pending:
            self._start_read()
            if self._inbox:
                return self._inbox.pop(0)
        if not self._read_pending:
            return None
        assert self._read_ov is not None and self._read_event is not None
        finished = win32.try_finish_read(self._pipe, self._read_ov, self._read_event)
        if finished is None:
            return None
        self._finish_read(finished)
        return self._inbox.pop(0) if self._inbox else None

    def _start_read(self) -> None:
        assert self._pipe is not None and self._read_ov is not None
        assert self._read_buffer is not None and self._read_event is not None
        win32.reset_event(self._read_event)
        try:
            read = win32.issue_read(
                self._pipe, self._read_buffer, MAX_FRAME_BYTES + 4, self._read_ov
            )
        except win32._WinError as exc:
            raise SidecarRefused("pipe_lost", f"read error {exc.code}") from exc
        if read < 0:
            self._read_pending = True
        else:
            self._absorb(read)

    def _finish_read(self, finished: Optional[tuple[bool, int, int]] = None) -> None:
        assert self._pipe is not None and self._read_ov is not None
        self._read_pending = False
        completed, code, read = finished or win32.overlapped_result(
            self._pipe, self._read_ov
        )
        if not completed:
            if code == win32.ERROR_OPERATION_ABORTED:  # pragma: no cover - teardown
                raise SidecarRefused("pipe_closed")
            raise SidecarRefused("pipe_lost", f"read error {code}")
        self._absorb(read)

    def _absorb(self, count: int) -> None:
        if count <= 0:
            raise SidecarRefused("pipe_closed")
        assert self._read_buffer is not None
        self._stream += self._read_buffer.raw[:count]
        while True:
            if len(self._stream) < 4:
                return
            (length,) = struct.unpack("<I", bytes(self._stream[:4]))
            if not MIN_FRAME_BYTES <= length <= MAX_FRAME_BYTES:
                raise ProtocolError("frame length is outside 1..8192 bytes")
            if len(self._stream) < 4 + length:
                return
            payload = bytes(self._stream[4 : 4 + length])
            del self._stream[: 4 + length]
            self._inbox.append(validate_message(decode_frame(payload), direction="child"))


def _issue_write(pipe: object, pointer: object, length: int, overlapped: object) -> int:
    """``WriteFile`` from a raw pointer (avoids copying the payload slice)."""

    lib = win32._lib()
    written = lib.wintypes.DWORD(0)
    ok = lib.k32.WriteFile(pipe, pointer, int(length), ctypes.byref(written), overlapped)
    if ok:
        return int(written.value)
    code = win32.last_error()
    if code == win32.ERROR_IO_PENDING:
        return -1
    raise win32._WinError("WriteFile", code)


def _sleep_ms(milliseconds: int) -> None:
    ctypes.WinDLL("kernel32").Sleep(int(milliseconds))


# --------------------------------------------------------------------------- #
# TransportSession binding (host-control lane seam)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ChannelView:
    """Structural view of ``windows_host_session.VerifiedChannel``.

    The host-control lane owns that dataclass; this module only produces an
    object with the same field names and types so it can be returned from
    ``TransportSession.establish`` without importing or editing the other file.
    Values that only the transport can know (``connection_id``, ``generation``,
    peer identity) are supplied by the caller/child, never invented here.
    """

    session_id: str
    run_id: str
    connection_id: str
    exporter: bytes
    peer_verified: bool
    generation: int
    peer_installation_id: str
    peer_key_fingerprint: str
    peer_role: str = "client"


class SidecarTransport:
    """``TransportSession`` implemented by the pinned sidecar child.

    ``establish`` starts the child's mutually authenticated handshake (no port
    maps), waits for the ``channel`` frame and returns the exporter as a
    :class:`ChannelView`.  ``verified`` re-reads the live child/pipe/lease state.
    ``release`` tears everything down.

    Trust boundary, stated plainly: ``peer_verified`` is the *child's* assertion
    about a handshake performed inside the process this parent spawned from a
    hash-pinned image.  It is therefore exactly as trustworthy as that reviewed
    transport, and no more.  This module does not implement TLS and cannot verify
    a peer itself.
    """

    def __init__(
        self,
        host: SidecarHost,
        *,
        peer_installation_id: str,
        peer_key_fingerprint: str,
        connection_id: Optional[str] = None,
        generation: int = 1,
        clock: Optional[TickClock] = None,
    ) -> None:
        if not isinstance(peer_installation_id, str) or not peer_installation_id:
            raise SidecarRefused("peer_identity_invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", str(peer_key_fingerprint).strip().lower()):
            raise SidecarRefused("peer_identity_invalid", "a SHA-256 digest is required")
        if type(generation) is not int or generation < 1:
            raise SidecarRefused("peer_identity_invalid", "generation must be positive")
        self._host = host
        self._peer_installation_id = peer_installation_id
        self._peer_fingerprint = str(peer_key_fingerprint).strip().lower()
        self._connection_id = connection_id or uuid.uuid4().hex
        self._generation = generation
        self._clock = clock or host._clock
        self._channel: Optional[ChannelView] = None
        self._released = False

    def establish(self, *, session_id: str, run_id: str) -> ChannelView:
        """Drive the child handshake and return the verified channel."""

        if self._released:
            raise SidecarRefused("transport_released")
        if session_id != self._host.session_id or run_id != self._host.run_id:
            raise SidecarRefused(
                "state_invalid", "the sidecar belongs to a different session/run"
            )
        if self._host.state == "created":
            self._host.prepare()
        exporter = self._host.await_channel()
        channel = ChannelView(
            session_id=session_id,
            run_id=run_id,
            connection_id=self._connection_id,
            exporter=exporter,
            peer_verified=True,
            generation=self._generation,
            peer_installation_id=self._peer_installation_id,
            peer_key_fingerprint=self._peer_fingerprint,
        )
        self._channel = channel
        return channel

    def verified(self) -> Optional[ChannelView]:
        """The live channel, or ``None`` once anything about it is gone."""

        if self._released or self._channel is None:
            return None
        if self._host.state not in ("channel", "ready"):
            return None
        if self._host.poll() not in ("channel", "ready"):
            return None
        return self._channel

    def renew(self, deadline_ms: int) -> int:
        """Forward a caller-confirmed deadline to the child.

        Only ever called after a **successful** control-plane renewal, with the
        absolute ``GetTickCount64`` value that renewal produced.  The child
        re-validates it against its own clock and its own cap.
        """

        if self._released:
            raise SidecarRefused("transport_released")
        return self._host.renew(deadline_ms)

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._channel = None
        self._host.stop("transport_released")


def exporters_match(host: SidecarHost, channel: object) -> bool:
    """True only when ``channel.exporter`` equals the sidecar's exporter.

    The host-control lane binds an activation proof to the exporter of the
    connection it established.  If the sidecar reports a different 32-byte
    digest, the proof would bind a connection nobody verified, so this must be
    a constant-time comparison and a hard refusal.
    """

    exporter = getattr(channel, "exporter", None)
    if not isinstance(exporter, (bytes, bytearray)) or len(exporter) != 32:
        return False
    actual = host.exporter
    if actual is None:
        return False
    return hmac.compare_digest(bytes(exporter), actual)


class SidecarSession:
    """Own a prestarted sidecar for exactly one host-control run.

    The host-control lane starts the sidecar *before* it accepts an offer (the
    process must be alive and ``prepared`` before ``accept`` is safe).  That means
    every later failure is this object's problem: an ``OfferRefused`` (nothing was
    mutated) and a ``HostRunFailed`` (something was, and the lane has already
    closed it) must **both** release the local process.  Otherwise a refused or
    failed run leaves a live child holding a pipe and, after ``authorize``, a port
    group.

    Usage, wrapping the lane's run::

        with SidecarSession(host) as session:
            session.prepare()
            status = orchestrator.begin(session_id, run_id=session.run_id)
            ...

    Any exception escaping the ``with`` block releases the sidecar; nothing here
    decides *whether* to run, and nothing re-accepts a session: an ambiguous
    acceptance is the lane's decision, and this class never retries it.
    """

    def __init__(self, host: SidecarHost, *, reason: str = "session_released") -> None:
        self._host = host
        self._reason = str(reason)

    @property
    def host(self) -> SidecarHost:
        return self._host

    @property
    def session_id(self) -> str:
        return self._host.session_id

    @property
    def run_id(self) -> str:
        return self._host.run_id

    def prepare(self) -> None:
        self._host.prepare()

    def transport(
        self,
        *,
        peer_installation_id: str,
        peer_key_fingerprint: str,
        generation: int = 1,
    ) -> "SidecarTransport":
        return SidecarTransport(
            self._host,
            peer_installation_id=peer_installation_id,
            peer_key_fingerprint=peer_key_fingerprint,
            generation=generation,
        )

    def release(self) -> None:
        self._host.stop(self._reason)

    def __enter__(self) -> "SidecarSession":
        return self

    def __exit__(self, exc_type: object, _exc: object, _tb: object) -> None:
        self.release()

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return (
            f"SidecarSession(session={self.session_id!r}, run={self.run_id!r}, "
            f"state={self._host.state!r})"
        )


