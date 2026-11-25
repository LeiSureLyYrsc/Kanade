"""Test-only process double for the REM-2 sidecar protocol.

The production child is the Go program ``agents/windows/transport/cmd/kanade-sidecar``.
This module is **not** a second runtime and is never imported by product code: it
exists so the Python parent's framing, staging and supervision can be exercised on
a machine where the Go build is not run.

It deliberately reproduces only what the parent depends on, and mirrors the Go
choices that differ from a naive implementation:

* the child sends exactly ``prepared``, ``channel`` and ``ready`` -- there is **no
  ``error`` frame** (the Go process reports failures by exit code and one fixed
  stderr token);
* the child creates the pipe itself with a protected current-user DACL and
  rejects a client whose PID is not the named parent;
* the child owns its own deadline: it wakes at least every
  :data:`CHILD_IDLE_SLICE_MS` and stops at or before the authorized instant;
* nothing is printed, and no secret is stored anywhere.
"""

from __future__ import annotations

import base64
import ctypes
import json
import struct
import sys
import time
from pathlib import Path
from typing import Mapping, Optional, Protocol, Sequence

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from kanade import _win32_rem2 as win32  # noqa: E402

MAX_FRAME_BYTES = 8192
CHILD_IDLE_SLICE_MS = 512

#: Exit classifications, mirroring the Go ``app.ExitCode`` values the parent maps.
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_PIPE = 3
EXIT_PEER_PID = 4
EXIT_PROTOCOL = 5
EXIT_HANDSHAKE = 6
EXIT_ENGINE = 7
EXIT_PARENT_EXIT = 8
EXIT_EXPIRED = 9
EXIT_STOP = 10
EXIT_AUTHORIZE = 11


class Hooks(Protocol):
    """What a transport double must provide (the Go engine's shape)."""

    def on_prepared(self, start: "ChildStart", deadline_ms: int) -> None: ...

    def on_channel(self, start: "ChildStart", deadline_ms: int) -> bytes: ...

    def on_authorize(self, deadline_ms: int) -> bool: ...

    def on_renew(self, deadline_ms: int) -> None: ...

    def on_stop(self, reason: str) -> None: ...


class ChildStart:
    __slots__ = ("session_id", "run_id", "local", "peer", "local_seed", "peer_key")

    def __init__(
        self,
        session_id: str,
        run_id: str,
        local: str,
        peer: str,
        local_seed: bytes,
        peer_key: bytes,
    ) -> None:
        self.session_id = session_id
        self.run_id = run_id
        self.local = local
        self.peer = peer
        self.local_seed = local_seed
        self.peer_key = peer_key


def _ticks() -> int:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetTickCount64.restype = ctypes.c_uint64
    return int(kernel32.GetTickCount64())


def _parse_argv(argv: Sequence[str]) -> tuple[str, int]:
    args = list(argv)
    if len(args) != 4 or args[0] != "--pipe" or args[2] != "--parent-pid":
        raise SystemExit(EXIT_USAGE)
    token = args[1]
    if len(token) != 32 or any(c not in "0123456789abcdef" for c in token):
        raise SystemExit(EXIT_USAGE)
    text = args[3]
    if not text or text[0] == "0" or not text.isdigit():
        raise SystemExit(EXIT_USAGE)
    return token, int(text)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _canonical32(value: object) -> bytes:
    if not isinstance(value, str):
        raise ValueError("not base64")
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 32 or _b64(raw) != value:
        raise ValueError("not canonical")
    return raw


def _parse(payload: bytes, expected: set[str]) -> dict:
    document = json.loads(payload.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("not an object")
    if set(document) != expected:
        raise ValueError("wrong key set")
    if type(document.get("version")) is not int or document["version"] != 1:
        raise ValueError("wrong version")
    return document


def run_child(argv: Sequence[str], hooks: Hooks) -> int:
    """Run the child until ``stop``, parent loss or expiry; returns an exit code."""

    try:
        token, parent_pid = _parse_argv(argv)
    except SystemExit as exc:
        return int(exc.code or EXIT_USAGE)

    pipe_path = rf"\\.\pipe\Kanade-REM2-{token}"
    server = None
    event = None
    parent_watch = None
    read_ov = None
    write_ov = None
    read_buffer = None
    stream = bytearray()
    inbox: list[dict] = []
    active_deadline: Optional[int] = None
    released = False
    try:
        parent_watch = win32.parent_process_watch(parent_pid)
        server = win32.create_pipe_server(pipe_path, overlapped=True)
        event = win32.create_event()
        read_ov = win32.Overlapped()
        read_ov.hEvent = int(event)
        write_ov = win32.Overlapped()
        write_ov.hEvent = int(event)
        read_buffer = ctypes.create_string_buffer(MAX_FRAME_BYTES + 4)

        lib = win32._lib()
        accept = win32.Overlapped()
        accept.hEvent = int(event)
        if not lib.k32.ConnectNamedPipe(server, ctypes.byref(accept)):
            code = win32.last_error()
            if code == win32.ERROR_PIPE_CONNECTED:
                pass
            elif code == win32.ERROR_IO_PENDING:
                if win32.wait_any([event, parent_watch], 15000) != win32.WAIT_OBJECT_0:
                    return EXIT_PIPE
                done, _err, _n = win32.overlapped_result(server, accept)
                if not done:
                    return EXIT_PIPE
            else:
                return EXIT_PIPE
        if win32.pipe_client_pid(server) != parent_pid:
            return EXIT_PEER_PID

        def send(document: Mapping[str, object]) -> None:
            payload = json.dumps(
                dict(document), sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            frame = struct.pack("<I", len(payload)) + payload
            buffer = ctypes.create_string_buffer(frame, len(frame))
            sent = 0
            while sent < len(frame):
                win32.reset_event(event)
                pointer = ctypes.cast(ctypes.byref(buffer, sent), ctypes.c_void_p)
                lib.k32.WriteFile.argtypes = [
                    lib.wintypes.HANDLE,
                    ctypes.c_void_p,
                    lib.wintypes.DWORD,
                    ctypes.POINTER(lib.wintypes.DWORD),
                    ctypes.POINTER(win32._OVERLAPPED),
                ]
                written = lib.wintypes.DWORD(0)
                ok = lib.k32.WriteFile(
                    server, pointer, len(frame) - sent, ctypes.byref(written), write_ov
                )
                if not ok:
                    if win32.last_error() != win32.ERROR_IO_PENDING:
                        raise RuntimeError("write")
                    if win32.wait_any([event, parent_watch], 15000) != win32.WAIT_OBJECT_0:
                        raise RuntimeError("parent")
                    done, _err, count = win32.overlapped_result(server, write_ov)
                    if not done:
                        raise RuntimeError("write")
                    written = lib.wintypes.DWORD(count)
                if written.value <= 0:
                    raise RuntimeError("write")
                sent += written.value

        pending = {"read": False}

        def next_frame(wait_ms: int) -> Optional[dict]:
            if inbox:
                return inbox.pop(0)
            if not pending["read"]:
                win32.reset_event(event)
                read = win32.issue_read(server, read_buffer, MAX_FRAME_BYTES + 4, read_ov)
                if read < 0:
                    pending["read"] = True
                else:
                    if read <= 0:
                        raise RuntimeError("pipe")
                    stream.extend(read_buffer.raw[:read])
                    _absorb(stream, inbox)
                    return inbox.pop(0) if inbox else None
            result = win32.wait_any([event, parent_watch], max(1, int(wait_ms)))
            if result == win32.WAIT_TIMEOUT:
                return None
            if result != win32.WAIT_OBJECT_0:
                raise RuntimeError("parent")
            pending["read"] = False
            done, _err, read = win32.overlapped_result(server, read_ov)
            if not done or read <= 0:
                raise RuntimeError("pipe")
            stream.extend(read_buffer.raw[:read])
            _absorb(stream, inbox)
            return inbox.pop(0) if inbox else None

        def receive(deadline_ms: int) -> dict:
            while True:
                remaining = deadline_ms - _ticks()
                if remaining <= 0:
                    raise TimeoutError
                message = next_frame(remaining)
                if message is not None:
                    return message

        start_raw = receive(_ticks() + 15000)
        if start_raw["type"] == "stop":
            return EXIT_OK
        if start_raw["type"] != "start":
            return EXIT_PROTOCOL
        start = ChildStart(
            session_id=str(start_raw["session_id"]),
            run_id=str(start_raw["run_id"]),
            local=str(start_raw["local"]),
            peer=str(start_raw["peer"]),
            local_seed=_canonical32(start_raw["local_seed"]),
            peer_key=_canonical32(start_raw["peer_key"]),
        )

        try:
            hooks.on_prepared(start, _ticks() + 15000)
        except Exception:  # noqa: BLE001 - a refusal is an exit code
            return EXIT_ENGINE
        send(
            {
                "version": 1,
                "session_id": start.session_id,
                "run_id": start.run_id,
                "type": "prepared",
            }
        )

        try:
            exporter = hooks.on_channel(start, _ticks() + 20000)
        except Exception:  # noqa: BLE001
            return EXIT_HANDSHAKE
        if not isinstance(exporter, (bytes, bytearray)) or len(exporter) != 32:
            return EXIT_HANDSHAKE
        send(
            {
                "version": 1,
                "session_id": start.session_id,
                "run_id": start.run_id,
                "type": "channel",
                "exporter": _b64(bytes(exporter)),
            }
        )

        while True:
            if active_deadline is not None:
                now = _ticks()
                if now >= active_deadline:
                    return EXIT_EXPIRED
                wait_ms = min(CHILD_IDLE_SLICE_MS, active_deadline - now)
            else:
                wait_ms = 60000
                now = _ticks()
                if now >= now + wait_ms:  # pragma: no cover - unreachable guard
                    return EXIT_AUTHORIZE
            started = _ticks()
            message = next_frame(wait_ms)
            if message is None:
                if active_deadline is None and _ticks() - started >= 60000:
                    return EXIT_AUTHORIZE
                continue
            kind = message["type"]
            if kind == "stop":
                released = True
                hooks.on_stop("parent_stop")
                return EXIT_STOP
            if kind not in ("authorize", "renew"):
                return EXIT_PROTOCOL
            if (
                message["session_id"] != start.session_id
                or message["run_id"] != start.run_id
            ):
                return EXIT_PROTOCOL
            deadline = int(message["deadline_ms"])
            if deadline <= _ticks():
                return EXIT_EXPIRED
            if active_deadline is None:
                if kind != "authorize":
                    return EXIT_PROTOCOL
                try:
                    granted = hooks.on_authorize(deadline)
                except Exception:  # noqa: BLE001
                    return EXIT_ENGINE
                if not granted:
                    return EXIT_AUTHORIZE
                active_deadline = deadline
                send(
                    {
                        "version": 1,
                        "session_id": start.session_id,
                        "run_id": start.run_id,
                        "type": "ready",
                    }
                )
            else:
                if deadline < active_deadline:
                    return EXIT_PROTOCOL
                hooks.on_renew(deadline)
                active_deadline = deadline
    except TimeoutError:
        return EXIT_AUTHORIZE
    except Exception:  # noqa: BLE001 - never print, never leak
        return EXIT_PIPE
    finally:
        if active_deadline is not None and not released:
            try:
                hooks.on_stop("child_exit")
            except Exception:  # noqa: BLE001
                pass
        if server is not None:
            try:
                win32._lib().k32.DisconnectNamedPipe(server)
            except Exception:  # noqa: BLE001
                pass
            win32.close_handle(server)
        for handle in (event, parent_watch):
            if handle is not None:
                win32.close_handle(handle)


def _absorb(stream: bytearray, inbox: list[dict]) -> None:
    while True:
        if len(stream) < 4:
            return
        (length,) = struct.unpack("<I", bytes(stream[:4]))
        if not 1 <= length <= MAX_FRAME_BYTES:
            raise ValueError("frame length")
        if len(stream) < 4 + length:
            return
        payload = bytes(stream[4 : 4 + length])
        del stream[: 4 + length]
        inbox.append(_parse(payload, _KEY_SETS[_frame_type(payload)]))


_KEY_SETS = {
    "start": {"version", "session_id", "run_id", "type", "role", "local", "peer", "local_seed", "peer_key"},
    "authorize": {"version", "session_id", "run_id", "type", "deadline_ms"},
    "renew": {"version", "session_id", "run_id", "type", "deadline_ms"},
    "stop": {"version", "session_id", "run_id", "type"},
}


def _frame_type(payload: bytes) -> str:
    document = json.loads(payload.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("not an object")
    kind = document.get("type")
    if kind not in _KEY_SETS:
        raise ValueError("unknown type")
    return kind


def main(argv: Sequence[str], hooks: Hooks) -> int:
    """Block briefly so a caller can observe a live child, then run."""

    del time
    return run_child(argv, hooks)
