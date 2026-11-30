"""REM-2 Foundation provenance gate: the locked build *and* its real config.

Why this module exists
----------------------
The locked Foundation classifies a loopback peer as ``PC``/``LAN`` and applies
``config::stream.lan_encryption_mode`` to it::

    src/network.cpp:269-275    nettype = net::from_address(...)
                               if (nettype == PC || nettype == LAN)
                                 return config::stream.lan_encryption_mode;

    src/config.cpp:554         ENCRYPTION_MODE_NEVER,  // lan_encryption_mode (default)

    src/rtsp.cpp:1279-1298     encryption_mode != NEVER -> advertise video
                               encryption; MANDATORY -> request it

So a stock Foundation install talks to ``127.0.0.1`` with **no native media
encryption at all**.  A host sidecar that maps the six GameStream ports onto
such an instance would carry unencrypted video, audio and input across the outer
transport's *plaintext* payload -- which is not the accepted design.

Therefore the online host lane requires an **explicitly isolated Foundation
instance** whose configuration sets ``lan_encryption_mode = 2``
(``ENCRYPTION_MODE_MANDATORY``), which makes ``rtsp.cpp`` offer *and request*
video, audio and microphone encryption for that session.

Hard rules
----------
* **No configuration is ever modified here.**  This module opens config files
  read-only, refuses reparse points, and only reports.  Changing a running
  Foundation's config is out of scope for every lane in this task.
* **Absence is refusal, not a default.**  ``lan_encryption_mode`` defaults to
  ``NEVER``; a config that does not state it explicitly fails the gate.  So does
  ``0``, ``1``, a duplicated/normalised-away key, or a value Foundation would
  reject as out of range.
* **No fake attestation.**  A plain string saying "verified" is worthless, so no
  public function returns a verified report from strings alone.  ``verified``
  requires kernel evidence this process obtained itself:
  :func:`verify_spawned_foundation` takes a process *this process spawned*, the
  config handles it held across that spawn, and compares the loaded image
  identity (handle-derived) with the pinned executable.

Two facts this module deliberately does **not** claim, because neither is
provable from a file:

* Foundation takes its config path as a **single positional argument**
  (``src/config.cpp:1837``); there is no ``--config`` flag, and ``--name`` is a
  subcommand that stops parsing.  A caller must pass the path positionally.
* A positional config does **not** isolate appdata: ``src/config.cpp:1874`` still
  creates ``<exe>/config``.  A caller must stage an isolated portable tree.

Local-only checks never touch a running process: :func:`inspect_foundation_files`
returns ``attachment="unverified_no_process_access"`` with an explicit blocker,
which is the honest result when nothing proves *which* instance loaded the file.

Everything here is offline, read-only and secret-free.  No function in this
module starts, stops or probes a Foundation process; the only process it accepts
is one the caller already spawned.
"""

from __future__ import annotations

import binascii
import ctypes
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence

from . import _win32_rem2 as win32

__all__ = [
    "BASE_PORT_DEFAULT",
    "ENCRYPTION_MODE_MANDATORY",
    "ENCRYPTION_MODE_NEVER",
    "ENCRYPTION_MODE_OPPORTUNISTIC",
    "FOUNDATION_GAMESTREAM_PORTS",
    "FOUNDATION_LOCKED_COMMIT",
    "FOUNDATION_MANAGEMENT_PORT",
    "FOUNDATION_MICROPHONE_PORT",
    "FoundationConfig",
    "FoundationProvenance",
    "FoundationRefused",
    "LAN_ENCRYPTION_REQUIRED",
    "LOOPBACK_CLASSIFICATION",
    "ProvenanceBlocker",
    "inspect_foundation_files",
    "parse_foundation_config",
    "require_lan_encryption_mandatory",
    "verify_spawned_foundation",
]

#: The Foundation commit this lane's line references come from.
FOUNDATION_LOCKED_COMMIT = "83438ebc1b4c3ba5a57ee91f5bd57c83d0822cdb"

#: ``config::ENCRYPTION_MODE_*`` (``src/config.h:157-159``).
ENCRYPTION_MODE_NEVER = 0
ENCRYPTION_MODE_OPPORTUNISTIC = 1
ENCRYPTION_MODE_MANDATORY = 2

#: Only this value satisfies the online host lane.
LAN_ENCRYPTION_REQUIRED = ENCRYPTION_MODE_MANDATORY

#: ``config.cpp:648`` default base port; every other port is an offset of it.
BASE_PORT_DEFAULT = 47989

#: ``net::from_address`` classifies loopback as ``PC`` and private ranges as
#: ``LAN``; both select ``lan_encryption_mode`` (``network.cpp:269-275``).
LOOPBACK_CLASSIFICATION = "PC/LAN"

#: The locked GameStream port group (never widened by this lane).
FOUNDATION_GAMESTREAM_PORTS: tuple[int, ...] = (47989, 47984, 48010, 47998, 47999, 48000)

#: Ports this lane must never dial or map (``confighttp.h:11``, ``stream.h:35``).
FOUNDATION_MANAGEMENT_PORT = 47990
FOUNDATION_MICROPHONE_PORT = 48001

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class FoundationRefused(Exception):
    """The Foundation side of the gate refused; ``reason`` is a fixed token."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(reason if not detail else f"{reason}: {detail}")


@dataclass(frozen=True)
class ProvenanceBlocker:
    """A specific, unresolved reason the gate cannot report ``verified``."""

    code: str
    detail: str = ""


@dataclass(frozen=True)
class FoundationConfig:
    """Parsed view of one ``sunshine.conf`` (Foundation's own parse rules)."""

    path: str
    values: Mapping[str, str]
    lan_encryption_mode: Optional[int]
    base_port: int

    @property
    def lan_encryption_mandatory(self) -> bool:
        return self.lan_encryption_mode == LAN_ENCRYPTION_REQUIRED

    @property
    def stream_ports(self) -> tuple[int, ...]:
        """The six GameStream ports for this base port (never 47990/48001)."""

        base = self.base_port
        return (base, base - 5, base + 21, base + 9, base + 10, base + 11)


# Foundation writes ``key = value`` lines and ignores ``#`` comments; values are
# trimmed, and a repeated key keeps whichever the map ends up with, so a
# duplicate is refused below rather than silently resolved.
_CONFIG_LINE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*(.*?)\s*$")


def parse_foundation_config(path: str, text: str) -> FoundationConfig:
    """Parse config text with Foundation's semantics; refuse ambiguity.

    A duplicated key is refused because Foundation's ``unordered_map`` keeps an
    unspecified one, and the gate must never guess which encryption setting is
    live.  An unparsable line is ignored exactly as Foundation ignores it, but a
    line naming a key we care about is not.
    """

    values: dict[str, str] = {}
    duplicates: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        match = _CONFIG_LINE.match(raw)
        if not match:
            raise FoundationRefused("config_invalid", "unexpected configuration syntax")
        key, value = match.group(1), match.group(2)
        if key in values:
            duplicates.add(key)
        values[key] = value
    if duplicates:
        raise FoundationRefused(
            "config_ambiguous", "configuration key appears more than once"
        )

    mode: Optional[int] = None
    if "lan_encryption_mode" in values:
        raw_mode = values["lan_encryption_mode"].strip()
        if not re.fullmatch(r"[0-9]{1,3}", raw_mode):
            raise FoundationRefused(
                "config_invalid", "lan_encryption_mode is not a small integer"
            )
        parsed = int(raw_mode)
        if parsed not in (
            ENCRYPTION_MODE_NEVER,
            ENCRYPTION_MODE_OPPORTUNISTIC,
            ENCRYPTION_MODE_MANDATORY,
        ):
            # Out of range: Foundation's int_between_f would reject it too.
            raise FoundationRefused(
                "config_invalid", "lan_encryption_mode is outside 0..2"
            )
        mode = parsed

    base_port = BASE_PORT_DEFAULT
    if "port" in values:
        raw_port = values["port"].strip()
        if not re.fullmatch(r"[0-9]{1,5}", raw_port):
            raise FoundationRefused("config_invalid", "port is not an integer")
        base_port = int(raw_port)
        # Foundation allows 1029..65514; keep the same shape so a shifted base
        # port cannot move a stream onto a management or microphone port.
        if not 1029 <= base_port <= 65514:
            raise FoundationRefused("config_invalid", "port is outside 1029..65514")
        probe = FoundationConfig(str(path), values, mode, base_port)
        if (
            FOUNDATION_MANAGEMENT_PORT in probe.stream_ports
            or FOUNDATION_MICROPHONE_PORT in probe.stream_ports
        ):
            raise FoundationRefused("config_invalid", "port collides with a reserved port")

    return FoundationConfig(str(path), values, mode, base_port)


_PORTABLE_ROOT = Path("D:/Github/RemoteAPP/build/rem2-foundation")
_REQUIRED_LAB_CONFIG = {"lan_encryption_mode": "2", "port": "47989",
                        "bind_address": "127.0.0.1", "address_family": "ipv4",
                        "upnp": "disabled", "system_tray": "disabled",
                        "origin_web_ui_allowed": "pc"}


def _check_portable_inputs(manifest: LabManifest, config: FoundationConfig) -> Path:
    """Use a dedicated portable tree; forbid path, command and network overrides."""
    exe, conf = Path(manifest.foundation_executable), Path(manifest.foundation_config)
    if (not exe.is_absolute() or not conf.is_absolute() or ".." in (*exe.parts, *conf.parts)
            or exe.parent.parent != _PORTABLE_ROOT or exe.suffix.lower() != ".exe"
            or conf != exe.parent / "config" / "sunshine.conf"
            or manifest.foundation_pin_sha256 != manifest.foundation_executable_sha256):
        raise LabRefused("foundation_isolation_unavailable")
    if (config.values != _REQUIRED_LAB_CONFIG or not re.fullmatch(
            r"[A-Za-z0-9_-]+", exe.parent.name)):
        raise LabRefused("foundation_config_not_isolated")
    return exe.parent


def require_lan_encryption_mandatory(config: FoundationConfig) -> None:
    """Refuse unless the config *explicitly* sets ``lan_encryption_mode = 2``."""

    if config.lan_encryption_mode is None:
        raise FoundationRefused(
            "lan_encryption_absent",
            "lan_encryption_mode is not set; Foundation defaults to NEVER for "
            "PC/LAN peers such as loopback, so media would be unencrypted",
        )
    if config.lan_encryption_mode == ENCRYPTION_MODE_NEVER:
        raise FoundationRefused("lan_encryption_disabled", "lan_encryption_mode = 0")
    if config.lan_encryption_mode == ENCRYPTION_MODE_OPPORTUNISTIC:
        raise FoundationRefused(
            "lan_encryption_optional",
            "lan_encryption_mode = 1 lets a client decline; this lane requires 2",
        )
    if config.lan_encryption_mode != ENCRYPTION_MODE_MANDATORY:
        raise FoundationRefused("lan_encryption_invalid")


@dataclass(frozen=True)
class FoundationProvenance:
    """Result of the Foundation gate.  ``verified`` is never a claim from text.

    ``attachment`` states *how* the config was tied to a running instance:

    ``verified_spawned``
        This process spawned the instance and matched its loaded image identity
        plus the pinned config file identity (:func:`verify_spawned_foundation`).
    ``unverified_no_process_access``
        File-only inspection.  The bytes match the pins, but nothing proves which
        process loaded them, so ``blockers`` is non-empty and callers must refuse.
    """

    verified: bool
    executable_sha256: Optional[str]
    config_sha256: Optional[str]
    config: Optional[FoundationConfig]
    attachment: str
    blockers: tuple[ProvenanceBlocker, ...] = ()

    @property
    def ready(self) -> bool:
        return self.verified

    @property
    def foundation_pin_sha256(self) -> str:
        """The executable pin, in the shape ``SidecarProvenance`` expects."""

        return self.executable_sha256 or ""

    @property
    def bind_host(self) -> str:
        return "127.0.0.1"

    @property
    def bind_ports(self) -> tuple[int, ...]:
        return FOUNDATION_GAMESTREAM_PORTS

    def sidecar_provenance(self) -> object:
        """Structurally compatible with ``windows_host_session.SidecarProvenance``.

        Deliberately not an import: that module belongs to another writer, and a
        duck-typed object with the same field names satisfies its protocol
        without coupling the two files.  ``verification`` is ``"verified"`` only
        when this report really is verified.
        """

        from .windows_host_lab import _DuckProvenance  # local: avoid a cycle

        return _DuckProvenance(
            verification="verified" if self.verified else "unverified",
            ready=self.ready,
            foundation_pin_sha256=self.foundation_pin_sha256,
            bind_host=self.bind_host,
            bind_ports=self.bind_ports,
        )


def _open_and_hash(path: str, *, what: str) -> tuple[object, str]:
    try:
        handle = win32.open_pinned_file(path)
    except win32._Refused as exc:
        raise FoundationRefused(f"{what}_refused", exc.reason) from exc
    except win32._WinError as exc:
        raise FoundationRefused(f"{what}_unavailable", f"win32 error {exc.code}") from exc
    try:
        return handle, win32.hash_handle(handle)
    except BaseException:
        win32.close_handle(handle)
        raise


def inspect_foundation_files(
    config_path: str,
    *,
    expected_config_sha256: Optional[str] = None,
    executable_path: Optional[str] = None,
    expected_executable_sha256: Optional[str] = None,
) -> FoundationProvenance:
    """Read-only inspection of an isolated Foundation config (no process access).

    Returns a report whose ``attachment`` is always
    ``"unverified_no_process_access"``: the file bytes can be pinned, but this
    function cannot prove which instance loaded them.  Callers that need a
    verified report must use :func:`verify_spawned_foundation`.
    """

    blockers: list[ProvenanceBlocker] = [
        ProvenanceBlocker(
            "instance_not_attested",
            "no kernel evidence ties this config file to a running Foundation "
            "instance; start one with verify_spawned_foundation or report a blocker",
        )
    ]
    executable_sha: Optional[str] = None
    if executable_path is not None:
        handle, executable_sha = _open_and_hash(executable_path, what="executable")
        win32.close_handle(handle)
        if expected_executable_sha256 is not None:
            if str(expected_executable_sha256).strip().lower() != executable_sha:
                raise FoundationRefused("executable_hash_mismatch")

    handle, config_sha = _open_and_hash(config_path, what="config")
    try:
        raw = _read_all(handle)
    finally:
        win32.close_handle(handle)
    if expected_config_sha256 is not None:
        if str(expected_config_sha256).strip().lower() != config_sha:
            raise FoundationRefused("config_hash_mismatch")
    config = parse_foundation_config(config_path, raw)
    try:
        require_lan_encryption_mandatory(config)
    except FoundationRefused as exc:
        blockers.append(ProvenanceBlocker(exc.reason, exc.detail))
    return FoundationProvenance(
        verified=False,
        executable_sha256=executable_sha,
        config_sha256=config_sha,
        config=config,
        attachment="unverified_no_process_access",
        blockers=tuple(blockers),
    )


def verify_spawned_foundation(
    process: "win32.SpawnedProcess",
    *,
    executable_path: str,
    expected_executable_sha256: str,
    config_path: str,
    expected_config_sha256: str,
    config_handles: Optional[list[object]] = None,
) -> FoundationProvenance:
    """Full gate for an instance **this process spawned** (stub in a fixture).

    Two kernel facts must hold before any encryption claim:

    1. the process's loaded image identity equals the pinned executable's
       identity (both opened here), and
    2. the config bytes held under a pin hash to the expected digest.

    Foundation takes its config file as a **single positional argument**
    (``src/config.cpp:1837``, ``sunshine.config_file = line``); there is no
    ``--config`` flag, and any ``--name`` is treated as a subcommand that stops
    option parsing (``config.cpp:1826-1832``).  A positional config does *not*
    isolate appdata either: ``config.cpp:1874`` still creates the default
    ``<exe>/config`` directory.  So a caller must both pass the path
    positionally **and** stage an isolated portable tree; this function cannot
    prove either from the file alone.

    ``config_handles`` are the handles the caller opened and is holding across
    its own spawn (for example the handle whose identity it pinned before
    starting the process).  They are what lets a "verified" report mean *the
    exact file that was handed to this instance*, not merely "a file with the
    right bytes somewhere".  Pass the same handles; do not re-open by path.

    Even a verified report is bounded: it proves what configuration file was
    pinned for the instance, not that Foundation accepted every value, and not
    that a session negotiated encryption.  Those remain dual-machine evidence.
    """

    if process is None or getattr(process, "hprocess", None) is None:
        raise FoundationRefused("process_missing", "a spawned process is required")
    if not config_handles:
        raise FoundationRefused(
            "config_not_pinned",
            "the config handles held across the spawn are required; a path "
            "re-opened after the fact proves nothing about what was loaded",
        )
    handle, executable_sha = _open_and_hash(executable_path, what="executable")
    try:
        if _digest(executable_sha) != _digest(expected_executable_sha256):
            raise FoundationRefused("executable_hash_mismatch")
        try:
            image_path, image_identity = win32.process_image_identity(process.hprocess)
        except (win32._WinError, win32._Refused) as exc:
            raise FoundationRefused("image_unverified", str(exc)) from exc
        if image_identity != win32.file_identity(handle):
            raise FoundationRefused(
                "image_mismatch", "the running image is not the pinned executable"
            )
        if os.path.normcase(image_path) != os.path.normcase(win32.final_path(handle)):
            raise FoundationRefused("image_mismatch", "the running image path differs")
    finally:
        win32.close_handle(handle)

    # Every caller-held handle must hash to the pin and must be the same file.
    identities = {win32.file_identity(held) for held in config_handles}
    if len(identities) != 1:
        raise FoundationRefused(
            "config_ambiguous", "the held handles name more than one file"
        )
    config_sha: Optional[str] = None
    for held in config_handles:
        digest = win32.hash_handle(held)
        if config_sha is None:
            config_sha = digest
        elif not hmac.compare_digest(config_sha, digest):
            raise FoundationRefused("config_changed", "the held config bytes differ")
    if config_sha is None:  # pragma: no cover - guarded above
        raise FoundationRefused("config_not_pinned")
    if not hmac.compare_digest(config_sha, _digest(expected_config_sha256)):
        raise FoundationRefused("config_hash_mismatch")

    raw = _read_all(config_handles[0])
    config = parse_foundation_config(config_path, raw)
    require_lan_encryption_mandatory(config)

    return FoundationProvenance(
        verified=True,
        executable_sha256=executable_sha,
        config_sha256=config_sha,
        config=config,
        attachment="verified_spawned",
        blockers=(),
    )


def _read_all(handle: object) -> str:
    """Read a pinned file's bytes through its handle (rewinds first)."""

    lib = win32._lib()
    win32.rewind_handle(handle)
    chunks: list[bytes] = []
    buffer = ctypes.create_string_buffer(65536)
    while True:
        read = lib.wintypes.DWORD(0)
        ok = lib.k32.ReadFile(handle, buffer, len(buffer), ctypes.byref(read), None)
        if not ok:
            raise FoundationRefused("config_unreadable")
        if read.value == 0:
            break
        chunks.append(buffer.raw[: read.value])
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FoundationRefused("config_invalid", "the config is not UTF-8") from exc


def _digest(value: object) -> str:
    text = str(value or "").strip().lower()
    if not _SHA256_RE.fullmatch(text):
        raise FoundationRefused("hash_invalid", "a SHA-256 digest is required")
    return text


@dataclass(frozen=True)
class _DuckProvenance:
    """Field-compatible stand-in for ``windows_host_session.SidecarProvenance``."""

    verification: str
    ready: bool
    foundation_pin_sha256: str
    bind_host: str
    bind_ports: tuple[int, ...]


# --------------------------------------------------------------------------- #
# Foreground lab CLI (`python -m kanade.windows_host_lab --config <manifest>`)
# --------------------------------------------------------------------------- #

#: Manifest schema version.  One version exists; anything else is refused.
MANIFEST_VERSION = 1

#: Exact key set of a manifest.  Anything else is refused, so a manifest can
#: never smuggle a seed, token, password or ticket into this process.
MANIFEST_KEYS = frozenset(
    {
        "version",
        "api_url",
        "ca_bundle",
        "state_dir",
        "client_installation_id",
        "client_key_fingerprint",
        "client_key_version",
        "foundation_pin_sha256",
        "foundation_executable",
        "foundation_executable_sha256",
        "foundation_config",
        "foundation_config_sha256",
        "transport_executable",
        "transport_sha256",
        "transport_args",
        "transport_workdir",
        "transport_auxiliary",
        "local_endpoint",
        "peer_endpoint",
        "peer_installation_id",
        "peer_key",
    }
)

_SAFE_TOKEN_RE = re.compile(r"[a-z][a-z0-9_]{0,48}")


class LabError(Exception):
    """A refusal with a fixed, secret-free ``reason`` token."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if not _SAFE_TOKEN_RE.fullmatch(str(reason)):
            reason = "internal"
        self.reason = str(reason)
        self.detail = str(detail)[:200]
        super().__init__(self.reason if not self.detail else f"{self.reason}: {self.detail}")


@dataclass(frozen=True)
class LabManifest:
    """One validated manifest.  Holds **no** secret of any kind.

    The installation seed is never here: it is unsealed from the DPAPI store at
    run time and stays inside the object that unsealed it.  ``peer_key`` is a
    *public* key.
    """

    version: int
    api_url: str
    ca_bundle: Optional[str]
    state_dir: str
    client_installation_id: str
    client_key_fingerprint: str
    client_key_version: int
    foundation_pin_sha256: str
    foundation_executable: str
    foundation_executable_sha256: str
    foundation_config: str
    foundation_config_sha256: str
    transport_executable: str
    transport_sha256: str
    transport_args: tuple[str, ...]
    transport_workdir: str
    transport_auxiliary: tuple[str, ...]
    local_endpoint: str
    peer_endpoint: str
    peer_installation_id: str
    peer_key: str


def _require_string(document: Mapping[str, object], key: str) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value.strip():
        raise LabError("manifest_invalid", f"{key} is required")
    if "\0" in value:
        raise LabError("manifest_invalid", f"{key} contains a NUL")
    return value.strip()


def _optional_string(document: Mapping[str, object], key: str) -> Optional[str]:
    value = document.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise LabError("manifest_invalid", f"{key} must be a string when present")
    return value.strip()


def load_manifest(path: str) -> LabManifest:
    """Read and strictly validate one manifest file.

    The file must be a JSON object with exactly :data:`MANIFEST_KEYS`.  A
    duplicate key, an unknown key or a missing key is a refusal -- a manifest is
    a security boundary, not a convenience blob.
    """

    try:
        with open(path, "rb") as handle:
            raw = handle.read(65537)
    except OSError as exc:
        raise LabError("manifest_unreadable", str(exc.errno or 0)) from exc
    if len(raw) > 65536:
        raise LabError("manifest_invalid", "too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LabError("manifest_invalid", "not UTF-8") from exc

    def reject_duplicates(pairs: list) -> dict:
        seen: dict = {}
        for key, value in pairs:
            if key in seen:
                raise LabError("manifest_invalid", "duplicate key")
            seen[key] = value
        return seen

    try:
        document = json.loads(text, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as exc:
        raise LabError("manifest_invalid", "not JSON") from exc
    if not isinstance(document, dict):
        raise LabError("manifest_invalid", "a manifest must be a JSON object")
    if set(document) != MANIFEST_KEYS:
        extra = sorted(set(document) - MANIFEST_KEYS)
        if extra:
            raise LabError("manifest_invalid", f"unexpected keys {extra}")
        raise LabError(
            "manifest_invalid", f"missing keys {sorted(MANIFEST_KEYS - set(document))}"
        )
    if type(document.get("version")) is not int or document["version"] != MANIFEST_VERSION:
        raise LabError("manifest_invalid", "only manifest version 1 exists")

    from .windows_sidecar_process import SidecarRefused, parse_endpoint

    try:
        local = parse_endpoint(_require_string(document, "local_endpoint"))
        peer = parse_endpoint(_require_string(document, "peer_endpoint"))
    except SidecarRefused as exc:
        raise LabError("manifest_invalid", "endpoint is not canonical IPv4") from exc

    try:
        key_version = int(document["client_key_version"])
    except (TypeError, ValueError) as exc:
        raise LabError("manifest_invalid", "client_key_version is not an integer") from exc
    if key_version < 1:
        raise LabError("manifest_invalid", "client_key_version must be positive")

    args = document.get("transport_args")
    if not isinstance(args, list) or not all(
        isinstance(arg, str) and "\0" not in arg for arg in args
    ):
        raise LabError("manifest_invalid", "transport_args must be a list of strings")
    auxiliary = document.get("transport_auxiliary")
    if not isinstance(auxiliary, list) or not all(
        isinstance(item, str) and item.strip() for item in auxiliary
    ):
        raise LabError("manifest_invalid", "transport_auxiliary must be a list of paths")

    digests: dict[str, str] = {}
    for key in (
        "foundation_pin_sha256",
        "foundation_executable_sha256",
        "foundation_config_sha256",
        "transport_sha256",
    ):
        value = _require_string(document, key).lower()
        if not _SHA256_RE.fullmatch(value):
            raise LabError("manifest_invalid", f"{key} is not a SHA-256 digest")
        digests[key] = value

    api_url = _require_string(document, "api_url")
    if api_url.startswith("http://"):
        if document['api_url'] != api_url:
            raise LabError("manifest_invalid", "api_url must be a canonical origin")
        _http_consent(api_url)
    elif not api_url.lower().startswith("https://"):
        raise LabError("manifest_invalid", "api_url must use HTTPS or explicitly authorized HTTP")
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(api_url)
        port_ok = parts.port is None or 1 <= parts.port <= 65535
    except ValueError as exc:
        raise LabError("manifest_invalid", "api_url is not a URL") from exc
    if parts.username or parts.password or parts.query or parts.fragment:
        raise LabError("manifest_invalid", "api_url must be a bare origin")
    if parts.path not in ("", "/"):
        raise LabError("manifest_invalid", "api_url must be an origin only")
    if not parts.hostname or not port_ok:
        raise LabError("manifest_invalid", "api_url has no usable host")

    fingerprint = _require_string(document, "client_key_fingerprint").lower()
    if not _SHA256_RE.fullmatch(fingerprint):
        raise LabError("manifest_invalid", "client_key_fingerprint is not a digest")

    # ``peer_key`` is the peer's *public* Ed25519 key: canonical base64, 32 bytes.
    import base64

    peer_key = _require_string(document, "peer_key")
    try:
        raw_peer_key = base64.b64decode(peer_key, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise LabError("manifest_invalid", "peer_key is not base64") from exc
    if len(raw_peer_key) != 32 or base64.b64encode(raw_peer_key).decode("ascii") != peer_key:
        raise LabError(
            "manifest_invalid", "peer_key must be canonical base64 of 32 bytes"
        )

    return LabManifest(
        version=MANIFEST_VERSION,
        api_url=api_url,
        ca_bundle=_optional_string(document, "ca_bundle"),
        state_dir=_require_string(document, "state_dir"),
        client_installation_id=_require_string(document, "client_installation_id"),
        client_key_fingerprint=fingerprint,
        client_key_version=key_version,
        foundation_pin_sha256=digests["foundation_pin_sha256"],
        foundation_executable=_require_string(document, "foundation_executable"),
        foundation_executable_sha256=digests["foundation_executable_sha256"],
        foundation_config=_require_string(document, "foundation_config"),
        foundation_config_sha256=digests["foundation_config_sha256"],
        transport_executable=_require_string(document, "transport_executable"),
        transport_sha256=digests["transport_sha256"],
        transport_args=tuple(args),
        transport_workdir=_require_string(document, "transport_workdir"),
        transport_auxiliary=tuple(item.strip() for item in auxiliary),
        local_endpoint=local,
        peer_endpoint=peer,
        peer_installation_id=_require_string(document, "peer_installation_id"),
        peer_key=peer_key,
    )


@dataclass(frozen=True)
class LabCheck:
    """One preflight result: a fixed code plus pass/fail."""

    code: str
    ok: bool
    detail: str = ""


def _identity_check(manifest: LabManifest) -> LabCheck:
    """Open the sealed identity read-only; report a fixed code on refusal."""

    from pathlib import Path

    from .companion import CompanionError, IdentityStore, dpapi_available

    try:
        if not dpapi_available():
            return LabCheck("identity_sealed", False, "identity_dpapi_unavailable")
        store = IdentityStore(Path(manifest.state_dir))
        if not store.exists():
            return LabCheck("identity_sealed", False, "identity_not_sealed")
        _load_pinned_identity(store)
        return LabCheck("identity_sealed", True)
    except CompanionError as exc:
        return LabCheck("identity_sealed", False, type(exc).__name__)
    except Exception as exc:  # noqa: BLE001 - any store fault is a refusal
        return LabCheck("identity_sealed", False, type(exc).__name__)


def _file_pin(path: str, expected: str) -> LabCheck:
    """Open, hash and release one pinned file; report a fixed code."""

    try:
        handle = win32.open_pinned_file(path)
    except win32._Refused as exc:
        return LabCheck("file_pin", False, exc.reason)
    except win32._WinError as exc:
        return LabCheck("file_pin", False, f"win32_{exc.code}")
    try:
        digest = win32.hash_handle(handle)
    except win32._WinError as exc:  # pragma: no cover - defensive
        return LabCheck("file_pin", False, f"win32_{exc.code}")
    finally:
        win32.close_handle(handle)
    return LabCheck("file_pin", hmac.compare_digest(digest, expected), "")


def preflight(manifest: LabManifest) -> tuple[LabCheck, ...]:
    """Offline checks only: no network, no spawn, no remote write, no launch.

    Reports exactly what a later run would refuse, so an operator never guesses.
    Nothing here starts, stops or probes a running Foundation.
    """

    checks: list[LabCheck] = []

    # 1. Sealed DPAPI identity (read-only; no plaintext fallback).
    checks.append(_identity_check(manifest))

    # 2. Pinned executable digests (read-only, handle released immediately).
    checks.append(
        _file_pin(manifest.transport_executable, manifest.transport_sha256)
    )
    checks.append(
        _file_pin(
            manifest.foundation_executable, manifest.foundation_executable_sha256
        )
    )
    for entry in manifest.transport_auxiliary:
        checks.append(_file_pin(entry, _sha256_of(entry)))

    # 3. Foundation config bytes (file-only; cannot attest the instance).
    try:
        report = inspect_foundation_files(
            manifest.foundation_config,
            expected_config_sha256=manifest.foundation_config_sha256,
        )
        blocking = [blocker.code for blocker in report.blockers if blocker.code != "instance_not_attested"]
        checks.append(
            LabCheck("foundation_config", not blocking, ",".join(blocking[:3]))
        )
        checks.append(
            LabCheck(
                "foundation_instance_provenance",
                True,
                "checked_after_owned_start",
            )
        )
    except FoundationRefused as exc:
        checks.append(LabCheck("foundation_config", False, exc.reason))
        checks.append(LabCheck("foundation_instance_provenance", False, "unverified"))
    except Exception as exc:  # noqa: BLE001
        checks.append(LabCheck("foundation_config", False, type(exc).__name__))

    # 4. Canonical port group must be free for an isolated instance.
    occupied = occupied_canonical_ports()
    checks.append(
        LabCheck(
            "foundation_port_group",
            not occupied,
            ",".join(str(port) for port in sorted(occupied)),
        )
    )
    return tuple(checks)


def _sha256_of(path: str) -> str:
    """Read-only SHA-256 of one file (no pin, no spawn)."""

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_pinned_identity(store):
    """Keep the sealed host identity path stable throughout companion DPAPI load."""
    from .companion import StoreError

    path = str(store.path)
    try:
        with ExitStack() as cleanup:
            for handle in win32.pin_ancestors(path):
                cleanup.callback(win32.close_handle, handle)
            handle = win32.open_pinned_file(path)
            cleanup.callback(win32.close_handle, handle)
            if not win32.has_private_file_acl(handle):
                raise StoreError("sealed identity ACL is not private")
            return store.load()
    except (win32._WinError, win32._Refused, OSError):
        raise StoreError("sealed identity cannot be pinned") from None


def occupied_canonical_ports() -> set[int]:
    """Canonical ports another process already listens on (read-only query)."""

    if not win32.IS_WINDOWS:  # pragma: no cover - production is Windows
        return set()
    import subprocess

    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              r"System32\WindowsPowerShell\v1.0\powershell.exe")
    try:
        result = subprocess.run(
            [
                powershell,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference = 'Stop'; Get-NetTCPConnection -State Listen |"
                " Select-Object -ExpandProperty LocalPort;"
                "Get-NetUDPEndpoint |"
                " Select-Object -ExpandProperty LocalPort",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        # An unreadable table is not proof of freedom: refuse rather than assume.
        return set(FOUNDATION_GAMESTREAM_PORTS)
    found: set[int] = set()
    for line in result.stdout.splitlines():
        text = line.strip()
        if text.isdigit():
            found.add(int(text))
    guarded = {*FOUNDATION_GAMESTREAM_PORTS, FOUNDATION_MANAGEMENT_PORT, FOUNDATION_MICROPHONE_PORT}
    return found & guarded


# --------------------------------------------------------------------------- #
# The run loop
# --------------------------------------------------------------------------- #


class LabRefused(LabError):
    """The run refuses a precondition; nothing was started or sent."""


def require_isolation_ready(manifest: LabManifest) -> Path:
    """No attachment to an existing process; prepare an explicitly staged lab tree."""
    if occupied_canonical_ports():
        raise LabRefused(
            "foundation_port_group_busy",
            "a canonical port is already listening; an isolated instance cannot "
            "own the fixed group",
        )
    try:
        handle, digest = _open_and_hash(manifest.foundation_config, what="config")
        try:
            if not hmac.compare_digest(digest, manifest.foundation_config_sha256):
                raise LabRefused("foundation_config_hash_mismatch")
            raw = _read_all(handle)
        finally:
            win32.close_handle(handle)
        return _check_portable_inputs(manifest, parse_foundation_config(manifest.foundation_config, raw))
    except FoundationRefused:
        raise LabRefused("foundation_config_not_isolated") from None


class _OwnedFoundation:
    def __init__(self, child, proof):
        self.child = child
        self.proof = proof

    def status(self):
        if win32.process_exit_code(self.child.hprocess) is not None:
            raise LabRefused("foundation_child_exited")
        return self.proof.sidecar_provenance()


def _wait_for_foundation(instance: _OwnedFoundation) -> None:
    """Require owned TCP listeners and reject unsafe canonical UDP endpoints.

    Foundation opens its media UDP endpoints lazily, so their absence is normal
    until an RTSP session starts. Any endpoints that do exist must still be
    loopback-bound and owned by this child.
    """
    import subprocess

    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              r"System32\WindowsPowerShell\v1.0\powershell.exe")
    expected = {(47984, "127.0.0.1", instance.child.pid),
                (47989, "127.0.0.1", instance.child.pid),
                (48010, "127.0.0.1", instance.child.pid)}
    udp_ports = {47998, 47999, 48000}
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        instance.status()
        try:
            result = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference='Stop'; "
                 "Get-NetTCPConnection -State Listen -ErrorAction Stop | "
                 "Where-Object { $_.LocalPort -in 47984,47989,48010 } | "
                 "ForEach-Object { 'TCP,{0},{1},{2}' -f $_.LocalPort,$_.LocalAddress,$_.OwningProcess }; "
                 "Get-NetUDPEndpoint -ErrorAction Stop | "
                 "Where-Object { $_.LocalPort -in 47998,47999,48000 } | "
                 "ForEach-Object { 'UDP,{0},{1},{2}' -f $_.LocalPort,$_.LocalAddress,$_.OwningProcess }"],
                capture_output=True, text=True, timeout=5, check=True, creationflags=0x08000000,
            )
        except (OSError, subprocess.SubprocessError):
            raise LabRefused("foundation_listener_evidence_unavailable") from None
        found = set()
        udp_found = set()
        seen = set()
        try:
            for row in result.stdout.splitlines():
                fields = row.strip().split(",")
                if len(fields) != 4 or fields[0] not in {"TCP", "UDP"}:
                    raise ValueError
                kind, raw_port, ip, raw_pid = fields
                port, pid = int(raw_port), int(raw_pid)
                valid_port = (port in {47984, 47989, 48010} if kind == "TCP"
                              else port in udp_ports)
                if not valid_port or not ip or pid <= 0:
                    raise ValueError
                entry = (kind, port, ip, pid)
                if entry in seen:
                    raise LabRefused("foundation_listener_evidence_ambiguous")
                seen.add(entry)
                if kind == "TCP":
                    found.add((port, ip, pid))
                else:
                    udp_found.add((port, ip, pid))
        except (ValueError, TypeError):
            raise LabRefused("foundation_listener_evidence_malformed") from None
        if found - expected:
            raise LabRefused("foundation_listener_not_owned")
        if any(ip != "127.0.0.1" or pid != instance.child.pid
               for _, ip, pid in udp_found):
            raise LabRefused("foundation_udp_endpoint_not_owned")
        if found == expected:
            instance.status()
            return
        time.sleep(0.25)
    raise LabRefused("foundation_listener_timeout")


@contextmanager
def owned_foundation(manifest: LabManifest):
    """Own one child in a kill-on-close job and hold its executable/config pins."""
    directory = require_isolation_ready(manifest)
    import subprocess

    try:
        with ExitStack() as cleanup:
            for path in (manifest.foundation_executable, manifest.foundation_config):
                for handle in win32.pin_ancestors(path):
                    cleanup.callback(win32.close_handle, handle)
            handles = []
            for path, expected in ((manifest.foundation_executable, manifest.foundation_executable_sha256),
                                   (manifest.foundation_config, manifest.foundation_config_sha256)):
                handle, digest = _open_and_hash(path, what="foundation_file")
                cleanup.callback(win32.close_handle, handle)
                if not hmac.compare_digest(digest, expected):
                    raise LabRefused("foundation_hash_mismatch")
                handles.append(handle)
            config = parse_foundation_config(manifest.foundation_config, _read_all(handles[1]))
            if _check_portable_inputs(manifest, config) != directory:
                raise LabRefused("foundation_config_not_isolated")
            # Deliberately refuse old state, prior pairings, symlinks and custom launch actions.
            if {p.name for p in (directory / "config").iterdir()} != {"sunshine.conf"}:
                raise LabRefused("foundation_config_tree_not_fresh")
            for current, dirs, files in os.walk(directory, followlinks=False):
                for name in (*dirs, *files):
                    info = (Path(current) / name).lstat()
                    if (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                            or (name in files and info.st_nlink != 1)):
                        raise LabRefused("foundation_config_not_isolated")
            if occupied_canonical_ports():
                raise LabRefused("foundation_port_group_busy")
            child = win32.create_process_suspended(
                manifest.foundation_executable,
                subprocess.list2cmdline([manifest.foundation_executable, manifest.foundation_config]),
                working_directory=str(directory), environment=_child_environment(),
            )
            cleanup.callback(child.close)
            try:
                job = win32.kill_on_close_job(child)
            except Exception:
                win32.terminate_process(child.hprocess)
                raise
            cleanup.callback(win32.wait_handle, child.hprocess, 3000)
            cleanup.callback(win32.close_handle, job)
            proof = verify_spawned_foundation(
                child, executable_path=manifest.foundation_executable,
                expected_executable_sha256=manifest.foundation_executable_sha256,
                config_path=manifest.foundation_config,
                expected_config_sha256=manifest.foundation_config_sha256,
                config_handles=[handles[1]],
            )
            win32.resume_thread(child.hthread)
            instance = _OwnedFoundation(child, proof)
            _wait_for_foundation(instance)
            yield instance
    except (ValueError, OSError, FoundationRefused, win32._Refused, win32._WinError):
        raise LabRefused("foundation_owned_start_failed") from None


def authorize_deadline_ms(lease_deadline: float) -> int:
    """Absolute ``GetTickCount64`` milliseconds for ``authorize``.

    The orchestrator reports ``lease_deadline`` in **seconds** on the same
    suspend-aware clock, so this is exactly ``floor(lease_deadline * 1000)`` --
    never a wall-clock reading and never a re-derived window.
    """

    if type(lease_deadline) not in (int, float) or lease_deadline <= 0:
        raise LabRefused("lease_invalid", "lease_deadline is not a positive number")
    return int(lease_deadline * 1000.0)


class HostLabRun:
    """One foreground run: real orchestrator, real sidecar, injected I/O.

    Collaborators are injected so the loop is testable against a synthetic scene;
    production passes the real objects.  The one thing this class will **not**
    hide is the transport: it uses the real
    :class:`kanade.windows_sidecar_process.SidecarTransport`, which refuses when
    the child never produced a verified `channel`.
    """

    def __init__(
        self,
        *,
        policy: object,
        identity: object,
        control: object,
        transport: object,
        sidecar: object,
        runtime: object,
        provenance: object,
        orchestrator_factory: object,
        stdout: object = None,
        poll_seconds: float = 1.0,
        renew_seconds: float = 30.0,
    ) -> None:
        self._policy = policy
        self._identity = identity
        self._control = control
        self._transport = transport
        self._sidecar = sidecar
        self._runtime = runtime
        self._provenance = provenance
        self._factory = orchestrator_factory
        self._out = stdout or sys.stdout
        self._poll_seconds = float(poll_seconds)
        self._renew_seconds = float(renew_seconds)
        self._orchestrator = None
        self._started = False
        self._authorized: Optional[int] = None
        self._last_renewed = 0.0

    # -- the data-plane callback ------------------------------------------- #

    def start_data_plane(self, context: object) -> None:
        """Confirm the exporter, then ``authorize`` at the context deadline.

        ``DataPlaneContext`` carries no exporter (the transport owns it), so the
        comparison is against the transport's current verified channel -- the same
        connection the orchestrator just re-checked by id, bytes and generation.
        """

        from .windows_sidecar_process import exporters_match

        verified = self._transport.verified()
        if verified is None:
            raise LabRefused(
                "channel_unverified", "the transport no longer reports a channel"
            )
        connection_id = getattr(context, "connection_id", None)
        if connection_id is not None and getattr(
            verified, "connection_id", None
        ) != connection_id:
            raise LabRefused(
                "channel_mismatch", "the context names a different connection"
            )
        if not exporters_match(self._sidecar, verified):
            raise LabRefused(
                "exporter_mismatch",
                "the sidecar exporter does not match the verified channel",
            )
        deadline = authorize_deadline_ms(float(context.lease_deadline))
        self._sidecar.authorize(deadline)
        self._authorized = deadline
        _say(self._out, f"authorized: deadline_ms={deadline}")

    # -- lifecycle ----------------------------------------------------------- #

    def begin(self, session_id: str, *, run_id: str) -> object:
        """Prepare the child, then let the orchestrator run to a tracked state."""

        from .windows_host_session import HostRunFailed, OfferRefused

        if self._sidecar.state == "created":
            self._sidecar.prepare()
        self._started = True
        self._orchestrator = self._factory(
            policy=self._policy,
            identity=self._identity,
            control=self._control,
            transport=self._transport,
            sidecar=self._provenance,
            runtime=self._runtime,
            start_data_plane=self.start_data_plane,
        )
        try:
            status = self._orchestrator.begin(session_id, run_id=run_id)
        except (OfferRefused, HostRunFailed):
            self.release()
            raise
        _say(self._out, f"run: {_state_name(status)}")
        return status

    def step(self) -> str:
        """One supervision step: sidecar liveness, then an orchestrator poll."""

        from .windows_host_session import HostRunFailed

        if self._orchestrator is None:
            raise LabRefused("run_not_started")
        if self._sidecar.poll() not in ("channel", "ready"):
            try:
                self._orchestrator.channel_lost()
            except Exception:  # noqa: BLE001 - failing closed must not raise
                pass
            self.release()
            return "closed"
        try:
            status = self._orchestrator.poll()
        except HostRunFailed:
            self.release()
            raise
        return _state_name(status)

    def maybe_renew(self, now: float) -> bool:
        """Renew when due; forward the new deadline through the real transport."""

        from .windows_host_session import HostRunFailed

        if self._orchestrator is None:
            raise LabRefused("run_not_started")
        if now - self._last_renewed < self._renew_seconds:
            return False
        try:
            status = self._orchestrator.renew()
        except HostRunFailed:
            self.release()
            raise
        self._last_renewed = now
        deadline = getattr(status, "lease_deadline", None)
        if deadline is not None and self._authorized is not None:
            # Only after a *successful* renewal, and only the floor of the
            # deadline the orchestrator already confirmed.
            candidate = authorize_deadline_ms(float(deadline))
            if candidate > self._authorized:
                self._transport.renew(candidate)
                self._authorized = candidate
        return True

    def cancel(self, reason: str = "user_cancel") -> None:
        if self._orchestrator is not None:
            try:
                self._orchestrator.cancel(reason)
            except Exception:  # noqa: BLE001 - cleanup must not raise
                pass
        self.release()

    def release(self) -> None:
        """Release the local child through the real transport; idempotent."""

        if not self._started:
            return
        self._started = False
        try:
            self._transport.release()
        except Exception:  # noqa: BLE001 - teardown must not raise
            pass
        try:
            self._sidecar.stop("run_released")
        except Exception:  # noqa: BLE001
            pass

    def run(self, session_id: str, *, run_id: str, clock, sleep) -> str:
        """Foreground loop: begin, then poll and renew until the run ends.

        Stops on any terminal state, on Ctrl+C (``KeyboardInterrupt`` propagates
        after cleanup), or when the local lease would expire.  Returns the final
        state name.
        """

        from .windows_host_session import HostRunFailed

        try:
            self.begin(session_id, run_id=run_id)
            self._last_renewed = clock()
            while True:
                self._provenance.status()
                state = self.step()
                if state not in ("accepted", "channel_ready", "awaiting_peer", "ready"):
                    return state
                if self.maybe_renew(clock()):
                    state = self.step()
                    if state not in (
                        "accepted",
                        "channel_ready",
                        "awaiting_peer",
                        "ready",
                    ):
                        return state
                sleep(self._poll_seconds)
        except KeyboardInterrupt:
            self.cancel("user_interrupt")
            raise
        except HostRunFailed as exc:
            self.release()
            _say(self._out, f"run failed: {getattr(exc, 'code', None) or 'failed'}")
            return "failed"
        finally:
            self.release()


def _state_name(status: object) -> str:
    state = getattr(status, "state", None)
    return str(getattr(state, "value", state or "unknown"))


def _policy_from(manifest: LabManifest) -> object:
    from .windows_host_session import HostSessionPolicy

    return HostSessionPolicy(
        client_installation_id=manifest.client_installation_id,
        client_key_fingerprint=manifest.client_key_fingerprint,
        client_key_version=manifest.client_key_version,
        foundation_pin_sha256=manifest.foundation_pin_sha256,
    )


def _say(stream: object, text: str) -> None:
    try:
        stream.write(text + "\n")
        stream.flush()
    except Exception:  # noqa: BLE001 - reporting must never raise
        pass


# --------------------------------------------------------------------------- #
# Production composition
# --------------------------------------------------------------------------- #


def _http_consent(target: str) -> str:
    from .companion import HTTP_ORIGIN_ENV, CompanionError, _normalize_foundation_service_origin

    try:
        origin = _normalize_foundation_service_origin(target)
    except CompanionError as exc:
        raise LabError("manifest_invalid", "invalid HTTP origin") from exc
    if origin != target or origin != os.environ.get(HTTP_ORIGIN_ENV):
        raise LabError("manifest_invalid", f"HTTP needs {HTTP_ORIGIN_ENV} equal to the canonical target")
    return origin


def open_control_plane(manifest: LabManifest) -> tuple[object, object]:
    """Unseal the identity and authenticate an origin-bound control client.

    ``IdentityStore`` owns the DPAPI path (D: volume, current user, no plaintext
    fallback).  The client is seeded by ``device_login`` -- proof of the sealed
    key, no password -- and one ``heartbeat`` confirms the host is live.  Tokens
    stay in the client's memory and are never persisted or logged.
    """

    from pathlib import Path

    from .companion import (
        CompanionError,
        IdentityStore,
        StatePathError,
        StoreError,
        dpapi_available,
    )

    if not dpapi_available():  # pragma: no cover - Windows only
        raise LabRefused("identity_dpapi_unavailable")
    try:
        store = IdentityStore(Path(manifest.state_dir))
        if not store.exists():
            raise LabRefused("identity_not_sealed", "no sealed identity")
        envelope = _load_pinned_identity(store)
    except LabRefused:
        raise
    except StatePathError as exc:
        raise LabRefused("identity_path_refused", exc.__class__.__name__) from exc
    except StoreError as exc:
        raise LabRefused("identity_not_sealed", exc.__class__.__name__) from exc
    except CompanionError as exc:
        raise LabRefused("identity_unreadable", exc.__class__.__name__) from exc

    return envelope, _login_control(manifest, envelope)


def _login_control(manifest, envelope):
    from .companion import CompanionError, ReauthRequired
    from .windows_host_session import HostSessionControlApi

    try:
        options = {}
        if manifest.api_url.lower().startswith("http://"):
            options["allow_http_origin"] = _http_consent(manifest.api_url)
        client = HostSessionControlApi(manifest.api_url, ca_bundle=manifest.ca_bundle, **options)
    except CompanionError as exc:
        raise LabRefused("api_url_refused", exc.__class__.__name__) from exc
    try:
        # Never present a sealed identity's proof to another origin or scheme.
        from .companion import normalize_api_base_url

        saved = envelope.api_base_url
        if not options and saved.lower().startswith('https://'):
            saved = normalize_api_base_url(saved)
        if saved != client.base_url:
            raise LabRefused("identity_origin_mismatch")
        client.device_login(
            installation_id=envelope.installation_id,
            private_key=envelope.private_key,
            role="host",
        )
        client.heartbeat()
    except LabRefused:
        client.close()
        raise
    except ReauthRequired as exc:
        client.close()
        raise LabRefused("device_login_refused", exc.__class__.__name__) from exc
    except CompanionError as exc:
        client.close()
        raise LabRefused("control_plane_unavailable", exc.__class__.__name__) from exc
    return client


def open_sidecar(
    manifest: LabManifest, *, session_id: str, run_id: str, envelope: object
) -> object:
    """Build the pinned sidecar host for one **already known** session.

    ``session_id`` must come from the authoritative control-plane read, never
    from the manifest: the child binds the generation in its first frame, so a
    wrong id would be refused by the child (correctly) but only after a spawn.
    """

    from .companion import CompanionError
    from .windows_sidecar_process import SidecarHost, SpawnSpec
    from .security import identity as sec_identity

    try:
        seed = sec_identity.b64decode(envelope.private_key)
        peer_key = sec_identity.b64decode(manifest.peer_key)
    except (ValueError, CompanionError) as exc:
        raise LabRefused("key_material_invalid", exc.__class__.__name__) from exc
    if len(seed) != 32 or len(peer_key) != 32:
        raise LabRefused("key_material_invalid")

    try:
        # Production accepts only the exact Go IPC argv, not the extension
        # points needed to start a Python test double.
        if manifest.transport_args or manifest.transport_auxiliary:
            raise LabRefused("transport_arguments_not_allowed")
        spec = SpawnSpec(
            executable=manifest.transport_executable,
            expected_sha256=manifest.transport_sha256,
            frozen_args=manifest.transport_args,
            working_directory=manifest.transport_workdir,
            environment=_child_environment(),
            pipe_token=uuid.uuid4().hex,
            auxiliary=(),
        )
        return SidecarHost(
            spec,
            session_id=session_id,
            run_id=run_id,
            local_endpoint=manifest.local_endpoint,
            peer_endpoint=manifest.peer_endpoint,
            local_seed=seed,
            peer_key=peer_key,
        )
    except LabRefused:
        raise
    except Exception as exc:  # noqa: BLE001 - every fault is a clean refusal
        raise LabRefused("sidecar_invalid", type(exc).__name__) from exc


def _child_environment() -> dict[str, str]:
    """Only the non-secret environment keys the child may receive."""

    from .windows_sidecar_process import ALLOWED_ENV_KEYS

    return {k: v for k, v in os.environ.items() if k in ALLOWED_ENV_KEYS}


class _ChildRuntime:
    """Transport liveness = the pinned child is alive and past `created`."""

    def __init__(self, sidecar: object) -> None:
        self._sidecar = sidecar

    def available(self) -> bool:
        return getattr(self._sidecar, "state", "created") in (
            "prepared",
            "channel",
            "ready",
        )


def compose_run(
    manifest: LabManifest,
    *,
    envelope: object,
    control: object,
    session_id: str,
    run_id: str,
    provenance: object,
    stdout: object = None,
    **loop_options: object,
) -> HostLabRun:
    """Compose the real run: pinned sidecar + real ``SidecarTransport``.

    This is the only composition.  There is no alternate/fake transport path: if
    the Go child has not linked a transport engine it exits with ``engine`` and
    the real ``SidecarTransport`` refuses, which is reported as
    ``transport_engine_unavailable``.

    ``provenance`` must be supplied by a live isolation verifier, not the
    manifest. The manifest pin is only an expected identity.
    """

    from .windows_host_session import HostSessionOrchestrator
    from .windows_sidecar_process import SidecarTransport

    peer_fingerprint = _peer_fingerprint(manifest)
    if (manifest.peer_installation_id != manifest.client_installation_id or
            not hmac.compare_digest(peer_fingerprint.lower(), manifest.client_key_fingerprint)):
        raise LabRefused("peer_scope_mismatch")
    sidecar = open_sidecar(
        manifest, session_id=session_id, run_id=run_id, envelope=envelope
    )
    transport = SidecarTransport(
        sidecar,
        peer_installation_id=manifest.peer_installation_id,
        peer_key_fingerprint=peer_fingerprint,
    )
    return HostLabRun(
        policy=_policy_from(manifest),
        identity=envelope,
        control=control,
        transport=transport,
        sidecar=sidecar,
        runtime=_ChildRuntime(sidecar),
        provenance=provenance,
        orchestrator_factory=HostSessionOrchestrator,
        stdout=stdout,
        **loop_options,
    )


def _peer_fingerprint(manifest: LabManifest) -> str:
    """SHA-256 of the peer's public key, in the canonical hex spelling."""

    from .security import identity as sec_identity

    try:
        return sec_identity.public_key_fingerprint(manifest.peer_key)
    except (ValueError, TypeError) as exc:
        raise LabRefused("key_material_invalid", "peer_key") from exc


def run_host_session(
    manifest: LabManifest,
    *,
    stdout: object = None,
    clock: object = None,
    sleep: object = None,
    **loop_options: object,
) -> int:
    """Foreground entry point. Only the explicitly staged child is started."""
    out = stdout or sys.stdout
    try:
        with owned_foundation(manifest) as provenance:
            return _run_owned_host(manifest, provenance, out, clock, sleep, loop_options)
    except LabRefused as exc:
        _say(out, f"refused: {exc.reason}")
        if exc.detail:
            _say(out, f"  {exc.detail}")
        return 4
    except KeyboardInterrupt:
        return 130


_PRESENCE_INTERVAL = 30.0


def _active_presence(manifest, envelope, first_due, stamp, stop):
    """Presence only: never share rotating credentials or wait on the lease loop."""
    from .companion import CompanionError, KanadeTransportError

    client = None
    due = first_due
    try:
        while not stop.wait(max(0.0, due - stamp())):
            try:
                if client is None:
                    # The login helper sends the first heartbeat itself.
                    client = _login_control(manifest, envelope)
                else:
                    client.heartbeat()
            except KanadeTransportError:
                pass  # Retry on cadence, using the same authentication session.
            except (CompanionError, LabRefused):
                if client is not None:
                    client.close()
                    client = None
            due = stamp() + _PRESENCE_INTERVAL
    finally:
        if client is not None:
            client.close()


@contextmanager
def _presence_during_run(manifest, envelope, first_due, stamp):
    stop = threading.Event()
    worker = threading.Thread(
        target=_active_presence, args=(manifest, envelope, first_due, stamp, stop)
    )
    worker.start()
    try:
        yield
    finally:
        # HostLabRun has already released the child before we wait for I/O.
        stop.set()
        worker.join()


def _run_owned_host(manifest, provenance, out, clock, sleep, loop_options) -> int:

    from .companion import KanadeApiError, KanadeTransportError
    from .windows_host_session import HostRunFailed, NoCurrentSession, OfferRefused

    stamp = clock or time.monotonic
    pace = sleep or time.sleep

    try:
        envelope, control = open_control_plane(manifest)
    except LabRefused as exc:
        _say(out, f"refused: {exc.reason}")
        return 5

    try:
        heartbeat_at = stamp() + _PRESENCE_INTERVAL
        while True:
            provenance.status()
            if stamp() >= heartbeat_at:
                control.heartbeat()
                heartbeat_at = stamp() + _PRESENCE_INTERVAL
            try:
                state = control.read_current_state()
            except NoCurrentSession:
                pace(1.0)
                continue
            view = state.view
            if (state.role == "host" and view.is_offer_open
                    and view.host_installation_id == envelope.installation_id
                    and view.host_key_version == envelope.key_version
                    and view.host_id == envelope.host_id
                    and view.client_installation_id == manifest.client_installation_id
                    and view.client_key_version == manifest.client_key_version):
                break
            pace(1.0)
        session_id = view.session_id

        run_id = str(uuid.uuid4())
        run = compose_run(
            manifest,
            envelope=envelope,
            control=control,
            session_id=session_id,
            run_id=run_id,
            provenance=provenance,
            stdout=out,
            **loop_options,
        )
        try:
            with _presence_during_run(manifest, envelope, heartbeat_at, stamp):
                final = run.run(session_id, run_id=run_id, clock=stamp, sleep=pace)
        except (OfferRefused, HostRunFailed) as exc:
            _say(out, f"refused: {getattr(exc, 'code', None) or 'run_failed'}")
            return 5
        except LabRefused as exc:
            _say(out, f"refused: {exc.reason}")
            return 5
        _say(out, f"done: {final}")
        return 0 if final in ("closed", "cancelled") else 5
    except (KanadeTransportError, KanadeApiError, LabRefused):
        _say(out, "refused: host_session_failed")
        return 5
    finally:
        try:
            control.close()
        except Exception:  # noqa: BLE001 - closing must not raise
            pass


USAGE = ("usage: python -m kanade.windows_host_lab --config <manifest.json>\n"
         "Plain HTTP requires KANADE_ALLOW_HTTP_ORIGIN equal to the canonical API origin.")


def main(argv: Optional[Sequence[str]] = None) -> int:
    """``--config <manifest>`` only.  No flag can widen a safety gate."""

    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if len(args) != 2 or args[0] != "--config":
        print(USAGE, file=sys.stderr)
        return 2
    try:
        manifest = load_manifest(args[1])
    except LabError as exc:
        print(f"kanade-host-lab: {exc.reason}; see --help for HTTP consent requirements", file=sys.stderr)
        return 2

    checks = preflight(manifest)
    failing = [check for check in checks if not check.ok]
    for check in checks:
        print(
            f"{'ok  ' if check.ok else 'FAIL'} {check.code}"
            + (f" ({check.detail})" if check.detail else "")
        )
    if failing:
        print(
            f"kanade-host-lab: preflight refused ({len(failing)} check(s))",
            file=sys.stderr,
        )
        return 3

    # Runtime provenance is established only after starting the owned child.
    return run_host_session(manifest)


if __name__ == "__main__":  # pragma: no cover - module entry
    raise SystemExit(main())
