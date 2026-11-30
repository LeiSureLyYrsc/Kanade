"""Kanade host companion: explicit local confirmation for cloud pairing requests.

What this program is
--------------------
A *runnable, minimal, independent* Windows console program that a person sitting
at the streaming host uses to answer Kanade pairing requests.  It is the host
companion program of PLAN.md sections 3 and 7 (decision 3A): the Kanade companion
handles *cloud* requests, the existing Foundation panel keeps handling the
*native Sunshine PIN*.  Nothing is patched into ``foundation-panel``, no
``.gitmodules`` entry changes and no C++ file is touched.

Responsibilities (M1 control plane only)
----------------------------------------
* log in, enroll this machine as a ``host`` installation, and re-authenticate
  after a restart by proving possession of the installation key;
* show the host **device code** and let the host owner set the independent
  **add-device password**;
* list pending pair requests with the requester account, the client
  installation label, a short installation fingerprint, the expiry and a
  truncated nonce;
* require an explicit typed decision, sign it with the host installation key and
  hand it to ``POST /v1/pair-requests/{id}/decision``;
* keep the host alive (heartbeat) while it waits, recover from transient
  failures and from an expired access token, and refuse to act on requests that
  already expired.

Deliberate non-goals (PLAN.md sections 2, 3 and 8)
-------------------------------------------------
* **No Sunshine PIN API.**  This module never calls ``/api/pin``,
  ``/api/pairing/pin``, ``/api/pairing/pending`` or any Foundation port.  The
  native first-time PIN stays manual, and receiving a Kanade grant never skips
  it.  A Kanade request id is *not* a Sunshine pending id.
* **No data plane.**  No GameStream ports, no sockets, no ICE/STUN/TURN
  traffic, no media. It only speaks to the Kanade control API.
* **No credential persistence.**  The installation private key is the only
  secret on disk and it is sealed with Windows DPAPI in *user* scope
  (``CryptProtectData`` without ``CRYPTPROTECT_LOCAL_MACHINE``).  Access and
  refresh tokens live in memory only and die with the process; a restart
  re-authenticates through the device challenge flow.

Transport rules
---------------
* HTTPS by default, with no automatic downgrade. Plain HTTP requires consent
  for its exact origin, except for the legacy standalone loopback interface.
* Redirects are never followed (a bearer token must not be replayed to another
  origin), system proxy configuration and ``.netrc`` are ignored, and TLS
  verification can only be *tightened* (``KANADE_API_CA_BUNDLE``), never
  disabled.
* Tokens travel in the ``Authorization`` header only, never in a URL.

Local state (D: drive)
----------------------
The encrypted identity file lives on the ``D:`` drive by default
(``D:\\Kanade\\companion\\<user>\\identity.dpapi``) because this project must not
consume the small ``C:`` volume.  A path that resolves onto ``C:``, or a
UNC/device path, is refused before anything is written.

Run it with::

    python -m kanade.companion --api-url https://kanade.example

Or explicitly consume the saved Kanade settings from a Foundation Core config::

    python -m kanade.companion --foundation-config "D:\\Sunshine\\config\\sunshine.conf"

See ``docs/companion.md`` for the operator guide and the API contract.
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import secrets
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Protocol, Sequence
from urllib.parse import quote, urlsplit

import httpx

from kanade.security import identity

__all__ = [
    "API_URL_ENV",
    "BEARER_TOKEN_RE",
    "CA_BUNDLE_ENV",
    "COMMAND_READ_CAP_SECONDS",
    "DEFAULT_API_URL",
    "DEFAULT_HEARTBEAT_INTERVAL",
    "DEFAULT_POLL_INTERVAL",
    "DPAPI_ENTROPY",
    "FoundationCompanionSettings",
    "Companion",
    "CompanionError",
    "ConsoleCommands",
    "DpapiStateError",
    "EnrollmentRejected",
    "Environment",
    "FakeClock",
    "IdentityEnvelope",
    "IdentityStore",
    "KanadeApi",
    "KanadeApiError",
    "KanadeTransportError",
    "PairCandidate",
    "ReauthRequired",
    "STATE_DIR_ENV",
    "StatePathError",
    "StoreError",
    "SystemClock",
    "Tokens",
    "assert_canonical_message",
    "build_decision_proof",
    "check_state_path",
    "default_state_dir",
    "dpapi_available",
    "dpapi_protect",
    "dpapi_unprotect",
    "group_device_code",
    "main",
    "normalize_api_base_url",
    "load_foundation_companion_settings",
    "redact",
    "run",
    "short_fingerprint",
]

# --------------------------------------------------------------------------- #
# Tunables
# --------------------------------------------------------------------------- #

VERSION = "0.1.0"

STATE_DIR_ENV = "KANADE_COMPANION_STATE_DIR"
"""Override the encrypted-identity directory.  Must still resolve off ``C:``."""

API_URL_ENV = "KANADE_API_URL"
"""Default API base URL when ``--api-url`` is not given."""

CA_BUNDLE_ENV = "KANADE_API_CA_BUNDLE"
"""Optional PEM bundle with a private CA.  Verification is never disabled."""

DEFAULT_API_URL = "https://api.kanade.invalid"
"""Placeholder default; a deployment passes ``--api-url`` or the env var."""

FOUNDATION_ENABLED_KEY = "kanade_enabled"
HTTP_ORIGIN_ENV = "KANADE_ALLOW_HTTP_ORIGIN"
FOUNDATION_SERVICE_URL_KEY = "kanade_service_url"

DEFAULT_POLL_INTERVAL = 5.0
"""Seconds between ``GET /v1/hosts/{id}/pair-requests`` polls while waiting."""

DEFAULT_HEARTBEAT_INTERVAL = 30.0
"""Seconds between heartbeats (PLAN section 4: lease renewal is ~30 s)."""

TOKEN_REFRESH_SKEW_SECONDS = 60
"""Refresh an access token this long before the server says it expires."""

MAX_RETRY_BACKOFF_SECONDS = 60.0
"""Upper bound of the transient-failure backoff while waiting."""

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
"""Refuse absurdly large responses instead of buffering them."""

COMMAND_READ_CAP_SECONDS = 2.0
"""Longest single wait for a keystroke, so 'q' stays responsive during backoff."""

_CONFIRMATIONS = frozenset({"yes"})
"""The only answers that count as assent to a state-changing action.

``docs/companion.md`` promises a *typed* ``yes``: ``y``, ``ok`` or a bare Enter
must not approve a pairing request, rotate a device code or replace the sealed
identity, because a slipped keystroke would otherwise authorize someone.
"""

DPAPI_ENTROPY = b"kanade.companion.identity.v1"
"""Additional entropy so a sealed blob is only meaningful to this purpose."""

IDENTITY_SCHEMA = 1
IDENTITY_FILENAME = "identity.dpapi"

MAX_HOST_LABEL_LEN = 64
"""``persistence.identity.MAX_INSTALLATION_LABEL_LEN``; longer labels are a 422."""

BEARER_TOKEN_RE = re.compile(r"(?:kat_|krt_)[A-Za-z0-9_\-]{8,}")
"""Token prefixes from ``kanade.security.identity``; used by :func:`redact`."""

_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
"""Control characters that can drive a terminal (bell, backspace, CR, ESC...).

Only TAB is allowed through: it is harmless and keeps tabular output readable.
LF is not matched here because :func:`redact` receives whole multi-line blocks;
:func:`sanitize_display` collapses newlines itself.  A raw CR *is* stripped,
because it lets a server-controlled string rewrite the line the operator reads.
"""

_BIDI_RE = re.compile(
    r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff\ufff9-\ufffb]"
)
"""Bidi and BOM overrides that let a server-controlled string reorder the line.

A requester login or installation label is attacker-influenced data: with
``U+202E`` a value renders differently than the bytes say, so a request can be
made to *look* like it comes from another account.
"""

_LINE_SEPARATOR_RE = re.compile(r"[\u2028\u2029\x85]")
"""Unicode line separators: they break the one-line-per-field layout."""


def sanitize_display(value: Any, *, limit: int = 120) -> str:
    """Make an untrusted string safe to print on one console line.

    Removes terminal control characters, bidi overrides, BOM/annotation marks and
    Unicode line separators, collapses remaining whitespace and truncates.  Bidi
    characters are *dropped* rather than escaped so what is displayed matches what
    the companion is actually signing.
    """

    if value is None:
        return ""
    text = str(value)
    text = _CONTROL_RE.sub("", text)
    text = _BIDI_RE.sub("", text)
    text = _LINE_SEPARATOR_RE.sub(" ", text)
    text = " ".join(text.split())
    return text[:limit]


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    """Sanitise one console line: no tokens, no supplied secrets, no control chars.

    Every writer goes through this, so neither a Kanade token, a password the
    caller knows about, nor a server-supplied label can inject escape sequences,
    cursor movement or bidi overrides into the operator's terminal.

    ``secrets`` are replaced verbatim, longest first, with no minimum length: a
    short add-device password is still a secret, and silently skipping it would
    print it in clear text.  Callers pass only values they actually hold.
    """

    if not text:
        return ""
    # Newlines are allowed through: callers pass whole multi-line blocks.  Each
    # other control character is stripped from the whole string at once.
    cleaned = _CONTROL_RE.sub("", str(text))
    cleaned = _BIDI_RE.sub("", cleaned)
    cleaned = _LINE_SEPARATOR_RE.sub(" ", cleaned)
    cleaned = BEARER_TOKEN_RE.sub("***", cleaned)
    for secret in sorted(
        {s for s in secrets if isinstance(s, str) and s}, key=len, reverse=True
    ):
        cleaned = cleaned.replace(secret, "***")
    return cleaned


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class CompanionError(Exception):
    """Base class for expected, human-readable companion failures."""


class StatePathError(CompanionError):
    """The local state path is on the wrong volume or is not a plain path."""


class StoreError(CompanionError):
    """The sealed identity file is missing, unreadable or not DPAPI ciphertext."""


class DpapiStateError(StoreError):
    """Windows DPAPI is unavailable, or the blob belongs to another user."""


class ReauthRequired(CompanionError):
    """No usable access token; the refresh or device-login flow must run."""


class EnrollmentRejected(CompanionError):
    """The API no longer recognizes this installation.

    Fatal by design: retrying cannot fix a revoked or deleted installation, so
    the window stops and tells the operator to re-enroll instead of looping.
    """


class ItemNotActionable(CompanionError):
    """A pending request cannot be acted on from this snapshot."""


class KanadeTransportError(CompanionError):
    """The request never produced an HTTP response (connect/TLS/timeout)."""

    retryable = True

    def __init__(self, message: str) -> None:
        super().__init__(message)


class KanadeApiError(CompanionError):
    """The API answered with a non-success status.

    ``code`` is the machine readable ``detail.code`` from the Kanade error
    envelope, and ``extra`` keeps the remaining ``detail`` members (the pairing
    API adds e.g. ``host_id`` to ``host_exists``).  The server's free text is not
    replayed onto the console, so nothing it happens to include can land in a
    terminal log.
    """

    def __init__(
        self,
        status: int,
        code: str,
        *,
        detail: str = "",
        extra: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.status = status
        self.code = code
        self.detail = redact(detail)
        self.extra = dict(extra or {})
        self.retryable = status >= 500 or status == 429
        super().__init__(f"HTTP {status} {code}".strip())


# --------------------------------------------------------------------------- #
# Redaction helpers
# --------------------------------------------------------------------------- #


def _one_line(value: Any, *, limit: int = 120) -> str:
    """Collapse a server-provided value to one bounded, control-free line."""

    return sanitize_display(value, limit=limit)


# --------------------------------------------------------------------------- #
# API base URL validation (HTTPS only, loopback exception)
# --------------------------------------------------------------------------- #

_LOOPBACK_NAMES = frozenset({"localhost", "localhost."})


def _is_loopback_host(host: str) -> bool:
    if not host:
        return False
    candidate = host.strip("[]").lower()
    if candidate in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def normalize_api_base_url(raw: str) -> str:
    """Validate and normalise the Kanade API base URL.

    Accepts ``https://`` for any host and ``http://`` only for loopback.  Rejects
    embedded credentials, query strings, fragments and paths so a bearer token
    can never be smuggled into a URL.
    """

    if not isinstance(raw, str) or not raw.strip():
        raise CompanionError("API URL is required (for example https://kanade.example)")
    parts = urlsplit(raw.strip())
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if scheme not in ("https", "http"):
        raise CompanionError(
            f"API URL must use https:// (got {scheme or 'no scheme'}://)"
        )
    if parts.username or parts.password:
        raise CompanionError("API URL must not embed credentials")
    if parts.query or parts.fragment:
        raise CompanionError("API URL must not carry a query string or fragment")
    if parts.path not in ("", "/"):
        raise CompanionError("API URL must be an origin only (no path)")
    if not host:
        raise CompanionError("API URL is missing a host")
    if scheme == "http" and not _is_loopback_host(host):
        raise CompanionError(
            "without explicit origin consent, plain HTTP is loopback-only; use HTTPS for "
            f"{host!r}"
        )
    try:
        port = parts.port
    except ValueError as exc:
        raise CompanionError("API URL port is invalid") from exc
    if port is not None and not (1 <= port <= 65535):
        raise CompanionError("API URL port is out of range")
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority = f"{authority}:{port}"
    return f"{scheme}://{authority}"


@dataclass(frozen=True)
class FoundationCompanionSettings:
    """The two non-secret Foundation settings the companion is allowed to read."""

    service_url: str


def _sunshine_comment_end(text: str, start: int, line_end: int) -> int:
    """Return the end of one Sunshine option before an unquoted ``#`` comment.

    Sunshine's config parser treats ``#`` as a comment marker outside a quoted
    string. Semicolons are not comments. This deliberately parses the real file
    syntax rather than applying an ad-hoc ``split('#')`` to a URL value.
    """

    quoted = False
    escaped = False
    for pos in range(start, line_end):
        char = text[pos]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "#":
            return pos
    return line_end


def _skip_sunshine_list(
    lines: Iterable[str], first_line: str, start: int
) -> bool:
    """Consume a bracket-list without retaining its (possibly sensitive) value."""

    iterator = iter(lines)
    line = first_line
    depth = 0
    quoted = False
    escaped = False
    comment = False
    pos = start
    while True:
        for pos in range(pos, len(line)):
            char = line[pos]
            if comment:
                continue
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char == "#":
                comment = True
            elif char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth == 0:
                    comment_end = _sunshine_comment_end(line, pos + 1, len(line))
                    if line[pos + 1:comment_end].strip():
                        raise CompanionError(
                            "Foundation config contains ambiguous syntax after a list value"
                        )
                    return True
        try:
            line = next(iterator).rstrip("\r\n")
        except StopIteration:
            return False
        pos = 0
        comment = False


def _read_sunshine_companion_values(
    source: str | Iterable[str],
) -> dict[str, str]:
    """Extract only companion-owned keys using Sunshine's option boundaries.

    The caller never receives a mapping of the rest of ``sunshine.conf``. Its
    unrelated (potentially sensitive) values are neither retained nor included
    in errors. Empty target assignments are kept as empty values so they cannot
    hide a duplicate target assignment.
    """

    wanted = {FOUNDATION_ENABLED_KEY, FOUNDATION_SERVICE_URL_KEY}
    # Stream the configuration. Only lines belonging to a bracket-list option
    # need to be joined temporarily, and only the two allow-listed assignments
    # are retained after parsing.
    lines = iter(source.splitlines(keepends=True) if isinstance(source, str) else source)
    values: dict[str, str] = {}
    duplicates: set[str] = set()
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        start = 0
        while start < len(line) and line[start] in " \t":
            start += 1
        if start >= len(line):
            continue
        comment_end = _sunshine_comment_end(line, start, len(line))
        value_end = comment_end
        while value_end > start and line[value_end - 1] in " \t":
            value_end -= 1
        equals = line.find("=", start, value_end)
        if equals < 0 or equals == start:
            continue

        name_end = equals
        while name_end > start and line[name_end - 1] in " \t":
            name_end -= 1
        key = line[start:name_end]
        value_start = equals + 1
        while value_start < value_end and line[value_start] in " \t":
            value_start += 1

        is_target = key in wanted
        if not is_target:
            if value_start < value_end and line[value_start] == "[":
                if not _skip_sunshine_list(lines, line, value_start):
                    # Sunshine consumes the rest of the file after an
                    # unterminated list; those later lines are not settings.
                    break
            continue

        if (
            key == FOUNDATION_SERVICE_URL_KEY
            and comment_end < len(line)
            and comment_end > value_start
            and line[comment_end - 1] not in " \t"
        ):
            # Sunshine treats every unquoted '#' as a comment delimiter. A
            # tightly adjacent marker is indistinguishable from a forbidden URL
            # fragment, so refuse instead of silently parsing a shorter origin.
            raise CompanionError(
                "Foundation config has an ambiguous Kanade service URL"
            )

        if value_start < value_end and line[value_start] == "[":
            raise CompanionError("Foundation Kanade settings must use scalar values")
        raw_value = line[value_start:value_end]

        if key in wanted:
            if key in values:
                duplicates.add(key)
            else:
                values[key] = raw_value

    if duplicates:
        raise CompanionError(
            "Foundation config is ambiguous: a Kanade setting appears more than once"
        )
    return values


def _normalize_foundation_service_origin(raw: str) -> str:
    """Validate a saved origin; accepting its syntax does not authorize HTTP."""

    if not isinstance(raw, str) or not raw or raw != raw.strip():
        raise CompanionError("Foundation Kanade service URL is missing or invalid")
    scheme, sep, authority = raw.partition("://")
    if not sep or scheme not in {"https", "http"}:
        raise CompanionError("Kanade service URL must be an HTTP or HTTPS origin")
    if not authority or any(
        ord(char) <= 0x20
        or ord(char) == 0x7F
        or char.isspace()
        or char in "/?#%@\\"
        for char in authority
    ):
        raise CompanionError("Kanade service URL must be a bare origin")

    host: str
    port_text: Optional[str] = None
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 0 or "]" in authority[closing + 1:]:
            raise CompanionError("Foundation Kanade service URL has an invalid IPv6 host")
        address = authority[1:closing]
        suffix = authority[closing + 1:]
        if suffix:
            if not suffix.startswith(":") or not suffix[1:].isascii() or not suffix[1:].isdigit():
                raise CompanionError("Foundation Kanade service URL has an invalid port")
            port_text = suffix[1:]
        try:
            host = f"[{ipaddress.IPv6Address(address).compressed}]"
        except ValueError as exc:
            raise CompanionError("Foundation Kanade service URL has an invalid IPv6 host") from exc
    else:
        if authority.count(":") > 1:
            raise CompanionError("Foundation Kanade service URL has an invalid host")
        if ":" in authority:
            host, port_text = authority.rsplit(":", 1)
            if not port_text or not port_text.isascii() or not port_text.isdigit():
                raise CompanionError("Foundation Kanade service URL has an invalid port")
        else:
            host = authority
        if not host or len(host) > 253 or host.endswith("."):
            raise CompanionError("Foundation Kanade service URL has an invalid hostname")
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", host):
            try:
                host = str(ipaddress.IPv4Address(host))
            except ValueError as exc:
                raise CompanionError("Foundation Kanade service URL has an invalid IPv4 host") from exc
        else:
            if re.fullmatch(r"[0-9.]+", host):
                raise CompanionError("Foundation Kanade service URL has an invalid hostname")
            labels = host.split(".")
            label_re = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
            if any(not label_re.fullmatch(label) for label in labels):
                raise CompanionError("Foundation Kanade service URL has an invalid hostname")
            host = host.lower()

    normalized_port = ""
    if port_text is not None:
        significant = port_text.lstrip("0")
        if not significant or len(significant) > 5:
            raise CompanionError("Foundation Kanade service URL port must be in 1..65535")
        port = int(significant)
        if not 1 <= port <= 65535:
            raise CompanionError("Foundation Kanade service URL port must be in 1..65535")
        if scheme != "http" or port != 80:
            normalized_port = f":{port}"
    return f"{scheme}://{host}{normalized_port}"


def _parse_foundation_companion_settings(
    source: str | Iterable[str],
) -> FoundationCompanionSettings:
    values = _read_sunshine_companion_values(source)
    enabled_value = values.get(FOUNDATION_ENABLED_KEY, "").lower()
    # Mirrors config::to_bool in Foundation. Any absent or non-true spelling is
    # disabled there, and therefore must fail closed here as well.
    if enabled_value not in {"true", "yes", "enable", "enabled", "on", "1"}:
        raise CompanionError("Foundation Kanade integration is disabled or not explicitly enabled")
    raw_url = values.get(FOUNDATION_SERVICE_URL_KEY, "")
    if not raw_url:
        raise CompanionError("Foundation Kanade service URL is missing")
    return FoundationCompanionSettings(
        service_url=_normalize_foundation_service_origin(raw_url)
    )


def load_foundation_companion_settings(path: Path | str) -> FoundationCompanionSettings:
    """Read only saved ``kanade_enabled`` and ``kanade_service_url`` settings."""

    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            return _parse_foundation_companion_settings(handle)
    except (OSError, UnicodeError) as exc:
        raise CompanionError("cannot read the selected Foundation config file") from exc


# --------------------------------------------------------------------------- #
# Windows DPAPI (user scope) via ctypes -- no third party dependency
# --------------------------------------------------------------------------- #

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_ACL_REVISION = 2
_FILE_ALL_ACCESS = 0x001F01FF
_OBJECT_INHERIT_ACE = 0x1
_CONTAINER_INHERIT_ACE = 0x2
_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1
_SECURITY_DESCRIPTOR_REVISION = 1


class _Win32:
    """Lazily bound crypt32/advapi32/kernel32 entry points.

    Kept in a class so that importing this module on a bare interpreter cannot
    fail: only the calls themselves raise.
    """

    loaded = False

    @classmethod
    def load(cls) -> None:
        if cls.loaded:
            return
        if sys.platform != "win32":  # pragma: no cover - platform dependent
            raise DpapiStateError(
                "Windows DPAPI is required to protect the installation key; this "
                "platform cannot host a Kanade host companion"
            )
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
            ]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        blob_p = ctypes.POINTER(DATA_BLOB)

        crypt32.CryptProtectData.argtypes = [
            blob_p,
            wintypes.LPCWSTR,
            blob_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            blob_p,
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        crypt32.CryptUnprotectData.argtypes = [
            blob_p,
            ctypes.POINTER(wintypes.LPWSTR),
            blob_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            blob_p,
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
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
        advapi32.InitializeAcl.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
        advapi32.InitializeAcl.restype = wintypes.BOOL
        advapi32.AddAccessAllowedAceEx.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        advapi32.AddAccessAllowedAceEx.restype = wintypes.BOOL
        advapi32.InitializeSecurityDescriptor.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        advapi32.InitializeSecurityDescriptor.restype = wintypes.BOOL
        advapi32.SetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            ctypes.c_void_p,
            wintypes.BOOL,
        ]
        advapi32.SetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.SetSecurityDescriptorOwner.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.BOOL,
        ]
        advapi32.SetSecurityDescriptorOwner.restype = wintypes.BOOL
        advapi32.SetFileSecurityW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        advapi32.SetFileSecurityW.restype = wintypes.BOOL

        cls.ctypes = ctypes
        cls.wintypes = wintypes
        cls.DATA_BLOB = DATA_BLOB
        cls.crypt32 = crypt32
        cls.kernel32 = kernel32
        cls.advapi32 = advapi32
        cls.loaded = True

    # -- DATA_BLOB helpers -------------------------------------------------- #

    @classmethod
    def _blob(cls, data: bytes):
        ctypes = cls.ctypes
        if not data:
            return cls.DATA_BLOB(0, None), None
        buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        return (
            cls.DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))),
            buffer,
        )

    @classmethod
    def _free(cls, pointer) -> None:
        if pointer:
            cls.kernel32.LocalFree(cls.ctypes.cast(pointer, cls.ctypes.c_void_p))

    # -- DPAPI -------------------------------------------------------------- #

    @classmethod
    def protect(cls, plaintext: bytes, entropy: bytes, description: str) -> bytes:
        ctypes = cls.ctypes
        in_blob, _in_buffer = cls._blob(plaintext)
        entropy_blob, _entropy_buffer = cls._blob(entropy)
        out_blob = cls.DATA_BLOB()
        ok = cls.crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            description,
            ctypes.byref(entropy_blob) if entropy else None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise DpapiStateError(
                f"CryptProtectData failed (win32 error {ctypes.get_last_error()})"
            )
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            cls._free(out_blob.pbData)

    @classmethod
    def unprotect(cls, sealed: bytes, entropy: bytes) -> bytes:
        ctypes = cls.ctypes
        in_blob, _in_buffer = cls._blob(sealed)
        entropy_blob, _entropy_buffer = cls._blob(entropy)
        out_blob = cls.DATA_BLOB()
        ok = cls.crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(entropy_blob) if entropy else None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise DpapiStateError(
                "CryptUnprotectData failed (win32 error "
                f"{ctypes.get_last_error()}): this identity was sealed by a "
                "different Windows user, was modified, or is not a Kanade "
                "identity file"
            )
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            cls._free(out_blob.pbData)

    # -- ACL hardening ------------------------------------------------------ #

    @classmethod
    def _current_user_sid(cls):
        """Return ``(sid_pointer, keepalive)`` for the current user's token.

        ``keepalive`` must stay referenced for as long as ``sid_pointer`` is
        used: the SID lives inside that buffer, and letting the buffer be
        collected would leave a dangling pointer in the security descriptor.
        """

        ctypes = cls.ctypes
        wintypes = cls.wintypes
        token = wintypes.HANDLE()
        if not cls.advapi32.OpenProcessToken(
            cls.kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
        ):
            raise StoreError(
                f"OpenProcessToken failed (win32 error {ctypes.get_last_error()})"
            )
        try:
            size = wintypes.DWORD(0)
            cls.advapi32.GetTokenInformation(
                token, _TOKEN_USER_CLASS, None, 0, ctypes.byref(size)
            )
            if not size.value:
                raise StoreError("GetTokenInformation returned an empty user token")
            buffer = ctypes.create_string_buffer(size.value)
            if not cls.advapi32.GetTokenInformation(
                token,
                _TOKEN_USER_CLASS,
                ctypes.cast(buffer, ctypes.c_void_p),
                size,
                ctypes.byref(size),
            ):
                raise StoreError(
                    f"GetTokenInformation failed (win32 error {ctypes.get_last_error()})"
                )
            # TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            if not sid:
                raise StoreError("the user token carries no SID")
            return sid, buffer
        finally:
            cls.kernel32.CloseHandle(token)

    @classmethod
    def _set_owner_and_dacl(cls, path: Path, descriptor_ptr: object, sid: object, acl: object) -> None:
        """Apply the private DACL and make the current user the owner.

        The owner is rewritten in the same hardening step: on a machine where
        the process token carries the Administrators group enabled (a CI
        runner running as the built-in Administrator, for example), a file or
        directory this process just created is *owned* by
        ``BUILTIN\\Administrators`` under Windows default-owner policy even
        though the current user wrote it.  ``has_private_file_acl`` requires
        the owner to be the current user, so a DACL-only rewrite is not
        enough.

        The DACL is written first: the caller always has ``WRITE_DAC``
        implicitly as the current owner, and the freshly installed DACL
        grants the current user ``FILE_ALL_ACCESS`` (including
        ``WRITE_OWNER``), which the owner rewrite then relies on.  Taking
        ownership of an object for oneself needs ``WRITE_OWNER`` access only,
        not a privilege.
        """

        ctypes = cls.ctypes
        if not cls.advapi32.SetSecurityDescriptorDacl(descriptor_ptr, True, acl, False):
            raise StoreError(
                f"SetSecurityDescriptorDacl failed (win32 error {ctypes.get_last_error()})"
            )
        if not cls.advapi32.SetFileSecurityW(
            str(path), _DACL_SECURITY_INFORMATION, descriptor_ptr
        ):
            raise StoreError(
                f"SetFileSecurityW(DACL) failed (win32 error {ctypes.get_last_error()})"
            )
        if not cls.advapi32.SetSecurityDescriptorOwner(descriptor_ptr, sid, False):
            raise StoreError(
                f"SetSecurityDescriptorOwner failed (win32 error {ctypes.get_last_error()})"
            )
        if not cls.advapi32.SetFileSecurityW(
            str(path), _OWNER_SECURITY_INFORMATION, descriptor_ptr
        ):
            raise StoreError(
                f"SetFileSecurityW(owner) failed (win32 error {ctypes.get_last_error()})"
            )

    @classmethod
    def restrict_directory_to_current_user(cls, path: Path) -> None:
        """Give a directory **this process just created** a current-user-only DACL.

        Callers must pass only a freshly created, otherwise-empty directory: a
        DACL that replaces inheritance on an operator-chosen folder could cut off
        unrelated content.  Inheritable ACEs are appropriate here precisely
        because the directory is new and holds nothing but the identity file.
        """

        ctypes = cls.ctypes
        sid, _sid_keepalive = cls._current_user_sid()
        acl_buffer = ctypes.create_string_buffer(1024)
        acl = ctypes.cast(acl_buffer, ctypes.c_void_p)
        if not cls.advapi32.InitializeAcl(acl, len(acl_buffer), _ACL_REVISION):
            raise StoreError(
                f"InitializeAcl failed (win32 error {ctypes.get_last_error()})"
            )
        if not cls.advapi32.AddAccessAllowedAceEx(
            acl,
            _ACL_REVISION,
            _OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE,
            _FILE_ALL_ACCESS,
            sid,
        ):
            raise StoreError(
                f"AddAccessAllowedAceEx failed (win32 error {ctypes.get_last_error()})"
            )
        descriptor = ctypes.create_string_buffer(64)
        descriptor_ptr = ctypes.cast(descriptor, ctypes.c_void_p)
        if not cls.advapi32.InitializeSecurityDescriptor(
            descriptor_ptr, _SECURITY_DESCRIPTOR_REVISION
        ):
            raise StoreError(
                "InitializeSecurityDescriptor failed (win32 error "
                f"{ctypes.get_last_error()})"
            )
        cls._set_owner_and_dacl(path, descriptor_ptr, sid, acl)

    @classmethod
    def restrict_file_to_current_user(cls, path: Path) -> None:
        """Give the **identity file** a DACL that grants only the current user.

        Scope matters.  Rewriting the DACL of an operator-chosen directory could
        strip inheritance from unrelated content (or hit a shared project root or
        the volume root), so this only ever touches the single file the companion
        itself just created.  No inheritance flags are set: the file is the only
        thing being protected, and nothing else should inherit from it.

        Ownership is also transferred to the current user: on a token whose
        Administrators group is enabled, Windows default-owner policy assigns
        new objects to ``BUILTIN\\Administrators``, and ``has_private_file_acl``
        requires the owner to be the current user.  See :meth:`_set_owner_and_dacl`.
        """

        ctypes = cls.ctypes
        sid, _sid_keepalive = cls._current_user_sid()
        acl_buffer = ctypes.create_string_buffer(1024)
        acl = ctypes.cast(acl_buffer, ctypes.c_void_p)
        if not cls.advapi32.InitializeAcl(acl, len(acl_buffer), _ACL_REVISION):
            raise StoreError(
                f"InitializeAcl failed (win32 error {ctypes.get_last_error()})"
            )
        # File-scoped ACE: no OBJECT_INHERIT_ACE / CONTAINER_INHERIT_ACE.
        if not cls.advapi32.AddAccessAllowedAceEx(
            acl, _ACL_REVISION, 0, _FILE_ALL_ACCESS, sid
        ):
            raise StoreError(
                f"AddAccessAllowedAceEx failed (win32 error {ctypes.get_last_error()})"
            )
        descriptor = ctypes.create_string_buffer(64)
        descriptor_ptr = ctypes.cast(descriptor, ctypes.c_void_p)
        if not cls.advapi32.InitializeSecurityDescriptor(
            descriptor_ptr, _SECURITY_DESCRIPTOR_REVISION
        ):
            raise StoreError(
                "InitializeSecurityDescriptor failed (win32 error "
                f"{ctypes.get_last_error()})"
            )
        cls._set_owner_and_dacl(path, descriptor_ptr, sid, acl)


def dpapi_available() -> bool:
    """True when this interpreter can seal/unseal with Windows DPAPI."""

    if sys.platform != "win32":
        return False
    try:
        _Win32.load()
    except StoreError:  # pragma: no cover - platform dependent
        return False
    return True


def dpapi_protect(plaintext: bytes, *, entropy: bytes = DPAPI_ENTROPY) -> bytes:
    """Seal ``plaintext`` with DPAPI in the current **user** scope."""

    _Win32.load()
    return _Win32.protect(plaintext, entropy, "Kanade host companion identity")


def dpapi_unprotect(sealed: bytes, *, entropy: bytes = DPAPI_ENTROPY) -> bytes:
    """Unseal a blob produced by :func:`dpapi_protect` for this user."""

    _Win32.load()
    return _Win32.unprotect(sealed, entropy)


# --------------------------------------------------------------------------- #
# Local state location (must stay off the C: drive)
# --------------------------------------------------------------------------- #

#: Repository root the dev sandbox grants write access to (PLAN.md section 7).
_PROJECT_ROOT = Path("D:/Github/RemoteAPP")

#: Where the sealed identity lives by default.  It must stay inside a root the
#: sandbox runner grants -- ``scripts/sandbox/kanade_sandbox/policy.py`` allows
#: only ``Kanade``, ``.cache`` and ``build`` under the repository root -- so this
#: is ``build/kanade/companion`` rather than a bare ``D:\\Kanade``.
_ALLOWED_STATE_ROOT = _PROJECT_ROOT / "build" / "kanade" / "companion"


def _current_user_tag() -> str:
    raw = os.environ.get("USERNAME") or os.environ.get("USER") or "default"
    tag = re.sub(r"[^A-Za-z0-9._-]", "_", raw).strip("._-")
    return tag or "default"


def default_state_dir() -> Path:
    """Default sealed-identity directory inside the D: sandbox writable roots.

    ``%LOCALAPPDATA%`` points at ``C:`` on this project's machines, and a bare
    ``D:\\Kanade`` would sit outside the roots the approved launcher grants, so
    the default is ``D:\\Github\\RemoteAPP\\build\\kanade\\companion\\<user>``.
    Override with ``KANADE_COMPANION_STATE_DIR`` or ``--state-dir``.
    """

    override = os.environ.get(STATE_DIR_ENV)
    if override:
        return Path(override)
    return _ALLOWED_STATE_ROOT / _current_user_tag()


def _win32_final_path(path: Path) -> Optional[Path]:
    """Kernel-resolved final path, or ``None`` when it cannot be determined.

    ``Path.resolve`` and ``GetFullPathName`` only normalise text; a junction or
    mount point can still redirect the bytes to another volume.  Opening the path
    and asking ``GetFinalPathNameByHandle`` is the only answer the filesystem
    itself gives, and it is what a later write actually follows.
    """

    if sys.platform != "win32":  # pragma: no cover - platform dependent
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.GetFinalPathNameByHandleW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        # FILE_FLAG_BACKUP_SEMANTICS lets this open a directory handle.
        handle = kernel32.CreateFileW(
            str(path),
            0,  # no access requested: only the name matters
            0x1 | 0x2,  # share read + write
            None,
            3,  # OPEN_EXISTING
            0x02000000,  # FILE_FLAG_BACKUP_SEMANTICS
            None,
        )
        invalid = ctypes.c_void_p(-1).value
        if handle in (None, invalid):
            return None
        try:
            size = kernel32.GetFinalPathNameByHandleW(handle, None, 0, 0)
            if not size:
                return None
            buffer = ctypes.create_unicode_buffer(size + 1)
            if not kernel32.GetFinalPathNameByHandleW(handle, buffer, size + 1, 0):
                return None
            resolved = buffer.value
        finally:
            kernel32.CloseHandle(handle)
    except OSError:  # pragma: no cover - platform dependent
        return None
    for prefix in ("\\\\?\\UNC\\", "\\\\?\\", "\\\\.\\"):
        if resolved.startswith(prefix):
            resolved = resolved[len(prefix):]
            break
    return Path(resolved)


def _resolved_windows_path(path: Path) -> Path:
    """Kernel view of ``path``, walking up while the leaf does not exist.

    A junction planted at ``D:\\shared`` that points to ``C:\\`` must be caught
    even before ``D:\\shared\\kanade`` is created, so the deepest *existing*
    ancestor is resolved and the missing components are re-appended.
    """

    final = _win32_final_path(path)
    if final is not None:
        return final
    candidate = path
    missing: list[str] = []
    while True:
        if candidate.exists():
            resolved = _win32_final_path(candidate)
            if resolved is not None:
                return resolved.joinpath(*reversed(missing)) if missing else resolved
            if sys.platform == "win32":
                raise StatePathError(f"cannot verify Windows volume for {candidate}")
        if candidate.parent == candidate:
            return path
        missing.append(candidate.name)
        candidate = candidate.parent


def check_state_path(path: Path) -> Path:
    """Validate that ``path`` is a plain local path on the ``D:`` volume.

    Checks, in order:

    1. reject UNC/device syntax outright -- it can name a machine this process
       cannot reason about;
    2. resolve through the kernel (:func:`_win32_final_path`), so a junction or
       mount point that really lands on ``C:`` is caught even when the text says
       ``D:``;
    3. require the resolved drive to be exactly ``D:``.

    The rule is not configurable: the approved Windows launcher has no override,
    and neither does this program.
    """

    text = str(path)
    if text.startswith("\\\\") or text.startswith("//"):
        raise StatePathError(
            f"state path {text!r} is a UNC/device path; use a local D: directory"
        )
    try:
        resolved = _resolved_windows_path(path.expanduser())
    except OSError as exc:  # pragma: no cover - exotic filesystem errors
        raise StatePathError(f"cannot resolve state path {path}: {exc}") from exc
    resolved_text = str(resolved)
    if resolved_text.startswith("\\\\"):
        raise StatePathError(
            f"state path {resolved_text} resolves to a network location"
        )
    drive = os.path.splitdrive(resolved_text)[0].upper()
    if not drive:
        raise StatePathError(
            f"state path {resolved_text} has no volume; use an absolute D: path"
        )
    if drive != "D:":
        raise StatePathError(
            f"state path {resolved_text} resolves to {drive}; the Kanade companion "
            f"keeps its sealed identity on D: (set {STATE_DIR_ENV} to a D: directory)"
        )
    return resolved


# --------------------------------------------------------------------------- #
# Identity envelope + sealed store
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class IdentityEnvelope:
    """Everything the companion needs to act as this host installation.

    ``private_key`` is the base64 Ed25519 seed from
    ``kanade.security.identity.build_keypair``.  ``repr`` is masked so an
    accidental ``print(identity)`` cannot leak it.
    """

    installation_id: str
    public_key: str
    private_key: str
    api_base_url: str
    created_at: int
    key_version: int = 1
    role: str = "host"
    label: Optional[str] = None
    user_login: Optional[str] = None
    host_id: Optional[str] = None
    host_display_name: Optional[str] = None
    schema: int = IDENTITY_SCHEMA

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"IdentityEnvelope(installation_id={self.installation_id!r}, "
            f"public_key={self.public_key!r}, private_key='***', "
            f"api_base_url={self.api_base_url!r}, host_id={self.host_id!r})"
        )

    __str__ = __repr__

    @property
    def fingerprint(self) -> str:
        """Full uppercase SHA-256 hex of this installation's public key."""

        return identity.public_key_fingerprint(self.public_key)

    def to_json(self) -> bytes:
        document = {
            "schema": self.schema,
            "installation_id": self.installation_id,
            "public_key": self.public_key,
            "private_key": self.private_key,
            "api_base_url": self.api_base_url,
            "created_at": int(self.created_at),
            "key_version": int(self.key_version),
            "role": self.role,
            "label": self.label,
            "user_login": self.user_login,
            "host_id": self.host_id,
            "host_display_name": self.host_display_name,
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_json(cls, payload: bytes) -> "IdentityEnvelope":
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StoreError("identity payload is not valid JSON") from exc
        if not isinstance(document, dict):
            raise StoreError("identity payload is not a JSON object")
        if document.get("schema") != IDENTITY_SCHEMA:
            raise StoreError(
                f"unsupported identity schema {document.get('schema')!r}; re-enroll "
                "this host"
            )
        for key in ("installation_id", "public_key", "private_key", "api_base_url"):
            value = document.get(key)
            if not isinstance(value, str) or not value:
                raise StoreError(f"identity payload is missing {key!r}")
        role = document.get("role") or "host"
        if role != "host":
            raise StoreError(f"identity was enrolled with role {role!r}, not 'host'")
        try:
            key_version = int(document.get("key_version") or 1)
            created_at = int(document.get("created_at") or 0)
        except (TypeError, ValueError) as exc:
            raise StoreError("identity payload has non-numeric fields") from exc
        return cls(
            installation_id=str(document["installation_id"]),
            public_key=str(document["public_key"]),
            private_key=str(document["private_key"]),
            api_base_url=str(document["api_base_url"]),
            created_at=created_at,
            key_version=key_version,
            role=role,
            label=document.get("label"),
            user_login=document.get("user_login"),
            host_id=document.get("host_id"),
            host_display_name=document.get("host_display_name"),
        )


class IdentityStore:
    """Reads/writes the DPAPI-sealed identity envelope on a non-``C:`` volume.

    The file is written atomically (temp file in the same directory, then
    ``os.replace``) and only ever holds sealed bytes.  Nothing else is
    persisted: no access token, no refresh token, no password.

    Volume rule
        Enforced here as well as in the CLI, so no caller can opt out by
        constructing a store directly.  The resolved Windows path must be on
        ``D:``; see :func:`check_state_path`.

    ACL scope
        Hardening is applied only to a directory this process just *created* and
        only to the identity file itself -- never to a pre-existing directory.
        A ``--state-dir`` may legitimately point at a shared project folder or a
        directory whose contents belong to someone else; rewriting its DACL
        would strip inheritance from unrelated data.  The DPAPI ciphertext is
        the real protection, and the DACL is defence in depth on top of it.

    ``protect``/``unprotect`` are injectable so tests never need real DPAPI (they
    still run on ``D:``).
    """

    def __init__(
        self,
        state_dir: Optional[Path] = None,
        *,
        harden_acl: bool = True,
        protect: Optional[Callable[[bytes], bytes]] = None,
        unprotect: Optional[Callable[[bytes], bytes]] = None,
    ) -> None:
        requested = Path(state_dir) if state_dir is not None else default_state_dir()
        self.directory = check_state_path(requested)
        self.path = self.directory / IDENTITY_FILENAME
        self._harden_acl = harden_acl
        self._protect = protect or dpapi_protect
        self._unprotect = unprotect or dpapi_unprotect
        self._real_dpapi = protect is None and unprotect is None

    def exists(self) -> bool:
        return self.path.is_file()

    def ensure_directory(self) -> bool:
        """Create the state directory if needed; return True if it was created.

        Only a directory created by *this* call is eligible for ACL hardening,
        which is why the caller is told whether creation happened.
        """

        existed = self.directory.is_dir()
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StatePathError(
                f"cannot create state directory {self.directory}: {exc}"
            ) from exc
        return not existed

    def _harden_new_directory(self, created: bool) -> None:
        """Harden a directory only when we are the ones who just created it."""

        if not self._harden_acl or not created or not self._real_dpapi:
            return
        if not dpapi_available():  # pragma: no cover - platform dependent
            return
        try:
            _Win32.restrict_directory_to_current_user(self.directory)
        except (StoreError, NotImplementedError) as exc:  # pragma: no cover
            print(
                f"warning: could not restrict ACLs on {self.directory}: {exc}",
                file=sys.stderr,
            )

    def _harden_file(self) -> None:
        """Harden the identity file itself, never a directory."""

        if not self._harden_acl or not self._real_dpapi:
            return
        if not dpapi_available():  # pragma: no cover - platform dependent
            return
        try:
            _Win32.restrict_file_to_current_user(self.path)
        except StoreError as exc:  # pragma: no cover - platform dependent
            print(
                f"warning: could not restrict ACLs on {self.path}: {exc}",
                file=sys.stderr,
            )

    def load(self) -> IdentityEnvelope:
        if not self.path.is_file():
            raise StoreError(
                f"no enrolled host identity at {self.path}; start the companion "
                "without --status to enroll this machine"
            )
        try:
            sealed = self.path.read_bytes()
        except OSError as exc:
            raise StoreError(f"cannot read {self.path}: {exc}") from exc
        if not sealed:
            raise StoreError(f"{self.path} is empty")
        return IdentityEnvelope.from_json(self._unprotect(sealed))

    def save(self, envelope: IdentityEnvelope) -> None:
        created = self.ensure_directory()
        self._harden_new_directory(created)
        sealed = self._protect(envelope.to_json())
        temp = self.directory / f".{IDENTITY_FILENAME}.{secrets.token_hex(8)}.tmp"
        try:
            with open(temp, "wb") as handle:
                handle.write(sealed)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.path)
        except OSError as exc:
            raise StoreError(f"cannot write {self.path}: {exc}") from exc
        finally:
            if temp.exists():
                try:
                    temp.unlink()
                except OSError:  # pragma: no cover - best effort cleanup
                    pass
        self._harden_file()


# --------------------------------------------------------------------------- #
# In-memory tokens (never persisted, never printed)
# --------------------------------------------------------------------------- #


@dataclass
class Tokens:
    """Access/refresh pair held **in memory only**."""

    access_token: str
    refresh_token: str
    access_expires_at: int

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "Tokens(access_token='***', refresh_token='***')"

    __str__ = __repr__

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any], *, now: int) -> "Tokens":
        if not isinstance(payload, Mapping):
            raise CompanionError("token response is not a JSON object")
        nested = payload.get("tokens")
        tokens = nested if isinstance(nested, Mapping) else payload
        access = tokens.get("access_token")
        refresh = tokens.get("refresh_token")
        if not isinstance(access, str) or not access:
            raise CompanionError("token response is missing access_token")
        if not isinstance(refresh, str) or not refresh:
            raise CompanionError("token response is missing refresh_token")
        try:
            expires_at = (
                int(tokens["access_expires_at"])
                if tokens.get("access_expires_at") is not None
                else now + 600
            )
        except (TypeError, ValueError):
            expires_at = now + 600
        return cls(access_token=access, refresh_token=refresh, access_expires_at=expires_at)

    def usable(self, now: int) -> bool:
        return bool(self.access_token) and (
            self.access_expires_at - TOKEN_REFRESH_SKEW_SECONDS > now
        )


# --------------------------------------------------------------------------- #
# Canonical message guard
# --------------------------------------------------------------------------- #

_ALLOWED_KEYS: Mapping[str, frozenset[str]] = {
    identity.ENROLLMENT_MESSAGE_TYPE: frozenset(
        {
            "aud",
            "v",
            "type",
            "challenge_id",
            "nonce",
            "expires_at",
            "user_id",
            "role",
            "public_key",
            "key_version",
            "label",
        }
    ),
    identity.DEVICE_LOGIN_MESSAGE_TYPE: frozenset(
        {
            "aud",
            "v",
            "type",
            "challenge_id",
            "nonce",
            "expires_at",
            "installation_id",
            "user_id",
            "role",
        }
    ),
    identity.DECISION_MESSAGE_TYPE: frozenset(
        {
            "aud",
            "v",
            "type",
            "request_id",
            "nonce",
            "decision",
            "expires_at",
            "installation_id",
            "host_id",
        }
    ),
}


def assert_canonical_message(
    message: str,
    *,
    expected_type: str,
    expected: Mapping[str, Any],
    required: Sequence[str] = (),
) -> None:
    """Refuse to sign a server-supplied challenge we do not fully understand.

    The API is supposed to return exactly the string produced by
    ``kanade.security.identity``.  Rather than trusting it, this re-parses the
    message, checks ``aud``/``v``/``type``, rejects unknown keys (so a future
    server cannot smuggle extra fields into a signature), requires every
    ``required`` field to be present and requires every field the client already
    knows to match.
    """

    if not isinstance(message, str) or not message:
        raise CompanionError("server challenge message is empty")
    try:
        document = json.loads(message)
    except json.JSONDecodeError as exc:
        raise CompanionError("server challenge message is not canonical JSON") from exc
    if not isinstance(document, dict):
        raise CompanionError("server challenge message is not a JSON object")
    if document.get("type") != expected_type:
        raise CompanionError(
            f"server challenge is for {document.get('type')!r}, expected "
            f"{expected_type!r}"
        )
    if document.get("aud") != identity.MESSAGE_AUDIENCE:
        raise CompanionError("server challenge audience is not 'kanade'")
    if document.get("v") != identity.MESSAGE_VERSION:
        raise CompanionError(
            f"server challenge version {document.get('v')!r} is not supported"
        )
    unknown = set(document) - _ALLOWED_KEYS[expected_type]
    if unknown:
        raise CompanionError(
            "server challenge contains unexpected fields: " + ", ".join(sorted(unknown))
        )
    for key in required:
        if key not in document:
            raise CompanionError(f"server challenge is missing {key!r}")
    for key, value in expected.items():
        if key not in document:
            raise CompanionError(f"server challenge is missing {key!r}")
        if document[key] != value:
            raise CompanionError(
                f"server challenge field {key!r} does not match the request "
                "(refusing to sign)"
            )


# --------------------------------------------------------------------------- #
# Fingerprint display helpers
# --------------------------------------------------------------------------- #


def short_fingerprint(value: str, *, groups: int = 4, size: int = 4) -> str:
    """Render a short, comparable fingerprint: ``3F1A-9C22-77BE-0D41``.

    The confirmation window shows 16 significant characters (64 bits) so a person
    can read one aloud and compare it with the client.  The full digest stays
    available in the request detail view.
    """

    if not value:
        return "-"
    compact = re.sub(r"[^0-9A-Za-z]", "", str(value)).upper()
    if len(compact) < size:
        return _one_line(value, limit=24)
    limit = min(len(compact), groups * size)
    return "-".join(compact[i : i + size] for i in range(0, limit, size))


def group_device_code(code: str) -> str:
    """Group a base32 device code into readable blocks (a locator, not a password)."""

    compact = re.sub(r"[^0-9A-Za-z]", "", str(code)).upper()
    if len(compact) < 4:
        return str(code)
    return "-".join(compact[i : i + 4] for i in range(0, len(compact), 4))


# --------------------------------------------------------------------------- #
# Pair request snapshot
# --------------------------------------------------------------------------- #


def _pick(source: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in source and source[key] is not None:
            return source[key]
    return None


def _nested(source: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}


def _as_text(value: Any, *, limit: int = 120) -> Optional[str]:
    """A server-supplied string, sanitised for console display.

    Sanitising here rather than at print time means every downstream consumer --
    the list, the detail view, the confirmation question, the audit line -- sees
    the same cleaned value, and a bidi override cannot survive to reach the
    terminal at all.
    """

    if value is None:
        return None
    text = sanitize_display(value, limit=limit)
    return text or None


@dataclass(frozen=True)
class PairCandidate:
    """One pending pair request, as much as the confirmation UI needs.

    ``fingerprint`` is the client installation key digest when the API exposes
    ``client_key_fingerprint`` (or a public key).  Without it
    :attr:`approvable` is ``False`` and the companion offers *deny only*:
    approving a request you cannot verify is exactly what PLAN.md section 3
    forbids.
    """

    id: str
    nonce: str
    expires_at: int
    method: str
    state: str
    created_at: Optional[int] = None
    requester_login: Optional[str] = None
    requester_user_id: Optional[str] = None
    client_installation_id: Optional[str] = None
    client_label: Optional[str] = None
    client_key_version: Optional[int] = None
    public_key: Optional[str] = None
    fingerprint: Optional[str] = None
    host_id: Optional[str] = None
    host_display_name: Optional[str] = None
    server_message: Optional[str] = None

    @property
    def short_fingerprint(self) -> str:
        return short_fingerprint(self.fingerprint) if self.fingerprint else "unknown"

    @property
    def short_nonce(self) -> str:
        return self.nonce[:8] + "..." if len(self.nonce) > 8 else (self.nonce or "-")

    @property
    def approvable(self) -> bool:
        """Only a request with a verifiable client fingerprint may be approved."""

        return bool(self.fingerprint) and bool(self.nonce)

    @property
    def deniable(self) -> bool:
        return bool(self.nonce)

    def seconds_left(self, now: int) -> int:
        return int(self.expires_at) - int(now)

    def is_expired(self, now: int) -> bool:
        return self.seconds_left(now) <= 0

    def clock_label(self) -> str:
        try:
            return time.strftime("%H:%M:%S", time.localtime(int(self.expires_at)))
        except (OSError, ValueError, OverflowError):  # pragma: no cover - bad clock
            return "?"

    def describe(self, now: int) -> str:
        remaining = self.seconds_left(now)
        expiry = f"expired {-remaining}s ago" if remaining <= 0 else f"in {remaining}s"
        return (
            f"requester={self.requester_login or self.requester_user_id or 'unknown'} "
            f"install={self.client_label or self.client_installation_id or 'unknown'} "
            f"fingerprint={self.short_fingerprint} method={self.method} "
            f"nonce={self.short_nonce} expires {expiry}"
        )

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any], *, now: int) -> "PairCandidate":
        request_id = _pick(payload, "id", "request_id", "pair_request_id")
        if not isinstance(request_id, str) or not request_id:
            raise CompanionError("pair request payload has no id")
        nonce = _pick(payload, "nonce", "challenge", "challenge_nonce")
        if not isinstance(nonce, str):
            nonce = ""
        expires = _pick(payload, "expires_at", "expires")
        if expires is None:
            expires_in = _pick(payload, "expires_in")
            expires = now + int(expires_in) if expires_in is not None else 0
        try:
            expires_at = int(expires)
        except (TypeError, ValueError) as exc:
            raise CompanionError(
                f"pair request {request_id!r} has a non-numeric expires_at"
            ) from exc

        requester = _nested(payload, "requester")
        install = _nested(payload, "client_installation")
        public_key = _pick(install, "public_key", "key") or _pick(
            payload, "client_public_key", "public_key"
        )
        fingerprint = _pick(install, "fingerprint", "key_fingerprint") or _pick(
            payload, "client_key_fingerprint", "client_fingerprint", "fingerprint"
        )
        if not isinstance(fingerprint, str) or not fingerprint.strip():
            fingerprint = _derive_fingerprint(public_key)

        key_version = _pick(install, "key_version") or _pick(payload, "client_key_version")
        try:
            key_version_int = int(key_version) if key_version is not None else None
        except (TypeError, ValueError):
            key_version_int = None
        created = _pick(payload, "created_at")
        try:
            created_int = int(created) if created is not None else None
        except (TypeError, ValueError):
            created_int = None

        return cls(
            id=request_id,
            nonce=nonce,
            expires_at=expires_at,
            method=_as_text(_pick(payload, "method"), limit=32) or "unknown",
            state=_as_text(_pick(payload, "state"), limit=16) or "pending",
            created_at=created_int,
            requester_login=_as_text(
                _pick(requester, "login", "username", "account", "display_name")
                or _pick(payload, "requester_login", "requester_username", "account")
            ),
            requester_user_id=_as_text(
                _pick(requester, "id", "user_id") or _pick(payload, "requester_user_id"),
                limit=64,
            ),
            client_installation_id=_as_text(
                _pick(install, "id", "installation_id")
                or _pick(payload, "client_installation_id"),
                limit=64,
            ),
            client_label=_as_text(
                _pick(install, "label", "name", "display_name")
                or _pick(payload, "client_label", "client_name", "installation_name")
            ),
            client_key_version=key_version_int,
            public_key=public_key if isinstance(public_key, str) and public_key else None,
            fingerprint=(
                fingerprint
                if isinstance(fingerprint, str) and fingerprint.strip()
                else None
            ),
            host_id=_as_text(_pick(payload, "host_id")),
            host_display_name=_as_text(_pick(payload, "host_display_name")),
            server_message=(
                payload.get("canonical_message")
                if isinstance(payload.get("canonical_message"), str)
                else None
            ),
        )


def _derive_fingerprint(public_key: Any) -> Optional[str]:
    """SHA-256 of the client installation key, when the API exposes it."""

    if not isinstance(public_key, str) or not public_key:
        return None
    try:
        return identity.public_key_fingerprint(public_key)
    except (ValueError, TypeError):
        return None


def build_decision_proof(
    envelope: IdentityEnvelope,
    candidate: PairCandidate,
    decision: str,
) -> tuple[str, str]:
    """Return ``(canonical_message, proof_b64)`` for one decision.

    The message is rebuilt locally from the fields the human actually saw, then
    compared against the server copy when the API included one.  A mismatch
    aborts before anything is signed.
    """

    if decision not in identity.PAIR_DECISIONS:
        raise CompanionError(f"decision must be one of {identity.PAIR_DECISIONS}")
    if not candidate.nonce:
        raise ItemNotActionable(
            f"request {candidate.id} has no nonce; it cannot be signed"
        )
    expected = {
        "request_id": candidate.id,
        "nonce": candidate.nonce,
        "decision": decision,
        "expires_at": candidate.expires_at,
        "installation_id": envelope.installation_id,
        "host_id": envelope.host_id,
    }
    message = identity.decision_message(
        request_id=candidate.id,
        nonce=candidate.nonce,
        decision=decision,
        expires_at=candidate.expires_at,
        installation_id=envelope.installation_id,
        host_id=envelope.host_id,
    )
    assert_canonical_message(
        message,
        expected_type=identity.DECISION_MESSAGE_TYPE,
        expected=expected,
        required=("request_id", "nonce", "decision", "expires_at"),
    )
    if candidate.server_message:
        assert_canonical_message(
            candidate.server_message,
            expected_type=identity.DECISION_MESSAGE_TYPE,
            expected=expected,
        )
    proof = identity.sign_message(envelope.private_key, identity.message_bytes(message))
    return message, proof


# --------------------------------------------------------------------------- #
# HTTP client
# --------------------------------------------------------------------------- #


class KanadeApi:
    """Thin, strict client for the Kanade ``/v1`` control plane.

    * bearer token in the ``Authorization`` header only;
    * no redirect following, no proxy/``.netrc`` environment, TLS verified;
    * one automatic refresh + retry on ``401``;
    * responses are parsed into small values and never echoed raw.
    """

    def __init__(
        self,
        base_url: str,
        *,
        ca_bundle: Optional[str] = None,
        transport: Optional[httpx.BaseTransport] = None,
        allow_http_origin: Optional[str] = None,
        timeout: float = 10.0,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if allow_http_origin is not None:
            origin = _normalize_foundation_service_origin(base_url)
            if not origin.startswith("http://") or origin != allow_http_origin:
                raise CompanionError("HTTP consent must name the exact canonical HTTP origin")
            self.base_url = origin
        else:
            self.base_url = normalize_api_base_url(base_url)
        self._clock = clock or time.time
        self._tokens: Optional[Tokens] = None
        verify: Any = ca_bundle if ca_bundle else True
        self._client = httpx.Client(
            base_url=self.base_url,
            transport=transport,
            verify=verify,
            follow_redirects=False,
            timeout=httpx.Timeout(timeout, connect=min(timeout, 5.0)),
            trust_env=False,
            headers={
                "User-Agent": f"kanade-companion/{VERSION}",
                "Accept": "application/json",
            },
        )

    # -- lifecycle ---------------------------------------------------------- #

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "KanadeApi":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    # -- token plumbing ----------------------------------------------------- #

    @property
    def has_tokens(self) -> bool:
        return self._tokens is not None

    def set_tokens(self, tokens: Optional[Tokens]) -> None:
        self._tokens = tokens

    def clear_tokens(self) -> None:
        self._tokens = None

    def _now(self) -> int:
        return int(self._clock())

    def _authorization(self) -> str:
        tokens = self._tokens
        if tokens is None or not tokens.access_token:
            raise ReauthRequired("no access token in memory")
        if not tokens.usable(self._now()):
            self._refresh(force=True)
            tokens = self._tokens
            if tokens is None:  # pragma: no cover - refresh always sets tokens
                raise ReauthRequired("token refresh produced no tokens")
        return f"Bearer {tokens.access_token}"

    def _refresh(self, *, force: bool = False) -> None:
        tokens = self._tokens
        if tokens is None:
            raise ReauthRequired("no refresh token in memory")
        if not force and tokens.usable(self._now()):
            return
        try:
            response = self._raw(
                "POST", "/v1/auth/refresh", json={"refresh_token": tokens.refresh_token}
            )
        except KanadeTransportError as exc:
            raise ReauthRequired(f"refresh failed while offline ({exc})") from exc
        if response.status_code == 401 or response.status_code == 403:
            self._tokens = None
            raise ReauthRequired(
                "refresh was refused; re-authenticate with the installation key"
            )
        if response.status_code >= 500 or response.status_code == 429:
            raise KanadeTransportError(
                "token refresh is temporarily unavailable "
                f"(HTTP {response.status_code})"
            )
        if response.status_code != 200:
            self._tokens = None
            raise ReauthRequired(
                f"refresh was refused (HTTP {response.status_code}); re-authenticate "
                "with the installation key"
            )
        self._tokens = Tokens.from_payload(
            self._json_object(response), now=self._now()
        )

    # -- raw request helpers ------------------------------------------------ #

    def _raw(
        self,
        method: str,
        path: str,
        *,
        json: Optional[Mapping[str, Any]] = None,
        params: Optional[Mapping[str, Any]] = None,
        auth: bool = False,
    ) -> httpx.Response:
        headers: dict[str, str] = {}
        if auth:
            headers["Authorization"] = self._authorization()
        try:
            response = self._client.request(
                method, path, json=json, params=params, headers=headers
            )
        except httpx.TimeoutException as exc:
            raise KanadeTransportError("the API did not answer in time") from exc
        except httpx.HTTPError as exc:
            # Only the exception *type* is surfaced: httpx messages can contain
            # the full request URL and headers.
            raise KanadeTransportError(
                f"cannot reach the API ({type(exc).__name__})"
            ) from exc
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise KanadeTransportError("the API response was unreasonably large")
        return response

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: Optional[Mapping[str, Any]] = None,
        params: Optional[Mapping[str, Any]] = None,
        auth: bool = True,
        expected: Sequence[int] = (200,),
    ) -> httpx.Response:
        response = self._raw(method, path, json=json, params=params, auth=auth)
        if auth and response.status_code == 401:
            self._refresh(force=True)
            response = self._raw(method, path, json=json, params=params, auth=True)
        if response.status_code in expected:
            return response
        raise self._api_error(response)

    @staticmethod
    def _api_error(response: httpx.Response) -> KanadeApiError:
        code = f"http_{response.status_code}"
        detail = ""
        extra: dict[str, Any] = {}
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if isinstance(payload, Mapping):
            inner = payload.get("detail")
            if isinstance(inner, Mapping):
                code = str(inner.get("code") or code)
                detail = str(inner.get("message") or "")
                extra = {
                    key: value
                    for key, value in inner.items()
                    if key not in ("code", "message")
                }
            elif isinstance(inner, str) and inner:
                detail = inner
        return KanadeApiError(response.status_code, code, detail=detail, extra=extra)

    @staticmethod
    def _json_object(response: httpx.Response) -> Mapping[str, Any]:
        if response.status_code == 204 or not response.content:
            return {}
        try:
            payload = response.json()
        except ValueError as exc:
            raise CompanionError("the API returned a non-JSON body") from exc
        if not isinstance(payload, Mapping):
            raise CompanionError("the API returned a non-object JSON body")
        return payload

    @staticmethod
    def _unwrap(payload: Mapping[str, Any], *keys: str) -> Mapping[str, Any]:
        for key in keys:
            inner = payload.get(key)
            if isinstance(inner, Mapping):
                return inner
        return payload

    # -- authentication / enrollment --------------------------------------- #

    def login(self, login: str, password: str) -> Tokens:
        response = self._request(
            "POST",
            "/v1/auth/login",
            json={"login": login, "password": password},
            auth=False,
        )
        tokens = Tokens.from_payload(self._json_object(response), now=self._now())
        self._tokens = tokens
        return tokens

    def enroll_host(
        self,
        *,
        public_key: str,
        private_key: str,
        key_version: int = 1,
        label: Optional[str] = None,
    ) -> IdentityEnvelope:
        """Run ``installations/challenge`` + ``installations`` for role ``host``.

        ``private_key`` is passed in (never stored in a module global) and is only
        used to sign the challenge; it is returned inside the sealed envelope.
        """

        challenge_response = self._request(
            "POST",
            "/v1/installations/challenge",
            json={
                "role": "host",
                "public_key": public_key,
                "key_version": int(key_version),
                "label": label,
            },
        )
        payload = self._json_object(challenge_response)
        challenge_id = payload.get("challenge_id")
        message = payload.get("canonical_message")
        if not isinstance(challenge_id, str) or not challenge_id:
            raise CompanionError("challenge response has no challenge_id")
        if not isinstance(message, str) or not message:
            raise CompanionError("challenge response has no canonical_message")

        expected: dict[str, Any] = {
            "challenge_id": challenge_id,
            "public_key": public_key,
            "role": "host",
            "key_version": int(key_version),
        }
        if payload.get("nonce") is not None:
            expected["nonce"] = str(payload["nonce"])
        if payload.get("expires_at") is not None:
            try:
                expected["expires_at"] = int(payload["expires_at"])
            except (TypeError, ValueError) as exc:
                raise CompanionError("challenge expires_at is not an integer") from exc
        assert_canonical_message(
            message,
            expected_type=identity.ENROLLMENT_MESSAGE_TYPE,
            expected=expected,
            required=(
                "challenge_id",
                "nonce",
                "expires_at",
                "user_id",
                "role",
                "public_key",
                "key_version",
                "label",
            ),
        )
        proof = identity.sign_message(private_key, identity.message_bytes(message))
        # The real route answers 201 on a new installation and 200 when the same
        # active key is re-posted (``api.auth.create_installation``); both mean
        # "this key is enrolled", and the 200 case carries no tokens.
        enroll_response = self._request(
            "POST",
            "/v1/installations",
            json={"challenge_id": challenge_id, "proof": proof},
            expected=(200, 201),
        )
        enrolled = self._json_object(enroll_response)
        installation = self._unwrap(enrolled, "installation")
        installation_id = installation.get("id") or installation.get("installation_id")
        if not isinstance(installation_id, str) or not installation_id:
            raise CompanionError("enrollment response has no installation id")
        if isinstance(enrolled.get("tokens"), Mapping) or isinstance(
            enrolled.get("access_token"), str
        ):
            self._tokens = Tokens.from_payload(enrolled, now=self._now())
        else:
            # ``201`` always carries device tokens; a ``200`` replay of an already
            # active key carries none.  Dropping whatever token we hold (it is the
            # *user* token from ``/auth/login``, which is not device-bound) makes
            # the caller run the device-login flow, so ``POST /hosts`` cannot be
            # attempted with a token the API answers ``403 device_required`` for.
            self._tokens = None
        try:
            enrolled_version = int(installation.get("key_version") or key_version)
        except (TypeError, ValueError):
            enrolled_version = int(key_version)
        return IdentityEnvelope(
            installation_id=installation_id,
            public_key=public_key,
            private_key=private_key,
            api_base_url=self.base_url,
            created_at=self._now(),
            key_version=enrolled_version,
            role="host",
            label=label,
        )

    def device_login(
        self,
        *,
        installation_id: str,
        private_key: str,
        role: str = "host",
    ) -> Tokens:
        """Re-authenticate an existing installation without the account password."""

        challenge_response = self._request(
            "POST",
            "/v1/auth/device-challenge",
            json={"installation_id": installation_id},
            auth=False,
        )
        payload = self._json_object(challenge_response)
        challenge_id = payload.get("challenge_id")
        message = payload.get("canonical_message")
        if not isinstance(challenge_id, str) or not challenge_id:
            raise CompanionError("device challenge response has no challenge_id")
        if not isinstance(message, str) or not message:
            raise CompanionError("device challenge response has no canonical_message")
        expected: dict[str, Any] = {
            "challenge_id": challenge_id,
            "installation_id": installation_id,
            "role": role,
        }
        if payload.get("nonce") is not None:
            expected["nonce"] = str(payload["nonce"])
        if payload.get("expires_at") is not None:
            try:
                expected["expires_at"] = int(payload["expires_at"])
            except (TypeError, ValueError) as exc:
                raise CompanionError(
                    "device challenge expires_at is not an integer"
                ) from exc
        assert_canonical_message(
            message,
            expected_type=identity.DEVICE_LOGIN_MESSAGE_TYPE,
            expected=expected,
            required=("challenge_id", "nonce", "expires_at", "installation_id",
                      "user_id", "role"),
        )
        proof = identity.sign_message(private_key, identity.message_bytes(message))
        token_response = self._request(
            "POST",
            "/v1/auth/device-token",
            json={"challenge_id": challenge_id, "proof": proof},
            auth=False,
        )
        tokens = Tokens.from_payload(self._json_object(token_response), now=self._now())
        self._tokens = tokens
        return tokens

    # -- host management ---------------------------------------------------- #

    def register_host(self, display_name: str) -> Mapping[str, Any]:
        """``POST /hosts`` -> ``{host: {...}, device_code, device_code_formatted}``.

        The device code is a **sibling** of ``host``, not a member of it
        (``api.pairing.HostRegisteredOut``), and this is the only response that
        ever reveals it.  The returned mapping keeps that shape so the caller
        cannot silently lose the code by reading ``host`` alone.
        """

        response = self._request(
            "POST",
            "/v1/hosts",
            json={"display_name": display_name},
            expected=(200, 201),
        )
        payload = self._json_object(response)
        host = payload.get("host")
        if not isinstance(host, Mapping):
            raise CompanionError("host registration response has no host object")
        merged: dict[str, Any] = dict(host)
        for key in ("device_code", "device_code_formatted"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                merged[key] = value
        return merged

    def read_host(self, host_id: str) -> Mapping[str, Any]:
        """``GET /hosts/{id}`` -> ``HostOut`` (no device code: it is not revealed)."""

        response = self._request("GET", f"/v1/hosts/{_segment(host_id)}")
        return dict(self._unwrap(self._json_object(response), "host"))

    def rotate_device_code(self, host_id: str) -> Mapping[str, Any]:
        """``POST /hosts/{id}/code:rotate`` -> flat ``CodeRotatedOut`` payload."""

        response = self._request(
            "POST", f"/v1/hosts/{_segment(host_id)}/code:rotate", json={}
        )
        return dict(self._unwrap(self._json_object(response), "host"))

    def set_add_password(self, host_id: str, password: str) -> None:
        """``PUT /hosts/{id}/add-password``; the API never echoes the password."""

        self._request(
            "PUT",
            f"/v1/hosts/{_segment(host_id)}/add-password",
            json={"password": password},
            expected=(200, 204),
        )

    def heartbeat(self) -> Mapping[str, Any]:
        """``POST /installations/heartbeat`` keeps ``hosts.last_seen_at`` fresh."""

        response = self._request(
            "POST", "/v1/installations/heartbeat", json={}, expected=(200, 204)
        )
        return self._json_object(response)

    # -- pair requests ------------------------------------------------------ #

    def list_pair_requests(
        self, host_id: str, *, state: str = "pending"
    ) -> list[PairCandidate]:
        response = self._request(
            "GET",
            f"/v1/hosts/{_segment(host_id)}/pair-requests",
            params={"state": state},
        )
        payload = self._json_object(response)
        raw_items: Any = []
        for key in ("items", "requests", "pair_requests"):
            if isinstance(payload.get(key), list):
                raw_items = payload[key]
                break
        now = self._now()
        candidates: list[PairCandidate] = []
        for item in raw_items:
            if not isinstance(item, Mapping):
                continue
            try:
                candidate = PairCandidate.from_payload(item, now=now)
            except CompanionError:
                # One malformed row must never take the whole window down.
                continue
            if candidate.host_id and candidate.host_id != host_id:
                # Defensive: never sign for a request addressed to another host.
                continue
            candidates.append(candidate)
        candidates.sort(key=lambda candidate: (candidate.expires_at, candidate.id))
        return candidates

    def decide(
        self, request_id: str, *, decision: str, nonce: str, proof: str
    ) -> Mapping[str, Any]:
        response = self._request(
            "POST",
            f"/v1/pair-requests/{_segment(request_id)}/decision",
            json={"decision": decision, "nonce": nonce, "proof": proof},
        )
        return self._json_object(response)


def _segment(value: str) -> str:
    """Percent-encode one path segment (ids are UUIDs, but stay defensive)."""

    return quote(str(value), safe="")


# --------------------------------------------------------------------------- #
# Clocks
# --------------------------------------------------------------------------- #


class SystemClock:
    """Wall clock used by real runs.

    Poll and heartbeat deadlines are compared against this value, so a system
    clock jump can at worst delay one poll; it cannot make the loop spin.
    """

    def now(self) -> float:
        return time.time()


class FakeClock:
    """Controllable clock, so a whole waiting session runs without sleeping.

    Used by ``--status`` wiring and by the tests; it is part of the module
    because :class:`Companion` takes its clock by injection and the shipped
    progress guarantees (heartbeat cadence, backoff, expiry) should be
    exercisable against the same code that runs in production.
    """

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += max(0.0, float(seconds))


# --------------------------------------------------------------------------- #
# Console plumbing
# --------------------------------------------------------------------------- #


class Console(Protocol):  # pragma: no cover - structural typing only
    def write(self, text: str = "") -> None: ...

    def read_line(self, prompt: str) -> str: ...

    def read_secret(self, prompt: str) -> str: ...


class CommandsClosed(Exception):
    """stdin reached EOF, or an injected command source is exhausted."""


class TerminalConsole:
    """Real console: ``print`` for output, ``input``/``getpass`` for prompts."""

    def write(self, text: str = "") -> None:
        print(redact(text), flush=True)

    def read_line(self, prompt: str) -> str:
        try:
            return input(prompt)
        except EOFError:
            raise CommandsClosed from None

    def read_secret(self, prompt: str) -> str:
        try:
            return getpass.getpass(prompt)
        except EOFError:
            raise CommandsClosed from None


class CommandSource(Protocol):  # pragma: no cover - structural typing only
    def poll(self, timeout: float) -> Optional[str]:
        """Return the next typed line, or ``None`` when ``timeout`` elapsed."""


class ConsoleCommands:
    """Single-threaded, non-blocking line reader for the wait loop.

    One reader only: a background thread would race with ``getpass`` when the
    operator types commands and answers a password prompt in the same session.
    On Windows this uses ``msvcrt``; elsewhere it falls back to ``select``.
    Partial input is kept between calls so a line is never lost.
    """

    def __init__(self) -> None:
        self._chars: list[str] = []
        self._is_windows = os.name == "nt"

    def poll(self, timeout: float) -> Optional[str]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            if self._is_windows:
                line = self._poll_windows()
            else:  # pragma: no cover - exercised on POSIX terminals only
                line = self._poll_posix(deadline)
            if line is not None:
                return line
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.03)

    def _poll_windows(self) -> Optional[str]:  # pragma: no cover - needs a console
        import msvcrt

        while msvcrt.kbhit():
            char = msvcrt.getwch()
            if char in ("\r", "\n"):
                print()
                line = "".join(self._chars)
                self._chars.clear()
                return line
            if char == "\003":  # Ctrl+C
                raise KeyboardInterrupt
            if char == "\b":
                if self._chars:
                    self._chars.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            if char in ("\x00", "\xe0"):  # arrow / function key prefix
                msvcrt.getwch()
                continue
            self._chars.append(char)
            sys.stdout.write(char)
            sys.stdout.flush()
        return None

    def _poll_posix(self, deadline: float) -> Optional[str]:  # pragma: no cover
        import select

        remaining = max(0.0, deadline - time.monotonic())
        ready, _, _ = select.select([sys.stdin], [], [], remaining)
        if not ready:
            return None
        line = sys.stdin.readline()
        if line == "":
            raise CommandsClosed
        return redact(line.strip())


# Application
# --------------------------------------------------------------------------- #


@dataclass
class Environment:
    """Everything :class:`Companion` needs, injectable for tests."""

    api: KanadeApi
    store: IdentityStore
    console: Console
    commands: CommandSource
    clock: Any
    poll_interval: float = DEFAULT_POLL_INTERVAL
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL
    interactive: bool = True
    command_wait_cap: float = COMMAND_READ_CAP_SECONDS


@dataclass
class _Pending:
    """An action waiting for the operator to type ``yes``."""

    kind: str
    question: str
    candidate: Optional[PairCandidate] = None
    decision: Optional[str] = None


class Companion:
    """The host confirmation window (console TUI)."""

    def __init__(self, env: Environment) -> None:
        self.env = env
        self.api = env.api
        self.console = env.console
        self.clock = env.clock
        self.identity: Optional[IdentityEnvelope] = None
        self._last_view: Optional[str] = None
        self._last_candidates: list[PairCandidate] = []
        self._pending: Optional[_Pending] = None
        self._failures = 0
        # Set by run() before the loop starts; never read before that.
        self._next_poll = float("-inf")
        self._next_heartbeat = float("-inf")
        self._running = True
        self._heartbeat_warned = False

    # -- helpers ------------------------------------------------------------ #

    def now(self) -> int:
        return int(self.clock.now())

    def say(self, text: str = "") -> None:
        self.console.write(text)

    def _require_identity(self) -> IdentityEnvelope:
        if self.identity is None:
            raise CompanionError("not authenticated yet")
        return self.identity

    def _require_host_id(self) -> str:
        host_id = self._require_identity().host_id
        if not host_id:
            raise CompanionError(
                "the sealed identity has no host record; re-enroll with --force-enroll"
            )
        return host_id

    # -- bootstrap ---------------------------------------------------------- #

    def load_or_enroll(
        self,
        *,
        login: Optional[str] = None,
        display_name: Optional[str] = None,
        force_enroll: bool = False,
        allow_api_change: bool = False,
    ) -> IdentityEnvelope:
        """Load the sealed identity, or walk the first-run wizard."""

        store = self.env.store
        if store.exists() and not force_enroll:
            envelope = store.load()
            if urlsplit(envelope.api_base_url).scheme != urlsplit(self.api.base_url).scheme:
                raise CompanionError("sealed identities cannot change between HTTP and HTTPS; enroll a new identity")
            if envelope.api_base_url != self.api.base_url and not allow_api_change:
                raise CompanionError(
                    "this identity was enrolled for "
                    f"{envelope.api_base_url}, but the companion is pointed at "
                    f"{self.api.base_url}; refusing to sign for a different API "
                    "(pass --allow-api-change only after reviewing that change)"
                )
            self.identity = envelope
            return envelope
        if store.exists() and force_enroll:
            self.say(
                "Re-enrolling replaces the sealed identity at "
                f"{store.path}. Existing grants stay valid until revoked."
            )
            if not self.env.interactive:
                raise CompanionError("re-enrollment needs an interactive console")
            if not self._confirm("Replace the local identity?"):
                raise CompanionError("re-enrollment cancelled")
        return self._enroll(login=login, display_name=display_name)

    def _confirm(self, question: str) -> bool:
        """Ask a confirmation outside the command loop (enrollment only).

        Only a typed ``yes`` counts, matching every other state-changing action;
        the prompt says so, because a bare ``y`` would otherwise be a silent no.
        """

        answer = self.console.read_line(f"{question} Type 'yes' to confirm: ").strip().lower()
        return answer in _CONFIRMATIONS

    def _enroll(self, *, login: Optional[str], display_name: Optional[str]) -> IdentityEnvelope:
        if not self.env.interactive:
            raise CompanionError("enrollment needs an interactive console")
        account = login or self.console.read_line("Kanade login: ").strip()
        if not account:
            raise CompanionError("a login is required")
        password = self.console.read_secret("Kanade password: ")
        if not password:
            raise CompanionError("a password is required")
        try:
            self.api.login(account, password)
        finally:
            del password

        public_key, private_seed = identity.build_keypair()
        envelope = self.api.enroll_host(
            public_key=public_key,
            private_key=private_seed,
            key_version=1,
            label=_host_label(),
        )
        del private_seed
        envelope = replace(envelope, user_login=account)

        if not self.api.has_tokens:
            # Enrollment did not hand back tokens; authenticate as the device.
            self.api.device_login(
                installation_id=envelope.installation_id,
                private_key=envelope.private_key,
            )

        # Publish the identity before host registration: the recovery path may
        # have to sign a device challenge of its own if this process somehow
        # holds no tokens, and that needs the installation key.
        self.identity = envelope
        host = self._register_or_recover_host(display_name=display_name)
        host_id = host.get("id") or host.get("host_id")
        if not isinstance(host_id, str) or not host_id:
            raise CompanionError("host registration returned no host id")
        envelope = replace(
            envelope,
            host_id=host_id,
            host_display_name=str(host.get("display_name") or display_name or ""),
        )
        self.identity = envelope
        self.env.store.save(envelope)
        self._print_enrolled(envelope, host)
        self._offer_add_password()
        return envelope

    def _register_or_recover_host(
        self, *, display_name: Optional[str]
    ) -> Mapping[str, Any]:
        """Register this installation as a host, or recover an existing record.

        Registration reveals the device code exactly once, so a lost response
        must not create a second host row *or* invent a code:

        * ``409 host_exists`` -- an earlier attempt already created the row (the
          response was lost, or enrollment was re-run).  The API includes the
          ``host_id`` in the error detail; the row is read back and the operator
          is told to rotate the code, because the original code cannot be
          recovered.
        * anything else propagates: a real refusal (403, 5xx, network) is not
          silently converted into a half-registered host.
        """

        name = display_name or _host_label()
        if not self.api.has_tokens:
            # Reached outside the first-run wizard (e.g. a re-registration after a
            # restart): acquire a device token instead of failing deeper in the
            # client with an internal "no access token" error.
            self.ensure_tokens()
        try:
            return self.api.register_host(name)
        except KanadeApiError as exc:
            if exc.status != 409 or exc.code != "host_exists":
                raise
            host_id = exc.extra.get("host_id")
            if not isinstance(host_id, str) or not host_id:
                raise CompanionError(
                    "this installation is already registered as a host, but the API "
                    "did not return its id; check the account's host list"
                ) from exc
            self.say(
                "This installation is already registered as a host; "
                "recovering the existing record."
            )
            host = dict(self.api.read_host(host_id))
            host["recovered"] = True
            return host

    def _print_enrolled(self, envelope: IdentityEnvelope, host: Mapping[str, Any]) -> None:
        self.say("")
        self.say("This machine is now registered as a Kanade host.")
        self.say(f"  installation id : {envelope.installation_id}")
        self.say(f"  key fingerprint : {short_fingerprint(envelope.fingerprint)}")
        code = host.get("device_code_formatted") or host.get("device_code")
        if isinstance(code, str) and code:
            self.say(f"  device code     : {group_device_code(str(code))}")
            self.say("  Share this code with people you want to add. It is a locator,")
            self.say("  not a password, and you can rotate it at any time with 'c'.")
        elif host.get("recovered"):
            self.say("  device code     : unknown (recovered host record)")
            self.say("  The code is only revealed at registration. Rotate it with 'c'")
            self.say("  to get a fresh one before sharing this host.")
        self.say("")

    def _offer_add_password(self) -> None:
        self.say(
            "You can set an independent 'add device' password so a signed-in client "
            "can add this host without a prompt here."
        )
        self.say("It is not your account password and not a Sunshine PIN.")
        if not self.env.interactive:
            return
        answer = self.console.read_line(
            "Set an add-device password now? Type 'yes' or press Enter to skip: "
        )
        if answer.strip().lower() in _CONFIRMATIONS:
            self.set_add_password()
        else:
            self.say("Skipped. Type 'p' while the companion runs to set one later.")

    def ensure_tokens(self) -> None:
        """Make sure a usable access token exists, using the device flow if needed.

        A transport failure while probing the current token is reported to the
        caller rather than swallowed: the token might still be good, but the
        window must be able to say *why* it is not showing requests yet.
        """

        envelope = self._require_identity()
        if self.api.has_tokens:
            try:
                self.api.heartbeat()
                return
            except ReauthRequired:
                self.api.clear_tokens()
            except KanadeApiError as exc:
                if exc.status == 401:
                    self.api.clear_tokens()
                else:
                    return
        try:
            self.api.device_login(
                installation_id=envelope.installation_id,
                private_key=envelope.private_key,
            )
        except KanadeApiError as exc:
            if exc.status in (401, 403, 404):
                raise EnrollmentRejected(
                    "the API does not recognize this installation any more "
                    f"({exc.code}); re-enroll this host with --force-enroll"
                ) from exc
            raise

    # -- waiting loop ------------------------------------------------------- #

    def run(self) -> int:
        envelope = self._require_identity()
        self._require_host_id()
        now = self.clock.now()
        self._next_poll = now
        self._next_heartbeat = now
        # A cold start while offline must not abort the window: the operator may
        # be sitting in front of it waiting for a request, and the loop already
        # knows how to retry.  Only a *rejected* installation is fatal.
        try:
            self.ensure_tokens()
        except EnrollmentRejected:
            raise
        except (CompanionError, KanadeApiError, KanadeTransportError) as exc:
            self.say(f"Cannot reach Kanade yet ({exc}); will keep trying.")
            self._next_poll = now + max(self.env.poll_interval, 1.0)
        self.say(
            f"Waiting for pairing requests for "
            f"{envelope.host_display_name or envelope.host_id}."
        )
        self.say(
            "Commands: approve <n> | deny <n> | i <n> detail | r refresh | "
            "c rotate device code | p add-device password | s status | ? help | q quit"
        )
        while self._running:
            try:
                self._tick()
            except ReauthRequired:
                self._handle_reauth()
            except KanadeTransportError as exc:
                self._handle_transient(exc)
            except KanadeApiError as exc:
                if exc.retryable:
                    self._handle_transient(exc)
                else:
                    self.say(
                        f"The API refused the request: {exc.code}. "
                        "Fix the cause, then press r to retry (q quits)."
                    )
                    self._next_poll = self.clock.now() + max(self.env.poll_interval, 30.0)
            except EnrollmentRejected as exc:
                self.say(f"Cannot continue: {exc}")
                return 2
        self.say("")
        self.say("Companion closed. No token or password was written to disk.")
        return 0

    def _tick(self) -> None:
        now = self.clock.now()
        if now >= self._next_poll:
            # Advance the deadline before the call so a persistent failure cannot
            # hot-loop; ``_handle_transient`` replaces it with a real backoff.
            self._next_poll = now + self.env.poll_interval
            self.refresh_requests()
        if self.clock.now() >= self._next_heartbeat:
            self._next_heartbeat = self.clock.now() + self.env.heartbeat_interval
            self._heartbeat()
        # Cap the wait so typed commands are always noticed within a couple of
        # seconds, even when a backoff has pushed both deadlines far out.  A
        # long backoff must never make 'q' unresponsive.
        until_due = min(self._next_poll, self._next_heartbeat) - self.clock.now()
        timeout = min(self.env.command_wait_cap, max(0.05, until_due))
        try:
            line = self.env.commands.poll(timeout)
        except CommandsClosed:
            self._running = False
            return
        if line:
            self.dispatch(line)

    def _heartbeat(self) -> None:
        try:
            self.api.heartbeat()
            self._heartbeat_warned = False
        except ReauthRequired:
            raise
        except (KanadeApiError, KanadeTransportError) as exc:
            # A missed heartbeat is a liveness detail, not a reason to drop a
            # confirmation window the operator is watching.  Warn once.
            if not self._heartbeat_warned:
                self._heartbeat_warned = True
                self.say(f"Heartbeat failed ({exc}); will keep trying.")

    def _handle_transient(self, exc: Exception) -> None:
        self._failures = min(self._failures + 1, 6)
        delay = min(
            MAX_RETRY_BACKOFF_SECONDS,
            max(self.env.poll_interval, 1.0) * (2 ** (self._failures - 1)),
        )
        self.say(f"{exc} - retrying in {delay:.0f}s")
        # Only the poll is pushed out.  Heartbeats keep their own schedule, so a
        # failing poll list can never stretch the lease renewal window as well.
        self._next_poll = self.clock.now() + delay

    def _handle_reauth(self) -> None:
        self.say("Access token expired; re-authenticating with the installation key.")
        self.api.clear_tokens()
        try:
            self.ensure_tokens()
        except EnrollmentRejected:
            raise
        except (CompanionError, KanadeApiError, KanadeTransportError) as exc:
            self._handle_transient(CompanionError(str(exc)))
            return
        self._failures = 0
        self._next_poll = self.clock.now()

    def refresh_requests(self) -> None:
        candidates = self.api.list_pair_requests(self._require_host_id())
        self._failures = 0
        previous = {item.id for item in self._last_candidates}
        current = {item.id for item in candidates}
        self._last_candidates = list(candidates)
        if previous - current:
            self.say("(a request you were shown is no longer pending)")
        self.render(candidates)

    # -- rendering ---------------------------------------------------------- #

    def render(self, candidates: Sequence[PairCandidate]) -> None:
        now = self.now()
        lines: list[str] = []
        if not candidates:
            lines.append("No pending requests.")
        for index, candidate in enumerate(candidates, start=1):
            state = "expired" if candidate.is_expired(now) else "pending"
            lines.append(f"[{index}] {state}")
            lines.append(f"    requester  : {candidate.requester_login or 'unknown account'}")
            install = candidate.client_label or "unnamed install"
            if candidate.client_installation_id:
                install = f"{install} ({candidate.client_installation_id[:8]}...)"
            lines.append(f"    install    : {install}")
            lines.append(f"    fingerprint: {candidate.short_fingerprint}")
            lines.append(
                f"    method     : {candidate.method}   nonce: {candidate.short_nonce}"
            )
            left = candidate.seconds_left(now)
            if left <= 0:
                lines.append(f"    expires    : already expired ({-left}s ago)")
            else:
                lines.append(
                    f"    expires    : in {left}s at {candidate.clock_label()} local"
                )
            if not candidate.approvable:
                lines.append(
                    "    note       : the API sent no client fingerprint; "
                    "approval is refused, deny only"
                )
        key = self._view_key(candidates, now)
        if key != self._last_view:
            self._last_view = key
            self.say("")
            self.say("\n".join(lines))

    @staticmethod
    def _view_key(candidates: Sequence[PairCandidate], now: int) -> str:
        """Identity of a rendered list, deliberately excluding the countdown.

        Re-printing on every poll blinks the terminal and pushes the operator's
        own typing off screen.  Reprinting on a real change (new request, decided
        request, request crossing into expiry) keeps the window readable; the
        precise countdown is always available in ``i <n>``.
        """

        return "\n".join(
            "|".join(
                [
                    candidate.id,
                    candidate.nonce,
                    str(candidate.expires_at),
                    candidate.state,
                    candidate.fingerprint or "",
                    candidate.client_label or "",
                    candidate.requester_login or "",
                    "expired" if candidate.is_expired(now) else "pending",
                ]
            )
            for candidate in candidates
        )

    # -- command dispatch --------------------------------------------------- #

    def dispatch(self, line: str) -> None:
        text = redact(line).strip()
        if self._pending is not None:
            self._resolve_pending(text)
            return
        command, _, argument = text.partition(" ")
        command = command.strip().lower()
        argument = argument.strip()
        if command in ("q", "quit", "exit"):
            self._running = False
        elif command in ("?", "h", "help"):
            self.say(
                "approve <n>   approve request <n> (asks for 'yes')\n"
                "deny <n>      deny request <n> (asks for 'yes')\n"
                "i <n>         show full detail for request <n>\n"
                "r             poll now\n"
                "c             rotate the device code\n"
                "p             set or replace the add-device password\n"
                "s             show this host's identity summary\n"
                "q             quit"
            )
        elif command in ("r", "refresh"):
            self._next_poll = self.clock.now()
        elif command in ("s", "status", "info"):
            self.show_identity()
        elif command in ("c", "code"):
            self._ask_rotate()
        elif command in ("p", "password"):
            self.set_add_password()
        elif command in ("approve", "a"):
            self._ask_decision(argument, "approve")
        elif command in ("deny", "d"):
            self._ask_decision(argument, "deny")
        elif command in ("i", "detail"):
            self.show_detail(argument)
        elif command.isdigit():
            self.show_detail(command)
        else:
            self.say(f"unknown command {command!r}; type ? for help")

    def _select(self, argument: str) -> Optional[PairCandidate]:
        if not self._last_candidates:
            self.say("No requests are listed yet.")
            return None
        try:
            index = int(argument)
        except (TypeError, ValueError):
            self.say("Give the request number from the list, e.g. approve 1")
            return None
        if not 1 <= index <= len(self._last_candidates):
            self.say(f"There is no request [{index}].")
            return None
        return self._last_candidates[index - 1]

    # -- confirmation state machine ----------------------------------------- #

    def _ask(self, pending: _Pending) -> None:
        self._pending = pending
        self.say("")
        self.say(pending.question)
        self.say("Type 'yes' to confirm; anything else cancels.")

    def _resolve_pending(self, answer: str) -> None:
        pending = self._pending
        self._pending = None
        if pending is None:  # pragma: no cover - guarded by dispatch
            return
        if answer.strip().lower() not in _CONFIRMATIONS:
            self.say("Cancelled; nothing was signed and nothing was changed.")
            return
        if pending.kind == "decision" and pending.candidate is not None:
            self.execute_decision(pending.candidate, pending.decision or "deny")
        elif pending.kind == "rotate":
            self._rotate_device_code()
        else:  # pragma: no cover - no other pending kinds exist
            self.say("Nothing to do.")

    def _ask_decision(self, argument: str, decision: str) -> None:
        candidate = self._select(argument)
        if candidate is None:
            return
        if not candidate.nonce:
            self.say("This request has no nonce, so it cannot be signed. Nothing sent.")
            return
        if decision == "approve":
            if not candidate.approvable:
                self.say(
                    "Refusing to approve: the API did not provide this client's "
                    "installation fingerprint, so the request cannot be verified. "
                    "Use 'deny' or ask the client to request again."
                )
                return
            question = (
                f"Approve {candidate.requester_login or 'unknown account'} "
                f"({candidate.client_label or 'unnamed install'}, "
                f"fingerprint {candidate.short_fingerprint}) "
                f"to connect to this host?\n"
                "This is cloud authorization only: the first Sunshine stream still "
                "needs its native PIN."
            )
        else:
            question = (
                f"Deny {candidate.requester_login or 'unknown account'} "
                f"({candidate.client_label or 'unnamed install'})?"
            )
        self._ask(
            _Pending(kind="decision", question=question, candidate=candidate, decision=decision)
        )

    def _ask_rotate(self) -> None:
        self._ask(
            _Pending(
                kind="rotate",
                question=(
                    "Rotate the host device code? The old code stops working "
                    "immediately; existing grants are unaffected."
                ),
            )
        )

    # -- actions ------------------------------------------------------------ #

    def execute_decision(self, candidate: PairCandidate, decision: str) -> None:
        """Sign and submit one decision that the operator already confirmed."""

        envelope = self._require_identity()
        now = self.now()
        if candidate.is_expired(now):
            self.say(
                f"Request {candidate.id} expired {-candidate.seconds_left(now)}s ago; "
                "nothing was signed. Ask the requester to try again."
            )
            self.refresh_requests()
            return
        if decision == "approve" and not candidate.approvable:
            self.say("Refusing to approve a request without a fingerprint.")
            return
        message, proof = build_decision_proof(envelope, candidate, decision)
        del message  # never printed, never logged
        try:
            result = self.api.decide(
                candidate.id, decision=decision, nonce=candidate.nonce, proof=proof
            )
        except KanadeApiError as exc:
            if exc.status == 409:
                self.say(f"The request could not be decided: {exc.code}")
                self.refresh_requests()
                return
            raise
        finally:
            del proof
        state = result.get("state") if isinstance(result, Mapping) else None
        suffix = f" (state: {state})" if isinstance(state, str) and state else ""
        self.say(f"{'Approved' if decision == 'approve' else 'Denied'}{suffix}.")
        self.refresh_requests()

    def _rotate_device_code(self) -> None:
        host = self.api.rotate_device_code(self._require_host_id())
        code = host.get("device_code_formatted") or host.get("device_code")
        if isinstance(code, str) and code:
            self.say(f"New device code: {group_device_code(str(code))}")
            version = host.get("code_version")
            self.say(f"Code version   : {version if version is not None else '?'}")
        else:
            self.say("The API did not return a device code.")

    def set_add_password(self) -> None:
        if not self.env.interactive:
            self.say("Setting the add-device password needs an interactive console.")
            return
        self.say(
            "The add-device password lets a signed-in client add this host without a "
            "prompt here. It is never your account password, never a Sunshine PIN, "
            "and it is not stored on this machine."
        )
        first = self.console.read_secret("New add-device password: ")
        if not first:
            self.say("Empty password rejected.")
            return
        second = self.console.read_secret("Repeat add-device password: ")
        if first != second:
            del first, second
            self.say("The two passwords did not match.")
            return
        try:
            self.api.set_add_password(self._require_host_id(), first)
        finally:
            del first, second
        self.say("Add-device password updated.")

    # -- views -------------------------------------------------------------- #

    def show_detail(self, argument: str) -> None:
        candidate = self._select(argument)
        if candidate is None:
            return
        now = self.now()
        self.say("")
        self.say(f"request id : {candidate.id}")
        self.say(f"state      : {candidate.state}")
        self.say(f"method     : {candidate.method}")
        requester = candidate.requester_login or "unknown"
        if candidate.requester_user_id:
            requester = f"{requester} ({candidate.requester_user_id})"
        self.say(f"requester  : {requester}")
        install = candidate.client_label or "unnamed"
        if candidate.client_installation_id:
            install = f"{install} ({candidate.client_installation_id})"
        self.say(f"install    : {install}")
        self.say(f"fingerprint: {candidate.fingerprint or 'not provided by the API'}")
        self.say(f"nonce      : {candidate.nonce or 'not provided'}")
        self.say(
            f"expires_at : {candidate.expires_at} "
            f"({candidate.clock_label()} local, {candidate.seconds_left(now)}s left)"
        )

    def show_identity(self) -> None:
        envelope = self._require_identity()
        self.say("")
        self.say(f"api base url   : {envelope.api_base_url}")
        self.say(f"account        : {envelope.user_login or 'unknown'}")
        self.say(f"installation id: {envelope.installation_id}")
        self.say(f"key fingerprint: {short_fingerprint(envelope.fingerprint)}")
        self.say(f"host id        : {envelope.host_id}")
        self.say(f"host name      : {envelope.host_display_name}")
        self.say(f"sealed identity: {self.env.store.path}")

    # -- non-interactive status -------------------------------------------- #

    def status(self) -> int:
        """One-shot listing for ``--status``; no waiting, no prompts."""

        try:
            self.ensure_tokens()
        except EnrollmentRejected:
            raise
        except (CompanionError, KanadeApiError, KanadeTransportError) as exc:
            raise CompanionError(f"cannot list pending requests: {exc}") from exc
        candidates = self.api.list_pair_requests(self._require_host_id())
        self._last_candidates = list(candidates)
        now = self.now()
        if not candidates:
            self.say("No pending pairing requests.")
            return 0
        for index, candidate in enumerate(candidates, start=1):
            state = "expired" if candidate.is_expired(now) else "pending"
            self.say(f"[{index}] {state} {candidate.describe(now)}")
        return 0


def _host_label() -> str:
    """Default installation label: the machine name, clamped to the API limit.

    ``api.auth._MAX_LABEL_LEN`` is 64 (``persistence.identity.MAX_INSTALLATION_LABEL_LEN``);
    a longer label is rejected with ``422 invalid_label``, so the default must not
    exceed it or enrollment would fail on a machine with a long name.
    """

    name = os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or "kanade-host"
    return name[:MAX_HOST_LABEL_LEN]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m kanade.companion",
        allow_abbrev=False,
        description=(
            "Kanade host companion: confirm cloud pairing requests on this machine. "
            "Handles Kanade grants only; the Sunshine first-time PIN stays in the "
            "Foundation panel."
        ),
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get(API_URL_ENV, DEFAULT_API_URL),
        help=f"Kanade API base URL (default: ${API_URL_ENV} or {DEFAULT_API_URL})",
    )
    parser.add_argument(
        "--foundation-config",
        default=None,
        metavar="SUNSHINE.CONF",
        help=(
            "explicitly read kanade_enabled and kanade_service_url from a saved "
            "Foundation Core sunshine.conf (cannot be combined with --api-url or "
            f"${API_URL_ENV})"
        ),
    )
    parser.add_argument(
        "--ca-bundle",
        default=os.environ.get(CA_BUNDLE_ENV) or None,
        help=f"PEM bundle for a private CA (default: ${CA_BUNDLE_ENV})",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help=f"sealed-identity directory (default: ${STATE_DIR_ENV}, else a D: path)",
    )
    parser.add_argument(
        "--display-name",
        default=None,
        help="host display name used when registering this machine",
    )
    parser.add_argument("--login", default=None, help="prefill the Kanade account login")
    parser.add_argument("--allow-http-origin", metavar="ORIGIN",
                        help="allow unencrypted credentials only at this exact canonical HTTP origin")
    parser.add_argument(
        "--force-enroll",
        action="store_true",
        help="replace the sealed identity (new key, new installation record)",
    )
    parser.add_argument(
        "--allow-api-change",
        action="store_true",
        help="allow an existing identity to talk to a different API URL",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="print pending requests once and exit",
    )
    parser.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL)
    parser.add_argument(
        "--heartbeat-interval", type=float, default=DEFAULT_HEARTBEAT_INTERVAL
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    supplied_argv = list(sys.argv[1:] if argv is None else argv)
    args = _build_parser().parse_args(supplied_argv)
    try:
        foundation_config = Path(args.foundation_config) if args.foundation_config is not None else None
        api_url = args.api_url
        if foundation_config is not None:
            config_option_count = sum(
                arg == "--foundation-config"
                or arg.startswith("--foundation-config=")
                for arg in supplied_argv
            )
            if config_option_count != 1:
                raise CompanionError("--foundation-config may be specified only once")
            if any(arg == "--api-url" or arg.startswith("--api-url=") for arg in supplied_argv):
                raise CompanionError(
                    "--foundation-config cannot be combined with --api-url"
                )
            if os.environ.get(API_URL_ENV):
                raise CompanionError(
                    f"--foundation-config cannot be combined with {API_URL_ENV}"
                )
            api_url = None
        return run(
            api_url=api_url,
            allow_http_origin=args.allow_http_origin,
            foundation_config=foundation_config,
            state_dir=Path(args.state_dir) if args.state_dir else None,
            ca_bundle=args.ca_bundle,
            login=args.login,
            display_name=args.display_name,
            force_enroll=args.force_enroll,
            allow_api_change=args.allow_api_change,
            status_only=args.status,
            poll_interval=args.poll_interval,
            heartbeat_interval=args.heartbeat_interval,
        )
    except CompanionError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ncancelled", file=sys.stderr)
        return 130


def run(
    *,
    api_url: Optional[str] = None,
    allow_http_origin: Optional[str] = None,
    foundation_config: Optional[Path | str] = None,
    state_dir: Optional[Path] = None,
    ca_bundle: Optional[str] = None,
    login: Optional[str] = None,
    display_name: Optional[str] = None,
    force_enroll: bool = False,
    allow_api_change: bool = False,
    status_only: bool = False,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL,
    command_wait_cap: float = COMMAND_READ_CAP_SECONDS,
    console: Optional[Console] = None,
    transport: Optional[httpx.BaseTransport] = None,
    clock: Any = None,
    commands: Optional[CommandSource] = None,
    store: Optional[IdentityStore] = None,
) -> int:
    """Wire the real dependencies and run the window.

    Every collaborator is injectable so ``tests/test_companion.py`` can drive the
    whole flow with an ``httpx.MockTransport``, a fake clock and a scripted
    command source: no network, no database and no real DPAPI required.
    """

    # Foundation mode is opt-in and is a preflight-only settings source. Resolve
    # it before the sealed identity is opened and before any API object exists.
    if foundation_config is not None:
        if allow_api_change:
            raise CompanionError(
                "--allow-api-change is not allowed with --foundation-config; "
                "the saved API origin is authoritative"
            )
        if api_url is not None:
            raise CompanionError(
                "an explicit API URL cannot be combined with --foundation-config"
            )
        if os.environ.get(API_URL_ENV):
            raise CompanionError(
                f"{API_URL_ENV} cannot override --foundation-config"
            )
        resolved_api_url = load_foundation_companion_settings(
            foundation_config
        ).service_url
    else:
        resolved_api_url = (
            api_url
            if api_url is not None
            else os.environ.get(API_URL_ENV) or DEFAULT_API_URL
        )

    real_console = console if console is not None else TerminalConsole()
    try:
        scheme = urlsplit(resolved_api_url).scheme
    except ValueError:
        raise CompanionError("invalid API origin") from None
    if scheme == "http":
        legacy = False
        if foundation_config is None and allow_http_origin is None:
            try:
                legacy = _is_loopback_host(urlsplit(normalize_api_base_url(resolved_api_url)).hostname or "")
            except CompanionError:
                pass
        if not legacy:
            resolved_api_url = _normalize_foundation_service_origin(resolved_api_url)
            if allow_http_origin is None:
                if status_only or (console is None and not sys.stdin.isatty()):
                    raise CompanionError(f"HTTP requires --allow-http-origin {resolved_api_url}")
                try:
                    answer = real_console.read_line(
                        f"Send passwords, tokens and proofs unencrypted to {resolved_api_url}? Type 'yes': "
                    )
                except CommandsClosed:
                    answer = ""
                if answer.strip().lower() != "yes":
                    raise CompanionError("HTTP consent cancelled")
                allow_http_origin = resolved_api_url
            if allow_http_origin != resolved_api_url:
                raise CompanionError("HTTP consent does not match the target origin")
    elif allow_http_origin is not None:
        raise CompanionError("HTTP consent does not match the target origin")
    identity_store = store or IdentityStore(state_dir)
    active_clock = clock if clock is not None else SystemClock()
    api = KanadeApi(
        resolved_api_url,
        allow_http_origin=allow_http_origin,
        ca_bundle=ca_bundle,
        transport=transport,
        clock=active_clock.now,
    )
    env = Environment(
        api=api,
        store=identity_store,
        console=real_console,
        commands=commands if commands is not None else ConsoleCommands(),
        clock=active_clock,
        poll_interval=poll_interval,
        heartbeat_interval=heartbeat_interval,
        interactive=not status_only,
        command_wait_cap=command_wait_cap,
    )
    companion = Companion(env)
    try:
        companion.load_or_enroll(
            login=login,
            display_name=display_name,
            force_enroll=force_enroll,
            allow_api_change=allow_api_change,
        )
        if status_only:
            return companion.status()
        return companion.run()
    finally:
        api.close()


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
