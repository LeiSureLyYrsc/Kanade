"""Independent ICE issuance adapters: static STUN URL validation, coturn
secret-reference conventions, and the Cloudflare Realtime TURN issuance client.

This module is deliberately transport-shaped so the API lane can mix three
issuance modes behind one endpoint (KANADE-WEBUI.md section 2):

* **static STUN** -- :func:`validate_ice_url` / :func:`filter_urls_for_kind`
  enforce that a URL stored on a ``kind=stun`` row really is a STUN URL, so a
  static row can never smuggle a ``turn:`` URL past a closed Relay switch;
* **coturn** -- no new signing code here; the HMAC credentials are owned by
  :mod:`kanade.domain.turn` and this module only reuses its controlled secret
  reference conventions (``[A-Z0-9_]{1,48}`` names, minimum secret length);
* **Cloudflare Realtime TURN** -- :func:`issue_cloudflare` performs the single
  allowed upstream call and returns immutable, size-bounded credential groups.

Cloudflare secrets by controlled alias + version
-------------------------------------------------
A Cloudflare ``credential_ref`` is a *restricted alias*; the runtime resolves
``(ref, version)`` to an independent, namespaced environment pair::

    KANADE_CLOUDFLARE_TURN_<REF>_<VERSION>_ID      # TURN key ID, not a secret
    KANADE_CLOUDFLARE_TURN_<REF>_<VERSION>_BEARER  # that key's dedicated bearer

The ``KANADE_TURN_SECRET_*`` coturn namespace is never read here and a
Cloudflare bearer is never usable as a coturn HMAC key (and vice versa).
Key rotation is changing the stored ``version``: both env names are derived,
validated names only, so the API can never be turned into an arbitrary
environment-variable reader.

Fixed endpoint, bounded exchange, nothing logged
------------------------------------------------
The only URL ever contacted is the fixed HTTPS host
``rtc.live.cloudflare.com`` (path derived solely from the validated key ID).
The client uses :mod:`http.client` directly: no proxies, no redirect
following (any 3xx is a safe error), ``debuglevel`` pinned to 0, and no log
statements at all -- request headers, the key-ID-bearing URL, usernames and
response bodies are never written to any log, including under debug logging.
Timeouts, request/response sizes and group counts are hard bounds.  TTL is
fixed at the plan-mandated 600 seconds; the 86400-second vendor example is
never used.

Wire contract
-------------
The real Cloudflare response lists an unauthenticated STUN group first
(``{"urls": ["stun:stun.cloudflare.com:3478"]}``, ``urls`` sometimes a plain
string) and one or more TURN credential groups afterwards.  A group that
mixes STUN and TURN URLs is split.  :func:`issue_cloudflare` returns **only
the TURN groups** -- the API lane owns its independent static STUN config and
merges/deduplicates it itself -- and fails with ``cloudflare_no_turn`` when
the response carries no usable TURN group.  TURN groups without credentials
are malformed: an unauthenticated TURN URL is a relay that cannot be used.

No data plane
-------------
Nothing here opens media sockets or allocates relay candidates; it only
returns credential dictionaries for the API layer to authorize and deliver.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from kanade.domain import turn as turn_domain

__all__ = [
    "ProviderError",
    "CLOUDFLARE_TURN_API_HOST",
    "CLOUDFLARE_TURN_API_PATH_TEMPLATE",
    "CLOUDFLARE_CREDENTIAL_TTL_SECONDS",
    "CLOUDFLARE_REQUEST_TIMEOUT_SECONDS",
    "CLOUDFLARE_MAX_RESPONSE_BYTES",
    "CLOUDFLARE_MAX_ICE_GROUPS",
    "CLOUDFLARE_MAX_URLS_PER_GROUP",
    "CLOUDFLARE_ENV_PREFIX",
    "CLOUDFLARE_DEFAULT_STUN_URL",
    "KIND_SCHEMES",
    "ICE_URL_KINDS",
    "validate_ice_url",
    "filter_urls_for_kind",
    "cloudflare_env_pair",
    "cloudflare_configured",
    "issue_cloudflare",
]

# --------------------------------------------------------------------------- #
# Safe errors -- codes only, never secret-bearing messages
# --------------------------------------------------------------------------- #

ERR_PROVIDER_REF_INVALID = "cloudflare_ref_invalid"
ERR_PROVIDER_UNCONFIGURED = "cloudflare_unconfigured"
ERR_PROVIDER_KEY_INVALID = "cloudflare_key_invalid"
ERR_PROVIDER_UNAUTHORIZED = "cloudflare_unauthorized"
ERR_PROVIDER_RATE_LIMITED = "cloudflare_rate_limited"
ERR_PROVIDER_TIMEOUT = "cloudflare_timeout"
ERR_PROVIDER_UNAVAILABLE = "cloudflare_unavailable"
ERR_PROVIDER_MALFORMED = "cloudflare_malformed_response"
ERR_PROVIDER_NO_TURN = "cloudflare_no_turn"

#: Every code this module raises, for callers that map them to API errors.
PROVIDER_ERROR_CODES = frozenset(
    {
        ERR_PROVIDER_REF_INVALID,
        ERR_PROVIDER_UNCONFIGURED,
        ERR_PROVIDER_KEY_INVALID,
        ERR_PROVIDER_UNAUTHORIZED,
        ERR_PROVIDER_RATE_LIMITED,
        ERR_PROVIDER_TIMEOUT,
        ERR_PROVIDER_UNAVAILABLE,
        ERR_PROVIDER_MALFORMED,
        ERR_PROVIDER_NO_TURN,
    }
)


class ProviderError(Exception):
    """Refused or failed provider issuance.

    Carries only a stable machine-readable ``code``; the message is a static
    string that never interpolates key IDs, bearers, usernames, URLs or
    response bodies, so it is always safe to surface and to log.  Raises
    inside ``except`` blocks go through :func:`_fail`, which clears
    ``__context__`` entirely, so no secret-bearing exception chain is ever
    reachable from the error.
    """

    def __init__(self, code: str, http_status: int = 502) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(f"ICE provider error: {code}")


def _fail(code: str, http_status: int = 502) -> "ProviderError":
    """Raise a :class:`ProviderError` whose exception chain is fully scrubbed.

    Call this instead of ``raise ... from None`` inside an ``except`` block:
    ``from None`` only suppresses *display* of ``__context__`` -- the original
    (possibly secret-bearing) exception stays reachable on the raised error.
    Re-catching here and clearing ``__context__`` removes it for real.
    """

    try:
        raise ProviderError(code, http_status) from None
    except ProviderError as err:
        err.__context__ = None
        raise


# --------------------------------------------------------------------------- #
# Static URL validation by kind
# --------------------------------------------------------------------------- #

#: The only schemes a row of each kind may carry.  A ``kind=stun`` row that
#: sneaks in a ``turn:`` URL would bypass the Relay switch, so the sets are
#: disjoint and checked at every read boundary.
KIND_SCHEMES: Dict[str, frozenset] = {
    "stun": frozenset({"stun", "stuns"}),
    "turn": frozenset({"turn", "turns"}),
}

ICE_URL_KINDS = tuple(KIND_SCHEMES)

_HOST_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_IPV6_PART = re.compile(r"^[0-9a-fA-F:.]+$")
_PORT_PART = re.compile(r"^[0-9]{1,5}$")
_TRANSPORT_VALUE = re.compile(r"^[A-Za-z0-9._-]+$")
_TRANSPORT_PARAM = "transport"


def _valid_port(port_text: str) -> bool:
    if not _PORT_PART.fullmatch(port_text):
        return False
    value = int(port_text)
    return 1 <= value <= 65535  # port 0 and empty explicit ports are refused


def validate_ice_url(url: Any, kind: Any) -> bool:
    """Whether ``url`` is a syntactically safe ICE URL of exactly ``kind``.

    Returns a boolean and never raises: this is a *filter* for data crossing
    a trust boundary (static rows, provider responses), not a parser for
    user input that deserves a detailed rejection.

    Checks, conservatively:

    * scheme is one of the disjoint sets in :data:`KIND_SCHEMES` for ``kind``;
    * ASCII-only, no whitespace or NULs;
    * no userinfo (``user@host``) -- an ICE URL is ``scheme:host[:port]
      [?transport=...]`` and nothing else;
    * host is a plain hostname, or a bracketed IPv6 literal
      (``stun:[2001:db8::1]:3478``);
    * an explicit port is decimal, non-empty and within 1..65535 (port 0 is
      refused, as is a trailing ``:`` with no digits);
    * the only allowed query parameter is ``transport=<token>``; any other
      query is rejected, so no exotic parameter can ride along.
    """

    if not isinstance(url, str) or not url or not isinstance(kind, str):
        return False
    schemes = KIND_SCHEMES.get(kind.lower())
    if schemes is None:
        return False
    if len(url) > 512 or any(ch.isspace() for ch in url):
        return False
    try:
        url.encode("ascii")
    except UnicodeEncodeError:
        return False

    scheme, sep, rest = url.partition(":")
    if not sep or scheme.lower() not in schemes:
        return False

    authority, _, query = rest.partition("?")
    if not authority:
        return False
    if "@" in authority or "/" in authority or "\\" in authority:
        return False

    if authority.startswith("["):
        # Bracketed IPv6 literal: everything up to ']' is the address; only
        # an optional :port may follow.
        end = authority.find("]")
        if end == -1:
            return False
        inner = authority[1:end]
        if not inner or ":" not in inner or not _IPV6_PART.fullmatch(inner):
            return False
        remainder = authority[end + 1 :]
        if not remainder:
            port_text = ""
        elif remainder.startswith(":") and len(remainder) > 1:
            port_text = remainder[1:]
        else:
            return False  # "]", "]:" (empty port), or trailing junk
    else:
        host, colon, port_text = authority.rpartition(":")
        if not colon:
            host, port_text = authority, ""
        elif not port_text:
            return False  # trailing ":" is an empty explicit port
        # A bare (unbracketed) multi-colon address is not a valid hostname.
        if not _HOST_PART.fullmatch(host):
            return False

    if port_text and not _valid_port(port_text):
        return False

    if query:
        for param in query.split("&"):
            name, eq, value = param.partition("=")
            if not eq or name.lower() != _TRANSPORT_PARAM:
                return False
            if not value or not _TRANSPORT_VALUE.fullmatch(value):
                return False
    return True


def filter_urls_for_kind(urls: Iterable[Any], kind: str) -> List[str]:
    """Keep only the safe, kind-matching URLs, deduplicated, order preserved."""

    seen = set()
    kept: List[str] = []
    for url in urls or ():
        if not validate_ice_url(url, kind):
            continue
        if url in seen:
            continue
        seen.add(url)
        kept.append(url)
    return kept


# --------------------------------------------------------------------------- #
# Cloudflare alias + version -> independent namespaced pair
# --------------------------------------------------------------------------- #

#: Cloudflare credentials live in their own namespace, disjoint from coturn's
#: ``KANADE_TURN_SECRET_`` prefix, so the two kinds of secret can never be
#: cross-read (a Cloudflare bearer is not a coturn HMAC key).
CLOUDFLARE_ENV_PREFIX = "KANADE_CLOUDFLARE_TURN_"

_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9]{1,16}$")
_ENV_NAME_PATTERN = re.compile(r"^[A-Z0-9_]{1,128}$")
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

#: The fixed vendor endpoint (HTTPS only, no other host is ever contacted).
CLOUDFLARE_TURN_API_HOST = "rtc.live.cloudflare.com"
CLOUDFLARE_TURN_API_PATH_TEMPLATE = "/v1/turn/keys/{key_id}/credentials/generate-ice-servers"

#: Plan-mandated credential lifetime; the vendor's 86400s example is not used.
CLOUDFLARE_CREDENTIAL_TTL_SECONDS = 600

#: Hard bounds for the single bounded HTTPS exchange.
CLOUDFLARE_REQUEST_TIMEOUT_SECONDS = 10.0
CLOUDFLARE_MAX_RESPONSE_BYTES = 64 * 1024
CLOUDFLARE_MAX_ICE_GROUPS = 16
CLOUDFLARE_MAX_URLS_PER_GROUP = 32
_MAX_USERNAME_CHARS = 256
_MAX_CREDENTIAL_CHARS = 512

#: Documented default STUN fallback (KANADE-WEBUI.md section 3).
CLOUDFLARE_DEFAULT_STUN_URL = "stun:stun.cloudflare.com:3478"

# Transport seam: (host, path, headers, body, timeout) -> (status, headers, body).
# Tests inject a fake here; production uses the stdlib HTTPS transport below.
Transport = Callable[
    [str, str, Dict[str, str], bytes, float],
    Tuple[int, Dict[str, str], bytes],
]


def _normalize_version(version: Any) -> str:
    if not isinstance(version, str) or not _VERSION_PATTERN.fullmatch(version):
        raise ProviderError(ERR_PROVIDER_REF_INVALID, http_status=400) from None
    return version.upper()


def cloudflare_env_pair(ref: Any, version: Any) -> Tuple[str, str]:
    """Derive the two controlled env names for ``(ref, version)``.

    ``ref`` reuses the coturn lane's ``[A-Z0-9_]{1,48}`` reference validation
    (a *name*, never a value); ``version`` is ``[A-Za-z0-9]{1,16}`` normalized
    to upper case, so rotating a key means storing a new version string.
    """

    try:
        validated_ref = turn_domain.validate_secret_ref(ref)
    except Exception:
        _fail(ERR_PROVIDER_REF_INVALID, http_status=400)
    env_version = _normalize_version(version)
    id_name = f"{CLOUDFLARE_ENV_PREFIX}{validated_ref}_{env_version}_ID"
    bearer_name = f"{CLOUDFLARE_ENV_PREFIX}{validated_ref}_{env_version}_BEARER"
    # Defense in depth: only ever read derived, fully-controlled names.
    if not (_ENV_NAME_PATTERN.fullmatch(id_name) and _ENV_NAME_PATTERN.fullmatch(bearer_name)):
        raise ProviderError(ERR_PROVIDER_REF_INVALID, http_status=400) from None
    return id_name, bearer_name


def _resolve_pair(
    ref: Any,
    version: Any,
    *,
    environ: Optional[Dict[str, str]],
) -> Tuple[str, str]:
    """Read the key ID and bearer for a validated pair, without exposing them.

    The key ID is validated against a strict token pattern before it is ever
    placed into a request path (no URL injection), and the bearer must meet
    the same minimum length as coturn secrets.  Error messages name the env
    key only for the *missing* case -- a controlled name, like turn.py does.
    """

    id_name, bearer_name = cloudflare_env_pair(ref, version)

    def _get(name: str) -> Optional[str]:
        if environ is not None:
            return environ.get(name)
        import os

        return os.environ.get(name)

    key_id = _get(id_name)
    bearer = _get(bearer_name)
    if bearer is not None and len(bearer.encode("utf-8")) < turn_domain.MIN_SECRET_BYTES:
        bearer = None
    if key_id is None or bearer is None:
        raise ProviderError(ERR_PROVIDER_UNCONFIGURED, http_status=503) from None
    if not _KEY_ID_PATTERN.fullmatch(key_id):
        raise ProviderError(ERR_PROVIDER_KEY_INVALID, http_status=503) from None
    return key_id, bearer


def cloudflare_configured(ref: Any, version: Any) -> bool:
    """Whether both names of the ``(ref, version)`` pair are present and valid.

    Boolean only, like :func:`kanade.domain.turn.secret_is_configured`: the
    values are never returned, compared or logged.
    """

    try:
        _resolve_pair(ref, version, environ=None)
    except ProviderError:
        return False
    return True


# --------------------------------------------------------------------------- #
# The single bounded HTTPS exchange
# --------------------------------------------------------------------------- #


def _stdlib_transport(
    host: str,
    path: str,
    headers: Dict[str, str],
    body: bytes,
    timeout: float,
) -> Tuple[int, Dict[str, str], bytes]:
    """Direct stdlib HTTPS POST: no proxies, no redirects, no logging.

    :mod:`http.client` is used explicitly (not ``urllib``) so no proxy
    environment can reroute the request and no redirect is ever followed;
    any 3xx status is surfaced as a safe error by the caller.  ``debuglevel``
    is pinned to 0 on the connection, so headers and bodies cannot leak
    through debug output even if a caller (or a monkeypatched default) left
    the class-level flag set elsewhere.
    """

    if host != CLOUDFLARE_TURN_API_HOST:
        raise ProviderError(ERR_PROVIDER_UNAVAILABLE, http_status=502) from None
    connection = http.client.HTTPSConnection(host, timeout=timeout)
    connection.debuglevel = 0
    try:
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        payload = response.read(CLOUDFLARE_MAX_RESPONSE_BYTES + 1)
        return response.status, dict(response.getheaders()), payload
    except (socket.timeout, TimeoutError):
        _fail(ERR_PROVIDER_TIMEOUT, http_status=504)
    except (RecursionError, MemoryError):
        _fail(ERR_PROVIDER_MALFORMED, http_status=502)
    except Exception:
        # Never chain: a low-level error can embed headers or bodies.
        _fail(ERR_PROVIDER_UNAVAILABLE, http_status=502)
    finally:
        connection.close()


def _map_http_status(status: int) -> ProviderError:
    if status in (401, 403):
        return ProviderError(ERR_PROVIDER_UNAUTHORIZED, http_status=502)
    if status == 429:
        return ProviderError(ERR_PROVIDER_RATE_LIMITED, http_status=503)
    return ProviderError(ERR_PROVIDER_UNAVAILABLE, http_status=502)


def _optional_auth(group: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Validate optional ``username``/``credential``: str bounds if present."""

    username = group.get("username")
    credential = group.get("credential")
    for value, limit in ((username, _MAX_USERNAME_CHARS), (credential, _MAX_CREDENTIAL_CHARS)):
        if value is not None and (
            not isinstance(value, str) or len(value) > limit
        ):
            raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None
    return username, credential


def _group_urls(group: Dict[str, Any]) -> List[Any]:
    """Accept ``urls`` as either a single string or a list of strings."""

    urls = group.get("urls")
    if isinstance(urls, str):
        return [urls]
    if isinstance(urls, (list, tuple)):
        return list(urls)
    raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None


def _parse_ice_groups(payload: bytes) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Immutable, size-bounded parse of the vendor response.

    Accepts the real wire shape: an unauthenticated STUN group first (``urls``
    a string or a list, no ``username``/``credential``) and one or more TURN
    credential groups; a group mixing STUN and TURN URLs is split into its
    two parts.  Every URL must pass :func:`validate_ice_url` as its own kind,
    at least one URL per group must survive, and a TURN part is only valid
    with a non-empty ``username``/``credential`` pair -- an unauthenticated
    TURN URL is a relay that cannot be used.

    Returns ``(stun_groups, turn_groups)`` as fresh plain dicts; credentials
    are attached to turn groups only::

        stun_groups: [{"urls": (...)}]
        turn_groups: [{"urls": (...), "username": str, "credential": str}]
    """

    if len(payload) > CLOUDFLARE_MAX_RESPONSE_BYTES:
        raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail(ERR_PROVIDER_MALFORMED, http_status=502)
    if not isinstance(document, dict):
        raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None

    groups = document.get("iceServers")
    if not isinstance(groups, list) or not groups or len(groups) > CLOUDFLARE_MAX_ICE_GROUPS:
        raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None

    stun_groups: List[Dict[str, Any]] = []
    turn_groups: List[Dict[str, Any]] = []
    for group in groups:
        if not isinstance(group, dict):
            raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None
        username, credential = _optional_auth(group)
        raw_urls = _group_urls(group)
        if not raw_urls or len(raw_urls) > CLOUDFLARE_MAX_URLS_PER_GROUP:
            raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None

        stun_urls: List[str] = []
        turn_urls: List[str] = []
        seen = set()
        for url in raw_urls:
            if validate_ice_url(url, "stun"):
                bucket = stun_urls
            elif validate_ice_url(url, "turn"):
                bucket = turn_urls
            else:
                continue
            if url in seen:
                continue
            seen.add(url)
            bucket.append(url)

        if stun_urls:
            # Static discovery: credentials never ride on a STUN group.
            stun_groups.append({"urls": tuple(stun_urls)})
        if turn_urls:
            if not username or not credential:
                raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None
            turn_groups.append(
                {
                    "urls": tuple(turn_urls),
                    "username": username,
                    "credential": credential,
                }
            )
        if not stun_urls and not turn_urls:
            raise ProviderError(ERR_PROVIDER_MALFORMED, http_status=502) from None

    return stun_groups, turn_groups


def issue_cloudflare(
    ref: Any,
    version: Any,
    *,
    transport: Optional[Transport] = None,
    now: Optional[int] = None,
    environ: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Issue Cloudflare-signed **TURN** credential groups for ``(ref, version)``.

    Performs exactly one bounded HTTPS POST to the fixed vendor endpoint with
    ``ttl`` pinned to 600 seconds, validates the response with
    :func:`_parse_ice_groups`, and returns one dict per TURN credential
    group::

        {"urls": [...], "username": str, "credential": str, "expires_at": int}

    The provider's unauthenticated STUN group (and the STUN half of any mixed
    group) is validated but **not** returned: the API lane owns its
    independent static STUN configuration and merges/deduplicates it itself.
    A response with no usable TURN group raises ``cloudflare_no_turn``.

    ``expires_at`` is conservatively ``request start + 600`` because the
    vendor response carries no TTL (KANADE-WEBUI.md section 2).

    ``transport`` is the injection seam: tests supply a fake
    ``(host, path, headers, body, timeout) -> (status, headers, body)``
    callable; production uses the direct stdlib HTTPS transport.  No
    credential, key ID, URL or response body is ever logged, and every raised
    :class:`ProviderError` carries a stable ``code`` plus a secret-free
    message and a suppressed exception chain.
    """

    stamp = turn_domain.sessions_repo.now_seconds() if now is None else int(now)
    key_id, bearer = _resolve_pair(ref, version, environ=environ)

    path = CLOUDFLARE_TURN_API_PATH_TEMPLATE.format(key_id=key_id)
    body = json.dumps({"ttl": CLOUDFLARE_CREDENTIAL_TTL_SECONDS}).encode("ascii")
    headers = {
        "Authorization": f"Bearer {bearer}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    sender = _stdlib_transport if transport is None else transport

    try:
        status, _response_headers, payload = sender(
            CLOUDFLARE_TURN_API_HOST,
            path,
            headers,
            body,
            CLOUDFLARE_REQUEST_TIMEOUT_SECONDS,
        )
    except ProviderError:
        raise
    except (socket.timeout, TimeoutError):
        _fail(ERR_PROVIDER_TIMEOUT, http_status=504)
    except RecursionError:
        _fail(ERR_PROVIDER_MALFORMED, http_status=502)
    except Exception:
        # Never chain: a transport error may embed the secret-bearing
        # request or response in its text.
        _fail(ERR_PROVIDER_UNAVAILABLE, http_status=502)

    if status != 200:
        raise _map_http_status(status)

    _stun_groups, turn_groups = _parse_ice_groups(payload)
    if not turn_groups:
        raise ProviderError(ERR_PROVIDER_NO_TURN, http_status=502) from None

    expires_at = stamp + CLOUDFLARE_CREDENTIAL_TTL_SECONDS
    return [
        {
            "urls": list(group["urls"]),
            "username": group["username"],
            "credential": group["credential"],
            "expires_at": expires_at,
        }
        for group in turn_groups
    ]
