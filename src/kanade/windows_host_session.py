"""Windows host session adapter: offer preflight and host control-plane run.

Scope
-----
This module is the **host side** of one Kanade connection session:

* :class:`HostOfferPreflight` -- validated, side-effect-free offer inspection
  against one fixed client, one enrolled host, a VERIFIED Foundation provenance
  report and a live transport runtime.  The local Foundation target is fixed in
  code (loopback only, exactly the locked six ports), so it cannot be widened
  by configuration.  A refusal is a report, never a force-close: an offer this
  host declines is left to expire on the server.
* :class:`HostSessionOrchestrator` -- the control-plane run built on top of
  that preflight, for **one fresh offer**: one ``accept``, exactly one host
  ticket, one verified transport channel from an injected adapter, one
  ``activate`` signed over the channel's exporter, and a fail-closed local
  lease anchored on the **monotonic time the request started**.  The data plane
  is only started after the control plane reports **both** activations for this
  session *and* the adapter still reports the same live connection.  A session
  another run already accepted is never adopted, and an unknown accept outcome
  is diagnosed read-only and then fails closed; the caller supplies a UUID4
  ``run_id`` and only an ``offered`` snapshot is accepted.
* :class:`HostSessionControlApi` -- the production control-plane client
  (verified TLS, bearer in header, no redirects, bounded responses) with the
  write surface: ``accept``, ``tickets``, ``activate``, ``renew`` and
  ``DELETE``.  The read-only :class:`KanadeSessionApi` stays read-only.  Writes
  are sent at most once: a ``401`` here is a semantic refusal, not an expired
  token, and a refresh discards the old credential pair before it is sent.
* :func:`channel_binding_wire` and :func:`build_activation_proof` -- the
  canonical ``session-activation-v1`` encodings, byte-identical to what the
  server verifies.  The proof is built by
  :mod:`kanade.security.session_activation`, the same module the server uses.

What this module deliberately does **not** contain
--------------------------------------------------
The reviewed QUIC/TLS process/pipe transport is a separate component.  It is
injected through :class:`TransportSession`; this module never opens a socket,
never listens, never forwards media and never invents an exporter.  There is no
default, mock or "always ready" adapter: construction requires a real adapter
and a real ``start_data_plane`` callback.  Kanade itself only attests that two
participants agreed on one binding digest -- it cannot attest which transport
produced it, so the host independently checks the adapter's verified peer and
keeps its own monotonic deadline.

Failure behaviour
-----------------
A refusal before ``accept`` never mutates the session.  Any failure after
``accept`` (unverified/lost channel, activation rejection, stale or late
renewal, cancellation, session closed by the peer, a failing data-plane start)
releases the channel, best-effort ``DELETE``s the session and leaves the run in
a terminal state.

An **unknown** ``accept`` outcome is treated as "ownership not established": the
current session is read for diagnostics only, then the run fails closed with
:data:`OUTCOME_ACCEPT_AMBIGUOUS`.  It never mints a replacement ticket, never
re-sends the mutation and never closes the session, because
``session-activation-v1`` has no server-side run nonce and an ``active``
snapshot with no activation is equally consistent with a parallel host process
on the same installation.  The wrapper must therefore close its local sidecar
on **every** ``begin`` outcome (including success) and let the offer/lease reach
its TTL.  An ambiguous ``activate`` or ``renew`` likewise fails closed.

Secrets stay in memory and are never logged: no ticket, proof, binding, key or
exporter appears in an audit entry.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
import sys
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Mapping, Optional, Protocol, Sequence

from kanade.companion import (
    CompanionError,
    IdentityEnvelope,
    KanadeApi,
    KanadeApiError,
    KanadeTransportError,
    ReauthRequired,
    Tokens,
)
from kanade.security import identity as sec_identity
from kanade.security import session_activation as activation_format

__all__ = [
    "ACCEPT_IMPLEMENTED",
    "ACTIVATION_VERSION",
    "CHANNEL_BINDING_BYTES",
    "DEFAULT_MAX_LOCAL_LEASE_SECONDS",
    "DataPlaneContext",
    "DeviceAuthRead",
    "FOUNDATION_LOOPBACK_HOST",
    "FOUNDATION_PORTS",
    "HostControlPlane",
    "HostOfferPreflight",
    "HostRunFailed",
    "HostRunState",
    "HostSessionControlApi",
    "HostSessionOrchestrator",
    "HostSessionPolicy",
    "HostSessionStatus",
    "KanadeSessionApi",
    "MAX_SERVER_WINDOW_SECONDS",
    "MonotonicClock",
    "NoCurrentSession",
    "OfferRefused",
    "PreflightReport",
    "RuntimeReadiness",
    "SessionAdapterError",
    "SessionState",
    "SessionView",
    "SidecarProvenance",
    "SidecarReadiness",
    "SystemMonotonicClock",
    "TicketGrant",
    "TransportSession",
    "VerifiedChannel",
    "build_activation_proof",
    "channel_binding_wire",
    "participant_refusal",
    "provenance_refusal",
    "runtime_refusal",
    "session_window_refusal",
]

#: Host-side acceptance/activation **is** implemented in this revision.  The
#: data plane still requires an injected, reviewed transport adapter; see the
#: module docstring.
ACCEPT_IMPLEMENTED: bool = True

#: Only contract version 1 exists; it is also the signed ``version`` field.
ACTIVATION_VERSION: int = activation_format.ACTIVATION_MESSAGE_VERSION

#: A transport exporter digest is exactly 32 bytes (SHA-256 sized).
CHANNEL_BINDING_BYTES: int = activation_format.CHANNEL_BINDING_BYTES

#: Hard local cap measured from the monotonic request-start time.  Mirrors
#: ``agents/windows/kanade_win32/lease.py`` (lease 90 s, renew ~30 s) without
#: importing it: ``src/kanade`` must not depend on the separate agents tree.
DEFAULT_MAX_LOCAL_LEASE_SECONDS: float = 90.0

#: A trusted server window may never exceed this, even if a peer claims more.
MAX_SERVER_WINDOW_SECONDS: float = DEFAULT_MAX_LOCAL_LEASE_SECONDS

#: The one local Foundation target this host may ever dial: IPv4 loopback.
#: Fixed in code, not read from configuration, so a caller cannot widen it.
FOUNDATION_LOOPBACK_HOST: str = "127.0.0.1"

#: The locked GameStream port group (TCP 47989/47984/48010, UDP
#: 47998/47999/48000).  Management (47990) and the extra UDP port (48001) must
#: never appear; the set is exact, not a minimum.
FOUNDATION_PORTS: tuple[int, ...] = (47989, 47984, 48010, 47998, 47999, 48000)

#: A Foundation build identity is a SHA-256 digest: 64 lowercase hex chars.
_FOUNDATION_PIN_RE = re.compile(r"[0-9a-f]{64}")

#: A session id is an opaque UUID string; it is never written to the audit log.
_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")

#: A transport connection id is opaque but bounded; the adapter owns its form.
_CONNECTION_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")

# Refusal / report outcomes (machine readable, secret free).
OUTCOME_REJECTED = "offer_rejected"
OUTCOME_REQUEST_MISMATCH = "session_id_mismatch"
OUTCOME_WRONG_STATE = "offer_not_open"
OUTCOME_WRONG_ROLE = "role_mismatch"
OUTCOME_WRONG_HOST = "host_mismatch"
OUTCOME_WRONG_HOST_KEY = "host_key_rotated"
OUTCOME_WRONG_CLIENT = "client_mismatch"
OUTCOME_WRONG_CLIENT_KEY = "client_key_rotated"
OUTCOME_OFFER_EXPIRED = "offer_expired"
OUTCOME_LEASE_EXPIRED = "lease_expired"
OUTCOME_SIDECAR_UNVERIFIED = "sidecar_unverified"
OUTCOME_SIDECAR_FAULT = "sidecar_fault"
OUTCOME_PROVENANCE_MISMATCH = "provenance_mismatch"
OUTCOME_RUNTIME_UNAVAILABLE = "runtime_unavailable"
OUTCOME_PREFLIGHT_OK = "preflight_ok"
OUTCOME_ACCEPT_REFUSED = "accept_refused"
OUTCOME_ACCEPT_AMBIGUOUS = "accept_ambiguous"
OUTCOME_TICKET_INVALID = "ticket_invalid"
OUTCOME_CHANNEL_UNVERIFIED = "channel_unverified"
OUTCOME_CHANNEL_LOST = "channel_lost"
OUTCOME_CHANNEL_MISMATCH = "channel_mismatch"
OUTCOME_CHANNEL_WRONG_PEER = "channel_wrong_peer"
OUTCOME_CHANNEL_WRONG_PEER_KEY = "channel_wrong_peer_key"
OUTCOME_CHANNEL_WRONG_ROLE = "channel_wrong_role"
OUTCOME_ACTIVATION_INVALID = "activation_invalid"
OUTCOME_ACTIVATION_REFUSED = "activation_refused"
OUTCOME_LEASE_INVALID = "lease_invalid"
OUTCOME_LEASE_STALE = "lease_stale"
OUTCOME_RENEW_REFUSED = "renew_refused"
OUTCOME_RENEW_AMBIGUOUS = "renew_ambiguous"
OUTCOME_CLOSED_BY_CONTROL = "session_closed"
OUTCOME_DATA_PLANE_FAILED = "data_plane_failed"
OUTCOME_CANCELLED = "cancelled"


class SessionAdapterError(CompanionError):
    """Base class for expected adapter failures."""


class OfferRefused(SessionAdapterError):
    """The snapshot cannot describe this host's offer; nothing was sent."""


class HostRunFailed(SessionAdapterError):
    """A host control-plane run failed closed.

    ``outcome`` is one of the secret-free ``OUTCOME_*`` constants.  The run is
    already terminal and its channel/session cleanup has been attempted when
    this is raised.
    """

    def __init__(self, outcome: str, message: str = "") -> None:
        self.outcome = outcome
        super().__init__(message or outcome)


class ControlPlaneUnavailable(SessionAdapterError):
    """The API produced no response (connect/TLS/timeout); reads may retry."""


class EndpointUnsupported(SessionAdapterError):
    """The server does not implement the scoped recovery endpoint."""


class NoCurrentSession(SessionAdapterError):
    """The scoped endpoint reports no open session for this installation."""


# --------------------------------------------------------------------------- #
# Typed snapshot
# --------------------------------------------------------------------------- #


def _require_str(document: Mapping[str, Any], key: str, *, where: str) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value:
        raise SessionAdapterError(f"{where} is missing {key!r}")
    return value


def _require_int(document: Mapping[str, Any], key: str, *, where: str) -> int:
    value = document.get(key)
    if type(value) is not int:
        raise SessionAdapterError(f"{where} has a non-integer {key!r}")
    return value


def _optional_int(
    document: Mapping[str, Any], key: str, *, where: str
) -> Optional[int]:
    value = document.get(key)
    if value is None:
        return None
    if type(value) is not int:
        raise SessionAdapterError(f"{where} has a non-integer {key!r}")
    return value


@dataclass(frozen=True)
class SessionView:
    """Strict view of one session snapshot.

    ``server_time`` is mandatory because every deadline a consumer might want
    must be sized from the server's own clock reading, never from the local
    wall clock and never from receipt time.

    ``lease_until`` is ``None`` while a session is still only ``offered``:
    the real server sends ``"lease_until": null`` there, and treating that as a
    parse failure would break the online path before the host could accept.
    """

    session_id: str
    grant_id: str
    host_id: str
    host_installation_id: str
    client_installation_id: str
    host_key_version: int
    client_key_version: int
    state: str
    offered_until: int
    lease_until: Optional[int]
    closed_reason: Optional[str]
    server_time: int

    @property
    def is_offer_open(self) -> bool:
        return self.state == "offered" and self.offered_until > self.server_time

    @property
    def is_active(self) -> bool:
        return (
            self.state == "active"
            and self.lease_until is not None
            and int(self.lease_until) > self.server_time
        )

    @property
    def is_closed(self) -> bool:
        return self.state in ("closed", "expired") or self.closed_reason is not None

    @classmethod
    def from_payload(
        cls, payload: Mapping[str, Any], *, where: str = "session"
    ) -> "SessionView":
        if not isinstance(payload, Mapping):
            raise SessionAdapterError(f"{where} payload is not a JSON object")
        stamp = _require_int(payload, "server_time", where=where)
        if "session" in payload:
            inner = payload.get("session")
            if inner is not None and not isinstance(inner, Mapping):
                raise SessionAdapterError(f"{where} session is not a JSON object")
            document = inner if isinstance(inner, Mapping) else payload
        else:
            document = payload
        return cls(
            session_id=_require_str(document, "id", where=where),
            grant_id=_require_str(document, "grant_id", where=where),
            host_id=_require_str(document, "host_id", where=where),
            host_installation_id=_require_str(
                document, "host_installation_id", where=where
            ),
            client_installation_id=_require_str(
                document, "client_installation_id", where=where
            ),
            host_key_version=_require_int(document, "host_key_version", where=where),
            client_key_version=_require_int(
                document, "client_key_version", where=where
            ),
            state=_require_str(document, "state", where=where),
            offered_until=_require_int(document, "offered_until", where=where),
            lease_until=_optional_int(document, "lease_until", where=where),
            closed_reason=(
                document.get("closed_reason")
                if isinstance(document.get("closed_reason"), str)
                else None
            ),
            server_time=stamp,
        )


@dataclass(frozen=True)
class ActivationState:
    """The *common* activation snapshot returned by the server.

    Only booleans and timestamps: the server never echoes a binding, a ticket
    or a per-side value.  ``both_activated`` is the server's own summary; this
    adapter independently requires it to agree with the two sides, so a
    malformed or fabricated body cannot claim a connection is complete.
    """

    host_activated: bool
    client_activated: bool
    both_activated: bool
    host_activated_at: Optional[int]
    client_activated_at: Optional[int]

    @classmethod
    def from_payload(
        cls,
        payload: Any,
        *,
        where: str = "activation",
        server_time: Optional[int] = None,
    ) -> "ActivationState":
        if not isinstance(payload, Mapping):
            raise SessionAdapterError(f"{where} is not a JSON object")

        def side(name: str) -> tuple[bool, Optional[int]]:
            inner = payload.get(name)
            if not isinstance(inner, Mapping):
                raise SessionAdapterError(f"{where} is missing the {name!r} side")
            activated = inner.get("activated")
            if type(activated) is not bool:
                raise SessionAdapterError(f"{where} {name!r} activated is not a bool")
            stamp = inner.get("activated_at")
            if activated:
                if type(stamp) is not int or stamp <= 0:
                    raise SessionAdapterError(
                        f"{where} {name!r} has no activation timestamp"
                    )
                if server_time is not None and stamp > int(server_time):
                    # The server reads ``server_time`` after the commit, so an
                    # activation stamp in the future is not trustworthy.
                    raise SessionAdapterError(
                        f"{where} {name!r} activation timestamp is in the future"
                    )
            elif stamp is not None:
                raise SessionAdapterError(
                    f"{where} {name!r} is inactive but carries a timestamp"
                )
            return activated, stamp

        host, host_at = side("host")
        client, client_at = side("client")
        both = payload.get("both_activated")
        if type(both) is not bool:
            raise SessionAdapterError(f"{where} both_activated is not a bool")
        if both != (host and client):
            raise SessionAdapterError(
                f"{where} both_activated contradicts the per-side state"
            )
        return cls(
            host_activated=host,
            client_activated=client,
            both_activated=both,
            host_activated_at=host_at,
            client_activated_at=client_at,
        )


@dataclass(frozen=True)
class SessionState:
    """One authoritative session read: snapshot, caller role, activation."""

    view: SessionView
    role: str
    activation: ActivationState

    @classmethod
    def from_payload(
        cls, payload: Mapping[str, Any], *, where: str = "session"
    ) -> "SessionState":
        view = SessionView.from_payload(payload, where=where)
        role = _require_str(payload, "role", where=where)
        if role not in activation_format.ROLES:
            raise SessionAdapterError(f"{where} role is not a session role")
        activation = ActivationState.from_payload(
            payload.get("activation"), where=f"{where} activation", server_time=view.server_time
        )
        return cls(view=view, role=role, activation=activation)


@dataclass(frozen=True)
class Acceptance:
    """A successful ``accept``: the active snapshot plus the host ticket."""

    view: SessionView
    ticket: str
    role: str
    ticket_expires_at: int


@dataclass(frozen=True)
class TicketGrant:
    """A freshly minted, role-bound, single-use ticket."""

    ticket: str
    role: str
    expires_at: int
    session_id: str


# --------------------------------------------------------------------------- #
# Injectable seams
# --------------------------------------------------------------------------- #


class DeviceAuthRead(Protocol):
    """The read-only control-plane surface used by the preflight."""

    def read_session_view(self, session_id: str) -> SessionView: ...

    def read_current_session(self) -> SessionView:
        """Scoped ``GET /v1/sessions/current``.

        Raises :class:`NoCurrentSession` when the server reports idle and
        :class:`EndpointUnsupported` when the route does not exist.
        """


class HostControlPlane(DeviceAuthRead, Protocol):
    """The narrow write surface of one host run.

    Every method is at most once per run.  Implementations must use verified
    TLS and a bearer token in the header; nothing here carries a secret in a
    URL.
    """

    def accept(self, session_id: str) -> Acceptance: ...

    def mint_ticket(self, session_id: str) -> TicketGrant: ...

    def activate(
        self,
        session_id: str,
        *,
        ticket: str,
        channel_binding: bytes,
        proof: str,
    ) -> SessionState: ...

    def renew(self, session_id: str) -> SessionView: ...

    def close_session(self, session_id: str) -> None: ...

    def read_session_state(self, session_id: str) -> SessionState: ...

    def read_current_state(self) -> SessionState: ...


class SidecarReadiness(Protocol):
    def status(self) -> "SidecarProvenance": ...


class RuntimeReadiness(Protocol):
    """Liveness probe for the reviewed transport runtime.

    ``available`` must be a real, side-effect-free liveness check (for example
    "the fixed transport process/pipe is alive").  It must never be a mock that
    returns ``True`` unconditionally in a shipping build.
    """

    def available(self) -> bool: ...


class MonotonicClock(Protocol):
    """Monotonic clock seam.  Never wall-clock time."""

    def monotonic(self) -> float: ...


class SystemMonotonicClock:
    """Monotonic clock for lease arithmetic.

    On Windows this is ``GetTickCount64`` (milliseconds; includes suspend), the
    same clock the sidecar lease uses, so a sleep/resume cannot revive a lapsed
    deadline.  Other platforms use ``time.monotonic`` for isolated tests only.
    """

    def __init__(self) -> None:
        if sys.platform == "win32":
            import ctypes

            ticks = ctypes.WinDLL("kernel32", use_last_error=True).GetTickCount64
            ticks.argtypes = []
            ticks.restype = ctypes.c_uint64
            self._now = lambda: ticks() / 1000.0
        else:  # pragma: no cover - production is Windows
            self._now = time.monotonic

    def monotonic(self) -> float:
        return float(self._now())


@dataclass(frozen=True)
class VerifiedChannel:
    """One mutually authenticated transport connection, as seen by the adapter.

    The adapter -- the separate reviewed QUIC/TLS process/pipe component --
    constructs this **from the handshake**, never from configuration:

    * ``exporter`` is the 32-byte TLS exporter digest of exactly this
      connection (the same bytes the local activation proof binds);
    * ``peer_verified`` is ``True`` only after the peer certificate/key was
      verified by the transport;
    * ``peer_installation_id`` / ``peer_key_fingerprint`` identify the verified
      peer installation and its Ed25519 key;
    * ``connection_id`` is unique per connection and ``generation`` strictly
      increases per adapter, so a reconnect is detectable and cannot be
      mistaken for the connection the server recorded.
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

    def __post_init__(self) -> None:
        if not isinstance(self.exporter, (bytes, bytearray)) or len(
            self.exporter
        ) != CHANNEL_BINDING_BYTES:
            raise ValueError("a verified channel exporter is exactly 32 bytes")
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("channel generation must be a positive integer")


class TransportSession(Protocol):
    """The only data-plane seam this module may use.

    ``establish`` must not return until the peer is verified; it returns the
    channel the local activation proof binds.  ``verified`` returns the
    *current* live channel, or ``None`` when the transport was lost or is no
    longer verified.  ``release`` is idempotent and must tear the channel down.
    """

    def establish(self, *, session_id: str, run_id: str) -> VerifiedChannel: ...

    def verified(self) -> Optional[VerifiedChannel]: ...

    def release(self) -> None: ...


@dataclass(frozen=True)
class SidecarProvenance:
    """Host-side readiness attestation for the preflight decision.

    ``verification`` must be exactly ``"verified"``.  ``foundation_pin_sha256``
    is the operator-pinned Foundation build identity and must be a canonical
    SHA-256 digest.  ``bind_host``/``bind_ports`` report the local Foundation
    target the sidecar would dial; they are compared against the module
    constants (:data:`FOUNDATION_LOOPBACK_HOST`, :data:`FOUNDATION_PORTS`), not
    against anything caller-supplied, so an attestation naming another address
    or an extra port refuses.
    """

    verification: str
    ready: bool
    foundation_pin_sha256: str
    bind_host: str
    bind_ports: tuple[int, ...]


@dataclass(frozen=True)
class HostSessionPolicy:
    """The single client this host accepts, plus the pinned Foundation build.

    Exactly one client installation is supported: an offer from any other
    installation, key version or fingerprint is refused before anything else is
    considered.

    The *local Foundation target* is deliberately **not** a policy field.  A
    configurable host/port set could be widened by whoever constructs the
    policy, so the loopback address and the six-port group are fixed in code
    (:data:`FOUNDATION_LOOPBACK_HOST`, :data:`FOUNDATION_PORTS`) and only ever
    compared against them.  ``foundation_pin_sha256`` must be a real canonical
    SHA-256 digest; anything else is rejected at construction time rather than
    silently comparing two arbitrary strings.
    """

    client_installation_id: str
    client_key_fingerprint: str
    client_key_version: int
    foundation_pin_sha256: str
    max_audit_entries: int = 32

    def __post_init__(self) -> None:
        if not isinstance(self.client_installation_id, str) or not (
            self.client_installation_id
        ):
            raise ValueError("client_installation_id is required")
        if not isinstance(self.client_key_version, int) or isinstance(
            self.client_key_version, bool
        ):
            raise ValueError("client_key_version must be an integer")
        fingerprint = str(self.client_key_fingerprint or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", fingerprint):
            raise ValueError("client_key_fingerprint must be a SHA-256 digest")
        pin = str(self.foundation_pin_sha256 or "").strip().lower()
        if not _FOUNDATION_PIN_RE.fullmatch(pin):
            raise ValueError(
                "foundation_pin_sha256 must be 64 lowercase hex characters"
            )
        if not isinstance(self.max_audit_entries, int) or self.max_audit_entries < 1:
            raise ValueError("max_audit_entries must be a positive integer")

    @property
    def normalized_fingerprint(self) -> str:
        return str(self.client_key_fingerprint).strip().lower()

    @property
    def normalized_pin(self) -> str:
        return str(self.foundation_pin_sha256).strip().lower()


# --------------------------------------------------------------------------- #
# Canonical activation encodings (shared with the server's format module)
# --------------------------------------------------------------------------- #


def channel_binding_wire(raw: bytes) -> str:
    """Strict unpadded base64url spelling of a 32 byte exporter digest.

    This is the only spelling the server accepts, so it is produced *and*
    round-tripped through the server's own strict decoder; a value that cannot
    be spelled canonically fails here rather than on the wire.
    """

    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise SessionAdapterError("channel binding must be raw bytes")
    material = bytes(raw)
    if len(material) != CHANNEL_BINDING_BYTES:
        raise SessionAdapterError("channel binding must be exactly 32 bytes")
    wire = base64.urlsafe_b64encode(material).rstrip(b"=").decode("ascii")
    if activation_format.channel_binding_hex(wire) != material.hex():
        raise SessionAdapterError("channel binding is not canonically encodable")
    return wire


def build_activation_proof(
    envelope: IdentityEnvelope,
    *,
    view: SessionView,
    ticket: str,
    channel_binding: bytes,
) -> tuple[str, str]:
    """Build and sign the canonical ``session-activation-v1`` message.

    Returns ``(message, proof)``.  Every identity field comes from the
    authoritative snapshot -- never from request input -- and the message is
    built by :mod:`kanade.security.session_activation`, the same module the
    server uses, so client and server cannot drift.

    The ticket appears only as its SHA-256 digest inside the signature.
    """

    if view.host_installation_id != envelope.installation_id:
        raise SessionAdapterError("snapshot names a different host installation")
    if int(view.host_key_version) != int(envelope.key_version):
        raise SessionAdapterError("snapshot host key version does not match identity")
    if not isinstance(ticket, str) or not ticket:
        raise SessionAdapterError("ticket is required to sign an activation")

    binding_hex = activation_format.channel_binding_hex(
        channel_binding_wire(channel_binding)
    )
    ticket_sha256 = hashlib.sha256(ticket.encode("utf-8")).hexdigest()
    message = activation_format.activation_message(
        session_id=view.session_id,
        role="host",
        client_installation_id=view.client_installation_id,
        host_installation_id=view.host_installation_id,
        client_key_version=int(view.client_key_version),
        host_key_version=int(view.host_key_version),
        ticket_sha256=ticket_sha256,
        channel_binding=binding_hex,
    )
    proof = sec_identity.sign_message(
        envelope.private_key, sec_identity.message_bytes(message)
    )
    return message, proof


# --------------------------------------------------------------------------- #
# Shared strict checks (preflight and orchestrator use the same code)
# --------------------------------------------------------------------------- #


def participant_refusal(
    policy: HostSessionPolicy,
    identity: IdentityEnvelope,
    view: SessionView,
    *,
    expected_states: tuple[str, ...] = ("offered",),
) -> Optional[str]:
    """Exact participant/role/key-version check for one fixed host.

    The client key *fingerprint* is enforced at the transport seam
    (:class:`VerifiedChannel`), because the session snapshot carries only the
    client installation id and key version; the server independently verifies
    the client's Ed25519 activation proof against its registered key.
    """

    if view.is_closed:
        # A settled session is never merely "the wrong state": report it as
        # closed so a caller does not retry an offer that can never reopen.
        return OUTCOME_CLOSED_BY_CONTROL
    if view.state not in expected_states:
        return OUTCOME_WRONG_STATE
    if view.host_installation_id != identity.installation_id:
        return OUTCOME_WRONG_HOST
    if identity.host_id and view.host_id != identity.host_id:
        return OUTCOME_WRONG_HOST
    if int(view.host_key_version) != int(identity.key_version):
        return OUTCOME_WRONG_HOST_KEY
    if view.client_installation_id != policy.client_installation_id:
        return OUTCOME_WRONG_CLIENT
    if int(view.client_key_version) != int(policy.client_key_version):
        return OUTCOME_WRONG_CLIENT_KEY
    return None


def session_window_refusal(view: SessionView) -> Optional[str]:
    """``None`` when the snapshot's own window (offer or lease) is still open.

    The check follows the *actual* state, not a caller's expectation: an
    offered session is judged by ``offered_until`` and an active one by
    ``lease_until``.  A closed session is reported as closed.
    """

    if view.is_closed:
        return OUTCOME_CLOSED_BY_CONTROL
    if view.state == "offered":
        return None if view.is_offer_open else OUTCOME_OFFER_EXPIRED
    if view.state == "active":
        return None if view.is_active else OUTCOME_LEASE_EXPIRED
    return OUTCOME_WRONG_STATE


def provenance_refusal(
    policy: HostSessionPolicy, status: SidecarProvenance
) -> Optional[str]:
    """Sidecar must attest VERIFIED for the pinned build and the fixed target.

    The address and port group are compared against the module constants,
    never against policy -- a caller cannot widen them.  Exact set equality is
    required, so an extra port (the management port 47990 or UDP 48001) or a
    missing one refuses just as a substitution does.
    """

    if not status.ready or status.verification != "verified":
        return OUTCOME_SIDECAR_UNVERIFIED
    if not _FOUNDATION_PIN_RE.fullmatch(
        str(status.foundation_pin_sha256).strip().lower()
    ):
        return OUTCOME_PROVENANCE_MISMATCH
    if not hmac.compare_digest(
        str(status.foundation_pin_sha256).strip().lower(),
        policy.normalized_pin,
    ):
        return OUTCOME_PROVENANCE_MISMATCH
    if status.bind_host != FOUNDATION_LOOPBACK_HOST:
        return OUTCOME_PROVENANCE_MISMATCH
    try:
        ports = tuple(int(port) for port in status.bind_ports)
    except (TypeError, ValueError):
        return OUTCOME_PROVENANCE_MISMATCH
    if sorted(ports) != sorted(FOUNDATION_PORTS):
        return OUTCOME_PROVENANCE_MISMATCH
    return None


def runtime_refusal(runtime: RuntimeReadiness) -> Optional[str]:
    """Probe the real transport runtime; a fault is indistinguishable from down."""

    try:
        available = bool(runtime.available())
    except Exception:  # noqa: BLE001 - a faulting runtime is unavailable
        return OUTCOME_RUNTIME_UNAVAILABLE
    return None if available else OUTCOME_RUNTIME_UNAVAILABLE


def _id_tag(value: str) -> str:
    """Short, non-reversible tag for logs: a digest prefix, never the raw id."""

    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


def _safe_reason(value: str) -> str:
    text = str(value or "").strip()
    return text if re.fullmatch(r"[A-Za-z0-9._-]{1,32}", text) else "cancelled"


#: Canonical UUID4 text: version nibble 4, variant nibble 8/9/a/b.
_UUID4_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)


def _run_id_or_refuse(run_id: Any) -> str:
    """Validate a caller-supplied run id as canonical lowercase UUID4 text.

    The transport process/pipe is keyed on this value, so the host wrapper --
    not this module -- generates it, and it must be a canonical UUID4 (not an
    arbitrary token) so the transport lane can derive its pipe name without
    two spellings naming the same run.
    """

    if not isinstance(run_id, str) or not _UUID4_RE.fullmatch(run_id):
        raise OfferRefused(
            "run id must be a canonical lowercase UUID4 supplied by the caller"
        )
    return run_id


# --------------------------------------------------------------------------- #
# Preflight
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PreflightReport:
    """Result of a side-effect-free offer inspection.

    ``acceptable`` says only that this host would be *able* to consider the
    offer (or, with ``require_offered=False``, to reconcile an already accepted
    one).  It is never an acceptance by itself.
    """

    acceptable: bool
    outcome: Optional[str]
    session: Optional[SessionView]
    audit: tuple[str, ...] = ()

    @property
    def refused(self) -> bool:
        return not self.acceptable


class HostOfferPreflight:
    """Validate an offer for this host without changing any state.

    Order of checks: authoritative read -> fixed identity scope -> offer/lease
    window -> sidecar readiness -> Foundation provenance -> runtime liveness.
    Each failure produces a report and stops; nothing is closed, accepted or
    sent.  A transport failure propagates so the caller can retry the *read*
    while the offer window lasts.
    """

    def __init__(
        self,
        policy: HostSessionPolicy,
        identity_env: IdentityEnvelope,
        http: DeviceAuthRead,
        sidecar: SidecarReadiness,
        runtime: RuntimeReadiness,
        *,
        audit_sink: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.policy = policy
        self.identity = identity_env
        self.http = http
        self.sidecar = sidecar
        self.runtime = runtime
        self._sink = audit_sink
        self._audit: list[str] = []

    # -- introspection ------------------------------------------------------ #

    @property
    def audit(self) -> tuple[str, ...]:
        return tuple(self._audit)

    def _note(self, text: str) -> None:
        self._audit.append(text)
        if len(self._audit) > self.policy.max_audit_entries:
            del self._audit[: len(self._audit) - self.policy.max_audit_entries]
        if self._sink is not None:
            self._sink(text)

    # -- the only public operation ------------------------------------------ #

    def inspect(
        self, session_id: str, *, require_offered: bool = True
    ) -> PreflightReport:
        """Read-only inspection of one session.

        ``require_offered`` is the normal offer path.  With ``False`` the same
        strict identity/provenance/runtime checks apply to an already *active*
        session, which is how a run reconciles an ``accept`` whose response was
        lost without re-sending the mutation.
        """

        if not isinstance(session_id, str) or not _SESSION_ID_RE.fullmatch(
            session_id
        ):
            raise OfferRefused("session id is required and must be opaque")

        view = self.http.read_session_view(session_id)
        # The audit never carries a raw identifier: only a short digest prefix.
        self._note(f"offer read: session={_id_tag(view.session_id)}")

        # The response must describe the session that was requested before any
        # other judgement is made; a mismatched body is not "some other offer",
        # it is unusable.
        if view.session_id != session_id:
            return self._refuse(OUTCOME_REQUEST_MISMATCH, view)

        expected = ("offered",) if require_offered else ("offered", "active")
        refusal = participant_refusal(
            self.policy, self.identity, view, expected_states=expected
        )
        if refusal is None:
            refusal = session_window_refusal(view)
        if refusal is not None:
            return self._refuse(refusal, view)
        provenance = self._provenance_refusal()
        if provenance is not None:
            return self._refuse(provenance, view)
        runtime = runtime_refusal(self.runtime)
        if runtime is not None:
            return self._refuse(runtime, view)

        self._note("preflight complete")
        return PreflightReport(
            acceptable=True,
            outcome=OUTCOME_PREFLIGHT_OK,
            session=view,
            audit=self.audit,
        )

    # -- checks ------------------------------------------------------------- #

    def _provenance_refusal(self) -> Optional[str]:
        try:
            status = self.sidecar.status()
        except Exception:  # noqa: BLE001 - any readiness fault is a refusal
            self._note("sidecar readiness probe failed")
            return OUTCOME_SIDECAR_FAULT
        return provenance_refusal(self.policy, status)

    def _refuse(self, outcome: str, view: SessionView) -> PreflightReport:
        # Refusal is a report only: the offer is left to expire on the server.
        self._note(f"offer refused: {outcome}")
        return PreflightReport(
            acceptable=False, outcome=outcome, session=view, audit=self.audit
        )


# --------------------------------------------------------------------------- #
# Host control-plane run
# --------------------------------------------------------------------------- #


class HostRunState(Enum):
    IDLE = "idle"
    PREFLIGHT_OK = "preflight_ok"
    ACCEPTED = "accepted"
    CHANNEL_READY = "channel_ready"
    AWAITING_PEER = "awaiting_peer"
    READY = "ready"
    REFUSED = "refused"
    CLOSED = "closed"
    FAILED = "failed"


_TERMINAL = frozenset(
    {HostRunState.REFUSED, HostRunState.CLOSED, HostRunState.FAILED}
)
_RUNNING = frozenset(
    {
        HostRunState.ACCEPTED,
        HostRunState.CHANNEL_READY,
        HostRunState.AWAITING_PEER,
        HostRunState.READY,
    }
)


@dataclass(frozen=True)
class DataPlaneContext:
    """What the data-plane callback may rely on when it is started.

    The exporter itself is **not** handed over: the transport already owns it,
    and the callback is expected to use the channel the adapter opened.
    """

    session_id: str
    run_id: str
    connection_id: str
    lease_deadline: float
    max_local_lease_seconds: float


@dataclass(frozen=True)
class HostSessionStatus:
    """Secret-free status of the current (or last) host run."""

    state: HostRunState
    session_id: Optional[str]
    run_id: Optional[str]
    connection_id: Optional[str]
    activation: Optional[ActivationState]
    lease_deadline: Optional[float]
    remaining: float
    renew_blocked: bool
    failure: Optional[str]


class HostSessionOrchestrator:
    """One host run for one accepted session, fail-closed.

    Wiring is deliberately explicit: a real :class:`HostControlPlane`, a real
    :class:`TransportSession` and a real ``start_data_plane`` callback.  There
    is no default mock.  The caller drives :meth:`poll` / :meth:`renew` from
    its own supervisor loop; this class owns no thread and no timer.

    Order: preflight -> accept (one attempt) -> establish verified channel ->
    activate over that channel's exporter -> require the server to report both
    activations before the data plane is started.
    """

    def __init__(
        self,
        *,
        policy: HostSessionPolicy,
        identity: IdentityEnvelope,
        control: HostControlPlane,
        transport: TransportSession,
        sidecar: SidecarReadiness,
        runtime: RuntimeReadiness,
        start_data_plane: Callable[[DataPlaneContext], None],
        clock: Optional[MonotonicClock] = None,
        max_local_lease_seconds: float = DEFAULT_MAX_LOCAL_LEASE_SECONDS,
        audit_sink: Optional[Callable[[str], None]] = None,
    ) -> None:
        if not 0 < max_local_lease_seconds <= MAX_SERVER_WINDOW_SECONDS:
            raise ValueError("invalid local lease cap")
        self.policy = policy
        self.identity = identity
        self.control = control
        self.transport = transport
        self.sidecar = sidecar
        self.runtime = runtime
        self._start_data_plane = start_data_plane
        self._clock = clock or SystemMonotonicClock()
        self._max_local = float(max_local_lease_seconds)
        self._sink = audit_sink
        self._audit: list[str] = []
        self._preflight = HostOfferPreflight(
            policy,
            identity,
            control,
            sidecar,
            runtime,
            audit_sink=self._note,
        )

        self._state = HostRunState.IDLE
        self._session_id: Optional[str] = None
        self._run_id: Optional[str] = None
        self._connection_id: Optional[str] = None
        self._channel: Optional[VerifiedChannel] = None
        self._activation: Optional[ActivationState] = None
        self._deadline: Optional[float] = None
        self._last_request_start = -math.inf
        self._last_server_time = -math.inf
        self._last_server_deadline = -math.inf
        self._last_confirmed_deadline = -math.inf
        self._accepted = False
        self._closed_remote = False
        self._transport_released = False
        self._renew_blocked = False
        self._failure: Optional[str] = None

    # -- introspection ------------------------------------------------------ #

    @property
    def audit(self) -> tuple[str, ...]:
        return tuple(self._audit)

    @property
    def state(self) -> HostRunState:
        return self._state

    @property
    def lease_deadline(self) -> Optional[float]:
        return self._deadline

    @property
    def status(self) -> HostSessionStatus:
        remaining = 0.0
        if self._deadline is not None and self._state in _RUNNING:
            remaining = max(0.0, self._deadline - self._clock.monotonic())
        return HostSessionStatus(
            state=self._state,
            session_id=self._session_id,
            run_id=self._run_id,
            connection_id=self._connection_id,
            activation=self._activation,
            lease_deadline=self._deadline,
            remaining=remaining,
            renew_blocked=self._renew_blocked,
            failure=self._failure,
        )

    def _note(self, text: str) -> None:
        self._audit.append(text)
        if len(self._audit) > self.policy.max_audit_entries:
            del self._audit[: len(self._audit) - self.policy.max_audit_entries]
        if self._sink is not None:
            self._sink(text)

    # -- public operations -------------------------------------------------- #

    def begin(self, session_id: str, *, run_id: str) -> HostSessionStatus:
        """Preflight, accept (once), establish the channel and activate.

        ``run_id`` is **required** and must be canonical UUID4 text: the
        transport process/pipe and every data-plane generation are keyed on it,
        so the orchestrator never invents one and the transport lane can derive
        its fixed pipe name without ambiguity.

        Only a fresh ``offered`` session is accepted.  A session already
        accepted by another run -- or any other ``active``/settled snapshot --
        is refused here and never adopted, re-accepted, re-ticketed or
        ``DELETE``d, because this run did not establish ownership of it.

        Returns ``AWAITING_PEER`` when the peer has not activated yet, or
        ``READY`` when both sides are tracked and the data plane was started.
        Raises :class:`OfferRefused` before any mutation, and
        :class:`HostRunFailed` (terminal, cleaned up) after one.
        """

        if self._state in _RUNNING:
            raise SessionAdapterError("a host session run is already in progress")
        if self._state in _TERMINAL:
            self._release_transport()
        self._reset()

        if not isinstance(session_id, str) or not _SESSION_ID_RE.fullmatch(
            session_id
        ):
            raise OfferRefused("session id is required and must be opaque")
        self._run_id = _run_id_or_refuse(run_id)
        self._session_id = session_id
        self._note(f"run start: session={_id_tag(session_id)}")

        report = self._preflight.inspect(session_id)
        if not report.acceptable or report.outcome != OUTCOME_PREFLIGHT_OK:
            self._state = HostRunState.REFUSED
            self._failure = report.outcome
            raise OfferRefused(f"offer refused: {report.outcome}")
        self._state = HostRunState.PREFLIGHT_OK

        request_start = self._clock.monotonic()
        acceptance = self._accept_once(session_id)
        self._accepted = True
        refusal = self._acceptance_refusal(acceptance)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        try:
            self._note_trusted_view(acceptance.view, request_start)
        except HostRunFailed:
            raise self._abort(OUTCOME_LEASE_INVALID, close_remote=True)
        self._state = HostRunState.ACCEPTED

        try:
            channel = self.transport.establish(
                session_id=self._session_id, run_id=self._run_id
            )
        except Exception as exc:  # noqa: BLE001 - any transport failure blocks
            raise self._abort(
                OUTCOME_CHANNEL_UNVERIFIED,
                close_remote=True,
                message="the transport did not establish a verified channel",
            ) from exc
        refusal = self._channel_refusal(channel)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        self._channel = channel
        self._connection_id = channel.connection_id
        self._state = HostRunState.CHANNEL_READY

        try:
            _message, proof = build_activation_proof(
                self.identity,
                view=acceptance.view,
                ticket=acceptance.ticket,
                channel_binding=channel.exporter,
            )
        except Exception as exc:  # noqa: BLE001 - never activate on a bad proof
            raise self._abort(
                OUTCOME_ACTIVATION_REFUSED,
                close_remote=True,
                message="the activation proof could not be built",
            ) from exc

        try:
            state = self.control.activate(
                self._session_id,
                ticket=acceptance.ticket,
                channel_binding=channel.exporter,
                proof=proof,
            )
        except Exception as exc:  # noqa: BLE001 - ambiguous, never re-sent
            raise self._abort(
                OUTCOME_ACTIVATION_REFUSED,
                close_remote=True,
                message="the control plane refused or did not answer the activation",
            ) from exc

        refusal = self._activation_refusal(state)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        self._activation = state.activation
        self._state = HostRunState.AWAITING_PEER
        if state.activation.both_activated:
            self._maybe_start_data_plane(state)
        return self.status

    def poll(self) -> HostSessionStatus:
        """One watchdog step: expiry, channel loss, revocation, peer activation.

        Reads never extend the local deadline.  A transient read failure keeps
        the run alive only until the last confirmed deadline.  This runs in
        ``AWAITING_PEER`` **and** ``READY``: a revocation that arrives after
        streaming started must stop the run, not be noticed only at expiry.
        """

        self._require_running("poll")
        if self._deadline is not None and self._clock.monotonic() >= self._deadline:
            raise self._abort(OUTCOME_LEASE_EXPIRED, close_remote=True)
        # The adapter's channel is checked on every step, ready or not.
        self._require_same_channel()

        if self._state == HostRunState.READY:
            self._require_live_control()
            return self.status
        if self._state != HostRunState.AWAITING_PEER:
            return self.status
        if self._deadline is None:
            raise self._abort(OUTCOME_LEASE_INVALID, close_remote=True)

        state = self._read_state_or_keep_deadline()
        if state is None:
            return self.status
        self._activation = state.activation
        if state.activation.host_activated != True:  # noqa: E712 - strict bool
            raise self._abort(OUTCOME_ACTIVATION_INVALID, close_remote=True)
        if state.activation.both_activated:
            self._maybe_start_data_plane(state)
        return self.status

    def _read_state_or_keep_deadline(self) -> Optional[SessionState]:
        """One authoritative read, failing closed except on a transport fault.

        A transport fault is the one case where the last confirmed deadline is
        the only gate: nothing else may turn an unreadable session into a live
        one.
        """

        try:
            state = self.control.read_session_state(self._session_id or "")
        except NoCurrentSession as exc:
            raise self._abort(
                OUTCOME_CLOSED_BY_CONTROL,
                close_remote=False,
                message="the control plane reports no open session",
            ) from exc
        except KanadeTransportError:
            self._note("session read failed; keeping the confirmed deadline")
            return None
        except CompanionError as exc:
            raise self._abort(
                OUTCOME_CLOSED_BY_CONTROL,
                close_remote=True,
                message="the session cannot be read",
            ) from exc

        refusal = self._state_refusal(state)
        if refusal == OUTCOME_CLOSED_BY_CONTROL or state.view.is_closed:
            # The control plane already settled it; a DELETE would be a no-op
            # at best and a second mutation at worst.
            raise self._abort(OUTCOME_CLOSED_BY_CONTROL, close_remote=False)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        return state

    def _require_live_control(self) -> None:
        """Confirm a streaming run is still authorised by the control plane."""

        state = self._read_state_or_keep_deadline()
        if state is None:
            return
        self._activation = state.activation
        if state.activation.host_activated != True:  # noqa: E712 - strict bool
            raise self._abort(OUTCOME_ACTIVATION_INVALID, close_remote=True)

    def renew(self) -> HostSessionStatus:
        """Extend the lease once, anchored on this request's start time.

        A stale, late or non-extending response fails closed.  A renewal whose
        response was lost is **not** re-sent in this run: the run continues
        only until the last confirmed deadline (``renew_blocked`` is set).
        """

        self._require_running("renew")
        if self._renew_blocked:
            self._note("renew refused: a previous renewal outcome is unknown")
            return self.status
        if self._deadline is None:
            raise self._abort(OUTCOME_LEASE_INVALID, close_remote=True)
        if self._clock.monotonic() >= self._deadline:
            raise self._abort(OUTCOME_LEASE_EXPIRED, close_remote=True)

        request_start = self._clock.monotonic()
        try:
            view = self.control.renew(self._session_id or "")
        except KanadeTransportError:
            # At most one renewal per run; never replay an unknown mutation.
            self._renew_blocked = True
            self._note("renew outcome unknown; no extension, no retry")
            return self.status
        except CompanionError as exc:
            raise self._abort(
                OUTCOME_RENEW_REFUSED,
                close_remote=True,
                message="the control plane refused the renewal",
            ) from exc

        refusal = self._view_refusal(view)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        try:
            self._note_trusted_view(view, request_start)
        except HostRunFailed:
            raise self._abort(OUTCOME_LEASE_STALE, close_remote=True)
        return self.status

    def cancel(self, reason: str = "host_cancelled") -> HostSessionStatus:
        """Explicit cancellation: close the session and release everything."""

        if self._state in _TERMINAL:
            return self.status
        self._note(f"cancel: {_safe_reason(reason)}")
        self._terminate(HostRunState.CLOSED, OUTCOME_CANCELLED, close_remote=True)
        return self.status

    def channel_lost(self) -> HostSessionStatus:
        """The transport reports its verified channel is gone: fail closed."""

        if self._state in _TERMINAL:
            return self.status
        self._note("transport channel lost")
        self._terminate(
            HostRunState.FAILED, OUTCOME_CHANNEL_LOST, close_remote=True
        )
        return self.status

    # -- internals: accept outcome ------------------------------------------ #

    def _accept_once(self, session_id: str) -> Acceptance:
        """Send ``accept`` exactly once.  Any non-definite outcome fails closed.

        Two distinct failures, both terminal for this run:

        * A **definite** refusal (``session_already_accepted`` and every other
          server error envelope) is reported by name.  Nothing is read, minted
          or ``DELETE``d: the session belongs to whoever accepted it.
        * A transport error leaves this one mutation's outcome **unknown**.
          The current session is read for diagnostics only (same session and
          state, no ticket/proof/binding), then the run fails closed with
          :data:`OUTCOME_ACCEPT_AMBIGUOUS`.  There is no server-side run nonce
          in ``session-activation-v1``, so an ``active`` snapshot with no
          activation cannot distinguish "our accept committed" from "a parallel
          host process on the same installation accepted it".  This module
          therefore never mints a replacement ticket and never assumes
          ownership from a snapshot; the host wrapper must close its local
          sidecar on every ``begin`` outcome and let the offer/lease reach its
          TTL.
        """

        try:
            return self.control.accept(session_id)
        except KanadeApiError as exc:
            self._state = HostRunState.FAILED
            self._failure = OUTCOME_ACCEPT_REFUSED
            self._note(f"accept refused: {exc.code}")
            raise HostRunFailed(
                OUTCOME_ACCEPT_REFUSED, "the control plane refused the accept"
            ) from exc
        except CompanionError as exc:
            return self._diagnose_unknown_accept(exc)

    def _diagnose_unknown_accept(self, cause: BaseException) -> Acceptance:
        """Read-only diagnostics for an unknown accept, then fail closed.

        The read never influences a decision: its only effect is one bounded
        audit note about which state the session was left in.  No ticket is
        minted, no mutation is re-sent and nothing is closed, so a parallel host
        process's session is untouched.
        """

        del cause  # the failure type never changes the outcome
        diagnostic = "unreadable"
        try:
            state = self.control.read_current_state()
        except NoCurrentSession:
            diagnostic = "absent"
        except CompanionError:
            diagnostic = "unreadable"
        else:
            if state.view.session_id != self._session_id:
                diagnostic = "other-session"
            else:
                diagnostic = state.view.state
        self._state = HostRunState.FAILED
        self._failure = OUTCOME_ACCEPT_AMBIGUOUS
        self._note(f"accept outcome unknown; session state {diagnostic}; failing closed")
        raise HostRunFailed(
            OUTCOME_ACCEPT_AMBIGUOUS,
            "the accept outcome is unknown; this run cannot establish ownership",
        )

    # -- internals: strict checks ------------------------------------------ #

    def _acceptance_refusal(self, acceptance: Acceptance) -> Optional[str]:
        if acceptance.role != "host":
            return OUTCOME_WRONG_ROLE
        if (
            not isinstance(acceptance.ticket, str)
            or not acceptance.ticket
            or len(acceptance.ticket) > 256
        ):
            return OUTCOME_TICKET_INVALID
        view = acceptance.view
        if view.session_id != self._session_id:
            return OUTCOME_REQUEST_MISMATCH
        refusal = participant_refusal(
            self.policy, self.identity, view, expected_states=("active",)
        )
        if refusal is not None:
            return refusal
        if not view.is_active:
            return OUTCOME_LEASE_EXPIRED
        if type(acceptance.ticket_expires_at) is not int or not (
            0 < acceptance.ticket_expires_at <= int(view.lease_until or 0)
        ):
            return OUTCOME_TICKET_INVALID
        return None

    def _view_refusal(self, view: SessionView) -> Optional[str]:
        if view.session_id != self._session_id:
            return OUTCOME_REQUEST_MISMATCH
        refusal = participant_refusal(
            self.policy, self.identity, view, expected_states=("active",)
        )
        if refusal is not None:
            return refusal
        if not view.is_active:
            return OUTCOME_LEASE_EXPIRED
        return None

    def _state_refusal(self, state: SessionState) -> Optional[str]:
        if state.role != "host":
            return OUTCOME_WRONG_ROLE
        return self._view_refusal(state.view)

    def _activation_refusal(self, state: SessionState) -> Optional[str]:
        refusal = self._state_refusal(state)
        if refusal is not None:
            return refusal
        activation = state.activation
        if activation.host_activated is not True:
            return OUTCOME_ACTIVATION_INVALID
        if activation.both_activated != (
            activation.host_activated and activation.client_activated
        ):
            return OUTCOME_ACTIVATION_INVALID
        return None

    def _channel_refusal(self, channel: Any) -> Optional[str]:
        """Strict check of the adapter's verified channel.

        The exporter must be exactly the 32-byte digest of the connection this
        run will bind; the peer identity comes from the adapter's verified
        handshake, never from the session body.
        """

        if channel is None:
            return OUTCOME_CHANNEL_UNVERIFIED
        if getattr(channel, "peer_verified", None) is not True:
            return OUTCOME_CHANNEL_UNVERIFIED
        exporter = getattr(channel, "exporter", None)
        if not isinstance(exporter, (bytes, bytearray)) or len(
            exporter
        ) != CHANNEL_BINDING_BYTES:
            return OUTCOME_CHANNEL_UNVERIFIED
        if bytes(exporter) == b"\x00" * CHANNEL_BINDING_BYTES:
            return OUTCOME_CHANNEL_UNVERIFIED
        if getattr(channel, "session_id", None) != self._session_id:
            return OUTCOME_CHANNEL_MISMATCH
        if getattr(channel, "run_id", None) != self._run_id:
            return OUTCOME_CHANNEL_MISMATCH
        connection_id = getattr(channel, "connection_id", None)
        if not isinstance(connection_id, str) or not _CONNECTION_ID_RE.fullmatch(
            connection_id
        ):
            return OUTCOME_CHANNEL_UNVERIFIED
        generation = getattr(channel, "generation", None)
        if type(generation) is not int or generation < 1:
            return OUTCOME_CHANNEL_UNVERIFIED
        if (
            getattr(channel, "peer_installation_id", None)
            != self.policy.client_installation_id
        ):
            return OUTCOME_CHANNEL_WRONG_PEER
        fingerprint = getattr(channel, "peer_key_fingerprint", None)
        if not isinstance(fingerprint, str) or not hmac.compare_digest(
            fingerprint.strip().lower(), self.policy.normalized_fingerprint
        ):
            return OUTCOME_CHANNEL_WRONG_PEER_KEY
        if getattr(channel, "peer_role", None) != "client":
            return OUTCOME_CHANNEL_WRONG_ROLE
        return None

    def _require_same_channel(self) -> None:
        current = self.transport.verified()
        if current is None:
            raise self._abort(OUTCOME_CHANNEL_LOST, close_remote=True)
        refusal = self._channel_refusal(current)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        channel = self._channel
        if (
            channel is None
            or current.connection_id != channel.connection_id
            or bytes(current.exporter) != bytes(channel.exporter)
            or current.generation != channel.generation
        ):
            raise self._abort(OUTCOME_CHANNEL_MISMATCH, close_remote=True)

    # -- internals: local lease -------------------------------------------- #

    def _note_trusted_view(self, view: SessionView, request_start: float) -> None:
        """Fold one trusted server window into the local monotonic deadline.

        ``deadline = request_start + min(lease_until - server_time - 1,
        max_local_lease_seconds)``.  The ``-1`` covers the server's whole-second
        truncation; anchoring on request start means a slow or reordered
        response can only shorten the window.  Deadlines move strictly forward;
        a replay or a non-extending update fails closed.
        """

        if view.session_id != self._session_id:
            raise HostRunFailed(OUTCOME_REQUEST_MISMATCH, "wrong session for lease")
        if not view.is_active:
            raise HostRunFailed(OUTCOME_LEASE_EXPIRED, "the server lease is not live")
        if type(request_start) not in (int, float) or not math.isfinite(
            float(request_start)
        ):
            raise HostRunFailed(OUTCOME_LEASE_INVALID, "invalid request start")
        server_window = int(view.lease_until or 0) - int(view.server_time)
        local_window = min(server_window - 1.0, self._max_local)
        candidate = float(request_start) + local_window
        now = self._clock.monotonic()
        if (
            server_window < 2
            or local_window <= 0
            or not (0 <= float(request_start) <= now)
            or not (self._last_request_start < float(request_start))
            or int(view.server_time) < self._last_server_time
            or int(view.lease_until or 0) <= self._last_server_deadline
            or candidate <= self._last_confirmed_deadline
            or now >= candidate
        ):
            raise HostRunFailed(
                OUTCOME_LEASE_STALE, "stale, replayed or already-expired lease update"
            )
        self._last_request_start = float(request_start)
        self._last_server_time = int(view.server_time)
        self._last_server_deadline = int(view.lease_until or 0)
        self._last_confirmed_deadline = candidate
        self._deadline = candidate

    # -- internals: data-plane gate ---------------------------------------- #

    def _maybe_start_data_plane(self, state: SessionState) -> None:
        """Start the data plane only under the full fail-closed gate.

        Requires: the server reports **both** activations for this session; the
        local deadline is still live; the adapter still reports the exact same
        verified connection that produced the local binding; and Foundation
        provenance plus runtime liveness still hold.
        """

        if self._state not in (HostRunState.AWAITING_PEER, HostRunState.READY):
            return
        if not state.activation.both_activated:
            return
        if self._deadline is None or self._clock.monotonic() >= self._deadline:
            raise self._abort(OUTCOME_LEASE_EXPIRED, close_remote=True)
        self._require_same_channel()

        try:
            status = self.sidecar.status()
        except Exception:  # noqa: BLE001 - any probe fault is a refusal
            raise self._abort(OUTCOME_SIDECAR_FAULT, close_remote=True)
        refusal = provenance_refusal(self.policy, status)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)
        refusal = runtime_refusal(self.runtime)
        if refusal is not None:
            raise self._abort(refusal, close_remote=True)

        channel = self._channel
        context = DataPlaneContext(
            session_id=self._session_id or "",
            run_id=self._run_id or "",
            connection_id=channel.connection_id if channel else "",
            lease_deadline=float(self._deadline),
            max_local_lease_seconds=self._max_local,
        )
        try:
            self._start_data_plane(context)
        except Exception as exc:  # noqa: BLE001 - a failed start is fatal
            raise self._abort(
                OUTCOME_DATA_PLANE_FAILED,
                close_remote=True,
                message="the data plane did not start",
            ) from exc
        self._state = HostRunState.READY
        self._note("both activations tracked; data plane started")

    # -- internals: lifecycle ---------------------------------------------- #

    def _abort(
        self, outcome: str, *, close_remote: bool, message: str = ""
    ) -> HostRunFailed:
        self._terminate(HostRunState.FAILED, outcome, close_remote=close_remote)
        return HostRunFailed(outcome, message)

    def _terminate(
        self, state: HostRunState, outcome: str, *, close_remote: bool
    ) -> None:
        if self._state in _TERMINAL:
            return
        self._state = state
        self._failure = outcome
        if outcome != OUTCOME_CANCELLED:
            self._note(f"run failed closed: {outcome}")
        self._release_transport()
        if close_remote and self._accepted and not self._closed_remote:
            try:
                self.control.close_session(self._session_id or "")
                self._closed_remote = True
                self._note("session closed on the control plane")
            except Exception:  # noqa: BLE001 - cleanup is best effort
                self._note("control-plane close failed")

    def _release_transport(self) -> None:
        if self._transport_released:
            return
        self._transport_released = True
        try:
            self.transport.release()
        except Exception:  # noqa: BLE001 - cleanup is best effort
            self._note("transport release failed")

    def _reset(self) -> None:
        self._state = HostRunState.IDLE
        self._session_id = None
        self._run_id = None
        self._connection_id = None
        self._channel = None
        self._activation = None
        self._deadline = None
        self._last_request_start = -math.inf
        self._last_server_time = -math.inf
        self._last_server_deadline = -math.inf
        self._last_confirmed_deadline = -math.inf
        self._accepted = False
        self._closed_remote = False
        self._transport_released = False
        self._renew_blocked = False
        self._failure = None

    def _require_running(self, action: str) -> None:
        if self._state not in _RUNNING:
            raise SessionAdapterError(
                f"cannot {action} while the host run is {self._state.value}"
            )


# --------------------------------------------------------------------------- #
# Production HTTP clients
# --------------------------------------------------------------------------- #


class KanadeSessionApi(KanadeApi):
    """Device-authenticated session **reads** on top of ``companion.KanadeApi``.

    Only GET routes are exposed.  There is no accept, ticket, activation,
    renewal or close method here on purpose: the read-only client cannot mutate
    session state even through a misuse.  The write surface lives in
    :class:`HostSessionControlApi`.  Every inherited companion behaviour
    (bearer-in-header, verified TLS, no redirects, bounded response) is
    unchanged, and a ``401`` refresh-and-retry on a GET is safe.
    """

    def read_session_view(self, session_id: str) -> SessionView:
        response = self._request("GET", f"/v1/sessions/{_segment(session_id)}")
        return SessionView.from_payload(
            self._json_object(response), where="session read"
        )

    def read_current_session(self) -> SessionView:
        response = self._request("GET", "/v1/sessions/current")
        payload = self._json_object(response)
        inner = payload.get("session")
        if not isinstance(inner, Mapping) or not inner.get("id"):
            # Contract: idle is a 200 with ``session: null``, not an error.
            raise NoCurrentSession("no current session for this installation")
        return SessionView.from_payload(payload, where="current session")


class HostSessionControlApi(KanadeSessionApi):
    """Production host control-plane client (verified TLS, write surface).

    One instance is one authenticated device session.  Every call is a single
    request: this class never retries a write and never moves a token into a
    URL.  Server responses are parsed strictly (exact roles, integer
    timestamps, canonical proof/binding spellings) so a malformed body fails
    here instead of feeding the orchestrator a half-trusted value.

    Why the inherited 401 path is overridden
    ----------------------------------------
    ``KanadeApi._request`` refreshes and retries **once** on any ``401``.  That
    is safe for a GET, but not for a session mutation: a ``401`` from
    ``POST /activate`` is usually ``activation_proof_invalid`` or
    ``ticket_invalid`` (a *semantic* refusal, not an expired token), and a
    retried ``accept``/``activate``/``renew`` re-sends a mutation whose first
    attempt may have been applied.  ``KanadeApi._refresh`` also keeps the old
    refresh token on an ambiguous transport error or ``5xx``, so a caller could
    keep presenting the stale credential.  This class therefore:

    * invalidates the in-memory refresh token **synchronously before** sending
      a refresh request, restoring a new pair only on an explicit success; an
      ambiguous, refused or malformed refresh leaves the client without
      credentials (fail closed, nothing stale to replay);
    * attempts a session mutation exactly once -- no refresh, no retry -- when
      it carries the bearer token (a single re-authentication is only allowed
      on the *credential-free* permission of the caller, and then the mutation
      is still sent at most once per run and never automatically);
    * never puts a ticket, proof, exporter or token into an exception message.
    """

    def accept(self, session_id: str) -> Acceptance:
        response = self._session_request(
            "POST",
            f"/v1/sessions/{_segment(session_id)}/accept",
            expected=(200, 201),
        )
        return _parse_acceptance(
            self._json_object(response), session_id=session_id, where="accept"
        )

    def mint_ticket(self, session_id: str) -> TicketGrant:
        response = self._session_request(
            "POST",
            f"/v1/sessions/{_segment(session_id)}/tickets",
            expected=(200,),
        )
        return _parse_ticket_grant(
            self._json_object(response), session_id=session_id, where="ticket"
        )

    def activate(
        self,
        session_id: str,
        *,
        ticket: str,
        channel_binding: bytes,
        proof: str,
    ) -> SessionState:
        if not isinstance(ticket, str) or not ticket or len(ticket) > 256:
            raise SessionAdapterError("ticket is invalid")
        try:
            canonical = activation_format.canonical_proof(proof)
        except (ValueError, TypeError) as exc:
            raise SessionAdapterError("proof is not a canonical signature") from exc
        wire = channel_binding_wire(channel_binding)
        response = self._session_request(
            "POST",
            f"/v1/sessions/{_segment(session_id)}/activate",
            json={
                "version": ACTIVATION_VERSION,
                "ticket": ticket,
                "channel_binding": wire,
                "proof": canonical,
            },
            expected=(200,),
        )
        return _parse_session_state(
            self._json_object(response), where="activation"
        )

    def renew(self, session_id: str) -> SessionView:
        response = self._session_request(
            "POST",
            f"/v1/sessions/{_segment(session_id)}/renew",
            expected=(200,),
        )
        return SessionView.from_payload(
            self._json_object(response), where="lease renewal"
        )

    def close_session(self, session_id: str) -> None:
        self._session_request(
            "DELETE",
            f"/v1/sessions/{_segment(session_id)}",
            expected=(200, 204),
        )

    def read_session_state(self, session_id: str) -> SessionState:
        response = self._session_read(
            "GET", f"/v1/sessions/{_segment(session_id)}"
        )
        return _parse_session_state(
            self._json_object(response), where="session read"
        )

    def read_current_state(self) -> SessionState:
        response = self._session_read("GET", "/v1/sessions/current")
        payload = self._json_object(response)
        inner = payload.get("session")
        if not isinstance(inner, Mapping) or not inner.get("id"):
            raise NoCurrentSession("no current session for this installation")
        return _parse_session_state(payload, where="current session")

    def set_access_tokens(
        self,
        *,
        access_token: str,
        refresh_token: str,
        access_expires_at: int,
    ) -> None:
        """Install the in-memory token pair for this device session.

        The sealed identity holds only the installation key.  Access and
        refresh tokens stay in memory for the lifetime of this client and are
        never written to the sealed store, an argument list or the audit log.

        Installing a pair is also the explicit re-authentication boundary: a
        caller that has just re-authenticated may replace a client that failed
        closed, but nothing here revives a stale pair on its own.
        """

        if not isinstance(access_token, str) or not access_token:
            raise SessionAdapterError("access token is required")
        if not isinstance(refresh_token, str) or not refresh_token:
            raise SessionAdapterError("refresh token is required")
        if type(access_expires_at) is not int or access_expires_at <= 0:
            raise SessionAdapterError("access expiry is not a timestamp")
        self.set_tokens(
            Tokens(
                access_token=access_token,
                refresh_token=refresh_token,
                access_expires_at=access_expires_at,
            )
        )

    # -- fail-closed credential handling ----------------------------------- #

    def _refresh(self, *, force: bool = False) -> None:
        """Refresh tokens, invalidating the old pair *before* the request.

        ``KanadeApi._refresh`` leaves the previous refresh token in memory when
        the request fails ambiguously (``KanadeTransportError``) or with a
        ``5xx``/``429``.  For a write path that is wrong: the stale credential
        could be replayed later.  Here the client has **no** credentials from
        the moment a refresh starts until a well-formed success replaces them,
        so any failure is a clean fail-closed state that requires an explicit
        ``set_access_tokens`` from an authenticated caller.
        """

        tokens = self._tokens
        if tokens is None:
            raise ReauthRequired("no refresh token in memory")
        if not force and tokens.usable(self._now()):
            return

        refresh_token = tokens.refresh_token
        # Synchronous invalidation: nothing stale survives an ambiguous reply.
        self._tokens = None
        try:
            response = self._raw(
                "POST", "/v1/auth/refresh", json={"refresh_token": refresh_token}
            )
        except KanadeTransportError as exc:
            raise ReauthRequired(
                "refresh outcome is unknown; credentials were discarded"
            ) from exc
        if response.status_code != 200:
            raise ReauthRequired(
                f"refresh was refused (HTTP {response.status_code}); "
                "re-authenticate with the installation key"
            )
        try:
            self._tokens = Tokens.from_payload(
                self._json_object(response), now=self._now()
            )
        except CompanionError as exc:
            raise ReauthRequired(
                "refresh returned a malformed body; credentials were discarded"
            ) from exc

    def _session_request(
        self,
        method: str,
        path: str,
        *,
        json: Optional[Mapping[str, Any]] = None,
        expected: Sequence[int] = (200,),
    ) -> Any:
        """One authenticated session request, sent **at most once**.

        No ``401`` refresh-and-retry: a session mutation may already have been
        applied, so re-sending it is never safe, and a ``401`` here is a
        semantic refusal (bad proof, spent ticket) far more often than an
        expired access token.  A missing or expired access token is rejected
        *before* any bytes are sent, so the caller can re-authenticate and
        start a new run deliberately.
        """

        tokens = self._tokens
        if tokens is None or not tokens.access_token:
            raise ReauthRequired(
                "no access token in memory; re-authenticate before this session action"
            )
        if not tokens.usable(self._now()):
            raise ReauthRequired(
                "the access token has expired; re-authenticate before this session action"
            )
        response = self._raw(method, path, json=json, auth=True)
        if response.status_code in expected:
            return response
        raise self._api_error(response)

    def _session_read(
        self,
        method: str,
        path: str,
        *,
        expected: Sequence[int] = (200,),
    ) -> Any:
        """One authenticated session **read**.

        A GET has no side effect, so the one inherited refresh-and-retry is
        acceptable here -- but it goes through this class's fail-closed
        ``_refresh`` above, so a failed refresh cannot leave a stale pair in
        memory.
        """

        response = self._raw(method, path, auth=True)
        if response.status_code == 401:
            self._refresh(force=True)
            response = self._raw(method, path, auth=True)
        if response.status_code in expected:
            return response
        raise self._api_error(response)


# --------------------------------------------------------------------------- #
# Response parsing (strict, secret free)
# --------------------------------------------------------------------------- #


def _parse_acceptance(
    payload: Mapping[str, Any], *, session_id: str, where: str
) -> Acceptance:
    view = SessionView.from_payload(payload, where=where)
    if view.session_id != session_id:
        raise SessionAdapterError(f"{where} describes a different session")
    role = _require_str(payload, "role", where=where)
    if role not in activation_format.ROLES:
        raise SessionAdapterError(f"{where} role is not a session role")
    ticket = _require_str(payload, "ticket", where=where)
    if len(ticket) > 256:
        raise SessionAdapterError(f"{where} ticket is too long")
    expires = _require_int(payload, "ticket_expires_at", where=where)
    if not view.is_active:
        raise SessionAdapterError(f"{where} did not return an active session")
    if not 0 < expires <= int(view.lease_until or 0):
        raise SessionAdapterError(f"{where} ticket expiry is outside the lease")
    return Acceptance(
        view=view, ticket=ticket, role=role, ticket_expires_at=expires
    )


def _parse_ticket_grant(
    payload: Mapping[str, Any], *, session_id: str, where: str
) -> TicketGrant:
    ticket = _require_str(payload, "ticket", where=where)
    if len(ticket) > 256:
        raise SessionAdapterError(f"{where} ticket is too long")
    role = _require_str(payload, "role", where=where)
    if role not in activation_format.ROLES:
        raise SessionAdapterError(f"{where} role is not a session role")
    expires = _require_int(payload, "expires_at", where=where)
    if expires <= 0:
        raise SessionAdapterError(f"{where} expiry is not a timestamp")
    returned_session = _require_str(payload, "session_id", where=where)
    if returned_session != session_id:
        raise SessionAdapterError(f"{where} names a different session")
    return TicketGrant(
        ticket=ticket, role=role, expires_at=expires, session_id=returned_session
    )


def _parse_session_state(
    payload: Mapping[str, Any], *, where: str
) -> SessionState:
    state = SessionState.from_payload(payload, where=where)
    if state.activation.host_activated and state.activation.host_activated_at is None:
        raise SessionAdapterError(f"{where} host activation has no timestamp")
    return state


def _segment(value: str) -> str:
    """Percent-encode one path segment (mirrors ``companion._segment``)."""

    from urllib.parse import quote

    return quote(str(value), safe="")

