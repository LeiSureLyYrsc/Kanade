"""Fixed six-port group reservation primitives for the Windows online sidecar.

Boundaries (MOONLIGHT-ONLINE-PLAN.md sections 3.2 and 7)
---------------------------------------------------------
* The only transport targets are the six locked Moonlight ports:
  TCP ``47989/47984/48010`` and UDP ``47998/47999/48000``.  TCP ``47990``
  (Sunshine web UI) and UDP ``48001`` are **never** part of any reservation.
* Sockets bind IPv4 ``127.0.0.1`` only, with ``SO_EXCLUSIVEADDRUSE``.  No
  wildcard binds, no port retry on another port, no alternate address.
* The whole group succeeds atomically or it does not exist: if any one of
  the six binds fails (including the last UDP port), every already-bound
  socket is closed again and the failure is reported.  Nothing is left held
  by a half-built reservation.
* The TCP sockets are *reservations*: they are bound but never listened on
  by this module.  ``listen()`` raises unconditionally.  This module is a
  preflight/lifecycle primitive only -- it opens no forwarding path, holds
  no proxy configuration and implements no encryption.
* There is no autostart, no service registration and no persistence.  The
  reservation dies with the process (best effort via :meth:`close`).

Test seam
---------
``PortSource`` is the seam that lets tests supply synthetic port numbers.
The production default is :class:`LockedSixPortSource`, which always returns
the locked six ports.  There is deliberately no configuration file, no
environment variable and no CLI switch to change the product port set;
synthetic sources only exist so verification never touches the real local
ports.
"""

from __future__ import annotations

import errno
import socket
from typing import Callable, Iterable, Mapping, Optional, Protocol, Tuple

__all__ = [
    "BIND_HOST",
    "GROUP_PORTS",
    "LOCKED_TCP_PORTS",
    "LOCKED_UDP_PORTS",
    "MAX_PORT",
    "MIN_SYNTHETIC_PORT",
    "PortGroupConflict",
    "PortGroupError",
    "PortGroupReservation",
    "PortSource",
    "LockedSixPortSource",
    "SyntheticPortSource",
    "ReservationState",
]

#: The only address any reservation socket may bind.  No wildcard, no LAN.
BIND_HOST = "127.0.0.1"

#: Locked transport targets (MOONLIGHT-ONLINE-PLAN.md section 3.2).
LOCKED_TCP_PORTS: Tuple[int, ...] = (47989, 47984, 48010)
LOCKED_UDP_PORTS: Tuple[int, ...] = (47998, 47999, 48000)
GROUP_PORTS: Tuple[int, ...] = LOCKED_TCP_PORTS + LOCKED_UDP_PORTS

#: TCP 47990 (management UI) and UDP 48001 must never appear in any group.
FORBIDDEN_PORTS: frozenset[int] = frozenset({47990, 48001})

MAX_PORT = 65535

#: Synthetic ports used by the test seam must stay inside the IANA
#: dynamic/private range so local verification can never collide with the
#: locked group or with any well-known local service port.
MIN_SYNTHETIC_PORT = 49152

#: ``SO_EXCLUSIVEADDRUSE`` is a Windows socket option.  On this lane the
#: target platform is Windows x64; if it is missing we refuse to build the
#: product reservation rather than silently degrade to reusable binds.
_SO_EXCLUSIVEADDRUSE: Optional[int] = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)


class PortGroupError(Exception):
    """Base class for port-group failures."""


class PortGroupConflict(PortGroupError):
    """A bind in the group failed; the whole group was rolled back.

    ``failures`` maps each port that failed to bind to a short error text.
    The original occupant of a conflicting port is never touched.
    """

    def __init__(self, failures: Mapping[int, str]) -> None:
        self.failures = dict(failures)
        first = min(self.failures)
        super().__init__(
            "port group reservation failed and was fully rolled back; "
            f"{len(self.failures)} port(s) unavailable, first={first}: "
            + "; ".join(f"{p}: {self.failures[p]}" for p in sorted(self.failures))
        )


class ReservationState:
    """Terminal state marker for a reservation."""

    HELD = "held"
    CLOSED = "closed"


class PortSource(Protocol):
    """Test seam: supplies the port numbers to reserve.

    Production code uses :class:`LockedSixPortSource` only.  A
    :class:`SyntheticPortSource` exists exclusively so tests can run the
    identical bind/rollback logic on synthetic numbers.
    """

    def tcp_ports(self) -> Tuple[int, ...]: ...

    def udp_ports(self) -> Tuple[int, ...]: ...


class LockedSixPortSource:
    """The production port set.  Always the locked six ports."""

    def tcp_ports(self) -> Tuple[int, ...]:
        return LOCKED_TCP_PORTS

    def udp_ports(self) -> Tuple[int, ...]:
        return LOCKED_UDP_PORTS


class SyntheticPortSource:
    """Explicit, test-only port source for synthetic verification ports.

    Validates hard rules: six total ports, no overlap with the locked group
    or the forbidden management ports, and every number inside the IANA
    dynamic/private range so local verification never uses real local
    service ports.  This is a seam for synthetic tests, not a product
    proxy/configuration knob -- product code constructs it nowhere.
    """

    def __init__(self, tcp_ports: Iterable[int], udp_ports: Iterable[int]) -> None:
        tcp = tuple(tcp_ports)
        udp = tuple(udp_ports)
        _validate_synthetic(tcp, udp)
        self._tcp = tcp
        self._udp = udp

    def tcp_ports(self) -> Tuple[int, ...]:
        return self._tcp

    def udp_ports(self) -> Tuple[int, ...]:
        return self._udp


def _validate_synthetic(tcp: Tuple[int, ...], udp: Tuple[int, ...]) -> None:
    all_ports = tcp + udp
    if len(tcp) != len(LOCKED_TCP_PORTS) or len(udp) != len(LOCKED_UDP_PORTS):
        raise PortGroupError(
            f"a reservation group is exactly {len(GROUP_PORTS)} ports "
            f"({len(tcp)} tcp + {len(udp)} udp)"
        )
    if len(set(all_ports)) != len(all_ports):
        raise PortGroupError("duplicate port numbers are not a valid group")
    for port in all_ports:
        if not isinstance(port, int) or isinstance(port, bool):
            raise PortGroupError(f"port number must be an int, got {port!r}")
        if port < MIN_SYNTHETIC_PORT or port > MAX_PORT:
            raise PortGroupError(
                f"synthetic port {port} is outside the dynamic/private range "
                f"[{MIN_SYNTHETIC_PORT}, {MAX_PORT}]; real local ports are "
                "never used for verification"
            )
        if port in GROUP_PORTS or port in FORBIDDEN_PORTS:
            raise PortGroupError(
                f"port {port} belongs to the locked/forbidden set and may not "
                "be synthesised"
            )


def _format_error(exc: OSError) -> str:
    if exc.errno == errno.EADDRINUSE or getattr(exc, "winerror", None) == 10048:
        return "address already in use"
    if exc.errno == errno.EACCES or getattr(exc, "winerror", None) == 10013:
        return "permission denied"
    return f"{exc.__class__.__name__} (errno={exc.errno})"


class PortGroupReservation:
    """Holds the whole six-port group, atomically or not at all.

    ``socket_factory`` and ``bind_host`` are internal seams for testing.
    Production code uses the defaults: real sockets, IPv4 ``127.0.0.1``,
    ``SO_EXCLUSIVEADDRUSE`` on every socket before bind, and **no listen**.
    """

    def __init__(
        self,
        port_source: Optional[PortSource] = None,
        *,
        socket_factory: Callable[..., socket.socket] = socket.socket,
        bind_host: str = BIND_HOST,
        require_exclusive: bool = True,
    ) -> None:
        self._source: PortSource = port_source or LockedSixPortSource()
        self._socket_factory = socket_factory
        self._state = ReservationState.HELD
        self._sockets: list[socket.socket] = []
        self._bound: list[Tuple[str, int, int]] = []  # (kind, port, socktype)

        if type(self._source) not in (LockedSixPortSource, SyntheticPortSource):
            raise PortGroupError("unsupported reservation source")
        if type(self._source) is LockedSixPortSource and not require_exclusive:
            raise PortGroupError("exclusive binding is required for the fixed group")
        if bind_host != BIND_HOST:
            raise PortGroupError(
                f"only {BIND_HOST} binds are allowed; wildcard/LAN binds are "
                "never used"
            )
        if require_exclusive and _SO_EXCLUSIVEADDRUSE is None:
            raise PortGroupError(
                "SO_EXCLUSIVEADDRUSE is unavailable on this platform; "
                "refusing to build a reservation that could be rebound"
            )

        self._open_group()

    # ------------------------------------------------------------------
    # Group construction
    # ------------------------------------------------------------------
    def _open_group(self) -> None:
        failures: dict[int, str] = {}
        plan: list[Tuple[str, int, int]] = [
            *[("tcp", p, socket.SOCK_STREAM) for p in self._source.tcp_ports()],
            *[("udp", p, socket.SOCK_DGRAM) for p in self._source.udp_ports()],
        ]
        for kind, port, socktype in plan:
            sock: Optional[socket.socket] = None
            try:
                sock = self._socket_factory(socket.AF_INET, socktype)
                if _SO_EXCLUSIVEADDRUSE is not None:
                    sock.setsockopt(socket.SOL_SOCKET, _SO_EXCLUSIVEADDRUSE, 1)
                sock.bind((BIND_HOST, port))
            except OSError as exc:
                if sock is not None:
                    self._quiet_close(sock)
                failures[port] = _format_error(exc)
            else:
                self._sockets.append(sock)
                self._bound.append((kind, port, socktype))

        if failures:
            self._rollback()
            raise PortGroupConflict(failures)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def state(self) -> str:
        return self._state

    @property
    def held(self) -> bool:
        return self._state == ReservationState.HELD and len(self._sockets) == len(
            GROUP_PORTS
        )

    @property
    def listening(self) -> bool:
        """Always ``False``: reservation sockets are never listened on."""
        return False

    def bound_ports(self) -> Tuple[Tuple[str, int], ...]:
        """Snapshot of (kind, port) pairs currently held."""
        if self._state == ReservationState.CLOSED:
            return ()
        return tuple((kind, port) for kind, port, _ in self._bound)

    def listen(self, *_args: object, **_kwargs: object) -> None:
        raise PortGroupError(
            "reservation sockets are never listened on; the forwarding data "
            "plane is out of scope for this primitive"
        )

    def close(self) -> None:
        """Release every held socket.  Idempotent."""
        if self._state == ReservationState.CLOSED:
            return
        for sock in self._sockets:
            self._quiet_close(sock)
        self._sockets = []
        self._bound = []
        self._state = ReservationState.CLOSED

    def __enter__(self) -> "PortGroupReservation":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:  # best effort; never rely on this for safety
        try:
            self.close()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _rollback(self) -> None:
        for sock in self._sockets:
            self._quiet_close(sock)
        self._sockets = []
        self._bound = []
        self._state = ReservationState.CLOSED

    @staticmethod
    def _quiet_close(sock: socket.socket) -> None:
        try:
            sock.close()
        except OSError:
            pass
