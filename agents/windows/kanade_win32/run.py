"""Session-run lifecycle supervisor for the Windows online sidecar.

One :class:`SessionRun` owns exactly one session id + one run id and ties
together the two safe primitives of this lane:

* the fixed six-port :class:`~kanade_win32.ports.PortGroupReservation`
  (preflight), and
* the independent monotonic :class:`~kanade_win32.lease.LocalLease`
  (per-end deadline gate).

Fail-closed rules (MOONLIGHT-ONLINE-PLAN.md sections 3.1.4, 3.4 and 7)
----------------------------------------------------------------------
* ``activate()`` requires a **verified** transport peer/exporter.  With no
  verifier, or a verifier that does not confirm, activation is refused,
  the run fails closed and nothing is ever mapped.  There is no fake
  activation and no ad-hoc encryption in this module.
* The data plane is out of scope: this supervisor never listens, accepts,
  relays or forwards.  Even a successful ``activate()`` only records that a
  verified peer exists; wiring real media belongs to a reviewed transport
  lane.
* Lease expiry (``tick``), a confirmed revocation, IPC loss
  (``ipc_heartbeat(False)``) and ``cancel()`` all release the whole port
  group and move the run to a terminal state.  Terminal runs never reopen.
* Parent owns process supervision; this class registers no service, no
  autostart and no persistence.  Best-effort release happens on close and
  via the context manager.
"""

from __future__ import annotations

from enum import Enum
from typing import Callable, Optional, Protocol

from .lease import (
    LeaseClock,
    LeaseError,
    LeaseUpdate,
    LocalLease,
    SystemClock,
)
from .ports import PortGroupError, PortGroupReservation, PortSource

__all__ = [
    "ActivationBlockedError",
    "PeerVerifier",
    "RunState",
    "SessionRun",
    "SessionRunError",
]


class RunState(Enum):
    CREATED = "created"
    PREFLIGHT_OK = "preflight_ok"
    ACTIVATION_BLOCKED = "activation_blocked"
    ACTIVE = "active"
    CLOSED = "closed"
    EXPIRED = "expired"
    REVOKED = "revoked"


_TERMINAL = frozenset({RunState.ACTIVATION_BLOCKED, RunState.CLOSED, RunState.EXPIRED, RunState.REVOKED})


class SessionRunError(Exception):
    """Base class for run lifecycle failures."""


class ActivationBlockedError(SessionRunError):
    """No verified QUIC peer/exporter: activation is refused, fail closed."""


class PeerVerifier(Protocol):
    """Reviewed transport lane seam: proves a verified peer/exporter exists.

    The implementation must be backed by a reviewed, mutually authenticated
    transport library -- never by ad-hoc cryptography written for this
    module.  Returning ``False`` (or raising) blocks activation.
    """

    def verify(self, session_id: str, run_id: str) -> bool: ...


class SessionRun:
    """One session/run generation with whole-group rollback semantics."""

    def __init__(
        self,
        session_id: str,
        run_id: str,
        clock: Optional[LeaseClock] = None,
        *,
        port_source: Optional[PortSource] = None,
        socket_factory: Optional[Callable[..., object]] = None,
        peer_verifier: Optional[PeerVerifier] = None,
        max_local_lease_seconds: float = 90.0,
    ) -> None:
        self._session_id = session_id
        self._run_id = run_id
        self._clock = clock or SystemClock()
        self._peer_verifier = peer_verifier
        self._state = RunState.CREATED
        self._failure_reason: Optional[str] = None
        self._reservation: Optional[PortGroupReservation] = None
        self._lease = LocalLease(
            session_id,
            run_id,
            self._clock,
            max_local_lease_seconds=max_local_lease_seconds,
        )
        self._port_source = port_source
        self._socket_factory = socket_factory

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    @property
    def state(self) -> RunState:
        return self._state

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def failure_reason(self) -> Optional[str]:
        return self._failure_reason

    @property
    def reservation(self) -> Optional[PortGroupReservation]:
        return self._reservation

    @property
    def lease(self) -> LocalLease:
        return self._lease

    # ------------------------------------------------------------------
    # Preflight: reserve the whole group or nothing
    # ------------------------------------------------------------------
    def preflight(self) -> PortGroupReservation:
        """Reserve the fixed group, or roll it back and end this run."""
        self._require_state(RunState.CREATED, "preflight")
        kwargs = {}
        if self._socket_factory is not None:
            kwargs["socket_factory"] = self._socket_factory
        try:
            reservation = PortGroupReservation(self._port_source, **kwargs)
        except PortGroupError:
            self._fail_closed(RunState.CLOSED, "port reservation failed")
            raise
        self._reservation = reservation
        self._state = RunState.PREFLIGHT_OK
        return reservation

    # ------------------------------------------------------------------
    # Activation: fail closed without a verified peer
    # ------------------------------------------------------------------
    def activate(self) -> None:
        """Attempt activation.  Refused unless a peer verifier confirms.

        With no verified QUIC peer/exporter this always fails closed: the
        run transitions to ACTIVATION_BLOCKED, the reservation is released
        and nothing is ever listened on or mapped.
        """
        self._require_state(RunState.PREFLIGHT_OK, "activate")
        verifier = self._peer_verifier
        if verifier is None:
            self._fail_closed(
                RunState.ACTIVATION_BLOCKED,
                "no verified peer/exporter is available; activation refused",
            )
            raise ActivationBlockedError(self._failure_reason or "blocked")
        try:
            verified = bool(verifier.verify(self._session_id, self._run_id))
        except Exception as exc:  # verifier failure is fail-closed too
            verified = False
            reason = f"peer verifier raised {exc.__class__.__name__}"
        else:
            reason = "peer verifier did not confirm a verified transport peer"
        if not verified:
            self._fail_closed(RunState.ACTIVATION_BLOCKED, reason)
            raise ActivationBlockedError(reason)
        if self._state is not RunState.PREFLIGHT_OK or self._lease.remaining() <= 0:
            if self._state not in _TERMINAL:
                self._fail_closed(RunState.ACTIVATION_BLOCKED, "no live confirmed local lease")
            raise ActivationBlockedError("no live confirmed local lease")
        self._state = RunState.ACTIVE

    # ------------------------------------------------------------------
    # Lease gate
    # ------------------------------------------------------------------
    def confirm_lease(self, update: LeaseUpdate) -> float:
        """Accept a trusted renewal.  Any rejection fails the run closed."""
        self._require_not_terminal("confirm_lease")
        try:
            return self._lease.confirm(update)
        except LeaseError:
            self._fail_closed(
                RunState.EXPIRED,
                "lease update rejected; failing closed",
            )
            raise

    def tick(self, now: Optional[float] = None) -> RunState:
        """Watchdog step.  At or past the last confirmed deadline the run
        fails closed and releases the whole group."""
        if self._state in _TERMINAL:
            return self._state
        if self._lease.expired(now):
            self._fail_closed(
                RunState.EXPIRED, "last confirmed lease deadline passed"
            )
        return self._state

    def revoke(self) -> None:
        """Confirmed server-side revocation/close.  Terminal, releases all."""
        if self._state in _TERMINAL:
            return
        self._fail_closed(RunState.REVOKED, "revoked by control plane")

    # ------------------------------------------------------------------
    # IPC / process / cancel fail-closed paths
    # ------------------------------------------------------------------
    def ipc_heartbeat(self, alive: bool) -> RunState:
        """Report the supervising IPC link.  A lost link fails closed."""
        if self._state in _TERMINAL:
            return self._state
        if not alive:
            self._fail_closed(
                RunState.CLOSED, "supervising IPC link lost; failing closed"
            )
        return self._state

    def cancel(self) -> None:
        """Explicit user/session cancel.  Terminal, releases all."""
        if self._state in _TERMINAL:
            return
        self._fail_closed(RunState.CLOSED, "cancelled")

    def close(self) -> None:
        """Idempotent release.  Equivalent to cancel when still running."""
        self.cancel()

    def __enter__(self) -> "SessionRun":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _fail_closed(self, state: RunState, reason: str) -> None:
        if state is not RunState.EXPIRED:
            self._lease.revoke()
        if self._reservation is not None:
            self._reservation.close()
            self._reservation = None
        self._failure_reason = reason
        self._state = state

    def _require_state(self, expected: RunState, action: str) -> None:
        if self._state is not expected:
            raise SessionRunError(
                f"cannot {action} while run is {self._state.value}"
            )

    def _require_not_terminal(self, action: str) -> None:
        if self._state in _TERMINAL:
            raise SessionRunError(
                f"cannot {action} on terminal run {self._state.value}"
            )
