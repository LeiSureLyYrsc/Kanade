"""Independent monotonic per-end lease bound to an exact session and run.

Design rules (MOONLIGHT-ONLINE-PLAN.md sections 3.1.4 and 3.4)
---------------------------------------------------------------
* Each end derives its deadline **independently** from trusted Kanade
  updates.  The deadline is a monotonic-clock value:

      deadline = request_start_mono + min(lease_until - server_time - 1,
                                          max_local_lease_seconds)

  ``server_time``/``lease_until`` come from the trusted update and only the
  bounded window is trusted; the local cap is measured from *request start*
  so a burst of delayed renewals cannot stretch the lease.
* Deadlines only move forward.  A renewal that would move the deadline
  backwards is rejected and the lease fails closed (terminal) -- no revival
  from a stale or replayed update, no revival after expiry, no revival from
  a refreshed token, a reconnect, a wall-clock jump or a sleep/resume (the
  monotonic clock never jumps backwards).
* A renewal is valid only for the **same** session id and the **same** run
  id (generation).  Anything else is a generation mismatch and fails closed.
* If the control plane becomes unreachable, nothing here extends the
  deadline: the last confirmed deadline is the final gate.  Callers must
  stop acting no later than that instant (``expired``/``remaining``).
* All terminal transitions are fail-closed.  A terminal lease never returns
  to active; a new run needs a new lease object with a new run id.

This module never opens sockets, never talks to a server and never decides
which streams to stop -- it only computes and enforces the deadline.
"""

from __future__ import annotations

import math
import sys
import time
from dataclasses import dataclass
from typing import Optional, Protocol

__all__ = [
    "DEFAULT_MAX_LOCAL_LEASE_SECONDS",
    "LeaseClock",
    "SystemClock",
    "ManualClock",
    "LeaseError",
    "LeaseExpired",
    "LeaseGenerationMismatch",
    "LeaseRevoked",
    "LeaseStale",
    "LeaseState",
    "LeaseUpdate",
    "LocalLease",
]

#: Hard local cap measured from request start (plan: lease 90 s, renew ~30 s).
DEFAULT_MAX_LOCAL_LEASE_SECONDS = 90.0

#: A trusted server window may never exceed this, even if a peer claims more.
MAX_SERVER_WINDOW_SECONDS = DEFAULT_MAX_LOCAL_LEASE_SECONDS


class LeaseClock(Protocol):
    """Monotonic clock seam.  Never wall-clock time."""

    def monotonic(self) -> float: ...


class SystemClock:
    """Windows uptime clock includes suspend; wall time is never trusted."""

    def __init__(self) -> None:
        if sys.platform == "win32":
            import ctypes

            ticks = ctypes.WinDLL("kernel32", use_last_error=True).GetTickCount64
            ticks.argtypes = []
            ticks.restype = ctypes.c_uint64
            self._now = lambda: ticks() / 1000.0
        else:
            self._now = time.monotonic  # synthetic tests only off Windows

    def monotonic(self) -> float:
        return self._now()


class ManualClock:
    """Test clock with explicit advancement."""

    def __init__(self, start: float = 0.0) -> None:
        self._now = float(start)

    def monotonic(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        if seconds < 0:
            raise ValueError("manual clocks never move backwards")
        self._now += seconds
        return self._now


class LeaseError(Exception):
    """Base class for lease failures; every one is fail-closed."""


class LeaseExpired(LeaseError):
    """The last confirmed deadline has passed."""


class LeaseGenerationMismatch(LeaseError):
    """Update belongs to a different session or run generation."""


class LeaseRevoked(LeaseError):
    """A confirmed revocation/close ended this lease."""


class LeaseStale(LeaseError):
    """Update would move the deadline backwards (stale or replayed)."""


class LeaseState:
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass(frozen=True)
class LeaseUpdate:
    """One trusted renewal received from Kanade for this session/run.

    ``server_time`` and ``lease_until`` come from an authenticated control-plane
    response. ``request_start_mono`` is captured before that specific request.
    """

    session_id: str
    run_id: str
    server_time: float
    lease_until: float
    received_mono: float
    request_start_mono: float


class LocalLease:
    """Per-end lease: one session id, one run id, one monotonic deadline.

    Terminal states (``EXPIRED``/``REVOKED``) are final.
    """

    def __init__(
        self,
        session_id: str,
        run_id: str,
        clock: LeaseClock,
        *,
        max_local_lease_seconds: float = DEFAULT_MAX_LOCAL_LEASE_SECONDS,
    ) -> None:
        if not session_id or not run_id:
            raise LeaseError("session_id and run_id are required and bound")
        if not 0 < max_local_lease_seconds <= MAX_SERVER_WINDOW_SECONDS:
            raise LeaseError("invalid local lease cap")
        self._session_id = session_id
        self._run_id = run_id
        self._clock = clock
        self._max_local = float(max_local_lease_seconds)
        self._last_request_start = -math.inf
        self._last_server_time = -math.inf
        self._last_server_deadline = -math.inf
        self._state = LeaseState.ACTIVE
        self._last_confirmed_deadline: Optional[float] = None

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    @property
    def state(self) -> str:
        return self._state

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def last_confirmed_deadline(self) -> Optional[float]:
        """Local monotonic deadline of the last accepted update, or None."""
        return self._last_confirmed_deadline

    def remaining(self, now: Optional[float] = None) -> float:
        """Seconds until the last confirmed deadline; 0 when expired/terminal."""
        if self._state != LeaseState.ACTIVE or self._last_confirmed_deadline is None:
            return 0.0
        moment = self._clock.monotonic() if now is None else float(now)
        return max(0.0, self._last_confirmed_deadline - moment)

    def expired(self, now: Optional[float] = None) -> bool:
        """True once the last confirmed deadline has passed.

        Expiry is sticky: the first observation moves the lease to the
        terminal ``EXPIRED`` state and it can never come back.
        """
        if self._state == LeaseState.ACTIVE and self._last_confirmed_deadline is not None:
            moment = self._clock.monotonic() if now is None else float(now)
            if moment >= self._last_confirmed_deadline:
                self._state = LeaseState.EXPIRED
        return self._state in (LeaseState.EXPIRED, LeaseState.REVOKED)

    # ------------------------------------------------------------------
    # Updates
    # ------------------------------------------------------------------
    def confirm(self, update: LeaseUpdate) -> float:
        """Accept one trusted renewal and return the new local deadline.

        Fail-closed: any rejection moves the lease to a terminal state so a
        confusing update can never leave a half-valid deadline in place.
        """
        if self._state == LeaseState.REVOKED:
            raise LeaseRevoked("lease was revoked; updates are refused")
        now = self._clock.monotonic()
        if self.expired(now):
            raise LeaseExpired("lease already expired; no revival is possible")

        if update.session_id != self._session_id or update.run_id != self._run_id:
            self._state = LeaseState.EXPIRED
            raise LeaseGenerationMismatch(
                "renewal does not belong to this session/run generation; "
                "failing closed"
            )

        request_start = update.request_start_mono
        values = (now, request_start, update.received_mono, update.server_time, update.lease_until)
        if any(type(value) not in (int, float) or not -2**53 < value < 2**53 for value in values):
            self._state = LeaseState.EXPIRED
            raise LeaseStale("invalid lease timestamps")
        server_window = update.lease_until - update.server_time
        # The API timestamps are whole seconds. Allow for their truncation;
        # do not let a fast response outlive the actual server deadline.
        candidate = request_start + min(server_window - 1, self._max_local)
        if (not 0 < server_window <= MAX_SERVER_WINDOW_SECONDS
                or not 0 <= request_start <= update.received_mono <= now < candidate
                or request_start <= self._last_request_start
                or update.server_time < self._last_server_time
                or update.lease_until <= self._last_server_deadline
                or (self._last_confirmed_deadline is not None and candidate <= self._last_confirmed_deadline)):
            self._state = LeaseState.EXPIRED
            raise LeaseStale("stale or inconsistent lease update")
        self._last_request_start = request_start
        self._last_server_time = update.server_time
        self._last_server_deadline = update.lease_until
        self._last_confirmed_deadline = candidate
        return candidate

    # ------------------------------------------------------------------
    # Terminal transitions
    # ------------------------------------------------------------------
    def revoke(self) -> None:
        """Confirmed server-side revocation/close.  Terminal."""
        self._state = LeaseState.REVOKED
