"""Windows x64 preflight/lifecycle primitives for the Kanade online sidecar.

Scope (P2 lane): fixed six-port reservation, independent monotonic per-end
lease and a fail-closed session-run supervisor.  No forwarding, no ad-hoc
encryption, no service/autostart, no configurable product proxy.
"""

from .lease import (
    DEFAULT_MAX_LOCAL_LEASE_SECONDS,
    LeaseClock,
    LeaseError,
    LeaseExpired,
    LeaseGenerationMismatch,
    LeaseRevoked,
    LeaseStale,
    LeaseState,
    LeaseUpdate,
    LocalLease,
    ManualClock,
    SystemClock,
)
from .ports import (
    BIND_HOST,
    GROUP_PORTS,
    LOCKED_TCP_PORTS,
    LOCKED_UDP_PORTS,
    LockedSixPortSource,
    PortGroupConflict,
    PortGroupError,
    PortGroupReservation,
    PortSource,
    SyntheticPortSource,
)
from .run import (
    ActivationBlockedError,
    PeerVerifier,
    RunState,
    SessionRun,
    SessionRunError,
)

__all__ = [
    "ActivationBlockedError",
    "BIND_HOST",
    "DEFAULT_MAX_LOCAL_LEASE_SECONDS",
    "GROUP_PORTS",
    "LOCKED_TCP_PORTS",
    "LOCKED_UDP_PORTS",
    "LeaseClock",
    "LeaseError",
    "LeaseExpired",
    "LeaseGenerationMismatch",
    "LeaseRevoked",
    "LeaseStale",
    "LeaseState",
    "LeaseUpdate",
    "LocalLease",
    "LockedSixPortSource",
    "ManualClock",
    "PeerVerifier",
    "PortGroupConflict",
    "PortGroupError",
    "PortGroupReservation",
    "PortSource",
    "RunState",
    "SessionRun",
    "SessionRunError",
    "SyntheticPortSource",
    "SystemClock",
]
