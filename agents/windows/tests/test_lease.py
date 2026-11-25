"""Synthetic tests for the independent monotonic per-end lease."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kanade_win32.lease import (  # noqa: E402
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

SESSION = "session-0001"
RUN = "run-aaaa"


def make_lease(clock: ManualClock, **kwargs) -> LocalLease:
    return LocalLease(SESSION, RUN, clock, **kwargs)


def update(
    *,
    run_id: str = RUN,
    session_id: str = SESSION,
    server_time: float = 1000.0,
    lease_until: float = 1060.0,
    received_mono: float = 5.0,
    request_start_mono: float = 0.0,
) -> LeaseUpdate:
    return LeaseUpdate(
        session_id=session_id,
        run_id=run_id,
        server_time=server_time,
        lease_until=lease_until,
        received_mono=received_mono,
        request_start_mono=request_start_mono,
    )


class DeadlineComputationTests(unittest.TestCase):
    def test_deadline_is_server_window_from_request_start(self) -> None:
        clock = ManualClock(5.0)
        lease = make_lease(clock)
        deadline = lease.confirm(update(received_mono=5.0))
        self.assertEqual(deadline, 59.0)
        self.assertEqual(lease.last_confirmed_deadline, 59.0)

    def test_local_cap_measured_from_request_start(self) -> None:
        clock = ManualClock(10.0)
        lease = make_lease(clock, max_local_lease_seconds=45.0)
        deadline = lease.confirm(update(received_mono=10.0, request_start_mono=5.0))
        self.assertEqual(deadline, 50.0)

    def test_late_reply_cannot_create_lease(self) -> None:
        lease = make_lease(ManualClock(85.0))
        with self.assertRaises(LeaseStale):
            lease.confirm(update(received_mono=85.0))

    def test_nan_timestamp_fails_closed(self) -> None:
        lease = make_lease(ManualClock(5.0))
        with self.assertRaises(LeaseStale):
            lease.confirm(update(request_start_mono=float("nan")))

    def test_oversized_server_window_rejected_fail_closed(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        with self.assertRaises(LeaseStale):
            lease.confirm(update(lease_until=1000.0 + 3600.0))
        self.assertEqual(lease.state, LeaseState.EXPIRED)

    def test_zero_or_negative_window_rejected_fail_closed(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        with self.assertRaises(LeaseStale):
            lease.confirm(update(lease_until=1000.0))
        self.assertEqual(lease.state, LeaseState.EXPIRED)


class MonotonicityTests(unittest.TestCase):
    def test_renewals_extend_monotonically(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        first = lease.confirm(update(received_mono=0.0))
        clock.advance(32.0)
        second = lease.confirm(update(server_time=1030.0, lease_until=1090.0,
                                      received_mono=32.0, request_start_mono=30.0))
        self.assertEqual(first, 59.0)
        self.assertEqual(second, 89.0)
        self.assertGreater(second, first)

    def test_non_advancing_renewal_is_stale_fail_closed(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        lease.confirm(update(received_mono=0.0))
        with self.assertRaises(LeaseStale):
            # replayed update: same deadline, cannot hold or extend the lease
            lease.confirm(update(received_mono=0.0))
        self.assertEqual(lease.state, LeaseState.EXPIRED)
        with self.assertRaises(LeaseExpired):
            lease.confirm(update(server_time=1060.0, lease_until=1120.0, received_mono=60.0))

    def test_peer_renewal_cannot_keep_offline_end_alive(self) -> None:
        host_clock, client_clock = ManualClock(0.0), ManualClock(400.0)
        host = make_lease(host_clock)
        client = LocalLease(SESSION, "client-run", client_clock)
        host.confirm(update(received_mono=0.0))
        client.confirm(update(run_id="client-run", received_mono=400.0,
                              request_start_mono=400.0))
        host_clock.advance(30.0)
        host.confirm(update(server_time=1030.0, lease_until=1090.0,
                            received_mono=30.0, request_start_mono=30.0))
        host_clock.advance(29.0)
        client_clock.advance(59.0)
        self.assertFalse(host.expired())
        self.assertTrue(client.expired())

    def test_expired_lease_cannot_be_revived(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        lease.confirm(update(received_mono=0.0))
        clock.advance(60.0)
        with self.assertRaises(LeaseExpired):
            lease.confirm(
                update(server_time=1060.0, lease_until=1120.0,
                       received_mono=60.0, request_start_mono=50.0)
            )
        self.assertTrue(lease.expired())

    def test_expiry_is_sticky_at_exact_deadline(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        lease.confirm(update(received_mono=0.0))
        clock.advance(58.999)
        self.assertFalse(lease.expired())
        clock.advance(0.001)
        self.assertTrue(lease.expired())
        self.assertEqual(lease.remaining(), 0.0)

    def test_generation_mismatch_session_fails_closed(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        with self.assertRaises(LeaseGenerationMismatch):
            lease.confirm(update(session_id="session-other"))
        self.assertEqual(lease.state, LeaseState.EXPIRED)

    def test_generation_mismatch_run_fails_closed(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        with self.assertRaises(LeaseGenerationMismatch):
            lease.confirm(update(run_id="run-old-generation"))
        self.assertEqual(lease.state, LeaseState.EXPIRED)

    def test_revoke_is_terminal(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        lease.confirm(update(received_mono=0.0))
        lease.revoke()
        self.assertEqual(lease.state, LeaseState.REVOKED)
        with self.assertRaises(LeaseRevoked):
            lease.confirm(
                update(server_time=1030.0, lease_until=1090.0, received_mono=30.0)
            )
        self.assertEqual(lease.remaining(), 0.0)

    def test_remaining_counts_down_to_deadline(self) -> None:
        clock = ManualClock(0.0)
        lease = make_lease(clock)
        lease.confirm(update(received_mono=0.0))
        clock.advance(45.0)
        self.assertAlmostEqual(lease.remaining(), 14.0)

    def test_wall_clock_is_irrelevant(self) -> None:
        # The lease only ever sees a monotonic clock seam; there is no wall
        # clock input that could jump the deadline backwards or forwards.
        clock = ManualClock(1000.0)
        lease = make_lease(clock)
        deadline = lease.confirm(update(received_mono=1000.0, request_start_mono=1000.0))
        self.assertEqual(deadline, 1059.0)
        clock.advance(1.0)  # only monotonic advancement moves anything
        self.assertAlmostEqual(lease.remaining(), 58.0)


class SystemClockSmokeTests(unittest.TestCase):
    def test_system_clock_is_monotonic_float(self) -> None:
        clock = SystemClock()
        a = clock.monotonic()
        b = clock.monotonic()
        self.assertIsInstance(a, float)
        self.assertGreaterEqual(b, a)


if __name__ == "__main__":
    unittest.main()
