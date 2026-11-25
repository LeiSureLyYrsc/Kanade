"""Synthetic tests for the fail-closed session-run supervisor."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kanade_win32.lease import (  # noqa: E402
    LeaseGenerationMismatch,
    LeaseUpdate,
    ManualClock,
)
from kanade_win32.ports import PortGroupConflict, SyntheticPortSource  # noqa: E402
from kanade_win32.run import (  # noqa: E402
    ActivationBlockedError,
    RunState,
    SessionRun,
    SessionRunError,
)
from tests.fakes import FakeSocketFactory  # noqa: E402

SESSION = "session-0001"
RUN = "run-aaaa"

SYNTH = SyntheticPortSource((49152, 49153, 49154), (49155, 49156, 49157))


def make_run(factory: FakeSocketFactory, clock: ManualClock, **kwargs) -> SessionRun:
    return SessionRun(
        SESSION,
        RUN,
        clock,
        port_source=SYNTH,
        socket_factory=factory,
        **kwargs,
    )


def lease_update(received_mono: float = 0.0) -> LeaseUpdate:
    return LeaseUpdate(
        session_id=SESSION,
        run_id=RUN,
        server_time=1000.0,
        lease_until=1030.0,
        received_mono=received_mono,
        request_start_mono=received_mono,
    )


class PreflightTests(unittest.TestCase):
    def test_preflight_holds_unlistened_group(self) -> None:
        factory, clock = FakeSocketFactory(), ManualClock(0.0)
        run = make_run(factory, clock)
        res = run.preflight()
        self.assertEqual(run.state, RunState.PREFLIGHT_OK)
        self.assertTrue(res.held)
        self.assertFalse(res.listening)
        self.assertEqual(len(factory.created), 6)

    def test_preflight_conflict_rolls_back_everything(self) -> None:
        factory = FakeSocketFactory(fail_ports={49157})
        run = make_run(factory, ManualClock(0.0))
        with self.assertRaises(PortGroupConflict):
            run.preflight()
        self.assertEqual(run.state, RunState.CLOSED)
        self.assertIsNone(run.reservation)
        self.assertTrue(factory.all_closed())


class ActivationFailClosedTests(unittest.TestCase):
    def test_no_verifier_blocks_activation_and_releases_group(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0))
        run.preflight()
        with self.assertRaises(ActivationBlockedError):
            run.activate()
        self.assertEqual(run.state, RunState.ACTIVATION_BLOCKED)
        self.assertIsNone(run.reservation)
        self.assertTrue(factory.all_closed())

    def test_verifier_false_blocks_activation(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0), peer_verifier=DenyAll())
        run.preflight()
        with self.assertRaises(ActivationBlockedError):
            run.activate()
        self.assertEqual(run.state, RunState.ACTIVATION_BLOCKED)
        self.assertTrue(factory.all_closed())

    def test_verifier_raising_blocks_activation(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0), peer_verifier=Boom())
        run.preflight()
        with self.assertRaises(ActivationBlockedError):
            run.activate()
        self.assertEqual(run.state, RunState.ACTIVATION_BLOCKED)
        self.assertTrue(factory.all_closed())

    def test_verified_peer_activates_without_listening(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0), peer_verifier=AllowAll())
        run.preflight()
        run.confirm_lease(lease_update())
        run.activate()
        self.assertEqual(run.state, RunState.ACTIVE)
        # even a verified activation never listens or forwards here
        self.assertTrue(run.reservation is not None)
        self.assertFalse(run.reservation.listening)

    def test_verified_peer_without_lease_cannot_activate(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0), peer_verifier=AllowAll())
        run.preflight()
        with self.assertRaises(ActivationBlockedError):
            run.activate()
        self.assertTrue(factory.all_closed())
        with self.assertRaises(SessionRunError):
            run.confirm_lease(lease_update())


class DenyAll:
    def verify(self, session_id: str, run_id: str) -> bool:
        return False


class AllowAll:
    def verify(self, session_id: str, run_id: str) -> bool:
        return True


class Boom:
    def verify(self, session_id: str, run_id: str) -> bool:
        raise RuntimeError("verifier exploded")


class LeaseGateTests(unittest.TestCase):
    def test_lease_expiry_releases_whole_group(self) -> None:
        factory, clock = FakeSocketFactory(), ManualClock(0.0)
        run = make_run(factory, clock, peer_verifier=AllowAll())
        run.preflight()
        run.confirm_lease(lease_update())
        run.activate()
        self.assertEqual(run.tick(), RunState.ACTIVE)
        clock.advance(30.0)
        self.assertEqual(run.tick(), RunState.EXPIRED)
        self.assertIsNone(run.reservation)
        self.assertTrue(factory.all_closed())
        # terminal: tick stays expired, activation refused
        self.assertEqual(run.tick(), RunState.EXPIRED)
        with self.assertRaises(SessionRunError):
            run.activate()

    def test_rejected_lease_update_fails_run_closed(self) -> None:
        factory, clock = FakeSocketFactory(), ManualClock(0.0)
        run = make_run(factory, clock)
        run.preflight()
        bad = LeaseUpdate(
            session_id=SESSION,
            run_id="run-old",
            server_time=1000.0,
            lease_until=1030.0,
            received_mono=0.0,
            request_start_mono=0.0,
        )
        with self.assertRaises(LeaseGenerationMismatch):
            run.confirm_lease(bad)
        self.assertEqual(run.state, RunState.EXPIRED)
        self.assertTrue(factory.all_closed())

    def test_confirmed_revocation_releases_group(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0))
        run.preflight()
        run.revoke()
        self.assertEqual(run.state, RunState.REVOKED)
        self.assertTrue(factory.all_closed())
        run.revoke()  # idempotent


class IpcProcessCancelTests(unittest.TestCase):
    def test_ipc_loss_fails_closed(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0))
        run.preflight()
        self.assertEqual(run.ipc_heartbeat(True), RunState.PREFLIGHT_OK)
        self.assertEqual(run.ipc_heartbeat(False), RunState.CLOSED)
        self.assertTrue(factory.all_closed())

    def test_cancel_releases_everything_and_is_idempotent(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0))
        run.preflight()
        run.cancel()
        self.assertEqual(run.state, RunState.CLOSED)
        self.assertTrue(factory.all_closed())
        run.cancel()
        run.close()
        self.assertEqual(run.state, RunState.CLOSED)

    def test_terminal_run_refuses_further_steps(self) -> None:
        factory = FakeSocketFactory()
        run = make_run(factory, ManualClock(0.0))
        run.preflight()
        run.cancel()
        with self.assertRaises(SessionRunError):
            run.preflight()
        with self.assertRaises(SessionRunError):
            run.activate()
        with self.assertRaises(SessionRunError):
            run.confirm_lease(lease_update())

    def test_context_manager_releases_on_exit(self) -> None:
        factory = FakeSocketFactory()
        with make_run(factory, ManualClock(0.0)) as run:
            run.preflight()
        self.assertEqual(run.state, RunState.CLOSED)
        self.assertTrue(factory.all_closed())


if __name__ == "__main__":
    unittest.main()
