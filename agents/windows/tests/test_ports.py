"""Synthetic tests for the fixed six-port group reservation."""

from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kanade_win32.ports import (  # noqa: E402
    BIND_HOST,
    GROUP_PORTS,
    LOCKED_TCP_PORTS,
    LOCKED_UDP_PORTS,
    LockedSixPortSource,
    PortGroupConflict,
    PortGroupError,
    PortGroupReservation,
    SyntheticPortSource,
)
from tests.fakes import FakeSocketFactory  # noqa: E402

EXCLUSIVE = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)


class LockedSourceTests(unittest.TestCase):
    def test_locked_source_returns_exact_six(self) -> None:
        src = LockedSixPortSource()
        self.assertEqual(src.tcp_ports(), (47989, 47984, 48010))
        self.assertEqual(src.udp_ports(), (47998, 47999, 48000))
        self.assertEqual(len(set(GROUP_PORTS)), 6)
        self.assertNotIn(47990, GROUP_PORTS)  # management UI never mapped
        self.assertNotIn(48001, GROUP_PORTS)  # mic port never mapped


class SyntheticSourceTests(unittest.TestCase):
    def test_valid_synthetic_group_accepted(self) -> None:
        src = SyntheticPortSource((49152, 49153, 49154), (49155, 49156, 49157))
        self.assertEqual(src.tcp_ports(), (49152, 49153, 49154))
        self.assertEqual(src.udp_ports(), (49155, 49156, 49157))

    def test_production_ports_rejected(self) -> None:
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((47989, 49153, 49154), (49155, 49156, 49157))

    def test_forbidden_ports_rejected(self) -> None:
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((49152, 49153, 49154), (49155, 47990, 49157))
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((49152, 49153, 49154), (49155, 48001, 49157))

    def test_below_dynamic_range_rejected(self) -> None:
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((8000, 49153, 49154), (49155, 49156, 49157))
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((49152, 49153, 49154), (49155, 5432, 49157))

    def test_duplicates_and_wrong_count_rejected(self) -> None:
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((49152, 49152, 49154), (49155, 49156, 49157))
        with self.assertRaises(PortGroupError):
            SyntheticPortSource((49152, 49153), (49155, 49156, 49157))


@unittest.skipIf(EXCLUSIVE is None, "SO_EXCLUSIVEADDRUSE unavailable")
class ReservationFakeSocketTests(unittest.TestCase):
    def make_factory(self, fail_ports=None) -> FakeSocketFactory:
        return FakeSocketFactory(fail_ports)

    def test_binds_exact_group_loopback_exclusive_unlistened(self) -> None:
        factory = self.make_factory()
        res = PortGroupReservation(socket_factory=factory)
        self.assertTrue(res.held)
        self.assertFalse(res.listening)
        self.assertEqual(
            sorted(res.bound_ports()),
            sorted(
                [("tcp", p) for p in LOCKED_TCP_PORTS]
                + [("udp", p) for p in LOCKED_UDP_PORTS]
            ),
        )
        self.assertEqual(sorted(factory.bound_ports()), sorted(GROUP_PORTS))
        for sock in factory.created:
            binds = [e for e in sock.events if e[0] == "bind"]
            self.assertEqual(binds, [("bind", (BIND_HOST, sock.bound_to[1]))])
            self.assertEqual(sock.family, socket.AF_INET)
            self.assertIn(sock.socktype, (socket.SOCK_STREAM, socket.SOCK_DGRAM))
        self.assertTrue(factory.exclusive_before_bind(EXCLUSIVE))
        # reservations are never listened on
        with self.assertRaises(PortGroupError):
            res.listen()

    def test_whole_group_rollback_on_last_udp_conflict(self) -> None:
        factory = self.make_factory(fail_ports={48000})
        with self.assertRaises(PortGroupConflict) as ctx:
            PortGroupReservation(socket_factory=factory)
        self.assertIn(48000, ctx.exception.failures)
        self.assertEqual(ctx.exception.failures[48000], "address already in use")
        # five sockets were bound before the failure; all rolled back
        self.assertEqual(len(factory.created), 6)
        self.assertTrue(factory.all_closed())

    def test_rollback_reports_every_conflict_and_holds_nothing(self) -> None:
        factory = self.make_factory(fail_ports={47984})
        with self.assertRaises(PortGroupConflict) as ctx:
            PortGroupReservation(socket_factory=factory)
        self.assertEqual(list(ctx.exception.failures), [47984])
        self.assertTrue(factory.all_closed())

    def test_close_idempotent(self) -> None:
        factory = self.make_factory()
        res = PortGroupReservation(socket_factory=factory)
        res.close()
        res.close()
        self.assertEqual(res.bound_ports(), ())
        self.assertFalse(res.held)
        self.assertTrue(factory.all_closed())

    def test_wildcard_bind_refused(self) -> None:
        with self.assertRaises(PortGroupError):
            PortGroupReservation(socket_factory=self.make_factory(), bind_host="0.0.0.0")

    def test_synthetic_source_used_for_product_identical_logic(self) -> None:
        src = SyntheticPortSource((49152, 49153, 49154), (49155, 49156, 49157))
        factory = self.make_factory(fail_ports={49157})
        with self.assertRaises(PortGroupConflict) as ctx:
            PortGroupReservation(src, socket_factory=factory)
        self.assertEqual(list(ctx.exception.failures), [49157])
        self.assertTrue(factory.all_closed())


@unittest.skipIf(EXCLUSIVE is None, "SO_EXCLUSIVEADDRUSE unavailable")
class ReservationRealSocketSmokeTests(unittest.TestCase):
    """One smoke test on OS-assigned ephemeral ports only.

    Ports are discovered via bind(0) and closed again before use; no real
    local service port and no locked product port is ever touched.
    """

    def discover_synthetic_ports(self):
        found = []
        probes = []
        try:
            while len(found) < 6:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, EXCLUSIVE, 1)
                try:
                    sock.bind((BIND_HOST, 0))
                except OSError:
                    sock.close()
                    self.skipTest("loopback bind unavailable in this environment")
                port = sock.getsockname()[1]
                probes.append(sock)
                if port not in GROUP_PORTS and port not in found:
                    found.append(port)
        finally:
            for sock in probes:
                sock.close()
        return SyntheticPortSource(tuple(found[:3]), tuple(found[3:]))

    def test_real_loopback_group_exclusive_and_released(self) -> None:
        source = self.discover_synthetic_ports()
        try:
            res = PortGroupReservation(source)
        except PortGroupConflict:
            self.skipTest("ephemeral port raced; environment too busy")
        self.assertTrue(res.held)
        self.assertFalse(res.listening)
        held_port = source.tcp_ports()[0]
        try:
            intruder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                with self.assertRaises(OSError):
                    intruder.bind((BIND_HOST, held_port))
            finally:
                intruder.close()
        finally:
            res.close()
        # after release the port is bindable again (the group is gone)
        again = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            again.setsockopt(socket.SOL_SOCKET, EXCLUSIVE, 1)
            again.bind((BIND_HOST, held_port))
        finally:
            again.close()


if __name__ == "__main__":
    unittest.main()
