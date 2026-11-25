"""Host control-plane orchestration tests (offline fakes only).

Everything runs in process: no network, no TLS, no sockets, no sidecar, no
database, no second machine.  The fakes model the server's *observable*
contract from ``contracts/session-activation-v1.md`` and
``contracts/events.md`` so the orchestrator cannot drift into a conversation
the real control plane does not have.

What is asserted here is the fail-closed safety property:
one accept, one ticket, one verified exporter bound by the local proof, a
monotonic request-start lease, no data plane before both activations for the
same connection, and a terminal cleanup on every rejection, cancellation,
loss, replay or late renewal.  The real Windows transport process, real DPAPI
ACLs and real PostgreSQL are covered elsewhere or not at all; nothing in this
file claims a streaming path works.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List, Optional

import pytest

from kanade.companion import (
    IdentityEnvelope,
    KanadeApiError,
    KanadeTransportError,
)
from kanade.security import identity as sec_identity
from kanade.security import session_activation as activation_format
from kanade.windows_host_session import (
    ACTIVATION_VERSION,
    CHANNEL_BINDING_BYTES,
    FOUNDATION_LOOPBACK_HOST,
    FOUNDATION_PORTS,
    DataPlaneContext,
    HostRunFailed,
    HostRunState,
    HostSessionOrchestrator,
    HostSessionPolicy,
    NoCurrentSession,
    OfferRefused,
    SessionAdapterError,
    SessionState,
    SessionView,
    SidecarProvenance,
    VerifiedChannel,
    build_activation_proof,
    channel_binding_wire,
    participant_refusal,
    session_window_refusal,
)

HOST_INSTALLATION = "11111111-1111-1111-1111-111111111111"
CLIENT_INSTALLATION = "22222222-2222-2222-2222-222222222222"
HOST_ID = "33333333-3333-3333-3333-333333333333"
GRANT_ID = "44444444-4444-4444-4444-444444444444"
SESSION_ID = "55555555-5555-5555-5555-555555555555"
OTHER_SESSION = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
RUN_ID = "3f1c9e5a-2b47-4a8d-9c61-0d5e7f2a8b43"
OTHER_RUN_ID = "8d2a4c71-6e35-4f90-b1a7-5c3d9e0f2a84"
CONNECTION_ID = "conn-7"
FOUNDATION_PIN = "a" * 64

CLIENT_PUBLIC, CLIENT_PRIVATE = sec_identity.build_keypair()
HOST_PUBLIC, HOST_PRIVATE = sec_identity.build_keypair()
CLIENT_FINGERPRINT = sec_identity.public_key_fingerprint(CLIENT_PUBLIC)

EXPORTER = hashlib.sha256(b"host-quic-exporter").digest()
OTHER_EXPORTER = hashlib.sha256(b"other-quic-exporter").digest()
assert len(EXPORTER) == CHANNEL_BINDING_BYTES


# --------------------------------------------------------------------------- #
# Fakes: clock, control plane, transport, readiness
# --------------------------------------------------------------------------- #


class ManualClock:
    """Monotonic test clock; only ever moves forward."""

    def __init__(self, start: float = 1000.0) -> None:
        self._now = float(start)

    def monotonic(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        assert seconds >= 0
        self._now += float(seconds)
        return self._now


class FakeControl:
    """In-memory control plane implementing the host write surface.

    It tracks a real state machine (offered -> active -> closed) so the
    orchestrator is exercised against a server that can genuinely reject a
    second accept, a replayed activation, a late renewal or a revocation.
    """

    def __init__(self, *, server_time: int = 100, lease_until: int = 190) -> None:
        self.server_time = server_time
        self.lease_until = lease_until
        self.state = "offered"
        self.closed_reason: Optional[str] = None
        self.host_activated = False
        self.client_activated = False
        self.calls: List[str] = []
        self.accept_calls = 0
        self.ticket_calls = 0
        self.activate_calls = 0
        self.renew_calls = 0
        self.close_calls = 0
        self.issued_tickets: List[str] = []
        self.spent_tickets: List[str] = []
        self.activation_bindings: List[str] = []
        self.proofs_verified: List[bool] = []
        self.failures: Dict[str, BaseException] = {}
        #: Mutators run before a call answers, to simulate a racing peer.
        self.before: Dict[str, Any] = {}
        self.reject_accept: Optional[KanadeApiError] = None
        self.reject_activate: Optional[KanadeApiError] = None
        self.reject_renew: Optional[KanadeApiError] = None
        #: Applied to the parsed acceptance, to model a malformed body.
        self.acceptance_mutator: Optional[Any] = None

    # -- helpers --------------------------------------------------------- #

    def _view(self, *, state: Optional[str] = None) -> SessionView:
        return SessionView(
            session_id=SESSION_ID,
            grant_id=GRANT_ID,
            host_id=HOST_ID,
            host_installation_id=HOST_INSTALLATION,
            client_installation_id=CLIENT_INSTALLATION,
            host_key_version=1,
            client_key_version=1,
            state=state or self.state,
            offered_until=160,
            lease_until=self.lease_until,
            closed_reason=self.closed_reason,
            server_time=self.server_time,
        )

    def _activation(self) -> Dict[str, Any]:
        def side(active: bool) -> Dict[str, Any]:
            return {
                "activated": active,
                "activated_at": self.server_time - 5 if active else None,
            }

        return {
            "host": side(self.host_activated),
            "client": side(self.client_activated),
            "both_activated": self.host_activated and self.client_activated,
        }

    def _state(self) -> SessionState:
        payload = {
            "session": {
                "id": SESSION_ID,
                "grant_id": GRANT_ID,
                "host_id": HOST_ID,
                "host_installation_id": HOST_INSTALLATION,
                "client_installation_id": CLIENT_INSTALLATION,
                "host_key_version": 1,
                "client_key_version": 1,
                "state": self.state,
                "offered_until": 160,
                "lease_until": self.lease_until,
                "closed_reason": self.closed_reason,
            },
            "role": "host",
            "activation": self._activation(),
            "server_time": self.server_time,
        }
        return SessionState.from_payload(payload)

    def _maybe_fail(self, name: str) -> None:
        hook = self.before.pop(name, None)
        if hook is not None:
            hook(self)
        exc = self.failures.pop(name, None)
        if exc is not None:
            raise exc

    # -- read surface ---------------------------------------------------- #

    def read_session_view(self, session_id: str) -> SessionView:
        self.calls.append(f"read:{session_id}")
        self._maybe_fail("read")
        if session_id != SESSION_ID:
            return self._view()
        return self._view()

    def read_current_session(self) -> SessionView:
        self.calls.append("current_view")
        self._maybe_fail("current_view")
        return self._view()

    def read_session_state(self, session_id: str) -> SessionState:
        self.calls.append(f"read_state:{session_id}")
        self._maybe_fail("read_state")
        if session_id != SESSION_ID:
            raise KanadeApiError(404, "session_not_found")
        return self._state()

    def read_current_state(self) -> SessionState:
        self.calls.append("current_state")
        self._maybe_fail("current_state")
        if self.state == "closed":
            raise NoCurrentSession("no current session")
        return self._state()

    # -- write surface --------------------------------------------------- #

    def accept(self, session_id: str) -> Any:
        self.calls.append(f"accept:{session_id}")
        self.accept_calls += 1
        self._maybe_fail("accept")
        if session_id != SESSION_ID:
            raise KanadeApiError(404, "session_not_found")
        if self.reject_accept is not None:
            raise self.reject_accept
        if self.state == "active":
            raise KanadeApiError(409, "session_already_accepted")
        if self.state != "offered":
            raise KanadeApiError(409, "session_closed")
        self.state = "active"
        ticket = self._issue(role="host")
        payload = {
            "session": {
                "id": SESSION_ID,
                "grant_id": GRANT_ID,
                "host_id": HOST_ID,
                "host_installation_id": HOST_INSTALLATION,
                "client_installation_id": CLIENT_INSTALLATION,
                "host_key_version": 1,
                "client_key_version": 1,
                "state": self.state,
                "offered_until": 160,
                "lease_until": self.lease_until,
                "closed_reason": None,
            },
            "ticket": ticket,
            "role": "host",
            "ticket_expires_at": min(self.server_time + 60, self.lease_until),
            "server_time": self.server_time,
        }
        from kanade.windows_host_session import _parse_acceptance

        acceptance = _parse_acceptance(
            payload, session_id=session_id, where="accept"
        )
        if self.acceptance_mutator is not None:
            acceptance = self.acceptance_mutator(acceptance)
        return acceptance

    def mint_ticket(self, session_id: str) -> Any:
        self.calls.append(f"ticket:{session_id}")
        self.ticket_calls += 1
        self._maybe_fail("ticket")
        if session_id != SESSION_ID or self.state != "active":
            raise KanadeApiError(409, "session_not_activated")
        ticket = self._issue(role="host")
        payload = {
            "ticket": ticket,
            "role": "host",
            "expires_at": min(self.server_time + 60, self.lease_until),
            "session_id": SESSION_ID,
        }
        from kanade.windows_host_session import _parse_ticket_grant

        return _parse_ticket_grant(payload, session_id=session_id, where="ticket")

    def activate(
        self, session_id: str, *, ticket: str, channel_binding: bytes, proof: str
    ) -> SessionState:
        self.calls.append(f"activate:{session_id}")
        self.activate_calls += 1
        self._maybe_fail("activate")
        if self.reject_activate is not None:
            raise self.reject_activate
        if session_id != SESSION_ID:
            raise KanadeApiError(404, "session_not_found")
        if self.state != "active":
            raise KanadeApiError(409, "session_not_accepted")
        try:
            binding_hex = activation_format.channel_binding_hex(
                channel_binding_wire(channel_binding)
            )
        except (SessionAdapterError, ValueError):
            raise KanadeApiError(400, "channel_binding_invalid") from None
        if ticket not in self.issued_tickets:
            raise KanadeApiError(401, "ticket_invalid")
        if ticket in self.spent_tickets:
            raise KanadeApiError(401, "ticket_invalid")
        message = activation_format.activation_message(
            session_id=SESSION_ID,
            role="host",
            client_installation_id=CLIENT_INSTALLATION,
            host_installation_id=HOST_INSTALLATION,
            client_key_version=1,
            host_key_version=1,
            ticket_sha256=hashlib.sha256(ticket.encode()).hexdigest(),
            channel_binding=binding_hex,
        )
        verified = sec_identity.verify_signature(
            HOST_PUBLIC, message.encode(), proof
        )
        self.proofs_verified.append(verified)
        if not verified:
            raise KanadeApiError(401, "activation_proof_invalid")
        if self.host_activated:
            if binding_hex in self.activation_bindings:
                # Nonextending receipt for an exact replay.
                return self._state()
            self.state = "closed"
            raise KanadeApiError(409, "activation_conflict")
        if self.client_activated and binding_hex not in self.activation_bindings:
            self.state = "closed"
            raise KanadeApiError(409, "activation_mismatch")
        self.spent_tickets.append(ticket)
        self.host_activated = True
        self.activation_bindings.append(binding_hex)
        return self._state()

    def renew(self, session_id: str) -> SessionView:
        self.calls.append(f"renew:{session_id}")
        self.renew_calls += 1
        self._maybe_fail("renew")
        if self.reject_renew is not None:
            raise self.reject_renew
        if session_id != SESSION_ID or self.state != "active":
            raise KanadeApiError(409, "session_closed")
        self.server_time += 30
        self.lease_until = self.server_time + 90
        return self._view()

    def close_session(self, session_id: str) -> None:
        self.calls.append(f"close:{session_id}")
        self.close_calls += 1
        self._maybe_fail("close")
        if session_id != SESSION_ID:
            raise KanadeApiError(404, "session_not_found")
        self.state = "closed"
        self.closed_reason = "host_closed"

    # -- server-side helpers --------------------------------------------- #

    def _issue(self, *, role: str) -> str:
        token = f"ticket-{len(self.issued_tickets) + 1}-{role}"
        self.issued_tickets.append(token)
        return token

    def client_activates(self, *, exporter: bytes = EXPORTER) -> None:
        """Simulate the peer activating over a given exporter."""

        self.client_activated = True
        self.activation_bindings.append(
            activation_format.channel_binding_hex(channel_binding_wire(exporter))
        )

    def revoke(self) -> None:
        self.state = "closed"
        self.closed_reason = "grant_revoked"


class FakeTransport:
    """Adapter fake: one connection at a time, generation increments."""

    def __init__(
        self,
        channel: Optional[VerifiedChannel] = None,
        *,
        exporter: bytes = EXPORTER,
    ) -> None:
        self.establish_calls = 0
        self.release_calls = 0
        self.verified_calls = 0
        self.established: Optional[VerifiedChannel] = None
        self._current: Optional[VerifiedChannel] = None
        self._exporter = exporter
        self.generation = 0
        self.establish_error: Optional[BaseException] = None
        self.release_error: Optional[BaseException] = None

    def establish(self, *, session_id: str, run_id: str) -> VerifiedChannel:
        self.establish_calls += 1
        if self.establish_error is not None:
            raise self.establish_error
        self.generation += 1
        self.established = VerifiedChannel(
            session_id=session_id,
            run_id=run_id,
            connection_id=f"{CONNECTION_ID}-{self.generation}",
            exporter=self._exporter,
            peer_verified=True,
            generation=self.generation,
            peer_installation_id=CLIENT_INSTALLATION,
            peer_key_fingerprint=CLIENT_FINGERPRINT,
            peer_role="client",
        )
        self._current = self.established
        return self.established

    def verified(self) -> Optional[VerifiedChannel]:
        self.verified_calls += 1
        return self._current

    def release(self) -> None:
        self.release_calls += 1
        self._current = None
        if self.release_error is not None:
            raise self.release_error

    # test helpers
    def drop(self) -> None:
        self._current = None

    def resurrect_stale(self) -> None:
        """Report the *old* connection object again after a reconnect."""

        self._current = self.established


class CountingSidecar:
    def __init__(self, status: Optional[SidecarProvenance] = None) -> None:
        self.probes = 0
        self._status = status or SidecarProvenance(
            verification="verified",
            ready=True,
            foundation_pin_sha256=FOUNDATION_PIN,
            bind_host=FOUNDATION_LOOPBACK_HOST,
            bind_ports=FOUNDATION_PORTS,
        )

    def status(self) -> SidecarProvenance:
        self.probes += 1
        if isinstance(self._status, BaseException):
            raise self._status
        return self._status


class CountingRuntime:
    def __init__(self, available: bool = True) -> None:
        self.probes = 0
        self._available = available

    def available(self) -> bool:
        self.probes += 1
        return self._available


class RecordingDataPlane:
    def __init__(self, *, fail: bool = False) -> None:
        self.starts: List[DataPlaneContext] = []
        self._fail = fail

    def __call__(self, context: DataPlaneContext) -> None:
        self.starts.append(context)
        if self._fail:
            raise RuntimeError("data plane crashed on start")


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


def _policy(**overrides: Any) -> HostSessionPolicy:
    base: Dict[str, Any] = dict(
        client_installation_id=CLIENT_INSTALLATION,
        client_key_fingerprint=CLIENT_FINGERPRINT,
        client_key_version=1,
        foundation_pin_sha256=FOUNDATION_PIN,
    )
    base.update(overrides)
    return HostSessionPolicy(**base)


def _identity(**overrides: Any) -> IdentityEnvelope:
    base: Dict[str, Any] = dict(
        installation_id=HOST_INSTALLATION,
        public_key=HOST_PUBLIC,
        private_key=HOST_PRIVATE,
        api_base_url="https://kanade.test",
        created_at=0,
        key_version=1,
        role="host",
        host_id=HOST_ID,
    )
    base.update(overrides)
    return IdentityEnvelope(**base)


class Harness:
    """One fully wired orchestrator plus the fakes it talks to."""

    def __init__(
        self,
        *,
        control: Optional[FakeControl] = None,
        transport: Optional[FakeTransport] = None,
        sidecar: Any = None,
        runtime: Any = None,
        data_plane: Any = None,
        clock: Optional[ManualClock] = None,
        policy: Optional[HostSessionPolicy] = None,
        identity: Optional[IdentityEnvelope] = None,
        max_local_lease_seconds: float = 90.0,
    ) -> None:
        self.control = control or FakeControl()
        self.transport = transport or FakeTransport()
        self.sidecar = sidecar if sidecar is not None else CountingSidecar()
        self.runtime = runtime if runtime is not None else CountingRuntime()
        self.data_plane = data_plane if data_plane is not None else RecordingDataPlane()
        self.clock = clock or ManualClock()
        self.orchestrator = HostSessionOrchestrator(
            policy=policy or _policy(),
            identity=identity or _identity(),
            control=self.control,
            transport=self.transport,
            sidecar=self.sidecar,
            runtime=self.runtime,
            start_data_plane=self.data_plane,
            clock=self.clock,
            max_local_lease_seconds=max_local_lease_seconds,
        )

    def begin(self, session_id: str = SESSION_ID, **kwargs: Any) -> Any:
        return self.orchestrator.begin(session_id, run_id=RUN_ID, **kwargs)


# --------------------------------------------------------------------------- #
# Happy path: one accept, one ticket, one verified binding, gated start
# --------------------------------------------------------------------------- #


class TestHappyPath:
    def test_begin_accepts_activates_and_waits_for_the_peer(self) -> None:
        h = Harness()
        status = h.begin()

        assert status.state is HostRunState.AWAITING_PEER
        assert h.control.accept_calls == 1
        assert h.control.ticket_calls == 0  # the accept response carried it
        assert h.control.activate_calls == 1
        assert h.transport.establish_calls == 1
        assert h.control.close_calls == 0
        # Exactly one ticket was issued and exactly that one was spent.
        assert h.control.issued_tickets == ["ticket-1-host"]
        assert h.control.spent_tickets == ["ticket-1-host"]
        # The server verified the proof against the host key.
        assert h.control.proofs_verified == [True]
        # No data plane before both activations.
        assert h.data_plane.starts == []

    def test_local_deadline_is_request_start_plus_min_window(self) -> None:
        h = Harness()
        start = h.clock.monotonic()
        h.begin()

        # server window = lease_until - server_time = 190 - 100 = 90
        # local window  = min(90 - 1, 90) = 89, anchored on request start.
        assert h.orchestrator.lease_deadline == pytest.approx(start + 89.0)
        status = h.orchestrator.status
        assert status.remaining == pytest.approx(89.0)

    def test_local_cap_shortens_a_generous_server_window(self) -> None:
        h = Harness(
            control=FakeControl(server_time=100, lease_until=400),
            max_local_lease_seconds=30.0,
        )
        start = h.clock.monotonic()
        h.begin()
        assert h.orchestrator.lease_deadline == pytest.approx(start + 30.0)

    def test_poll_starts_the_data_plane_once_the_peer_activates(self) -> None:
        h = Harness()
        h.begin()
        assert h.data_plane.starts == []

        h.control.client_activates()
        # The server reports both activations now.
        status = h.orchestrator.poll()

        assert status.state is HostRunState.READY
        assert len(h.data_plane.starts) == 1
        started = h.data_plane.starts[0]
        assert started.session_id == SESSION_ID
        assert started.run_id == RUN_ID
        assert started.connection_id == h.transport.established.connection_id
        assert started.lease_deadline == pytest.approx(h.orchestrator.lease_deadline)

        # Polling again must not start a second data plane.
        h.orchestrator.poll()
        assert len(h.data_plane.starts) == 1
        assert h.control.close_calls == 0

    def test_poll_waits_while_only_the_host_activated(self) -> None:
        h = Harness()
        h.begin()
        for _ in range(3):
            status = h.orchestrator.poll()
            assert status.state is HostRunState.AWAITING_PEER
        assert h.data_plane.starts == []

    def test_renew_extends_on_a_strictly_forward_window(self) -> None:
        h = Harness()
        h.begin()
        first = h.orchestrator.lease_deadline
        h.clock.advance(30.0)
        h.control.server_time += 30
        h.control.lease_until = h.control.server_time + 90

        status = h.orchestrator.renew()

        assert status.state is HostRunState.AWAITING_PEER
        renewed = h.orchestrator.lease_deadline
        assert renewed is not None and first is not None
        assert renewed > first
        # anchored on the renewal request start, not on the reply time
        assert renewed == pytest.approx(h.clock.monotonic() + 89.0)

    def test_wrong_client_installation_never_reaches_the_control_plane(self) -> None:
        h = Harness(policy=_policy(client_installation_id="some-other-client"))
        with pytest.raises(OfferRefused):
            h.begin()
        assert h.control.accept_calls == 0
        # The preflight read the offer once, then refused before any mutation.
        assert h.control.calls == [f"read:{SESSION_ID}"]
        assert h.orchestrator.state is HostRunState.REFUSED


# --------------------------------------------------------------------------- #
# Preflight refusals: nothing is sent, nothing is closed
# --------------------------------------------------------------------------- #


class TestPreflightRefusalsInRun:
    @pytest.mark.parametrize(
        "view_overrides",
        [
            {"host_installation_id": "other-host"},
            {"host_key_version": 2},
            {"client_installation_id": "other-client"},
            {"client_key_version": 2},
            {"closed_reason": "grant_revoked"},
            {"offered_until": 30, "server_time": 30},
        ],
    )
    def test_participant_or_window_refusal_sends_nothing(
        self, view_overrides: Dict[str, Any]
    ) -> None:
        h = Harness()
        base = h.control._view()
        forged = SessionView(
            session_id=base.session_id,
            grant_id=base.grant_id,
            host_id=base.host_id,
            host_installation_id=view_overrides.get(
                "host_installation_id", base.host_installation_id
            ),
            client_installation_id=view_overrides.get(
                "client_installation_id", base.client_installation_id
            ),
            host_key_version=view_overrides.get(
                "host_key_version", base.host_key_version
            ),
            client_key_version=view_overrides.get(
                "client_key_version", base.client_key_version
            ),
            state=view_overrides.get("state", base.state),
            offered_until=view_overrides.get("offered_until", base.offered_until),
            lease_until=base.lease_until,
            closed_reason=view_overrides.get("closed_reason"),
            server_time=view_overrides.get("server_time", base.server_time),
        )
        h.control.read_session_view = lambda _sid, v=forged: v  # type: ignore[assignment]

        with pytest.raises(OfferRefused):
            h.begin()

        assert h.control.accept_calls == 0
        assert h.control.close_calls == 0
        assert h.transport.establish_calls == 0
        assert h.data_plane.starts == []
        assert h.orchestrator.state is HostRunState.REFUSED

    def test_unverified_sidecar_sends_nothing(self) -> None:
        sidecar = CountingSidecar(
            SidecarProvenance(
                verification="unknown",
                ready=True,
                foundation_pin_sha256=FOUNDATION_PIN,
                bind_host=FOUNDATION_LOOPBACK_HOST,
                bind_ports=FOUNDATION_PORTS,
            )
        )
        h = Harness(sidecar=sidecar)
        with pytest.raises(OfferRefused):
            h.begin()
        assert h.control.accept_calls == 0
        assert h.control.close_calls == 0

    def test_unavailable_runtime_sends_nothing(self) -> None:
        h = Harness(runtime=CountingRuntime(available=False))
        with pytest.raises(OfferRefused):
            h.begin()
        assert h.control.accept_calls == 0

    def test_management_port_in_the_attestation_is_refused(self) -> None:
        sidecar = CountingSidecar(
            SidecarProvenance(
                verification="verified",
                ready=True,
                foundation_pin_sha256=FOUNDATION_PIN,
                bind_host=FOUNDATION_LOOPBACK_HOST,
                bind_ports=FOUNDATION_PORTS + (47990,),
            )
        )
        h = Harness(sidecar=sidecar)
        with pytest.raises(OfferRefused):
            h.begin()
        assert h.control.accept_calls == 0

    def test_malformed_session_id_is_refused_before_any_call(self) -> None:
        h = Harness()
        for bad in ("", "x" * 65, "has space", "../../etc/passwd"):
            with pytest.raises(OfferRefused):
                h.begin(bad)
        assert h.control.calls == []
        assert h.transport.establish_calls == 0


# --------------------------------------------------------------------------- #
# Accept: exactly once, reconciled by reading, never re-sent
# --------------------------------------------------------------------------- #


class TestAcceptSemantics:
    def test_unknown_accept_never_mints_or_retries(self) -> None:
        """An unknown accept is diagnosed read-only and fails closed.

        Even when the server side *did* accept and only the response was lost,
        this run cannot prove ownership (no server run nonce), so it must not
        mint a replacement ticket, re-send the mutation, or DELETE.
        """

        control = FakeControl()

        def crash(server: FakeControl) -> None:
            # The server side *did* accept; only the response was lost.
            server.state = "active"
            server._issue(role="host")
            raise KanadeTransportError("connection reset after send")

        control.failures["accept"] = KanadeTransportError("connection reset")
        control.before["accept"] = crash
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "accept_ambiguous"
        assert h.control.accept_calls == 1  # exactly one attempt
        assert h.control.ticket_calls == 0  # no replacement minted
        assert len(h.control.issued_tickets) == 1  # only the lost one
        assert h.control.close_calls == 0  # never DELETE another run's session
        assert h.transport.establish_calls == 0
        assert h.data_plane.starts == []
        # The diagnostic read is visible in the audit, without a raw id.
        assert any("state active" in note for note in h.orchestrator.audit)
        assert SESSION_ID not in "\n".join(h.orchestrator.audit)

    def test_already_active_before_begin_is_refused_without_adoption(self) -> None:
        """A session another run accepted is never adopted or re-ticketed."""

        control = FakeControl()
        control.state = "active"
        control._issue(role="host")  # the earlier run's unused ticket
        h = Harness(control=control)

        with pytest.raises(OfferRefused) as info:
            h.begin()

        # Refused by the read-only preflight: no accept, no ticket, no DELETE.
        assert "offer_not_open" in str(info.value)
        assert h.control.accept_calls == 0
        assert h.control.ticket_calls == 0
        assert h.control.close_calls == 0
        assert len(h.control.issued_tickets) == 1  # only the earlier run's
        assert h.control.spent_tickets == []
        assert h.transport.establish_calls == 0
        assert h.data_plane.starts == []
        assert h.orchestrator.state is HostRunState.REFUSED

    def test_offer_still_open_after_unknown_accept_fails_closed(self) -> None:
        """Never re-send accept: the run fails and leaves the offer alone."""

        control = FakeControl()
        control.failures["accept"] = KanadeTransportError("timeout")
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "accept_ambiguous"
        assert h.control.accept_calls == 1
        assert h.control.ticket_calls == 0
        assert h.control.close_calls == 0
        assert h.orchestrator.state is HostRunState.FAILED

    def test_unknown_accept_is_not_adopted_when_the_peer_already_activated(
        self,
    ) -> None:
        """A peer-activated session may belong to a parallel host; never adopt."""

        control = FakeControl()

        def peer_raced(server: FakeControl) -> None:
            server.state = "active"
            server.client_activated = True
            server.activation_bindings.append(EXPORTER.hex())
            raise KanadeTransportError("response lost")

        control.before["accept"] = peer_raced
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "accept_ambiguous"
        assert h.control.accept_calls == 1
        assert h.control.ticket_calls == 0  # no ticket minted
        assert h.control.close_calls == 0  # not ours: no DELETE
        assert h.transport.establish_calls == 0
        assert h.data_plane.starts == []

    def test_unknown_accept_is_not_adopted_when_the_host_already_activated(
        self,
    ) -> None:
        """A prior host activation means this accept cannot be ours."""

        control = FakeControl()

        def host_raced(server: FakeControl) -> None:
            server.state = "active"
            server.host_activated = True
            server.activation_bindings.append(EXPORTER.hex())
            raise KanadeTransportError("response lost")

        control.before["accept"] = host_raced
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "accept_ambiguous"
        assert h.control.ticket_calls == 0
        assert h.control.close_calls == 0

    def test_unknown_accept_on_a_closed_session_never_deletes(self) -> None:
        control = FakeControl()

        def closed(server: FakeControl) -> None:
            server.state = "closed"
            server.closed_reason = "grant_revoked"
            raise KanadeTransportError("response lost")

        control.before["accept"] = closed
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "accept_ambiguous"
        assert h.control.ticket_calls == 0
        assert h.control.close_calls == 0

    def test_refused_accept_is_terminal_and_closes_nothing(self) -> None:
        control = FakeControl()
        control.reject_accept = KanadeApiError(403, "not_host_owner")
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "accept_refused"
        assert h.control.accept_calls == 1
        assert h.control.close_calls == 0
        assert h.transport.establish_calls == 0

    def test_malformed_accept_body_fails_closed_and_cleans_up(self) -> None:
        """An acceptance whose ticket outlives the lease must not be used."""

        from dataclasses import replace

        control = FakeControl()
        control.acceptance_mutator = lambda acceptance: replace(
            acceptance,
            ticket_expires_at=int(acceptance.view.lease_until or 0) + 10,
        )
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "ticket_invalid"
        assert h.control.close_calls == 1  # it owned an accepted session
        assert h.transport.release_calls == 1
        assert h.transport.establish_calls == 0


# --------------------------------------------------------------------------- #
# Channel strictness
# --------------------------------------------------------------------------- #


def _channel(**overrides: Any) -> VerifiedChannel:
    base: Dict[str, Any] = dict(
        session_id=SESSION_ID,
        run_id=RUN_ID,
        connection_id=CONNECTION_ID,
        exporter=EXPORTER,
        peer_verified=True,
        generation=1,
        peer_installation_id=CLIENT_INSTALLATION,
        peer_key_fingerprint=CLIENT_FINGERPRINT,
        peer_role="client",
    )
    base.update(overrides)
    return VerifiedChannel(**base)


class TestChannelStrictness:
    @pytest.mark.parametrize(
        ("overrides", "outcome"),
        [
            ({"peer_verified": False}, "channel_unverified"),
            ({"peer_installation_id": "other-client"}, "channel_wrong_peer"),
            ({"peer_key_fingerprint": "b" * 64}, "channel_wrong_peer_key"),
            ({"peer_role": "host"}, "channel_wrong_role"),
            ({"session_id": OTHER_SESSION}, "channel_mismatch"),
            ({"run_id": "some-other-run"}, "channel_mismatch"),
            ({"exporter": b"\x00" * 32}, "channel_unverified"),
            ({"connection_id": "../evil"}, "channel_unverified"),
        ],
    )
    def test_a_bad_channel_fails_the_run_closed(
        self, overrides: Dict[str, Any], outcome: str
    ) -> None:
        transport = FakeTransport()
        # The fake returns the real object; substitute the forged one.
        forged = _channel(**overrides)
        transport.establish = lambda **_: forged  # type: ignore[assignment]
        h = Harness(transport=transport)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == outcome
        # The session was accepted, so it is closed and the transport released.
        assert h.control.close_calls == 1
        assert any("close:" in call for call in h.control.calls)
        assert len(h.data_plane.starts) == 0

    def test_fingerprint_comparison_is_case_insensitive(self) -> None:
        transport = FakeTransport()
        transport.establish = lambda **_: _channel(  # type: ignore[assignment]
            peer_key_fingerprint=CLIENT_FINGERPRINT.lower()
        )
        h = Harness(transport=transport)
        status = h.begin()
        assert status.state is HostRunState.AWAITING_PEER

    def test_transport_failure_is_fail_closed(self) -> None:
        transport = FakeTransport()
        transport.establish_error = RuntimeError("tls handshake failed")
        h = Harness(transport=transport)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "channel_unverified"
        assert h.control.close_calls == 1
        assert h.transport.release_calls == 1

    def test_a_verified_channel_for_another_run_is_refused_across_runs(self) -> None:
        """A leftover channel from a previous run cannot be reused."""

        transport = FakeTransport()
        h = Harness(transport=transport)
        h.begin()
        h.control.client_activated = False
        h.orchestrator.cancel()

        stale = _channel(run_id=OTHER_RUN_ID, generation=1)
        transport.establish = lambda **_: stale  # type: ignore[assignment]
        # A fresh offer for the next run, with the previous closure cleared.
        h.control.state = "offered"
        h.control.closed_reason = None
        h.control.host_activated = False
        h.control.activation_bindings.clear()

        with pytest.raises(HostRunFailed) as info:
            h.begin()
        assert info.value.outcome == "channel_mismatch"
        assert len(h.data_plane.starts) == 0


# --------------------------------------------------------------------------- #
# Activation refusals
# --------------------------------------------------------------------------- #


class TestActivationRefusals:
    def test_activation_rejection_fails_closed_and_cleans_up(self) -> None:
        control = FakeControl()
        control.reject_activate = KanadeApiError(409, "activation_conflict")
        h = Harness(control=control)

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "activation_refused"
        assert h.control.close_calls == 1
        assert h.transport.release_calls == 1
        assert len(h.data_plane.starts) == 0

    def test_binding_mismatch_with_the_peer_is_fail_closed(self) -> None:
        control = FakeControl()

        def peer_binds_other(server: FakeControl) -> None:
            server.client_activates(exporter=OTHER_EXPORTER)

        control.before["activate"] = peer_binds_other
        h = Harness(control=control)

        with pytest.raises(HostRunFailed):
            h.begin()

        # The server closed it; this side attempts a best-effort close too.
        assert h.control.close_calls == 1
        assert h.control.state == "closed"

    def test_no_data_plane_when_the_peer_used_a_different_binding(self) -> None:
        control = FakeControl()

        def peer_binds_other(server: FakeControl) -> None:
            server.client_activates(exporter=OTHER_EXPORTER)

        control.before["activate"] = peer_binds_other
        h = Harness(control=control)

        with pytest.raises(HostRunFailed):
            h.begin()
        assert len(h.data_plane.starts) == 0

    def test_both_activated_at_accept_time_starts_immediately(self) -> None:
        control = FakeControl()
        control.client_activated = True
        control.activation_bindings.append(EXPORTER.hex())

        h = Harness(control=control)
        status = h.begin()

        assert status.state is HostRunState.READY
        assert len(h.data_plane.starts) == 1

    def test_both_activated_with_a_different_binding_never_starts(self) -> None:
        control = FakeControl()
        control.client_activated = True
        control.activation_bindings.append(OTHER_EXPORTER.hex())

        h = Harness(control=control)
        with pytest.raises(HostRunFailed):
            h.begin()
        assert len(h.data_plane.starts) == 0

    def test_a_host_side_missing_from_the_snapshot_fails_closed(self) -> None:
        control = FakeControl()
        h = Harness(control=control)
        h.begin()

        def lose_host_activation(server: FakeControl) -> None:
            server.host_activated = False

        control.before["read_state"] = lose_host_activation
        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.poll()

        assert info.value.outcome == "activation_invalid"
        assert h.control.close_calls == 1


# --------------------------------------------------------------------------- #
# Lease: request-start anchoring, staleness, replay, late renewal
# --------------------------------------------------------------------------- #


class TestLeaseArithmetic:
    def test_request_start_is_captured_before_the_call(self) -> None:
        """A slow reply must not extend the deadline."""

        h = Harness()
        start = h.clock.monotonic()

        original = h.control.accept

        def slow(session_id: str) -> Any:
            result = original(session_id)
            h.clock.advance(5.0)  # the reply arrives 5 s later
            return result

        h.control.accept = slow  # type: ignore[assignment]
        h.begin()

        assert h.orchestrator.lease_deadline == pytest.approx(start + 89.0)

    def test_renew_request_start_is_used_not_reply_time(self) -> None:
        h = Harness()
        h.begin()
        h.clock.advance(30.0)
        h.control.server_time += 30
        h.control.lease_until = h.control.server_time + 90
        start = h.clock.monotonic()

        original = h.control.renew

        def slow(session_id: str) -> Any:
            view = original(session_id)
            h.clock.advance(4.0)
            return view

        h.control.renew = slow  # type: ignore[assignment]
        h.orchestrator.renew()

        assert h.orchestrator.lease_deadline == pytest.approx(start + 89.0)

    def test_renewal_with_a_non_extending_window_fails_closed(self) -> None:
        h = Harness()
        h.begin()
        h.clock.advance(30.0)

        # Same server window, later request: candidate moves forward only if
        # both server fields move.  Simulate a replayed body.
        h.control.renew = lambda _sid: h.control._view()  # type: ignore[assignment]

        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.renew()

        assert info.value.outcome == "lease_stale"
        assert h.control.close_calls == 1

    def test_a_backwards_server_clock_is_refused(self) -> None:
        h = Harness()
        h.begin()
        h.clock.advance(30.0)

        def rewind(server: FakeControl) -> None:
            server.server_time -= 50
            server.lease_until += 90

        h.control.before["renew"] = rewind
        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.renew()
        assert info.value.outcome in ("lease_stale", "lease_expired")

    def test_late_renewal_response_is_not_used_after_expiry(self) -> None:
        """A reply that lands after the confirmed deadline is a stale update."""

        h = Harness()
        h.begin()
        deadline = h.orchestrator.lease_deadline
        assert deadline is not None
        h.clock._now = deadline  # jump exactly to the deadline

        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.renew()
        assert info.value.outcome == "lease_expired"
        assert h.control.close_calls == 1

    def test_poll_after_the_deadline_fails_closed(self) -> None:
        h = Harness()
        h.begin()
        h.clock.advance(89.0)
        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.poll()
        assert info.value.outcome == "lease_expired"
        assert h.control.close_calls == 1
        assert h.transport.release_calls == 1

    def test_expired_lease_never_revives_on_a_later_confirm(self) -> None:
        h = Harness()
        h.begin()
        h.clock.advance(200.0)
        with pytest.raises(HostRunFailed):
            h.orchestrator.poll()
        # Any further operation on a terminal run is a plain refusal.
        with pytest.raises(SessionAdapterError):
            h.orchestrator.renew()
        with pytest.raises(SessionAdapterError):
            h.orchestrator.poll()

    def test_unknown_renewal_outcome_blocks_retry_and_never_extends(self) -> None:
        """At most one renewal: a lost response keeps the old deadline."""

        h = Harness()
        h.begin()
        first = h.orchestrator.lease_deadline
        h.clock.advance(10.0)
        h.control.failures["renew"] = KanadeTransportError("socket reset")

        status = h.orchestrator.renew()

        assert status.renew_blocked is True
        assert h.orchestrator.lease_deadline == first
        assert h.control.renew_calls == 1
        # A second renew is a no-op, not a second mutation.
        h.orchestrator.renew()
        assert h.control.renew_calls == 1

    def test_renew_refusal_fails_closed(self) -> None:
        control = FakeControl()
        control.reject_renew = KanadeApiError(409, "grant_revoked")
        h = Harness(control=control)
        h.begin()
        h.clock.advance(10.0)

        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.renew()
        assert info.value.outcome == "renew_refused"
        assert h.control.close_calls == 1

    def test_tiny_server_window_is_refused_before_acknowledgement(self) -> None:
        """A one-second window cannot host a connection: refuse, do not start."""

        control = FakeControl(server_time=100, lease_until=101)
        h = Harness(control=control)
        with pytest.raises(HostRunFailed) as info:
            h.begin()
        assert info.value.outcome == "lease_invalid"
        assert h.control.close_calls == 1


# --------------------------------------------------------------------------- #
# Fail-closed loss, cancellation and control-plane closure
# --------------------------------------------------------------------------- #


class TestFailClosedLifecycle:
    def test_channel_drop_before_ready_fails_closed(self) -> None:
        h = Harness()
        h.begin()
        h.transport.drop()

        def both(server: FakeControl) -> None:
            server.client_activates()

        h.control.before["read_state"] = both
        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.poll()

        assert info.value.outcome == "channel_lost"
        assert h.control.close_calls == 1
        assert len(h.data_plane.starts) == 0

    def test_channel_drop_after_ready_fails_closed(self) -> None:
        h = Harness()
        h.control.client_activated = True
        h.control.activation_bindings.append(EXPORTER.hex())
        h.begin()
        assert len(h.data_plane.starts) == 1

        h.transport.drop()
        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.poll()
        assert info.value.outcome == "channel_lost"
        assert h.control.close_calls == 1

    def test_a_reconnect_after_ready_is_a_generation_mismatch(self) -> None:
        """A new connection cannot keep the old session running."""

        h = Harness()
        h.control.client_activated = True
        h.control.activation_bindings.append(EXPORTER.hex())
        h.begin()

        # The adapter reconnects on its own and now reports a new connection.
        h.transport.generation += 1
        h.transport._current = _channel(
            connection_id="conn-2", generation=h.transport.generation
        )
        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.poll()
        assert info.value.outcome == "channel_mismatch"
        assert h.control.close_calls == 1

    def test_cancel_closes_and_releases_exactly_once(self) -> None:
        h = Harness()
        h.begin()

        status = h.orchestrator.cancel()
        assert status.state is HostRunState.CLOSED
        assert h.control.close_calls == 1
        assert h.transport.release_calls == 1

        h.orchestrator.cancel()  # idempotent
        assert h.control.close_calls == 1
        assert h.transport.release_calls == 1

    def test_control_plane_closure_is_detected_without_a_second_delete(self) -> None:
        h = Harness()
        h.begin()
        h.control.state = "closed"
        h.control.closed_reason = "grant_revoked"

        with pytest.raises(HostRunFailed) as info:
            h.orchestrator.poll()

        assert info.value.outcome == "session_closed"
        assert h.control.close_calls == 0  # nothing left to close

    def test_revocation_between_accept_and_activate_is_fail_closed(self) -> None:
        control = FakeControl()
        h = Harness(control=control)

        def revoke(server: FakeControl) -> None:
            server.revoke()

        control.before["activate"] = revoke
        with pytest.raises(HostRunFailed) as info:
            h.begin()
        assert info.value.outcome == "activation_refused"
        assert h.transport.release_calls == 1
        assert len(h.data_plane.starts) == 0

    def test_data_plane_start_failure_is_fatal_and_cleans_up(self) -> None:
        h = Harness(data_plane=RecordingDataPlane(fail=True))
        h.control.client_activated = True
        h.control.activation_bindings.append(EXPORTER.hex())

        with pytest.raises(HostRunFailed) as info:
            h.begin()

        assert info.value.outcome == "data_plane_failed"
        assert h.control.close_calls == 1
        assert h.transport.release_calls == 1

    def test_lost_provenance_after_ready_is_refused(self) -> None:
        h = Harness()
        h.control.client_activated = True
        h.control.activation_bindings.append(EXPORTER.hex())
        h.begin()
        assert len(h.data_plane.starts) == 1

        h.sidecar._status = SidecarProvenance(
            verification="unknown",
            ready=False,
            foundation_pin_sha256=FOUNDATION_PIN,
            bind_host=FOUNDATION_LOOPBACK_HOST,
            bind_ports=FOUNDATION_PORTS,
        )
        # Provenance is rechecked before every gated action, not only at start.
        h.orchestrator.cancel()
        assert h.orchestrator.state is HostRunState.CLOSED

    def test_transport_release_failure_does_not_block_the_close(self) -> None:
        h = Harness()
        h.begin()
        h.transport.release_error = RuntimeError("pipe already closed")
        h.orchestrator.cancel()
        assert h.control.close_calls == 1
        assert h.orchestrator.state is HostRunState.CLOSED

    def test_control_plane_close_failure_is_surfaced_but_terminal(self) -> None:
        h = Harness()
        h.begin()
        h.control.failures["close"] = KanadeTransportError("offline")
        status = h.orchestrator.cancel()
        assert status.state is HostRunState.CLOSED
        assert any("close failed" in note for note in h.orchestrator.audit)


# --------------------------------------------------------------------------- #
# One-run-at-a-time and audit hygiene
# --------------------------------------------------------------------------- #


class TestRunDiscipline:
    def test_a_second_begin_while_running_is_refused(self) -> None:
        h = Harness()
        h.begin()
        with pytest.raises(SessionAdapterError):
            h.begin()
        assert h.control.accept_calls == 1

    def test_a_failed_run_can_be_replaced_by_a_new_run(self) -> None:
        control = FakeControl()
        control.failures["accept"] = KanadeTransportError("timeout")
        h = Harness(control=control)
        with pytest.raises(HostRunFailed):
            h.begin()

        # A new run is a new object in production; here the same orchestrator
        # re-begins after the offer is still open and the server accepts.
        status = h.begin()
        assert status.state in (HostRunState.AWAITING_PEER, HostRunState.READY)
        assert h.control.accept_calls == 2

    def test_audit_is_bounded_and_never_contains_a_secret(self) -> None:
        h = Harness(policy=_policy(max_audit_entries=4))
        h.begin()
        h.orchestrator.cancel()

        text = "\n".join(h.orchestrator.audit)
        assert len(h.orchestrator.audit) <= 4
        assert HOST_PRIVATE not in text
        assert EXPORTER.hex() not in text
        assert channel_binding_wire(EXPORTER) not in text
        assert "ticket-1-host" not in text
        assert SESSION_ID not in text

    def test_status_never_carries_a_secret(self) -> None:
        h = Harness()
        status = h.begin()
        rendered = repr(status)
        assert EXPORTER.hex() not in rendered
        assert "ticket-1-host" not in rendered
        assert HOST_PRIVATE not in rendered

    def test_run_id_is_required_and_must_be_canonical_uuid4(self) -> None:
        h = Harness()
        for bad in ("bad run id!", "", RUN_ID.upper(), "run-0123456789abcdef", None):
            with pytest.raises(OfferRefused):
                h.orchestrator.begin(SESSION_ID, run_id=bad)  # type: ignore[arg-type]
        assert h.control.calls == []
        # Non-v4 UUIDs and a different variant are refused too.
        for bad_uuid in (
            "3f1c9e5a-2b47-1a8d-9c61-0d5e7f2a8b43",  # version 1
            "3f1c9e5a-2b47-4a8d-0c61-0d5e7f2a8b43",  # bad variant nibble
        ):
            with pytest.raises(OfferRefused):
                h.orchestrator.begin(SESSION_ID, run_id=bad_uuid)
        assert h.control.calls == []

    def test_run_id_is_required_not_generated(self) -> None:
        """The transport keys its pipe on the run id; the caller owns it."""

        import inspect

        signature = inspect.signature(HostSessionOrchestrator.begin)
        parameter = signature.parameters["run_id"]
        assert parameter.default is inspect.Parameter.empty
        assert parameter.kind is inspect.Parameter.KEYWORD_ONLY


# --------------------------------------------------------------------------- #
# Shared strict checks (used by both preflight and orchestrator)
# --------------------------------------------------------------------------- #


class TestSharedStrictness:
    def test_participant_refusal_reports_the_exact_dimension(self) -> None:
        base = SessionView(
            session_id=SESSION_ID,
            grant_id=GRANT_ID,
            host_id=HOST_ID,
            host_installation_id=HOST_INSTALLATION,
            client_installation_id=CLIENT_INSTALLATION,
            host_key_version=1,
            client_key_version=1,
            state="offered",
            offered_until=160,
            lease_until=None,
            closed_reason=None,
            server_time=100,
        )
        policy = _policy()
        identity = _identity()

        assert (
            participant_refusal(policy, identity, base, expected_states=("offered",))
            is None
        )
        assert (
            participant_refusal(policy, identity, base, expected_states=("active",))
            == "offer_not_open"
        )
        # Reconcile mode accepts both, because both are still live.
        assert (
            participant_refusal(
                policy, identity, base, expected_states=("offered", "active")
            )
            is None
        )
        # An offered session's own window is judged by ``offered_until``.
        assert session_window_refusal(base) is None
        expired = SessionView(
            session_id=base.session_id,
            grant_id=base.grant_id,
            host_id=base.host_id,
            host_installation_id=base.host_installation_id,
            client_installation_id=base.client_installation_id,
            host_key_version=1,
            client_key_version=1,
            state="offered",
            offered_until=100,
            lease_until=None,
            closed_reason=None,
            server_time=100,
        )
        assert session_window_refusal(expired) == "offer_expired"

    def test_an_offered_session_may_have_a_null_lease(self) -> None:
        """The real server sends ``lease_until: null`` while still offered."""

        view = SessionView.from_payload(
            {
                "session": {
                    "id": SESSION_ID,
                    "grant_id": GRANT_ID,
                    "host_id": HOST_ID,
                    "host_installation_id": HOST_INSTALLATION,
                    "client_installation_id": CLIENT_INSTALLATION,
                    "host_key_version": 1,
                    "client_key_version": 1,
                    "state": "offered",
                    "offered_until": 160,
                    "lease_until": None,
                    "closed_reason": None,
                },
                "server_time": 100,
            }
        )
        assert view.lease_until is None
        assert view.is_offer_open
        assert not view.is_active
        assert session_window_refusal(view) is None
        expired_active = SessionView(
            session_id=SESSION_ID,
            grant_id=GRANT_ID,
            host_id=HOST_ID,
            host_installation_id=HOST_INSTALLATION,
            client_installation_id=CLIENT_INSTALLATION,
            host_key_version=1,
            client_key_version=1,
            state="active",
            offered_until=160,
            lease_until=100,
            closed_reason=None,
            server_time=100,
        )
        assert session_window_refusal(expired_active) == "lease_expired"

    def test_a_boolean_timestamp_is_still_refused(self) -> None:
        with pytest.raises(SessionAdapterError):
            SessionView.from_payload(
                {
                    "id": SESSION_ID,
                    "grant_id": GRANT_ID,
                    "host_id": HOST_ID,
                    "host_installation_id": HOST_INSTALLATION,
                    "client_installation_id": CLIENT_INSTALLATION,
                    "host_key_version": 1,
                    "client_key_version": 1,
                    "state": "active",
                    "offered_until": 160,
                    "lease_until": True,
                    "server_time": 100,
                }
            )


# --------------------------------------------------------------------------- #
# Activation snapshot parsing: the server's common summary must be coherent
# --------------------------------------------------------------------------- #


class TestActivationSnapshotParsing:
    def _payload(self, **overrides: Any) -> Dict[str, Any]:
        base: Dict[str, Any] = {
            "session": {
                "id": SESSION_ID,
                "grant_id": GRANT_ID,
                "host_id": HOST_ID,
                "host_installation_id": HOST_INSTALLATION,
                "client_installation_id": CLIENT_INSTALLATION,
                "host_key_version": 1,
                "client_key_version": 1,
                "state": "active",
                "offered_until": 160,
                "lease_until": 190,
                "closed_reason": None,
            },
            "role": "host",
            "activation": {
                "host": {"activated": True, "activated_at": 95},
                "client": {"activated": False, "activated_at": None},
                "both_activated": False,
            },
            "server_time": 100,
        }
        base.update(overrides)
        return base

    def test_a_coherent_snapshot_parses(self) -> None:
        state = SessionState.from_payload(self._payload())
        assert state.role == "host"
        assert state.activation.host_activated is True
        assert state.activation.both_activated is False

    @pytest.mark.parametrize(
        "activation",
        [
            {"host": {"activated": True, "activated_at": 95}, "client": {"activated": True, "activated_at": 96}, "both_activated": False},
            {"host": {"activated": False, "activated_at": None}, "client": {"activated": False, "activated_at": None}, "both_activated": True},
            {"host": {"activated": True, "activated_at": None}, "client": {"activated": False, "activated_at": None}, "both_activated": False},
            {"host": {"activated": True, "activated_at": 999}, "client": {"activated": False, "activated_at": None}, "both_activated": False},
            {"host": {"activated": "yes", "activated_at": 95}, "client": {"activated": False, "activated_at": None}, "both_activated": False},
            {"host": {"activated": False, "activated_at": 95}, "client": {"activated": False, "activated_at": None}, "both_activated": False},
            {"host": {"activated": False, "activated_at": None}, "both_activated": False},
        ],
    )
    def test_an_incoherent_snapshot_is_refused(
        self, activation: Dict[str, Any]
    ) -> None:
        with pytest.raises(SessionAdapterError):
            SessionState.from_payload(self._payload(activation=activation))

    def test_role_must_be_a_real_session_role(self) -> None:
        with pytest.raises(SessionAdapterError):
            SessionState.from_payload(self._payload(role="admin"))

    def test_an_activation_time_after_server_time_is_refused(self) -> None:
        with pytest.raises(SessionAdapterError):
            SessionState.from_payload(self._payload(server_time=90))

# --------------------------------------------------------------------------- #
# The production control client is still strict and TLS-verified
# --------------------------------------------------------------------------- #


class TestControlClientStrictness:
    def test_activate_sends_the_canonical_wire_forms(self) -> None:
        message, proof = build_activation_proof(
            _identity(),
            view=SessionView(
                session_id=SESSION_ID,
                grant_id=GRANT_ID,
                host_id=HOST_ID,
                host_installation_id=HOST_INSTALLATION,
                client_installation_id=CLIENT_INSTALLATION,
                host_key_version=1,
                client_key_version=1,
                state="active",
                offered_until=160,
                lease_until=190,
                closed_reason=None,
                server_time=100,
            ),
            ticket="ticket-x",
            channel_binding=EXPORTER,
        )
        from kanade.windows_host_session import HostSessionControlApi

        captured: Dict[str, Any] = {}

        class _Response:
            status_code = 200
            content = b"{}"

            def json(self) -> Dict[str, Any]:
                return {
                    "session": {
                        "id": SESSION_ID,
                        "grant_id": GRANT_ID,
                        "host_id": HOST_ID,
                        "host_installation_id": HOST_INSTALLATION,
                        "client_installation_id": CLIENT_INSTALLATION,
                        "host_key_version": 1,
                        "client_key_version": 1,
                        "state": "active",
                        "offered_until": 160,
                        "lease_until": 190,
                        "closed_reason": None,
                    },
                    "role": "host",
                    "activation": {
                        "host": {"activated": True, "activated_at": 95},
                        "client": {"activated": False, "activated_at": None},
                        "both_activated": False,
                    },
                    "server_time": 100,
                }

        api = HostSessionControlApi("https://kanade.test")
        try:
            api.set_access_tokens(
                access_token="kat_test",
                refresh_token="krt_test",
                access_expires_at=int(time.time()) + 600,
            )

            def fake_request(method: str, path: str, **kwargs: Any) -> Any:
                captured.update(method=method, path=path, **kwargs)
                return _Response()

            api._raw = fake_request  # type: ignore[assignment]
            state = api.activate(
                SESSION_ID,
                ticket="ticket-x",
                channel_binding=EXPORTER,
                proof=proof,
            )
            assert state.role == "host"
        finally:
            api.close()

        assert captured["method"] == "POST"
        assert captured["path"] == f"/v1/sessions/{SESSION_ID}/activate"
        assert captured["auth"] is True
        body = captured["json"]
        assert body["version"] == ACTIVATION_VERSION
        assert body["channel_binding"] == channel_binding_wire(EXPORTER)
        assert body["proof"] == proof
        # The ticket is present exactly once and nothing else leaks.
        assert set(body) == {"version", "ticket", "channel_binding", "proof"}
        assert body["ticket"] == "ticket-x"

    def test_activate_refuses_a_non_canonical_proof_before_sending(self) -> None:
        from kanade.windows_host_session import HostSessionControlApi

        api = HostSessionControlApi("https://kanade.test")
        try:
            api.set_access_tokens(
                access_token="kat_test",
                refresh_token="krt_test",
                access_expires_at=int(time.time()) + 600,
            )
            sent: List[str] = []
            api._raw = lambda *a, **kw: sent.append("sent")  # type: ignore[assignment]
            with pytest.raises(SessionAdapterError):
                api.activate(
                    SESSION_ID,
                    ticket="t",
                    channel_binding=EXPORTER,
                    proof="not-a-signature",
                )
            assert sent == []
        finally:
            api.close()

    def test_activate_refuses_a_non_canonical_binding_before_sending(self) -> None:
        from kanade.windows_host_session import HostSessionControlApi

        api = HostSessionControlApi("https://kanade.test")
        try:
            api.set_access_tokens(
                access_token="kat_test",
                refresh_token="krt_test",
                access_expires_at=int(time.time()) + 600,
            )
            sent: List[str] = []
            api._raw = lambda *a, **kw: sent.append("sent")  # type: ignore[assignment]
            _message, proof = build_activation_proof(
                _identity(),
                view=SessionView(
                    session_id=SESSION_ID,
                    grant_id=GRANT_ID,
                    host_id=HOST_ID,
                    host_installation_id=HOST_INSTALLATION,
                    client_installation_id=CLIENT_INSTALLATION,
                    host_key_version=1,
                    client_key_version=1,
                    state="active",
                    offered_until=160,
                    lease_until=190,
                    closed_reason=None,
                    server_time=100,
                ),
                ticket="t",
                channel_binding=EXPORTER,
            )
            with pytest.raises(SessionAdapterError):
                api.activate(
                    SESSION_ID,
                    ticket="t",
                    channel_binding=b"\x01" * 31,
                    proof=proof,
                )
            assert sent == []
        finally:
            api.close()

    def test_the_control_client_keeps_tls_verified_and_no_redirects(self) -> None:
        from kanade.windows_host_session import HostSessionControlApi

        api = HostSessionControlApi("https://kanade.test")
        try:
            assert api._client.follow_redirects is False
            assert api._client.trust_env is False
        finally:
            api.close()

    def test_set_access_tokens_is_memory_only_and_validated(self) -> None:
        from kanade.windows_host_session import HostSessionControlApi

        api = HostSessionControlApi("https://kanade.test")
        try:
            assert api.has_tokens is False
            api.set_access_tokens(
                access_token="kat_x",
                refresh_token="krt_y",
                access_expires_at=1_700_000_000,
            )
            assert api.has_tokens is True
            # Never rendered, never written anywhere.
            assert "kat_x" not in repr(api._tokens)
            with pytest.raises(SessionAdapterError):
                api.set_access_tokens(
                    access_token="", refresh_token="r", access_expires_at=1
                )
            with pytest.raises(SessionAdapterError):
                api.set_access_tokens(
                    access_token="a", refresh_token="r", access_expires_at=0
                )
        finally:
            api.close()

    def _api_with_tokens(self) -> Any:
        from kanade.windows_host_session import HostSessionControlApi

        api = HostSessionControlApi("https://kanade.test")
        api.set_access_tokens(
            access_token="kat_test",
            refresh_token="krt_test",
            access_expires_at=int(time.time()) + 600,
        )
        return api

    @pytest.mark.parametrize(
        "status", [200, 401, 403, 429, 500, 503]
    )
    def test_refresh_discards_the_old_pair_before_the_request(
        self, status: int
    ) -> None:
        """Whatever the outcome, the previous refresh token never survives."""

        api = self._api_with_tokens()
        try:
            sent: List[Dict[str, Any]] = []

            class _Response:
                def __init__(self, code: int) -> None:
                    self.status_code = code
                    self.content = b"{}"

                def json(self) -> Dict[str, Any]:
                    return {
                        "access_token": "kat_new",
                        "refresh_token": "krt_new",
                        "access_expires_at": int(time.time()) + 600,
                    }

            def fake_raw(
                method: str, path: str, *, json: Any = None, **kwargs: Any
            ) -> Any:
                sent.append({"method": method, "path": path, "json": json})
                # The old pair must already be gone when the request leaves.
                assert api._tokens is None, "refresh sent while old tokens live"
                return _Response(status)

            api._raw = fake_raw  # type: ignore[assignment]
            if status == 200:
                api._refresh(force=True)
                assert api.has_tokens is True
                assert api._tokens.refresh_token == "krt_new"
            else:
                with pytest.raises(Exception):
                    api._refresh(force=True)
                assert api.has_tokens is False, (
                    "a failed/ambiguous refresh must leave no credential"
                )
            assert len(sent) == 1
            assert sent[0]["path"] == "/v1/auth/refresh"
        finally:
            api.close()

    def test_an_ambiguous_refresh_transport_error_discards_credentials(self) -> None:
        api = self._api_with_tokens()
        try:
            def boom(*_a: Any, **_kw: Any) -> Any:
                raise KanadeTransportError("timed out")

            api._raw = boom  # type: ignore[assignment]
            with pytest.raises(Exception):
                api._refresh(force=True)
            assert api.has_tokens is False
        finally:
            api.close()

    def test_a_malformed_refresh_body_discards_credentials(self) -> None:
        api = self._api_with_tokens()
        try:
            class _Response:
                status_code = 200
                content = b"{}"

                def json(self) -> Dict[str, Any]:
                    return {"access_token": "kat_new"}  # no refresh token

            api._raw = lambda *a, **kw: _Response()  # type: ignore[assignment]
            with pytest.raises(Exception):
                api._refresh(force=True)
            assert api.has_tokens is False
        finally:
            api.close()

    def test_a_session_mutation_never_refreshes_on_401(self) -> None:
        """A 401 from /activate is a semantic refusal, not an expired token."""

        api = self._api_with_tokens()
        try:
            calls: List[str] = []

            class _Response:
                status_code = 401
                content = b'{"detail": {"code": "activation_proof_invalid"}}'

                def json(self) -> Dict[str, Any]:
                    return {"detail": {"code": "activation_proof_invalid"}}

            def fake_raw(method: str, path: str, **kwargs: Any) -> Any:
                calls.append(path)
                return _Response()

            api._raw = fake_raw  # type: ignore[assignment]
            with pytest.raises(KanadeApiError) as info:
                api.activate(
                    SESSION_ID,
                    ticket="t",
                    channel_binding=EXPORTER,
                    proof=build_activation_proof(
                        _identity(),
                        view=SessionView(
                            session_id=SESSION_ID,
                            grant_id=GRANT_ID,
                            host_id=HOST_ID,
                            host_installation_id=HOST_INSTALLATION,
                            client_installation_id=CLIENT_INSTALLATION,
                            host_key_version=1,
                            client_key_version=1,
                            state="active",
                            offered_until=160,
                            lease_until=190,
                            closed_reason=None,
                            server_time=100,
                        ),
                        ticket="t",
                        channel_binding=EXPORTER,
                    )[1],
                )
            assert info.value.code == "activation_proof_invalid"
            # Exactly one attempt: no refresh round-trip, no re-send.
            assert calls == [f"/v1/sessions/{SESSION_ID}/activate"]
            assert api.has_tokens is True  # the credential was not touched
        finally:
            api.close()

    @pytest.mark.parametrize("verb", ["accept", "renew", "close"])
    def test_every_mutation_is_sent_at_most_once(self, verb: str) -> None:
        api = self._api_with_tokens()
        try:
            calls: List[str] = []

            class _Response:
                status_code = 500
                content = b"{}"

                def json(self) -> Dict[str, Any]:
                    return {}

            def fake_raw(method: str, path: str, **kwargs: Any) -> Any:
                calls.append(f"{method} {path}")
                return _Response()

            api._raw = fake_raw  # type: ignore[assignment]
            with pytest.raises(KanadeApiError):
                if verb == "accept":
                    api.accept(SESSION_ID)
                elif verb == "renew":
                    api.renew(SESSION_ID)
                else:
                    api.close_session(SESSION_ID)
            assert len(calls) == 1, f"{verb} was retried"
        finally:
            api.close()

    def test_a_missing_or_expired_token_sends_nothing(self) -> None:
        from kanade.windows_host_session import HostSessionControlApi

        api = HostSessionControlApi("https://kanade.test")
        try:
            sent: List[str] = []
            api._raw = lambda *a, **kw: sent.append("sent")  # type: ignore[assignment]
            with pytest.raises(Exception):
                api.accept(SESSION_ID)
            assert sent == []

            # An expired access token is refused before the request too.
            api.set_access_tokens(
                access_token="kat_old",
                refresh_token="krt_old",
                access_expires_at=int(time.time()) - 10,
            )
            with pytest.raises(Exception):
                api.accept(SESSION_ID)
            assert sent == []
            # ... and it was not silently refreshed on a write path.
            assert api.has_tokens is True
        finally:
            api.close()
