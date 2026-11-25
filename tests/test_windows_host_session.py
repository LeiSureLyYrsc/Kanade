"""Host offer preflight tests (contract ``session-activation-v1``, mock only).

Everything runs against in-memory fakes: no network, no transport, no sidecar,
no database, no second machine.  The fakes model the *server's* observable
contract (``server_time`` mandatory, idle as ``200`` with ``session: null``) so
the adapter cannot drift into a dialog the real control plane does not speak.

The point of this suite is the safety property, not a happy path to streaming:
the module must be unable to change session state, must refuse before deciding
anything on unverified provenance, and must leave a declined offer alone rather
than force-closing it.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Dict, List, Optional

import pytest

from kanade.companion import (
    IdentityEnvelope,
    KanadeTransportError,
)
from kanade.security import identity as sec_identity
from kanade.security import session_activation as activation_format
from kanade.windows_host_session import (
    ACCEPT_IMPLEMENTED,
    FOUNDATION_LOOPBACK_HOST,
    FOUNDATION_PORTS,
    HostOfferPreflight,
    HostSessionControlApi,
    HostSessionPolicy,
    KanadeSessionApi,
    NoCurrentSession,
    OfferRefused,
    SessionAdapterError,
    SessionView,
    SidecarProvenance,
    build_activation_proof,
    channel_binding_wire,
)

HOST_INSTALLATION = "11111111-1111-1111-1111-111111111111"
CLIENT_INSTALLATION = "22222222-2222-2222-2222-222222222222"
HOST_ID = "33333333-3333-3333-3333-333333333333"
GRANT_ID = "44444444-4444-4444-4444-444444444444"
SESSION_ID = "55555555-5555-5555-5555-555555555555"
FOUNDATION_PIN = "a" * 64
BIND_HOST = FOUNDATION_LOOPBACK_HOST
BIND_PORTS = FOUNDATION_PORTS

CLIENT_PUBLIC, _CLIENT_PRIVATE = sec_identity.build_keypair()
HOST_PUBLIC, HOST_PRIVATE = sec_identity.build_keypair()
CLIENT_FINGERPRINT = sec_identity.public_key_fingerprint(CLIENT_PUBLIC)

EXPORTER = hashlib.sha256(b"quic-exporter").digest()
assert len(EXPORTER) == 32


# --------------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------------- #


class ReadOnlyFakeHttp:
    """Records reads; exposes **only** the two read methods."""

    def __init__(self, view: SessionView) -> None:
        self.view = view
        self.calls: List[str] = []
        self.failures: Dict[str, BaseException] = {}

    def read_session_view(self, session_id: str) -> SessionView:
        self.calls.append(f"read:{session_id}")
        exc = self.failures.pop("read", None)
        if exc is not None:
            raise exc
        return self.view

    def read_current_session(self) -> SessionView:
        self.calls.append("current")
        exc = self.failures.pop("current", None)
        if exc is not None:
            raise exc
        return self.view


class FakeSidecar:
    def __init__(self, status: SidecarProvenance) -> None:
        self._status = status

    def status(self) -> SidecarProvenance:
        return self._status


class FaultySidecar:
    def status(self) -> SidecarProvenance:
        raise RuntimeError("probe crashed")


class FakeRuntime:
    def __init__(self, available: bool = True, *, fault: bool = False) -> None:
        self._available = available
        self._fault = fault
        self.probes = 0

    def available(self) -> bool:
        self.probes += 1
        if self._fault:
            raise RuntimeError("probe crashed")
        return self._available


def _view(
    *,
    state: str = "offered",
    lease_until: Optional[int] = 0,
    offered_until: int = 60,
    server_time: int = 30,
    session_id: str = SESSION_ID,
    host_installation_id: str = HOST_INSTALLATION,
    client_installation_id: str = CLIENT_INSTALLATION,
    host_id: str = HOST_ID,
    host_key_version: int = 1,
    client_key_version: int = 1,
    closed_reason: Optional[str] = None,
) -> SessionView:
    return SessionView(
        session_id=session_id,
        grant_id=GRANT_ID,
        host_id=host_id,
        host_installation_id=host_installation_id,
        client_installation_id=client_installation_id,
        host_key_version=host_key_version,
        client_key_version=client_key_version,
        state=state,
        offered_until=offered_until,
        lease_until=lease_until,
        closed_reason=closed_reason,
        server_time=server_time,
    )


def _provenance(**overrides: Any) -> SidecarProvenance:
    base = dict(
        verification="verified",
        ready=True,
        foundation_pin_sha256=FOUNDATION_PIN,
        bind_host=BIND_HOST,
        bind_ports=BIND_PORTS,
    )
    base.update(overrides)
    return SidecarProvenance(**base)


def _policy(**overrides: Any) -> HostSessionPolicy:
    base = dict(
        client_installation_id=CLIENT_INSTALLATION,
        client_key_fingerprint=CLIENT_FINGERPRINT,
        client_key_version=1,
        foundation_pin_sha256=FOUNDATION_PIN,
    )
    base.update(overrides)
    return HostSessionPolicy(**base)


def _identity(**overrides: Any) -> IdentityEnvelope:
    base = dict(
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


def _preflight(
    *,
    view: SessionView | None = None,
    http: ReadOnlyFakeHttp | None = None,
    sidecar: Any = None,
    runtime: Any = None,
    policy: HostSessionPolicy | None = None,
    identity: IdentityEnvelope | None = None,
) -> HostOfferPreflight:
    return HostOfferPreflight(
        policy or _policy(),
        identity or _identity(),
        http or ReadOnlyFakeHttp(view or _view()),
        sidecar if sidecar is not None else FakeSidecar(_provenance()),
        runtime if runtime is not None else FakeRuntime(),
    )


# --------------------------------------------------------------------------- #
# Structural safety: no mutation surface at all
# --------------------------------------------------------------------------- #


class TestNoMutationSurface:
    """The read-only client's strongest guarantee is the absence of a write path.

    The host *write* surface exists, but only on
    :class:`HostSessionControlApi` (and only through the narrow
    :class:`HostControlPlane` protocol the orchestrator consumes); it is
    asserted separately below.
    """

    def test_acceptance_is_declared_implemented(self) -> None:
        assert ACCEPT_IMPLEMENTED is True

    @pytest.mark.parametrize(
        "name",
        [
            "accept",
            "accept_session",
            "mint_ticket",
            "mint_session_ticket",
            "activate",
            "activate_session",
            "renew",
            "renew_session_lease",
            "close_session",
        ],
    )
    def test_read_client_exposes_no_mutation_method(self, name: str) -> None:
        assert not hasattr(KanadeSessionApi, name), (
            f"{name} must not exist on the read client: it may not change "
            "session state"
        )

    def test_read_client_exposes_only_the_two_reads(self) -> None:
        public = {
            name
            for name in vars(KanadeSessionApi)
            if not name.startswith("_")
        }
        assert public == {"read_session_view", "read_current_session"}

    def test_control_client_write_surface_is_exact(self) -> None:
        """The write client's *own* surface is exactly the five mutations.

        Reads are inherited unchanged from :class:`KanadeSessionApi`, so the
        only methods declared here are the mutations plus the in-memory token
        setter.
        """

        assert issubclass(HostSessionControlApi, KanadeSessionApi)
        own = {
            name
            for name in vars(HostSessionControlApi)
            if not name.startswith("_")
        }
        assert own == {
            "accept",
            "mint_ticket",
            "activate",
            "renew",
            "close_session",
            "read_session_state",
            "read_current_state",
            "set_access_tokens",
        }
        # The read surface it inherits is still the read-only one.
        for name in ("read_session_view", "read_current_session"):
            assert getattr(
                HostSessionControlApi, name
            ) is getattr(KanadeSessionApi, name)

    def test_preflight_has_no_mutation_entrypoint(self) -> None:
        public = {
            name
            for name in vars(HostOfferPreflight)
            if not name.startswith("_")
        }
        assert public == {"audit", "inspect"}

    def test_inspect_only_reads(self) -> None:
        http = ReadOnlyFakeHttp(_view())
        _preflight(http=http).inspect(SESSION_ID)
        assert http.calls == [f"read:{SESSION_ID}"]


# --------------------------------------------------------------------------- #
# Activation wire format (pure)
# --------------------------------------------------------------------------- #


class TestActivationWireFormat:
    def test_binding_wire_is_canonical_unpadded_b64url(self) -> None:
        wire = channel_binding_wire(EXPORTER)
        assert "=" not in wire
        assert "+" not in wire and "/" not in wire
        assert len(wire) == 43
        assert base64.urlsafe_b64decode(wire + "=") == EXPORTER

    @pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
    def test_binding_wire_rejects_wrong_lengths(self, length: int) -> None:
        with pytest.raises(SessionAdapterError):
            channel_binding_wire(b"\x01" * length)

    def test_binding_wire_rejects_non_bytes(self) -> None:
        with pytest.raises(SessionAdapterError):
            channel_binding_wire(EXPORTER.hex())  # type: ignore[arg-type]

    def test_proof_matches_the_server_recipe_byte_for_byte(self) -> None:
        """The signed message must be exactly what the server verifies."""

        view = _view(state="active", lease_until=120, server_time=30)
        ticket = "one-time-ticket"
        message, proof = build_activation_proof(
            _identity(), view=view, ticket=ticket, channel_binding=EXPORTER
        )
        expected = activation_format.activation_message(
            session_id=view.session_id,
            role="host",
            client_installation_id=view.client_installation_id,
            host_installation_id=view.host_installation_id,
            client_key_version=view.client_key_version,
            host_key_version=view.host_key_version,
            ticket_sha256=hashlib.sha256(ticket.encode()).hexdigest(),
            channel_binding=EXPORTER.hex(),
        )
        assert message == expected
        assert message.startswith("kanade.session-activation.v1\n")
        assert sec_identity.verify_signature(HOST_PUBLIC, message.encode(), proof)
        # Canonical wire proof: standard padded base64, 64 raw bytes.
        assert activation_format.canonical_proof(proof) == proof
        assert proof.endswith("==")

    def test_proof_is_bound_to_ticket_and_binding(self) -> None:
        view = _view(state="active", lease_until=120, server_time=30)
        message_a, proof_a = build_activation_proof(
            _identity(), view=view, ticket="ticket-a", channel_binding=EXPORTER
        )
        _message_b, proof_b = build_activation_proof(
            _identity(),
            view=view,
            ticket="ticket-b",
            channel_binding=hashlib.sha256(b"other").digest(),
        )
        assert proof_a != proof_b
        assert "ticket-a" not in message_a

    def test_proof_refuses_identity_or_snapshot_mismatch(self) -> None:
        view = _view(state="active", lease_until=120, server_time=30)
        with pytest.raises(SessionAdapterError):
            build_activation_proof(
                _identity(installation_id="other"),
                view=view,
                ticket="t",
                channel_binding=EXPORTER,
            )
        with pytest.raises(SessionAdapterError):
            build_activation_proof(
                _identity(key_version=2),
                view=view,
                ticket="t",
                channel_binding=EXPORTER,
            )
        with pytest.raises(SessionAdapterError):
            build_activation_proof(
                _identity(), view=view, ticket="", channel_binding=EXPORTER
            )


# --------------------------------------------------------------------------- #
# Snapshot parsing
# --------------------------------------------------------------------------- #


class TestSessionView:
    def test_parses_the_session_envelope(self) -> None:
        payload = {
            "session": {
                "id": SESSION_ID,
                "grant_id": GRANT_ID,
                "host_id": HOST_ID,
                "host_installation_id": HOST_INSTALLATION,
                "client_installation_id": CLIENT_INSTALLATION,
                "host_key_version": 1,
                "client_key_version": 2,
                "state": "offered",
                "offered_until": 60,
                "lease_until": 0,
                "closed_reason": None,
            },
            "server_time": 30,
        }
        view = SessionView.from_payload(payload)
        assert view.session_id == SESSION_ID
        assert view.client_key_version == 2
        assert view.server_time == 30
        assert view.is_offer_open

    def test_missing_server_time_is_refused(self) -> None:
        with pytest.raises(SessionAdapterError):
            SessionView.from_payload({"id": SESSION_ID})

    def test_bool_server_time_is_refused(self) -> None:
        payload = {
            "session": {
                "id": SESSION_ID,
                "grant_id": GRANT_ID,
                "host_id": HOST_ID,
                "host_installation_id": HOST_INSTALLATION,
                "client_installation_id": CLIENT_INSTALLATION,
                "host_key_version": 1,
                "client_key_version": 1,
                "state": "offered",
                "offered_until": 60,
                "lease_until": 0,
            },
            "server_time": True,
        }
        with pytest.raises(SessionAdapterError):
            SessionView.from_payload(payload)


# --------------------------------------------------------------------------- #
# Preflight refusals
# --------------------------------------------------------------------------- #


class TestPreflightRefusals:
    def test_wrong_client_installation_is_refused(self) -> None:
        report = _preflight(view=_view(client_installation_id="other")).inspect(
            SESSION_ID
        )
        assert report.refused
        assert report.outcome == "client_mismatch"

    def test_wrong_client_key_version_is_refused(self) -> None:
        report = _preflight(view=_view(client_key_version=2)).inspect(SESSION_ID)
        assert report.outcome == "client_key_rotated"

    def test_wrong_host_installation_is_refused(self) -> None:
        report = _preflight(view=_view(host_installation_id="other")).inspect(
            SESSION_ID
        )
        assert report.outcome == "host_mismatch"

    def test_wrong_host_id_is_refused(self) -> None:
        report = _preflight(
            identity=_identity(host_id="different-host")
        ).inspect(SESSION_ID)
        assert report.outcome == "host_mismatch"

    def test_rekeyed_host_is_refused(self) -> None:
        report = _preflight(view=_view(host_key_version=2)).inspect(SESSION_ID)
        assert report.outcome == "host_key_rotated"

    def test_expired_offer_is_refused(self) -> None:
        report = _preflight(
            view=_view(offered_until=30, server_time=30)
        ).inspect(SESSION_ID)
        assert report.outcome == "offer_expired"

    def test_non_offered_state_is_refused(self) -> None:
        report = _preflight(view=_view(state="active")).inspect(SESSION_ID)
        assert report.outcome == "offer_not_open"

    def test_unverified_sidecar_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(verification="unknown"))
        ).inspect(SESSION_ID)
        assert report.outcome == "sidecar_unverified"

    def test_unready_sidecar_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(ready=False))
        ).inspect(SESSION_ID)
        assert report.outcome == "sidecar_unverified"

    def test_sidecar_probe_fault_is_refused(self) -> None:
        report = _preflight(sidecar=FaultySidecar()).inspect(SESSION_ID)
        assert report.outcome == "sidecar_fault"

    def test_foundation_pin_mismatch_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(foundation_pin_sha256="b" * 64))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_sidecar_pin_must_be_a_canonical_digest(self) -> None:
        """A non-digest attestation is not comparable and must refuse."""

        report = _preflight(
            sidecar=FakeSidecar(_provenance(foundation_pin_sha256="not-a-digest"))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_port_group_mismatch_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(
                _provenance(bind_ports=(47989, 47984, 48010, 47998, 47999))
            )
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_management_port_in_the_group_is_refused(self) -> None:
        """47990 must never appear, even as an extra member."""

        report = _preflight(
            sidecar=FakeSidecar(_provenance(bind_ports=FOUNDATION_PORTS + (47990,)))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_extra_udp_port_48001_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(bind_ports=FOUNDATION_PORTS + (48001,)))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_bind_host_mismatch_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(bind_host="0.0.0.0"))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_lan_address_bind_host_is_refused(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(bind_host="192.168.1.10"))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_localhost_name_is_not_the_fixed_address(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(_provenance(bind_host="localhost"))
        ).inspect(SESSION_ID)
        assert report.outcome == "provenance_mismatch"

    def test_unavailable_runtime_is_refused(self) -> None:
        report = _preflight(runtime=FakeRuntime(available=False)).inspect(
            SESSION_ID
        )
        assert report.outcome == "runtime_unavailable"

    def test_faulting_runtime_is_refused(self) -> None:
        report = _preflight(runtime=FakeRuntime(fault=True)).inspect(SESSION_ID)
        assert report.outcome == "runtime_unavailable"

    def test_empty_session_id_is_refused(self) -> None:
        with pytest.raises(OfferRefused):
            _preflight().inspect("")

    def test_read_failure_propagates_for_retry(self) -> None:
        http = ReadOnlyFakeHttp(_view())
        http.failures["read"] = KanadeTransportError("offline")
        with pytest.raises(KanadeTransportError):
            _preflight(http=http).inspect(SESSION_ID)


# --------------------------------------------------------------------------- #
# Structural policy: the fixed target cannot be widened by a caller
# --------------------------------------------------------------------------- #


class TestPolicyIsStructural:
    def test_loopback_target_is_fixed_in_code(self) -> None:
        assert FOUNDATION_LOOPBACK_HOST == "127.0.0.1"
        assert FOUNDATION_PORTS == (47989, 47984, 48010, 47998, 47999, 48000)
        assert 47990 not in FOUNDATION_PORTS
        assert 48001 not in FOUNDATION_PORTS
        assert len(FOUNDATION_PORTS) == 6

    def test_policy_has_no_address_or_port_override(self) -> None:
        """A configurable target would be widen-able; it must not exist."""

        fields = set(HostSessionPolicy.__dataclass_fields__)
        assert "foundation_host" not in fields
        assert "foundation_ports" not in fields

    def test_policy_rejects_a_non_digest_pin(self) -> None:
        for bad in ("", "a" * 63, "a" * 65, "g" * 64, "not-a-digest"):
            with pytest.raises(ValueError):
                _policy(foundation_pin_sha256=bad)

    def test_policy_rejects_a_non_digest_fingerprint(self) -> None:
        with pytest.raises(ValueError):
            _policy(client_key_fingerprint="abc")

    def test_policy_rejects_coerced_key_version(self) -> None:
        with pytest.raises(ValueError):
            _policy(client_key_version="1")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _policy(client_key_version=True)  # type: ignore[arg-type]

    def test_policy_accepts_a_canonical_pin(self) -> None:
        policy = HostSessionPolicy(
            client_installation_id=CLIENT_INSTALLATION,
            client_key_fingerprint=CLIENT_FINGERPRINT.upper(),
            client_key_version=1,
            foundation_pin_sha256=FOUNDATION_PIN.upper(),
        )
        assert policy.normalized_pin == FOUNDATION_PIN
        assert policy.normalized_fingerprint == CLIENT_FINGERPRINT.lower()


# --------------------------------------------------------------------------- #
# Request/response correlation
# --------------------------------------------------------------------------- #


class TestRequestCorrelation:
    def test_response_for_a_different_session_is_refused(self) -> None:
        """A body describing another session is unusable, not a fallback."""

        other = _view(session_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        report = _preflight(http=ReadOnlyFakeHttp(other)).inspect(SESSION_ID)
        assert report.refused
        assert report.outcome == "session_id_mismatch"

    def test_correlation_is_checked_before_provenance(self) -> None:
        class CountingSidecar:
            def __init__(self) -> None:
                self.probes = 0

            def status(self) -> SidecarProvenance:
                self.probes += 1
                return _provenance()

        sidecar = CountingSidecar()
        other = _view(session_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        _preflight(http=ReadOnlyFakeHttp(other), sidecar=sidecar).inspect(
            SESSION_ID
        )
        assert sidecar.probes == 0

    def test_audit_never_contains_the_raw_session_id(self) -> None:
        preflight = _preflight()
        report = preflight.inspect(SESSION_ID)
        text = "\n".join(report.audit)
        assert SESSION_ID not in text
        assert report.session is not None
        assert report.session.session_id == SESSION_ID

    def test_malformed_session_id_is_refused_before_any_read(self) -> None:
        http = ReadOnlyFakeHttp(_view())
        for bad in ("", "x" * 65, "has space", "../../etc/passwd", None, 7):
            with pytest.raises(OfferRefused):
                _preflight(http=http).inspect(bad)  # type: ignore[arg-type]
        assert http.calls == []


# --------------------------------------------------------------------------- #
# Preflight success -- and what it deliberately does not claim
# --------------------------------------------------------------------------- #


class TestPreflightAcceptable:
    def test_everything_verified_is_acceptable_and_does_not_mutate(self) -> None:
        http = ReadOnlyFakeHttp(_view())
        report = _preflight(http=http).inspect(SESSION_ID)
        assert report.acceptable is True
        assert report.outcome == "preflight_ok"
        assert report.session is not None
        assert report.session.session_id == SESSION_ID
        # A preflight never sends anything: exactly one read happened.
        assert http.calls == [f"read:{SESSION_ID}"]

    def test_reconcile_mode_accepts_an_already_active_session(self) -> None:
        view = _view(state="active", lease_until=120, server_time=30)
        report = _preflight(view=view).inspect(SESSION_ID, require_offered=False)
        assert report.acceptable is True
        # Reconcile mode also accepts a still-open offer (accept is refused by
        # the server and reconciled by reading), but never a closed session.
        offered = _preflight(view=_view()).inspect(SESSION_ID, require_offered=False)
        assert offered.acceptable is True
        closed = _preflight(view=_view(state="closed", closed_reason="host_closed"))
        report = closed.inspect(SESSION_ID, require_offered=False)
        assert report.refused
        assert report.outcome == "session_closed"

    def test_verification_is_case_insensitive_for_the_pin(self) -> None:
        report = _preflight(
            sidecar=FakeSidecar(
                _provenance(foundation_pin_sha256=FOUNDATION_PIN.upper())
            )
        ).inspect(SESSION_ID)
        assert report.acceptable is True

    def test_audit_never_contains_a_secret(self) -> None:
        preflight = _preflight()
        report = preflight.inspect(SESSION_ID)
        text = "\n".join(report.audit)
        assert HOST_PRIVATE not in text
        assert EXPORTER.hex() not in text
        assert channel_binding_wire(EXPORTER) not in text

    def test_audit_is_bounded(self) -> None:
        preflight = _preflight(policy=_policy(max_audit_entries=1))
        preflight.inspect(SESSION_ID)
        assert len(preflight.audit) <= 1


# --------------------------------------------------------------------------- #
# Refusal is never a force-close
# --------------------------------------------------------------------------- #


class TestNoSideEffectsOnRefusal:
    def test_refusal_leaves_the_offer_alone(self) -> None:
        """A declined offer must expire on the server, not be DELETEd by us."""

        http = ReadOnlyFakeHttp(_view(client_installation_id="other"))
        report = _preflight(http=http).inspect(SESSION_ID)
        assert report.refused
        # The only interaction was the read; there is no other method to call.
        assert http.calls == [f"read:{SESSION_ID}"]

    def test_refused_preflight_does_not_touch_the_runtime(self) -> None:
        runtime = FakeRuntime()
        _preflight(
            view=_view(client_installation_id="other"), runtime=runtime
        ).inspect(SESSION_ID)
        # Identity refusal short-circuits before the runtime is ever probed.
        assert runtime.probes == 0

    def test_refused_preflight_does_not_probe_the_sidecar(self) -> None:
        class CountingSidecar:
            def __init__(self) -> None:
                self.probes = 0

            def status(self) -> SidecarProvenance:
                self.probes += 1
                return _provenance()

        sidecar = CountingSidecar()
        _preflight(
            view=_view(host_installation_id="other"), sidecar=sidecar
        ).inspect(SESSION_ID)
        assert sidecar.probes == 0


# --------------------------------------------------------------------------- #
# Read-only client contract details
# --------------------------------------------------------------------------- #


class TestReadOnlyClient:
    def test_idle_current_session_raises_the_typed_refusal(self) -> None:
        """Idle is a 200 with ``session: null``; the client maps it to a type."""

        class _Response:
            status_code = 200
            content = b'{"session": null, "role": null, "server_time": 30}'

            def json(self):
                return {"session": None, "role": None, "server_time": 30}

        api = KanadeSessionApi("https://kanade.test")
        try:
            api._request = lambda *a, **kw: _Response()  # type: ignore[assignment]
            with pytest.raises(NoCurrentSession):
                api.read_current_session()
        finally:
            api.close()
