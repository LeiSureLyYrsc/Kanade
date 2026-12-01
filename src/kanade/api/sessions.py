"""Device-authorized connection sessions, leases and role-bound tickets.
ICE credential and configuration routes live in separate modules.
"""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Any, Dict, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from kanade.api.auth import current_device
from kanade.domain import turn as turn_domain
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.db import get_db
from kanade.persistence.sessions import (
    ControlPlaneError,
    SessionError,
    accept_session,
    activate_session,
    authorize_session_reader,
    close_session,
    current_session_for_installation,
    issue_session_ticket,
    offer_session,
    renew_session,
    session_activation_snapshot,
    session_snapshot,
)

__all__ = ["router", "close_grant_sessions"]

router = APIRouter(tags=["sessions"])

# --------------------------------------------------------------------------- #
# Re-exported revocation hook
# --------------------------------------------------------------------------- #

#: The pairing/grants lane revokes a grant and then closes its sessions.  This
#: alias exists so that lane can import the hook from either home; the
#: implementation lives in ``kanade.domain.turn``.
close_grant_sessions = turn_domain.close_grant_sessions


# --------------------------------------------------------------------------- #
# Request/response models
# --------------------------------------------------------------------------- #


class SessionOfferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grant_id: str = Field(min_length=1, max_length=36)
    #: Optional label from the client (``direct``/``relay``).  Stored for
    #: diagnostics only; no handler acts on it yet.
    route_class: Optional[str] = Field(default=None, max_length=16)


class SessionTicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: Reserved: tickets are always minted for the authenticated installation,
    #: never for an arbitrary id supplied by the caller.
    purpose: Optional[str] = Field(default=None, max_length=32)


_DIRECT_NETWORKS = tuple(map(IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')))


class TransportEndpoint(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

    address: str = Field(min_length=7, max_length=15)
    port: int = Field(ge=49152, le=65535)
    # Sunshine advertises 7.1.431.-1 on the native /serverinfo endpoint.
    host_app_version: str | None = Field(default=None, max_length=32, pattern=r'^[0-9]+(\.-?[0-9]+){0,4}$')

    @field_validator('address')
    @classmethod
    def private_unicast(cls, value: str) -> str:
        ip = IPv4Address(value)
        if str(ip) != value or not any(ip in net and ip not in (net.network_address, net.broadcast_address) for net in _DIRECT_NETWORKS):
            raise ValueError('Expected a canonical private LAN or overlay IPv4 address')
        return value


class PeerTransportEndpoint(TransportEndpoint):
    installation_id: str
    public_key: str
    key_version: int


class TransportExchange(BaseModel):
    peer: PeerTransportEndpoint | None


class SessionActivationRequest(BaseModel):
    """Activation proof for contract ``session-activation-v1``.

    Role, installation ids and key versions are *not* accepted here: every
    identity field is derived from the locked session row, so a request can
    only ever attest the authenticated installation's own side of one
    session.  ``channel_binding`` is the strict, unpadded base64url encoding
    of a 32 byte transport exporter digest (the wire form of the binding
    digest that both participants must share).
    """

    model_config = ConfigDict(extra="forbid")

    #: Strict integer, never coerced: ``true``, ``"1"`` or ``1.0`` are all
    #: rejected by the exact-type validator below, and only contract version 1
    #: exists.  ``Literal`` gives the published contract its single allowed
    #: value (``const: 1``) instead of a bare integer.
    version: Literal[1]
    ticket: str = Field(min_length=1, max_length=256)
    channel_binding: str = Field(min_length=1, max_length=64)
    proof: str = Field(min_length=1, max_length=128)

    @field_validator("version", mode="before")
    @classmethod
    def _version_must_be_a_strict_int(cls, value: Any) -> Any:
        # ``bool`` is an ``int`` subclass and ``1.0`` compares equal to 1, so
        # both would slip into ``Literal[1]`` without this exact-type gate.
        if type(value) is not int or value != 1:
            raise ValueError("unsupported session activation version")
        return value


def _fail(error: ControlPlaneError) -> HTTPException:
    """Convert a control-plane refusal into the shared error envelope.

    ``{"detail": {"code": ..., "message": ...}}`` -- the same shape ``main``
    uses for validation errors, and never containing a secret or a token.
    """

    return HTTPException(status_code=error.http_status, detail=error.as_dict())


def _run(db: Session, action, /, *args, **kwargs) -> Any:
    """Execute a control-plane action and translate refusals.

    ``state_changed`` refusals (for example "the offer expired while you were
    accepting") are committed, because the transition they describe is real;
    everything else is rolled back.
    """

    try:
        result = action(db, *args, **kwargs)
    except ControlPlaneError as error:
        if error.state_changed:
            db.commit()
        else:
            db.rollback()
        raise _fail(error) from error
    except Exception:
        db.rollback()
        raise
    db.commit()
    return result


def _installation_id(device: Any) -> str:
    installation = getattr(device, "installation", None)
    installation_id = getattr(installation, "id", None)
    if not installation_id:
        raise _fail(
            SessionError(
                "installation_required",
                "this endpoint requires a registered installation",
                http_status=403,
            )
        )
    return str(installation_id)


def _user_id(device: Any) -> str:
    user = getattr(device, "user", None)
    user_id = getattr(user, "id", None)
    if not user_id:
        raise _fail(
            SessionError(
                "user_required",
                "this endpoint requires an authenticated user",
                http_status=403,
            )
        )
    return str(user_id)

# --------------------------------------------------------------------------- #
# Sessions
# --------------------------------------------------------------------------- #


@router.post("/sessions", status_code=status.HTTP_201_CREATED)
def create_session(
    payload: SessionOfferRequest,
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
) -> Dict[str, Any]:
    """Client offers a connection for one of its grants.

    The offer waits ``OFFER_TTL_SECONDS`` for the host to accept.  A revoked
    grant, a disabled host, a revoked installation, a disabled owner or a rekey
    is refused here as well as on every later action.
    """

    installation_id = _installation_id(device)
    user_id = _user_id(device)

    session = _run(
        db,
        offer_session,
        grant_id=payload.grant_id,
        client_installation_id=installation_id,
        user_id=user_id,
        route_class=payload.route_class,
    )
    return {
        "session": session_snapshot(session),
        "expires_at": session.offered_until,
        # Read after the commit so a client never anchors a deadline on a
        # clock reading older than the row it describes.
        "server_time": sessions_repo.now_seconds(),
    }


@router.get("/sessions/current")
def read_current_session(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
) -> Dict[str, Any]:
    """The authenticated installation's own open session, or null.

    Recovery endpoint only: scoped strictly to the caller's own client *or*
    host installation (never a listing, never another installation's data).
    Returns the authorized open snapshot or null; there is no cross-identity
    information in either case.  Registered **before** the parameterized
    ``/sessions/{session_id}`` route on purpose.

    The session snapshot and the activation snapshot are built inside the
    same action as the row recheck, so both describe one locked moment;
    ``server_time`` is appended after the commit.
    """

    installation_id = _installation_id(device)

    def action(session_db: Session):
        session, role = current_session_for_installation(
            session_db, installation_id=installation_id
        )
        if session is None:
            return {"session": None, "role": None, "activation": None}
        return {
            "session": session_snapshot(session),
            "role": role,
            "activation": session_activation_snapshot(session_db, session.id),
        }

    payload = _run(db, action)
    payload["server_time"] = sessions_repo.now_seconds()
    return payload


@router.get("/sessions/{session_id}")
def read_session(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Either party reads the authoritative snapshot of a session.

    Session and activation state are read together inside the one action;
    ``server_time`` is appended after the commit.
    """

    installation_id = _installation_id(device)

    def action(session_db: Session):
        session, role = authorize_session_reader(
            session_db, session_id=session_id, installation_id=installation_id
        )
        return {
            "session": session_snapshot(session),
            "role": role,
            "activation": session_activation_snapshot(session_db, session.id),
        }

    payload = _run(db, action)
    payload["server_time"] = sessions_repo.now_seconds()
    return payload


@router.post("/sessions/{session_id}/accept")
def accept(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Host accepts an offer, opens the lease and receives a host ticket.

    Only the installation named by the grant may accept, only once, and only
    before the offer expires.  The ticket is role-bound and single use.
    """

    installation_id = _installation_id(device)

    def action(session_db: Session):
        session = accept_session(
            session_db, session_id=session_id, host_installation_id=installation_id
        )
        ticket, token = issue_session_ticket(
            session_db, session_id=session.id, installation_id=installation_id
        )
        return session, ticket, token

    session, ticket, token = _run(db, action)
    return {
        "session": session_snapshot(session),
        "ticket": token,
        "role": ticket.role,
        "ticket_expires_at": int(ticket.expires_at),
        "server_time": sessions_repo.now_seconds(),
    }


@router.get('/sessions/{session_id}/transport-endpoint', response_model=TransportExchange)
def read_transport_endpoint(device: Annotated[Any, Depends(current_device)], db: Annotated[Session, Depends(get_db)],
                            session_id: str = Path(min_length=1, max_length=36)):
    return _run(db, sessions_repo.exchange_transport_endpoint, session_id=session_id,
                installation_id=_installation_id(device))


@router.post('/sessions/{session_id}/transport-endpoint', response_model=TransportExchange)
def publish_transport_endpoint(payload: TransportEndpoint, device: Annotated[Any, Depends(current_device)],
                               db: Annotated[Session, Depends(get_db)], session_id: str = Path(min_length=1, max_length=36)):
    return _run(db, sessions_repo.exchange_transport_endpoint, session_id=session_id,
                installation_id=_installation_id(device), candidate=payload.model_dump())


@router.post("/sessions/{session_id}/tickets")
def mint_ticket(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
    payload: Optional[SessionTicketRequest] = None,
) -> Dict[str, Any]:
    """Mint a fresh role-bound ticket for the authenticated installation.

    Issuing a new ticket revokes the previous unused one, so at most one live
    ticket exists per side.  The ticket never outlives the current lease; renew
    the lease first if the sidecar needs a longer window.
    """

    del payload  # accepted for forward compatibility; never used for scoping
    installation_id = _installation_id(device)

    def action(session_db: Session):
        ticket, token = issue_session_ticket(
            session_db, session_id=session_id, installation_id=installation_id
        )
        return ticket, token

    ticket, token = _run(db, action)
    return {
        "ticket": token,
        "role": ticket.role,
        "expires_at": int(ticket.expires_at),
        "session_id": ticket.session_id,
    }


@router.post("/sessions/{session_id}/activate")
def activate(
    payload: SessionActivationRequest,
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Activate this installation's side of an accepted session.

    Contract ``session-activation-v1`` (see
    ``contracts/session-activation-v1.md``): the request carries only the
    version, the caller's single-use ticket, the strict base64url transport
    binding digest and an Ed25519 proof of installation key possession.  Role
    and every identity field come from the locked session row.  Both
    participants must present the exact same binding; a mismatch or a
    contradictory replay closes the session (fail closed).  The response
    carries only the session snapshot and the *common* activation state --
    never the ticket, the proof or the binding.  ``server_time`` is read
    after the transaction commits so it is never earlier than the state it
    accompanies.

    Kanade cannot attest which transport produced the digest: consumers must
    independently enforce the verified channel binding and keep their own
    monotonic lease deadlines.
    """

    installation_id = _installation_id(device)

    def action(session_db: Session):
        _activation, session, role = activate_session(
            session_db,
            session_id=session_id,
            installation_id=installation_id,
            ticket=payload.ticket,
            channel_binding=payload.channel_binding,
            proof=payload.proof,
        )
        return {
            "session": session_snapshot(session),
            "role": role,
            "activation": session_activation_snapshot(session_db, session.id),
        }

    payload_out = _run(db, action)
    payload_out["server_time"] = sessions_repo.now_seconds()
    return payload_out


@router.post("/sessions/{session_id}/renew")
def renew(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Either party extends the online lease (default every 30s).

    Renewal rechecks the grant, so a revocation that happened after acceptance
    stops the lease from being extended (PLAN ④A).
    """

    installation_id = _installation_id(device)

    def action(session_db: Session):
        return renew_session(
            session_db, session_id=session_id, installation_id=installation_id
        )

    session = _run(db, action)
    return {
        "session": session_snapshot(session),
        "lease_until": session.lease_until,
        "server_time": sessions_repo.now_seconds(),
    }


@router.delete("/sessions/{session_id}", status_code=status.HTTP_200_OK)
def close(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Either party closes the session.  Idempotent.

    Closing stays possible after a revoke: it is the way a sidecar stops even
    when the grant it was using is already gone.  Closing a Kanade session never
    removes the Sunshine native certificate trust (PLAN section 3).
    """

    installation_id = _installation_id(device)
    installation = getattr(device, "installation", None)
    reason = (
        sessions_repo.REASON_HOST_CLOSED
        if str(getattr(installation, "role", "")) == "host"
        else sessions_repo.REASON_CLIENT_CLOSED
    )

    def action(session_db: Session):
        return close_session(
            session_db,
            session_id=session_id,
            installation_id=installation_id,
            reason=reason,
        )

    session = _run(db, action)
    return {"session": session_snapshot(session)}
