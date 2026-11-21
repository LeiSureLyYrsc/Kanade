"""Device-authorized connection sessions, leases and role-bound tickets.
ICE credential and configuration routes live in separate modules.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from kanade.api.auth import current_device
from kanade.domain import turn as turn_domain
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.db import get_db
from kanade.persistence.sessions import (
    ControlPlaneError,
    SessionError,
    accept_session,
    authorize_session_reader,
    close_session,
    issue_session_ticket,
    offer_session,
    renew_session,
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
    }


@router.get("/sessions/{session_id}")
def read_session(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Either party reads the authoritative snapshot of a session."""

    installation_id = _installation_id(device)

    def action(session_db: Session):
        return authorize_session_reader(
            session_db, session_id=session_id, installation_id=installation_id
        )

    session, role = _run(db, action)
    return {"session": session_snapshot(session), "role": role}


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
    }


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
