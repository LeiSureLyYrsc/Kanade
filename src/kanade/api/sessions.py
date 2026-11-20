"""``/v1`` sessions, leases, role-bound tickets and ICE administration.

Mounted by ``kanade.main`` as ``app.include_router(sessions.router, prefix="/v1")``
-- this module declares **no** prefix of its own.

Endpoints (PLAN.md section 4)::

    POST   /sessions                              client offers a connection
    GET    /sessions/{id}                         either party: snapshot
    POST   /sessions/{id}/accept                  host accepts, gets a ticket
    POST   /sessions/{id}/tickets                 either party: fresh ticket
    POST   /sessions/{id}/renew                   either party: extend the lease
    DELETE /sessions/{id}                         either party: close
    POST   /sessions/{id}/ice-credentials         either party: signed TURN creds
    GET    /admin/ice-servers                     admin: list nodes
    POST   /admin/ice-servers                     admin: create node
    PATCH  /admin/ice-servers/{id}                admin: update node
    DELETE /admin/ice-servers/{id}                admin: delete node

Authorization rules that are *not* negotiable:

* every handler resolves the caller through ``kanade.api.auth.current_device``;
  a logged-in user alone is never enough;
* the caller's installation must be a party to the session, and its **role**
  (host vs client) is derived from the grant, so a client can never accept or
  mint a host ticket;
* the grant is re-read on every action, so a revoke observed after the session
  was created refuses the next action (:func:`ensure_grant_usable`);
* ICE administration requires the administrator role, which manages service
  configuration only and confers no device authorization.

Secrets: responses carry ``secret_ref`` (a name) and never the shared secret.
The only environment keys read are ``KANADE_TURN_SECRET_<REF>`` with ``<REF>``
validated against ``[A-Z0-9_]{1,48}`` -- the API cannot be used to disclose an
arbitrary environment variable.

No transport: nothing here gathers candidates, opens sockets, allocates a relay
or moves media.  ICE candidates and handshakes stay in short-lived signalling
and never enter a business table.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from kanade.api.auth import current_device
from kanade.domain import turn as turn_domain
from kanade.domain.turn import (
    TurnError,
    ice_credentials_payload,
    list_all_servers,
    secret_is_configured,
    validate_secret_ref,
)
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.db import get_db
from kanade.persistence.sessions import (
    ControlPlaneError,
    IceServer,
    SessionError,
    accept_session,
    authorize_session_participant,
    authorize_session_reader,
    close_session,
    issue_session_ticket,
    new_id,
    now_seconds,
    offer_session,
    renew_session,
    session_snapshot,
)

__all__ = ["router", "close_grant_sessions"]

router = APIRouter(tags=["sessions"])

#: Role that may administer ICE nodes.  The admin role manages service
#: configuration only and never implies a device grant (PLAN section 4).
ADMIN_ROLE = "admin"

ICeServerKind = Literal["stun", "turn"]

_ALLOWED_URL_SCHEMES = frozenset({"stun", "stuns", "turn", "turns"})


def _validate_urls(urls: List[str]) -> List[str]:
    """Validate ICE URLs: bounded length and a whitelisted scheme."""

    cleaned: List[str] = []
    for url in urls:
        text = (url or "").strip()
        if not text or len(text) > 255:
            raise ValueError("each url must be 1..255 characters")
        scheme = text.split(":", 1)[0].strip().lower()
        if scheme not in _ALLOWED_URL_SCHEMES:
            raise ValueError("url scheme must be stun, stuns, turn or turns")
        cleaned.append(text)
    return cleaned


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


class IceServerCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: ICeServerKind
    urls: List[str] = Field(min_length=1, max_length=8)
    region: Optional[str] = Field(default=None, max_length=32)
    priority: int = Field(default=100, ge=0, le=10_000)
    enabled: bool = True
    realm: Optional[str] = Field(default=None, max_length=64)
    secret_ref: Optional[str] = Field(default=None, max_length=48)
    key_version: Optional[int] = Field(default=None, ge=1, le=1_000_000)

    @field_validator("urls")
    @classmethod
    def _urls(cls, value: List[str]) -> List[str]:
        return _validate_urls(value)


class IceServerUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Optional[ICeServerKind] = None
    urls: Optional[List[str]] = Field(default=None, min_length=1, max_length=8)
    region: Optional[str] = Field(default=None, max_length=32)
    priority: Optional[int] = Field(default=None, ge=0, le=10_000)
    enabled: Optional[bool] = None
    realm: Optional[str] = Field(default=None, max_length=64)
    secret_ref: Optional[str] = Field(default=None, max_length=48)
    key_version: Optional[int] = Field(default=None, ge=1, le=1_000_000)


def _ice_server_view(server: IceServer) -> Dict[str, Any]:
    """Admin view of a node.

    ``secret_ref`` is a *reference*; the secret value is never read here and so
    can never be echoed.  ``secret_configured`` reports only whether the API
    process has the referenced secret available.
    """

    return {
        "id": server.id,
        "kind": server.kind,
        "urls": server.url_list(),
        "region": server.region,
        "priority": int(server.priority),
        "enabled": bool(server.enabled),
        "realm": server.realm,
        "secret_ref": server.secret_ref,
        "key_version": server.key_version,
        "created_at": int(server.created_at),
        "updated_at": int(server.updated_at),
        # Boolean only: the value is never read into the response.
        "secret_configured": secret_is_configured(server.secret_ref),
    }


# --------------------------------------------------------------------------- #
# Error handling
# --------------------------------------------------------------------------- #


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


# --------------------------------------------------------------------------- #
# Dependencies
# --------------------------------------------------------------------------- #


def _validated_secret_ref(secret_ref: Optional[str]) -> Optional[str]:
    """Validate a ``secret_ref`` name, translating refusals into HTTP errors.

    Only the *name* is validated and stored; the referenced secret is read from
    ``KANADE_TURN_SECRET_<REF>`` at signing time and is never returned.
    """

    if not secret_ref:
        return None
    try:
        return validate_secret_ref(secret_ref)
    except ControlPlaneError as error:
        raise _fail(error) from error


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


def _require_admin(device: Any) -> None:
    user = getattr(device, "user", None)
    if str(getattr(user, "role", "")) != ADMIN_ROLE:
        raise _fail(
            TurnError(
                turn_domain.ERR_ADMIN_REQUIRED,
                "administrator role required",
                http_status=403,
            )
        )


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


@router.post("/sessions/{session_id}/ice-credentials")
def ice_credentials(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
    preferred_region: Optional[str] = Query(
        default=None,
        max_length=32,
        description=(
            "Optional region hint used only to order TURN node selection. "
            "There is no automatic region detection yet; priority is the fallback."
        ),
    ),
) -> Dict[str, Any]:
    """Either party of a *live* session receives signed STUN/TURN credentials.

    The live grant, lease and current key versions are rechecked at issuance
    (:func:`authorize_session_participant`), so a revoked grant or a rekey stops
    new credentials immediately.

    The credential itself is a coturn ``use-auth-secret`` compatibility token
    with the PLAN default lifetime of 10 minutes -- deliberately **not** clamped
    to the 90s lease.  It authorizes a TURN allocation; it is not a Sunshine
    grant, not a per-peer capability, and its expiry is not what reclaims an
    existing allocation (PLAN sections 4 and 10). Whether a new allocation is
    required when credentials change is a later data-plane verification item.

    Nothing is stored and no candidate is exchanged: this endpoint only signs.
    """

    installation_id = _installation_id(device)

    def action(session_db: Session):
        session, role = authorize_session_participant(
            session_db, session_id=session_id, installation_id=installation_id
        )
        payload = ice_credentials_payload(
            session_db, session=session, preferred_region=preferred_region
        )
        return payload, role

    payload, role = _run(db, action)
    payload["role"] = role
    payload["session_id"] = session_id
    return payload


# --------------------------------------------------------------------------- #
# ICE node administration (admin only; no shared secret is ever returned)
# --------------------------------------------------------------------------- #


@router.get("/admin/ice-servers")
def list_ice_servers(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
) -> Dict[str, Any]:
    """List configured STUN/TURN nodes.  Never returns a shared secret.

    Administrators see disabled nodes too; ``secret_configured`` reports only
    whether the referenced environment key exists in this process.
    """

    _require_admin(device)
    servers = list_all_servers(db)
    return {"ice_servers": [_ice_server_view(server) for server in servers]}


@router.post("/admin/ice-servers", status_code=status.HTTP_201_CREATED)
def create_ice_server(
    payload: IceServerCreateRequest,
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
) -> Dict[str, Any]:
    """Create a node.  ``secret_ref`` is a name resolved from the environment."""

    _require_admin(device)
    secret_ref = _validated_secret_ref(payload.secret_ref)

    now = now_seconds()
    server = IceServer(
        id=new_id(),
        kind=payload.kind,
        urls=list(payload.urls),
        region=payload.region,
        priority=payload.priority,
        enabled=payload.enabled,
        realm=payload.realm,
        secret_ref=secret_ref,
        key_version=payload.key_version,
        created_at=now,
        updated_at=now,
    )
    db.add(server)
    db.commit()
    return {"ice_server": _ice_server_view(server)}


@router.patch("/admin/ice-servers/{server_id}")
def update_ice_server(
    payload: IceServerUpdateRequest,
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    server_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Update a node (priority, enablement, URLs, referenced secret name)."""

    _require_admin(device)
    server = db.get(IceServer, server_id)
    if server is None:
        raise _fail(
            TurnError(
                turn_domain.ERR_ICE_SERVER_NOT_FOUND,
                "ICE server not found",
                http_status=404,
            )
        )

    updates = payload.model_dump(exclude_unset=True)
    if any(key in updates and updates[key] is None for key in ("kind", "priority", "enabled", "urls")):
        raise HTTPException(422, detail={"code": "invalid_ice_server"})
    if "secret_ref" in updates:
        updates["secret_ref"] = _validated_secret_ref(updates["secret_ref"])
    if "urls" in updates and updates["urls"] is None:
        updates.pop("urls")
    if "urls" in updates:
        try:
            updates["urls"] = _validate_urls(updates["urls"])
        except ValueError:
            raise _fail(
                TurnError(
                    turn_domain.ERR_ICE_SERVER_INVALID,
                    "urls must use stun, stuns, turn or turns",
                    http_status=422,
                )
            ) from None
    for key, value in updates.items():
        setattr(server, key, value)
    server.updated_at = now_seconds()
    db.commit()
    return {"ice_server": _ice_server_view(server)}


@router.delete("/admin/ice-servers/{server_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_ice_server(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    server_id: str = Path(min_length=1, max_length=36),
) -> Response:
    """Delete a node.

    Credentials already issued against it stay valid until their own TTL: this
    API cannot reclaim a live coturn allocation, only the TURN server's timers
    can (PLAN section 10).  Removing the node stops *new* credentials.
    """

    _require_admin(device)
    server = db.get(IceServer, server_id)
    if server is None:
        raise _fail(
            TurnError(
                turn_domain.ERR_ICE_SERVER_NOT_FOUND,
                "ICE server not found",
                http_status=404,
            )
        )
    db.delete(server)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
