"""M1 pairing, device and grant API.

Mounted by the application as ``/v1`` + this router, so every path below is
prefixed with ``/v1``.  Response shape, error envelope and id/time conventions
match the rest of the control plane:

* ids are string UUID4s, timestamps are integer Unix seconds;
* errors are ``HTTPException(detail={"code": ..., "message": ...})``;
* handlers own the transaction and call ``db.commit()`` exactly once on success.

Endpoints
---------
``POST   /hosts``                              register a host + issue device code
``GET    /hosts/{host_id}``                    host metadata (never the code)
``POST   /hosts/{host_id}/code:rotate``        rotate the device code
``PUT    /hosts/{host_id}/add-password``       set the add-device password
``DELETE /hosts/{host_id}/add-password``       clear the add-device password
``POST   /installations/heartbeat``            explicit presence (also ``/heartbeat``)
``POST   /pair-requests``                      start a password or confirm pairing
``GET    /pair-requests/{request_id}``         poll one request
``POST   /pair-requests/{request_id}/cancel``  requester cancels a pending request
``GET    /hosts/{host_id}/pair-requests``      host-side offline recovery snapshot
``POST   /pair-requests/{request_id}/decision``host signs approve/deny
``GET    /devices``                            my hosts + my authorized devices
``DELETE /grants/{grant_id}``                  revoke (or remove) an authorization

Security properties enforced here
---------------------------------
* Every endpoint requires a *device-bound* access token (``current_device``);
  a plain user login without a proven installation cannot pair.
* Ownership is checked against the installation's ``owner_id`` and the host's
  ``host_installation_id``; another user's or another installation's object
  answers ``404`` (no existence oracle, no state leak).
* Unknown device code, disabled host, missing add-password, wrong password and
  an offline host all answer the same opaque ``pair_unavailable`` 404.
* Presence is only written by the heartbeat handler; a bearer token alone never
  counts as a heartbeat, and the decision handler does not self-touch presence.
* The device code plaintext is returned only at issue/rotate time; the database
  holds an HMAC digest.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from kanade.api.auth import CurrentDevice, authenticate_device
from kanade.domain import pairing as domain
from kanade.persistence import identity as identity_store
from kanade.persistence.db import get_db
from kanade.persistence.pairing import Grant, Host, PairRequest

__all__ = ["router"]

router = APIRouter(tags=["pairing"])

MAX_IDEMPOTENCY_KEY_LEN = 128


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


def _error(status_code: int, code: str, message: str, *, headers: dict[str, str] | None = None) -> HTTPException:
    return HTTPException(
        status_code=status_code, detail={"code": code, "message": message}, headers=headers
    )


def _not_found(message: str = "Not found.") -> HTTPException:
    """Opaque 404 for anything the caller may not see."""

    return _error(status.HTTP_404_NOT_FOUND, "not_found", message)


def _raise_pairing(exc: domain.PairingError) -> None:
    headers = None
    if exc.retry_after is not None:
        headers = {"Retry-After": str(exc.retry_after)}
    raise HTTPException(
        status_code=exc.http_status,
        detail={"code": exc.reason, "message": exc.message, **exc.detail},
        headers=headers,
    )


def _abort(db: Session, exc: domain.PairingError) -> None:
    """Settle the transaction according to the refusal's nature, then raise.

    A refused attempt that already spent limiter budget or wrote a denial audit
    row must be *committed*; rolling it back would silently reset the very
    counters that protect this surface.  Pure validation failures are rolled
    back so no partial row can survive.

    Always raises the mapped ``HTTPException``; every caller relies on that and
    must not add its own ``raise`` after the call.
    """

    if exc.persist_state:
        db.commit()
    else:
        db.rollback()
    _raise_pairing(exc)


# ---------------------------------------------------------------------------
# Request/response models
# ---------------------------------------------------------------------------


class HostRegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=128)


class AddPasswordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=8, max_length=128)


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PairRequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_code: str = Field(min_length=1, max_length=64)
    method: Literal["password", "confirm"]
    password: str | None = Field(default=None, max_length=128)
    #: Client-chosen replay key; also accepted via the ``Idempotency-Key`` header.
    idempotency_key: str | None = Field(default=None, max_length=MAX_IDEMPOTENCY_KEY_LEN)


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "deny"]
    nonce: str = Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9_-]+$")
    proof: str = Field(min_length=1, max_length=512)


class HostOut(BaseModel):
    id: str
    display_name: str
    code_version: int
    add_password_set: bool
    created_at: int
    code_rotated_at: int | None = None
    password_updated_at: int | None = None
    last_seen_at: int | None = None
    online: bool = False
    disabled_at: int | None = None
    owner_id: str


class HostRegisteredOut(BaseModel):
    """Registration response -- the only place the device code is revealed."""

    host: HostOut
    device_code: str
    device_code_formatted: str


class CodeRotatedOut(BaseModel):
    id: str
    device_code: str
    device_code_formatted: str
    code_version: int
    code_rotated_at: int


class AddPasswordOut(BaseModel):
    id: str
    add_password_set: bool
    password_updated_at: int | None = None


class HeartbeatOut(BaseModel):
    installation_id: str
    host_id: str | None = None
    code_version: int | None = None
    last_seen_at: int


class PairRequestOut(BaseModel):
    id: str
    host_id: str
    host_display_name: str | None = None
    method: str
    state: str
    created_at: int
    expires_at: int
    decided_at: int | None = None
    requester_user_id: str
    requester_login: str | None = None
    client_installation_id: str
    client_label: str | None = None
    client_key_fingerprint: str | None = None
    client_key_version: int | None = None
    client_installation_revoked: bool | None = None
    grant_id: str | None = None
    idempotency_key: str | None = None
    nonce: str | None = None


class PairRequestListOut(BaseModel):
    host_id: str
    server_time: int
    items: list[PairRequestOut]


class DevicesOut(BaseModel):
    current_installation_id: str
    server_time: int
    hosts: list[dict[str, Any]]
    devices: list[dict[str, Any]]


class GrantRevokedOut(BaseModel):
    id: str
    revoked_at: int
    already_revoked: bool
    sessions_closed: int


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _host_view(host: Host, *, now: int, current: domain.PairingPolicy) -> HostOut:
    return HostOut(
        id=host.id,
        display_name=host.display_name,
        code_version=int(host.code_version),
        add_password_set=host.add_password_hash is not None,
        created_at=int(host.created_at),
        code_rotated_at=host.code_rotated_at,
        password_updated_at=host.password_updated_at,
        last_seen_at=host.last_seen_at,
        online=domain.host_is_online(host, now=now, current=current),
        disabled_at=host.disabled_at,
        owner_id=host.owner_id,
    )


def _load_owned_host(db: Session, host_id: str, principal: Any) -> Host:
    """Host the caller may manage: owner user or the bound host installation.

    Everything else is an opaque 404 so the endpoint never confirms that a host
    id exists in another account.
    """

    host = db.get(Host, host_id)
    if host is None:
        raise _not_found("Host not found.")
    installation = getattr(principal, "installation", None)
    is_owner = host.owner_id == getattr(principal.user, "id", None)
    is_bound_host = installation is not None and host.host_installation_id == installation.id
    if not (is_owner or is_bound_host):
        raise _not_found("Host not found.")
    return host


def _load_bound_host(db: Session, host_id: str, principal: Any) -> Host:
    """Host the authenticated caller is the *bound host installation* of."""

    host = db.get(Host, host_id)
    installation = getattr(principal, "installation", None)
    if host is None or installation is None or host.host_installation_id != installation.id:
        raise _not_found("Host not found.")
    return host


def _source_of(request: Request) -> str:
    if request.client is None or not request.client.host:
        return "unknown"
    return request.client.host


def _expire(db: Session, now: int) -> None:
    domain.expire_stale_requests(db, now=now)


# ---------------------------------------------------------------------------
# Host lifecycle
# ---------------------------------------------------------------------------


@router.post(
    "/hosts",
    response_model=HostRegisteredOut,
    status_code=status.HTTP_201_CREATED,
    summary="Register the calling host installation and issue its device code",
)
def register_host(
    payload: HostRegisterIn,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> HostRegisteredOut:
    now = domain.now_seconds()
    current = domain.policy()
    installation = principal.installation
    try:
        host, code = domain.register_host(
            db,
            user=principal.user,
            installation=installation,
            display_name=payload.display_name,
            now=now,
            current=current,
        )
    except domain.PairingError as exc:
        _abort(db, exc)
    except Exception:
        db.rollback()
        raise
    db.commit()
    return HostRegisteredOut(
        host=_host_view(host, now=now, current=current),
        device_code=code,
        device_code_formatted=domain.format_device_code(code),
    )


@router.get("/hosts/{host_id}", response_model=HostOut, summary="Read one of my hosts")
def read_host(
    host_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> HostOut:
    host = _load_owned_host(db, host_id, principal)
    return _host_view(host, now=domain.now_seconds(), current=domain.policy())


@router.post(
    "/hosts/{host_id}/code:rotate",
    response_model=CodeRotatedOut,
    summary="Rotate the device code (owner or bound host installation)",
)
def rotate_code(
    host_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> CodeRotatedOut:
    host = _load_owned_host(db, host_id, principal)
    now = domain.now_seconds()
    try:
        code = domain.rotate_device_code(
            db,
            host=host,
            actor_user_id=principal.user_id,
            actor_installation_id=principal.installation_id,
            now=now,
        )
    except domain.PairingError as exc:
        _abort(db, exc)
    db.commit()
    return CodeRotatedOut(
        id=host.id,
        device_code=code,
        device_code_formatted=domain.format_device_code(code),
        code_version=int(host.code_version),
        code_rotated_at=int(host.code_rotated_at or now),
    )


@router.put(
    "/hosts/{host_id}/add-password",
    response_model=AddPasswordOut,
    summary="Set the independent add-device password",
)
def set_add_password(
    host_id: str,
    payload: AddPasswordIn,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> AddPasswordOut:
    """Store the add-device password.

    This is deliberately separate from the account password and from the
    Sunshine PIN; a successful password pairing never skips the native PIN.
    """

    host = _load_owned_host(db, host_id, principal)
    now = domain.now_seconds()
    try:
        domain.set_add_password(
            db,
            host=host,
            password=payload.password,
            actor_user_id=principal.user_id,
            actor_installation_id=principal.installation_id,
            now=now,
        )
    except domain.PairingError as exc:
        _abort(db, exc)
    db.commit()
    return AddPasswordOut(
        id=host.id,
        add_password_set=True,
        password_updated_at=host.password_updated_at,
    )


@router.delete(
    "/hosts/{host_id}/add-password",
    response_model=AddPasswordOut,
    summary="Clear the add-device password",
)
def clear_add_password(
    host_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> AddPasswordOut:
    host = _load_owned_host(db, host_id, principal)
    now = domain.now_seconds()
    domain.clear_add_password(
        db,
        host=host,
        actor_user_id=principal.user_id,
        actor_installation_id=principal.installation_id,
        now=now,
    )
    db.commit()
    return AddPasswordOut(
        id=host.id, add_password_set=False, password_updated_at=host.password_updated_at
    )


# ---------------------------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------------------------


def _heartbeat(principal: Any, db: Session) -> HeartbeatOut:
    """Explicit presence update for the calling installation.

    Only this handler (and device enrollment) writes ``last_seen_at``.  Ordinary
    authenticated requests, WS reconnects and pairing actions never do, which is
    what makes the online gate in :mod:`kanade.domain.pairing` meaningful.
    """

    now = domain.now_seconds()
    installation = principal.installation
    identity_store.mark_presence(db, installation, now=now)
    result = domain.heartbeat(db, installation=installation, now=now)
    db.commit()
    return HeartbeatOut(
        installation_id=str(result["installation_id"]),
        host_id=result["host_id"],
        code_version=result["code_version"],
        last_seen_at=int(result["last_seen_at"]),
    )


@router.post(
    "/installations/heartbeat",
    response_model=HeartbeatOut,
    summary="Report installation liveness",
)
def heartbeat(
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> HeartbeatOut:
    return _heartbeat(principal, db)


@router.post(
    "/heartbeat",
    response_model=HeartbeatOut,
    include_in_schema=False,
    summary="Alias of /installations/heartbeat",
)
def heartbeat_alias(
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> HeartbeatOut:
    return _heartbeat(principal, db)


# ---------------------------------------------------------------------------
# Pair requests
# ---------------------------------------------------------------------------


def _request_view(
    detail: domain.PairRequestDetail, *, include_nonce: bool
) -> PairRequestOut:
    payload = domain.describe_pair_request(detail, include_nonce=include_nonce)
    return PairRequestOut(**payload)


@router.post(
    "/pair-requests",
    response_model=PairRequestOut,
    status_code=status.HTTP_201_CREATED,
    summary="Start a pairing request with a device code",
)
def create_pair_request(
    payload: PairRequestIn,
    request: Request,
    response: Response,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
    idempotency_header: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> PairRequestOut:
    """Password pairing completes immediately; confirm pairing waits for the host.

    Status codes: ``200`` when the request is already approved (password path or
    an idempotent replay of an approved request), ``202`` while it is pending,
    ``201`` for a newly created pending request.
    """

    now = domain.now_seconds()
    current = domain.policy()
    idempotency_key = payload.idempotency_key or (idempotency_header or None)
    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip() or None
        if idempotency_key is not None and len(idempotency_key) > MAX_IDEMPOTENCY_KEY_LEN:
            raise _error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "invalid_idempotency_key",
                f"idempotency key must be at most {MAX_IDEMPOTENCY_KEY_LEN} characters",
            )

    try:
        outcome = domain.create_pair_request(
            db,
            user=principal.user,
            installation=principal.installation,
            device_code=payload.device_code,
            method=payload.method,
            password=payload.password,
            idempotency_key=idempotency_key,
            source=_source_of(request),
            now=now,
            current=current,
        )
    except domain.PairingError as exc:
        _abort(db, exc)
    except Exception:
        db.rollback()
        raise
    db.commit()

    detail = domain.get_pair_request_detail(db, request=outcome.request, now=now)
    if outcome.request.state == "approved":
        response.status_code = status.HTTP_200_OK
    elif outcome.created:
        response.status_code = status.HTTP_201_CREATED
    else:
        response.status_code = status.HTTP_202_ACCEPTED
    return _request_view(detail, include_nonce=False)


@router.get(
    "/pair-requests/{request_id}",
    response_model=PairRequestOut,
    summary="Poll one pairing request (requester or target host)",
)
def read_pair_request(
    request_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> PairRequestOut:
    now = domain.now_seconds()
    _expire(db, now)
    db.commit()
    request = db.get(PairRequest, request_id)
    installation = principal.installation
    is_requester = (
        request is not None
        and request.requester_user_id == principal.user_id
        and request.client_installation_id == installation.id
    )
    is_host = False
    if request is not None and not is_requester:
        host = db.get(Host, request.host_id)
        is_host = host is not None and host.host_installation_id == installation.id
    if request is None or not (is_requester or is_host):
        raise _not_found("Pairing request not found.")

    detail = domain.get_pair_request_detail(db, request=request, now=now)
    return _request_view(detail, include_nonce=is_host)


@router.post(
    "/pair-requests/{request_id}/cancel",
    response_model=PairRequestOut,
    summary="Cancel a pending pairing request (requester only)",
)
def cancel_pair_request(
    request_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> PairRequestOut:
    now = domain.now_seconds()
    try:
        request = domain.cancel_pair_request(
            db,
            request_id=request_id,
            user=principal.user,
            installation=principal.installation,
            now=now,
        )
    except domain.PairingError as exc:
        _abort(db, exc)
    db.commit()
    detail = domain.get_pair_request_detail(db, request=request, now=now)
    return _request_view(detail, include_nonce=False)


@router.get(
    "/hosts/{host_id}/pair-requests",
    response_model=PairRequestListOut,
    summary="Host-side snapshot of pairing requests (offline recovery)",
)
def list_host_pair_requests(
    host_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
    state: Literal["pending", "approved", "denied", "expired", "cancelled"] = "pending",
    since: Annotated[int | None, Query(ge=0)] = None,
    wait: Annotated[int, Query(ge=0, le=30)] = 0,
) -> PairRequestListOut:
    """Pending work that survived the host being offline.

    ``wait`` allows a short long-poll (max 30 s) so the companion window can show
    a request as soon as it arrives without spinning.  The ``nonce`` field is
    included because the host must echo it in the signed decision; no other
    caller ever receives it.
    """

    host = _load_bound_host(db, host_id, principal)
    now = domain.now_seconds()
    _expire(db, now)
    db.commit()

    items = domain.list_host_pair_requests(db, host=host, now=now, state=state, since=since)
    if not items and wait > 0:
        import time as _time

        deadline = _time.monotonic() + wait
        while not items and _time.monotonic() < deadline:
            # Do not occupy a PostgreSQL connection while a host waits. Reload
            # its credential as well: a revoked host must not receive a nonce.
            db.commit()
            _time.sleep(0.25)
            now = domain.now_seconds()
            db.expire_all()
            if authenticate_device(db, principal.token, now=now) is None:
                raise HTTPException(status_code=401, detail={"code": "token_invalid"})
            items = domain.list_host_pair_requests(
                db, host=host, now=now, state=state, since=since
            )
        if items:
            db.commit()

    return PairRequestListOut(
        host_id=host.id,
        server_time=now,
        items=[_request_view(item, include_nonce=True) for item in items],
    )


@router.post(
    "/pair-requests/{request_id}/decision",
    response_model=PairRequestOut,
    summary="Host signs an approve/deny decision",
)
def decide_pair_request(
    request_id: str,
    payload: DecisionIn,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> PairRequestOut:
    """Apply the host's signed decision exactly once.

    The host must echo the request ``nonce`` and sign
    ``security.identity.decision_message`` with its installation key.  A
    decision is *not* a heartbeat: presence was already established by an
    explicit heartbeat, and an approval that arrives while the host is offline
    is refused instead of minting a grant.

    ``deny`` can always be recorded (it grants nothing); ``approve`` requires a
    live host.  Both are single-shot: the second attempt is ``409``.
    """

    now = domain.now_seconds()
    current = domain.policy()
    request = db.get(PairRequest, request_id)
    installation = principal.installation
    host = None
    if request is not None:
        host = db.get(Host, request.host_id)
    if (
        request is None
        or host is None
        or installation is None
        or host.host_installation_id != installation.id
    ):
        raise _not_found("Pairing request not found.")

    try:
        decided, grant = domain.decide_pair_request(
            db,
            request_id=request_id,
            host=host,
            host_installation=installation,
            decision=payload.decision,
            nonce=payload.nonce,
            proof=payload.proof,
            actor_installation_id=installation.id,
            now=now,
            current=current,
        )
    except domain.PairingError as exc:
        # A refusal such as "expired" is part of the recorded truth.
        db.commit()
        _raise_pairing(exc)
        raise  # pragma: no cover
    except Exception:
        db.rollback()
        raise
    db.commit()

    detail = domain.get_pair_request_detail(db, request=decided, now=now)
    return _request_view(detail, include_nonce=True)


# ---------------------------------------------------------------------------
# Devices and grants
# ---------------------------------------------------------------------------


@router.get(
    "/devices",
    response_model=DevicesOut,
    summary="My hosts and the authorizations issued to me",
)
def list_devices(
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
) -> DevicesOut:
    """Three states stay distinct.

    ``hosts[].authorized_clients`` answers "added to Kanade";
    ``devices[].connection_state`` answers "currently connected" (only
    ``active`` when the session lane reports a live lease);
    ``devices[].native_pairing`` is always ``unknown`` because Sunshine's
    certificate trust is invisible to Kanade.
    """

    now = domain.now_seconds()
    payload = domain.list_devices(
        db, user=principal.user, installation=principal.installation, now=now
    )
    db.commit()
    return DevicesOut(**payload)


@router.delete(
    "/grants/{grant_id}",
    response_model=GrantRevokedOut,
    summary="Revoke an authorization (host owner) or remove it (requester)",
)
def revoke_grant(
    grant_id: str,
    principal: CurrentDevice,
    db: Annotated[Session, Depends(get_db)],
    reason: Annotated[str | None, Query(max_length=32)] = None,
) -> GrantRevokedOut:
    """Revoke a grant and tear down its live sessions.

    Allowed for the host owner (any installation of that account) or for the
    installation the grant was actually issued to; anyone else gets an opaque
    404.  Revocation authority on a host belongs to the *account* that owns it,
    so losing a laptop does not prevent the owner from cutting off access.
    Revocation is idempotent.  It stops new leases and closes the current sidecar
    session, but it never removes Sunshine's native certificate trust
    (PLAN section 3).
    """
    grant = db.get(Grant, grant_id)
    if grant is None:
        raise _not_found("Authorization not found.")
    host = db.get(Host, grant.host_id)
    is_owner = host is not None and host.owner_id == principal.user_id
    is_bound_installation = (
        grant.client_installation_id == principal.installation_id
        and grant.user_id == principal.user_id
    )
    if not (is_owner or is_bound_installation):
        raise _not_found("Authorization not found.")

    now = domain.now_seconds()
    try:
        revoked, sessions_closed, already = domain.revoke_grant(
            db,
            grant=grant,
            actor_user_id=principal.user_id,
            actor_installation_id=principal.installation_id,
            reason=(reason or "revoked")[:32],
            now=now,
        )
    except domain.PairingError as exc:
        _abort(db, exc)
    except Exception:
        db.rollback()
        raise
    db.commit()
    return GrantRevokedOut(
        id=revoked.id,
        revoked_at=int(revoked.revoked_at or now),
        already_revoked=already,
        sessions_closed=sessions_closed,
    )
