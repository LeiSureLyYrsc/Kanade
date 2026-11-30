"""Browser consent and proof-bound enrollment for native applications."""

import hmac
import re
import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from kanade.api import admin_web_auth as web, auth
from kanade.persistence import identity as store
from kanade.persistence.db import get_db
from kanade.persistence.device_grants import DeviceGrant
from kanade.security import identity as sec

router = APIRouter(tags=["Device authorization"])
Db = Annotated[Session, Depends(get_db)]
Role = Literal["client", "host"]
TTL = 600
INTERVAL = 5


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IssueIn(Input):
    role: Role
    public_key: str = Field(min_length=1, max_length=128)
    label: str | None = Field(default=None, max_length=256)


class IssueOut(BaseModel):
    user_code: str
    device_code: str
    expires_at: int
    interval: int


class GrantOut(BaseModel):
    role: Role
    label: str | None
    expires_at: int
    status: str


class DecisionIn(Input):
    decision: Literal["approve", "deny"]


class PollIn(Input):
    device_code: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    proof: str = Field(min_length=1, max_length=128)


class Pending(BaseModel):
    status: Literal["pending"] = "pending"


class Approved(BaseModel):
    status: Literal["approved"] = "approved"
    installation_id: str
    user_id: str


def _account(request: Request, db: Db) -> web.WebSessionPrincipal:
    principal = web._resolve_web_session(request, db)
    if principal is None or request.headers.getlist("authorization"):
        raise web._unauthorized("web_session_invalid", "account web session is not valid")
    return principal


def _write_account(request: Request, db: Db) -> web.WebSessionPrincipal:
    web._require_same_origin(request)
    principal = _account(request, db)
    tokens = request.headers.getlist("x-csrf-token")
    if len(tokens) != 1 or not hmac.compare_digest(tokens[0].encode(), principal.csrf_token.encode()):
        raise auth._error(403, "csrf_token_invalid", "X-CSRF-Token does not match this session")
    return principal


def _charge(db: Session, request: Request, scope: str) -> None:
    # Bound storage even if source addresses are rotated.
    bucket = sec.token_hash(auth._client_ip(request))[:4]
    auth._issuance_or_429(db, store.throttle_key(scope, bucket), scope)


def _not_found():
    return auth._error(404, "grant_not_found", "device authorization was not found")


def _fresh(row: DeviceGrant) -> None:
    if row.status == "revoked":
        raise auth._error(401, "installation_revoked", "installation was revoked")
    if row.expires_at <= sec.utc_now_ts():
        raise auth._error(410, "grant_expired", "device authorization expired")


def _lookup(db: Session, condition, *, lock: bool = False) -> DeviceGrant:
    query = select(DeviceGrant).where(condition)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = db.scalar(query)
    if row is None:
        raise _not_found()
    return row


def _browser_lookup(db: Session, user_code: str, owner_id: str, *, lock: bool = False) -> DeviceGrant:
    if not re.fullmatch(r"[0-9A-F]{16}", user_code):
        raise _not_found()
    condition = DeviceGrant.user_hash == sec.token_hash(user_code)
    row = _lookup(db, condition)
    if lock:
        store.lock_installation_key(db, row.public_key)
        row = _lookup(db, condition, lock=True)
    if row.owner_id is not None and row.owner_id != owner_id:
        raise _not_found()
    _fresh(row)
    return row


@router.post("/device-grants", response_model=IssueOut)
def issue(payload: IssueIn, request: Request, db: Db) -> IssueOut:
    key = auth._validate_public_key(payload.public_key)
    label = auth._validate_label(payload.label)
    if label and not label.isprintable():
        raise auth._error(422, "invalid_label", "label must be printable")
    _charge(db, request, "device_grant_issue_ip")
    auth._issuance_or_429(db, store.throttle_key("device_grant_issue_global", "all"), "device_grant_issue_global")
    store.lock_installation_key(db, key)
    if db.scalar(select(store.Installation.id).where(
        store.Installation.public_key == key, store.Installation.revoked_at.is_not(None),
    ).limit(1)) is not None:
        db.commit()
        raise auth._error(409, "installation_key_in_use", "installation key is unavailable; use a new key")
    now = sec.utc_now_ts()
    # Preserve stable expiry errors for 24 hours and then reclaim rows.
    expired = (select(DeviceGrant.device_hash).where(DeviceGrant.expires_at <= now - 86400)
               .order_by(DeviceGrant.expires_at).limit(64).with_for_update(skip_locked=True))
    db.execute(delete(DeviceGrant).where(DeviceGrant.device_hash.in_(expired)))
    user_code = secrets.token_hex(8).upper()
    device_code = secrets.token_urlsafe(32)
    db.add(DeviceGrant(device_hash=sec.token_hash(device_code), user_hash=sec.token_hash(user_code),
                       public_key=key, role=payload.role, label=label, expires_at=now + TTL, status="pending"))
    db.commit()
    return IssueOut(user_code=user_code, device_code=device_code, expires_at=now + TTL, interval=INTERVAL)


@router.get("/account/web/device-grants/{user_code}", response_model=GrantOut)
def inspect(user_code: str, request: Request, db: Db) -> GrantOut:
    principal = _account(request, db)
    row = _browser_lookup(db, user_code, principal.user.id)
    return GrantOut(role=row.role, label=row.label, expires_at=row.expires_at, status=row.status)


@router.post("/account/web/device-grants/{user_code}", status_code=204)
def decide(user_code: str, payload: DecisionIn, request: Request, db: Db) -> Response:
    principal = _write_account(request, db)
    row = _browser_lookup(db, user_code, principal.user.id, lock=True)
    if row.status != "pending":
        raise auth._error(409, "grant_already_decided", "device authorization was already decided")
    if payload.decision == "approve":
        auth._check_enrollment_key(db, principal.user.id, row.role, row.public_key)
    row.status = "approved" if payload.decision == "approve" else "denied"
    row.owner_id = principal.user.id
    db.commit()
    return Response(status_code=204)


@router.post("/device-grants/poll", response_model=Pending | Approved)
def poll(payload: PollIn, request: Request, db: Db) -> Pending | Approved:
    _charge(db, request, "device_grant_poll_ip")
    db.commit()
    condition = DeviceGrant.device_hash == sec.token_hash(payload.device_code)
    row = _lookup(db, condition)
    message = f"kanade.device.grant.v1\n{payload.device_code}\n{row.public_key}".encode("utf-8")
    if not sec.verify_signature(row.public_key, message, payload.proof):
        raise auth._unauthorized("proof_invalid", "signature does not verify")
    store.lock_installation_key(db, row.public_key)
    row = _lookup(db, condition, lock=True)
    _fresh(row)
    if row.status == "pending":
        return Pending()
    if row.status == "denied":
        raise auth._error(403, "grant_denied", "device authorization was denied")
    owner = db.scalar(select(store.User).where(store.User.id == row.owner_id)
                      .with_for_update(read=True).execution_options(populate_existing=True))
    if owner is None or owner.is_disabled:
        raise auth._error(403, "grant_denied", "device authorization is no longer available")
    installation = auth._check_enrollment_key(db, owner.id, row.role, row.public_key)
    if installation is None:
        installation = store.create_installation(db, owner_id=owner.id, role=row.role,
                                                 public_key=row.public_key, label=row.label)
    row.installation_id = installation.id
    result = Approved(installation_id=installation.id, user_id=owner.id)
    db.commit()
    return result


@router.delete("/account/web/installations/{installation_id}", status_code=204)
def revoke(installation_id: str, request: Request, db: Db,
           _csrf: Annotated[str | None, Header(alias="X-CSRF-Token")] = None) -> Response:
    principal = _write_account(request, db)
    installation = store.get_installation(db, installation_id)
    if installation is None or installation.owner_id != principal.user.id:
        raise auth._error(404, "installation_not_found", "installation not found")
    store.revoke_installation(db, installation)
    db.commit()
    return Response(status_code=204)
