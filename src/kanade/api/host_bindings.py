"""Short-lived handoff from the account portal to a host holding its private key."""

import hashlib
import hmac
import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from kanade.api.admin_web_auth import _require_same_origin, _resolve_web_session
from kanade.api.auth import _client_ip, _error, _issuance_or_429, _unauthorized, _validate_public_key
from kanade.persistence import identity as store
from kanade.persistence.db import get_db
from kanade.persistence.host_bindings import HostBinding
from kanade.security import identity as sec

router = APIRouter(tags=["Host bindings"])
TTL_SECONDS = 300
MAX_PENDING = 5
MAX_RETAINED = 512
Db = Annotated[Session, Depends(get_db)]


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_key: str = Field(min_length=44, max_length=44)


class IssueIn(_Input):
    label: str = Field(max_length=store.MAX_INSTALLATION_LABEL_LEN)


class IssueOut(BaseModel):
    code: str
    expires_at: int


class RedeemIn(_Input):
    code: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}$")
    proof: str = Field(min_length=1, max_length=88)


class RedeemOut(BaseModel):
    installation_id: str
    user_id: str


def _charge(db: Session, scope: str, subject: str) -> None:
    _issuance_or_429(db, store.throttle_key(scope, subject), scope)


def _ip_bucket(request: Request) -> str:
    # Fixed cardinality: rotating source addresses cannot grow throttle storage.
    return hashlib.sha256(_client_ip(request).encode()).hexdigest()[:4]


def _strict_key(value: str) -> str:
    if _validate_public_key(value) != value:
        raise _error(422, "invalid_public_key", "a canonical padded Ed25519 public key is required")
    return value


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode("ascii")).hexdigest()


@router.post("/account/web/host-bindings", response_model=IssueOut)
def issue(
    payload: IssueIn,
    request: Request,
    db: Db,
    csrf: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> IssueOut:
    _require_same_origin(request)
    web = _resolve_web_session(request, db)
    if web is None or request.headers.get("authorization"):
        raise _unauthorized("web_session_invalid", "account web session is not valid")
    if not hmac.compare_digest((csrf or "").encode("utf-8"), web.csrf_token.encode("ascii")):
        raise _error(403, "csrf_token_invalid", "X-CSRF-Token does not match this session")
    key = _strict_key(payload.public_key)
    label = payload.label.strip()
    if not label or not label.isprintable():
        raise _error(422, "invalid_label", "a printable host label is required")
    owner_id = web.user.id
    _charge(db, "host_binding_issue_ip", _ip_bucket(request))
    # This upsert locks the per-owner budget until commit, serializing the cap check.
    _charge(db, "host_binding_issue", owner_id)
    _charge(db, "host_binding_issue_global", "all")
    now = sec.utc_now_ts()
    expired = (
        select(HostBinding.code_hash).where(HostBinding.expires_at <= now)
        .order_by(HostBinding.expires_at).limit(64).with_for_update(skip_locked=True)
    )
    db.execute(delete(HostBinding).where(HostBinding.code_hash.in_(expired)))
    pending = db.scalar(select(func.count()).select_from(HostBinding).where(
        HostBinding.owner_id == owner_id, HostBinding.expires_at > now,
        HostBinding.installation_id.is_(None),
    ))
    if pending >= MAX_PENDING:
        db.commit()
        raise _error(429, "too_many_host_bindings", "too many pending host bindings")
    # Also bound retained rows if expired rows are locked by concurrent requests.
    if db.scalar(select(func.count()).select_from(HostBinding)) >= MAX_RETAINED:
        db.commit()
        raise _error(429, "too_many_host_bindings", "host binding capacity reached")
    code = secrets.token_urlsafe(32)
    expires_at = now + TTL_SECONDS
    db.add(HostBinding(code_hash=_digest(code), owner_id=owner_id, public_key=key,
                       label=label, expires_at=expires_at))
    db.commit()
    return IssueOut(code=code, expires_at=expires_at)


@router.post("/host-bindings/redeem", response_model=RedeemOut)
def redeem(payload: RedeemIn, request: Request, db: Db) -> RedeemOut:
    key = _strict_key(payload.public_key)
    _charge(db, "host_binding_redeem_ip", _ip_bucket(request))
    db.commit()  # Count all attempts without holding the IP budget lock during redemption.

    def invalid():
        return _error(400, "host_binding_invalid", "host binding could not be redeemed")

    message = f"kanade.host.bind.v1\n{payload.code}\n{key}".encode("utf-8")
    if not sec.verify_signature(key, message, payload.proof):
        raise invalid()

    binding = db.scalar(select(HostBinding).where(
        HostBinding.code_hash == _digest(payload.code), HostBinding.public_key == key,
    ).with_for_update())
    if binding is None or binding.expires_at <= sec.utc_now_ts():
        raise invalid()

    # Serialize different codes for the same key, including codes issued by
    # different accounts. A consumed code is never reset to pending.
    lock_id = int.from_bytes(hashlib.sha256(b"kanade.host.bind.key:" + key.encode()).digest()[:8],
                             "big", signed=True)
    db.execute(select(func.pg_advisory_xact_lock(lock_id)))
    owner = db.scalar(select(store.User).where(store.User.id == binding.owner_id).with_for_update(read=True))
    if owner is None or owner.is_disabled:
        raise invalid()
    installations = db.scalars(select(store.Installation).where(
        store.Installation.public_key == key,
    ).order_by(store.Installation.id).with_for_update()).all()
    if binding.expires_at <= sec.utc_now_ts() or any(row.owner_id != owner.id for row in installations):
        raise invalid()
    active = next((row for row in installations if not row.is_revoked), None)
    if binding.installation_id is not None:
        if active is None or active.id != binding.installation_id or active.role != "host":
            raise invalid()
    else:
        if active is None:
            if installations:
                raise invalid()  # A revoked key must be replaced, not silently re-enrolled.
            active = store.create_installation(db, owner_id=owner.id, role="host", public_key=key,
                                               label=binding.label)
        elif active.role != "host":
            raise invalid()
        binding.installation_id = active.id
    result = RedeemOut(installation_id=active.id, user_id=owner.id)
    db.commit()
    return result
