"""``POST /v1/sessions/{session_id}/ice-credentials`` -- policy-gated ICE issuance.

Mounted by ``kanade.main`` as ``app.include_router(ice_credentials.router,
prefix="/v1")``.  The path is byte-identical to the original sessions-lane
endpoint; what the WebUI / Cloudflare TURN plan adds is the service-policy gate
in front of the three issuance modes:

* **Relay disabled** -- no issuer runs at all.  STUN-only answer (own validated
  STUN nodes when STUN is enabled, else the documented fallback URL), zero
  vendor calls, no ``issued`` diagnostic (nothing was issued).
* **coturn** -- everything stays in one short transaction: authorize, lock the
  policy row after the session locks, charge both issuance budgets, sign the
  600s ``use-auth-secret`` credential, record the diagnostic, commit once.
* **Cloudflare Realtime TURN** -- pre-flight authorizes and snapshots the
  policy, then commits and releases every row lock before the single bounded
  vendor exchange; a post-flight transaction re-authenticates the device token,
  re-authorizes the participant, locks the policy row and re-checks the
  revision/counters.  A concurrent revoke, lease lapse, disable or key rotation
  discards the vendor result and never touches the (possibly newer) config row.

Rate limiting charges the persistent ``register_issuance`` counters per session
and per service; the allowed path commits exactly once, with the caller.

Response contracts (both ``Cache-Control: no-store`` via the app middleware,
both listing only nodes the current policy actually delivers):

* default (legacy) -- the frozen flat shape, declared as a named model:
  ``urls``, ``username``, ``credential``, ``expires_at``, ``realm``,
  ``region``, ``key_version``, ``secret_ref``, ``servers``, ``turn_available``,
  ``role``, ``session_id``.  A Cloudflare answer is projected onto one
  representable credential group: equal ``(username, credential)`` pairs are
  coalesced (URLs merged); several different pairs are never merged -- the
  endpoint answers ``409 multiple_turn_credentials`` and the client must use
  the grouped format.
* ``?format=ice-servers`` -- the named grouped model: ``iceServers[]`` (STUN
  groups carry ``urls`` only), ``expires_at`` (explicit ``null`` when no TURN
  credential was issued), ``turn_available``, ``role``, ``session_id``.  No key
  references of any kind, and no flat projection is built on this path.

TTL is pinned to 600 seconds for every issuer; the vendor's 86400s example is
never used.  Nothing here opens a socket to a TURN server, gathers a candidate
or touches media: this endpoint only authorizes, issues and projects.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from kanade.api.auth import authenticate_device, current_device
from kanade.domain import ice_providers as providers
from kanade.domain import turn as turn_domain
from kanade.domain.turn import TurnError
from kanade.persistence import identity as identity_store
from kanade.persistence import sessions as sessions_repo
from kanade.persistence.db import get_db
from kanade.persistence.sessions import (
    ControlPlaneError,
    IceServer,
    IceService,
    SessionError,
)

__all__ = [
    "router",
    "IceServerEntry",
    "IceCredentialsLegacy",
    "IceServerGroup",
    "IceCredentialsGrouped",
    "FORMAT_GROUPED",
    "ERR_POLICY_CHANGED",
    "ERR_MULTIPLE_TURN_GROUPS",
    "ISSUE_SCOPE_SESSION",
    "ISSUE_SCOPE_SERVICE",
]

router = APIRouter(tags=["ice"])

#: Query value selecting the named grouped response model.
FORMAT_GROUPED = "ice-servers"

#: Refusal codes introduced by the policy lane (stable, safe to surface).
ERR_POLICY_CHANGED = "ice_policy_changed"
ERR_MULTIPLE_TURN_GROUPS = "multiple_turn_credentials"
ERR_ICE_SERVICE_UNAVAILABLE = "ice_service_unavailable"
ERR_COMMIT_FAILED = "ice_commit_failed"

#: Persistent issuance-budget scopes: per session and per service.
ISSUE_SCOPE_SESSION = "ice_issue"
ISSUE_SCOPE_SERVICE = "ice_issue_service"


# --------------------------------------------------------------------------- #
# Named response models (legacy flat contract + grouped model)
# --------------------------------------------------------------------------- #


class IceServerEntry(BaseModel):
    """One legacy ``servers`` entry: ids and configuration names only."""

    id: str
    kind: str
    urls: List[str]
    region: Optional[str] = None
    realm: Optional[str] = None


class IceCredentialsLegacy(BaseModel):
    """The frozen M1 flat contract, named for OpenAPI.  Nulls are preserved."""

    servers: List[IceServerEntry]
    urls: List[str]
    username: Optional[str] = None
    credential: Optional[str] = None
    expires_at: Optional[int] = None
    realm: Optional[str] = None
    region: Optional[str] = None
    key_version: Optional[int] = None
    secret_ref: Optional[str] = None
    turn_available: bool
    role: str
    session_id: str


class IceServerGroup(BaseModel):
    """One grouped ICE entry.  STUN groups carry ``urls`` only."""

    urls: List[str] = Field(min_length=1)
    username: Optional[str] = None
    credential: Optional[str] = None


class IceCredentialsGrouped(BaseModel):
    """Grouped ICE contract: named model, never any secret references."""

    iceServers: List[IceServerGroup] = Field(min_length=1)
    expires_at: Optional[int] = None
    turn_available: bool
    role: str
    session_id: str


IceCredentialsResponse = Union[IceCredentialsLegacy, IceCredentialsGrouped]


# --------------------------------------------------------------------------- #
# Error translation and commit discipline (fail closed)
# --------------------------------------------------------------------------- #


def _fail(error: ControlPlaneError) -> HTTPException:
    return HTTPException(status_code=error.http_status, detail=error.as_dict())


def _commit_or_fail_closed(db: Session) -> None:
    """Commit an issuance decision; any commit error refuses the request."""

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise _fail(TurnError(
            ERR_COMMIT_FAILED,
            "could not persist the ICE issuance decision",
            http_status=503,
        )) from None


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


# --------------------------------------------------------------------------- #
# Policy reads
# --------------------------------------------------------------------------- #


def _lock_service(db: Session) -> IceService:
    """Lock the service policy row **after** the session locks (lock order)."""

    stmt = (
        select(IceService)
        .where(IceService.id == sessions_repo.ICE_SERVICE_DEFAULT_ID)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    service = db.execute(stmt).scalar_one_or_none()
    if service is None:
        raise TurnError(
            ERR_ICE_SERVICE_UNAVAILABLE,
            "ICE service policy is not initialized",
            http_status=503,
        )
    return service


def _scoped_servers(db: Session, service_id: str) -> List[IceServer]:
    """This service's nodes, priority then id -- other services never leak."""

    stmt = (
        select(IceServer)
        .where(IceServer.service_id == service_id)
        .order_by(IceServer.priority.asc(), IceServer.id.asc())
    )
    return list(db.execute(stmt).scalars())


def _server_view(server: IceServer, *, urls: List[str]) -> Dict[str, Any]:
    """Metadata entry with the *validated* URL list the answer delivers."""

    return {
        "id": server.id,
        "kind": server.kind,
        "urls": list(urls),
        "region": server.region,
        "realm": server.realm,
    }


def _policy_unchanged(service: IceService, snapshot: Dict[str, Any]) -> bool:
    """Whether the locked policy row still matches the pre-flight snapshot."""

    return (
        int(service.revision) == snapshot["revision"]
        and str(service.provider) == snapshot["provider"]
        and bool(service.relay_enabled) == snapshot["relay_enabled"]
        and bool(service.stun_enabled) == snapshot["stun_enabled"]
        and service.credential_ref == snapshot["credential_ref"]
        and service.key_version == snapshot["key_version"]
    )


# --------------------------------------------------------------------------- #
# Rate limiting -- persistent counters; the caller owns the single commit
# --------------------------------------------------------------------------- #


def _charge_limits(db: Session, *, session_id: str, service_id: str) -> None:
    """Charge one issuance against both budgets; 429 when either is exhausted.

    No commit on the allowed path -- the caller commits exactly once.  Only the
    over-budget refusal commits (persisting the charge that proves the limit),
    matching the auth lane's ``_issuance_or_429``.
    """

    for scope, subject in (
        (ISSUE_SCOPE_SESSION, session_id),
        (ISSUE_SCOPE_SERVICE, service_id),
    ):
        remaining = identity_store.register_issuance(
            db, identity_store.throttle_key(scope, subject), scope=scope
        )
        if remaining > 0:
            db.commit()
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "code": "too_many_requests",
                    "message": "ICE issuance rate limit exceeded; retry later",
                },
                headers={"Retry-After": str(remaining)},
            )


# --------------------------------------------------------------------------- #
# Diagnostics -- codes only, never secrets; written only for authorized outcomes
# --------------------------------------------------------------------------- #


def _mark_issue(service: IceService, status_code: str, *, stamp: int) -> None:
    service.last_issue_status = status_code[:32]
    service.last_issue_at = stamp


def _record_failure_code(db: Session, service_id: str, code: str) -> None:
    """Record a refusal code for an *authorized* caller; commit fails closed.

    Deliberately not used for authorization refusals (outsiders must not mutate
    diagnostics) and not used for stale/denied post-flight results (the row may
    now belong to a newer configuration).
    """

    service = db.get(IceService, service_id)
    if service is None:
        return
    _mark_issue(service, code, stamp=sessions_repo.now_seconds())
    _commit_or_fail_closed(db)


# --------------------------------------------------------------------------- #
# Phase 1 -- short transaction: authorize, lock policy, decide, sign, commit once
# --------------------------------------------------------------------------- #


def _plan_policy(
    db: Session,
    *,
    role: str,
    session_id: str,
    preferred_region: Optional[str],
) -> Dict[str, Any]:
    """Decide the issuance mode; every write stays in the caller's transaction.

    May only be called after ``authorize_session_participant`` succeeded, so a
    refusal here may safely be recorded as a service diagnostic.
    """

    service = _lock_service(db)
    servers = _scoped_servers(db, service.id)
    stamp = sessions_repo.now_seconds()

    # Static STUN, gated by the independent STUN switch: only kind-clean URLs
    # cross this boundary, so a ``kind=stun`` row can never smuggle a ``turn:``
    # URL past a closed Relay.  Nodes that yield no valid URL are not listed.
    stun_urls: List[str] = []
    stun_nodes: List[tuple] = []
    if service.stun_enabled:
        for server in servers:
            if not server.enabled or str(server.kind).lower() != "stun":
                continue
            valid = providers.filter_urls_for_kind(server.url_list(), "stun")
            if valid:
                stun_urls.extend(valid)
                stun_nodes.append((server, valid))
        stun_urls = list(dict.fromkeys(stun_urls))
        if not stun_urls:
            stun_urls = [sessions_repo.DEFAULT_STUN_FALLBACK_URL]

    plan: Dict[str, Any] = {
        "role": role,
        "session_id": session_id,
        "service": {
            "id": service.id,
            "provider": str(service.provider),
            "relay_enabled": bool(service.relay_enabled),
            "stun_enabled": bool(service.stun_enabled),
            "credential_ref": service.credential_ref,
            "key_version": service.key_version,
            "revision": int(service.revision),
        },
        "stun_urls": stun_urls,
        "servers": [_server_view(node, urls=valid) for node, valid in stun_nodes],
        "mode": "stun",
        "provider_error": None,
        "turn": None,
        "cloudflare_groups": None,
    }

    if not service.relay_enabled:
        if not stun_urls:
            raise TurnError(
                turn_domain.ERR_NO_TURN_SERVER,
                "no usable STUN or TURN node for this service",
                http_status=503,
            )
        return plan

    if service.provider == sessions_repo.ICE_PROVIDER_COTURN:
        node = turn_domain.select_turn_server(
            [s for s in servers if s.enabled], preferred_region=preferred_region
        )
        turn_urls: List[str] = []
        if node is not None:
            turn_urls = providers.filter_urls_for_kind(node.url_list(), "turn")
        if node is None or not turn_urls:
            # Relay is allowed but no usable node exists: STUN-only, no signing.
            if not stun_urls:
                raise TurnError(
                    turn_domain.ERR_NO_TURN_SERVER,
                    "no usable STUN or TURN node for this service",
                    http_status=503,
                )
            return plan
        _charge_limits(db, session_id=session_id, service_id=service.id)
        secret = turn_domain.resolve_secret(node.secret_ref)
        credentials = turn_domain.signed_turn_credentials(secret)
        _mark_issue(service, sessions_repo.ICE_ISSUE_STATUS_SUCCESS, stamp=stamp)
        plan["mode"] = "coturn"
        plan["turn"] = {
            "urls": turn_urls,
            "username": credentials["username"],
            "credential": credentials["credential"],
            "expires_at": credentials["expires_at"],
            "realm": node.realm,
            "region": node.region,
            "key_version": node.key_version,
            "secret_ref": node.secret_ref,
        }
        # Only nodes the answer actually delivers are listed: the validated
        # STUN nodes plus the selected TURN node -- never unselected nodes.
        plan["servers"].append(_server_view(node, urls=turn_urls))
        return plan

    # Cloudflare Realtime TURN.  Relay on without a reference can never issue:
    # fail over to STUN (or refuse) without touching the vendor at all.
    if not service.credential_ref or not service.key_version:
        _mark_issue(service, providers.ERR_PROVIDER_UNCONFIGURED, stamp=stamp)
        plan["provider_error"] = providers.ERR_PROVIDER_UNCONFIGURED
        if not stun_urls:
            raise TurnError(
                providers.ERR_PROVIDER_UNCONFIGURED,
                "TURN relay is enabled but the Cloudflare credential reference is not configured",
                http_status=503,
            )
        return plan

    _charge_limits(db, session_id=session_id, service_id=service.id)
    plan["mode"] = "cloudflare"
    return plan


# --------------------------------------------------------------------------- #
# Cloudflare path -- network outside the transaction, then a locked recheck
# --------------------------------------------------------------------------- #


def _ingest_groups(plan: Dict[str, Any], groups: List[Dict[str, Any]]) -> Optional[str]:
    """Turn-only adapter: keep validated TURN groups, drop everything else."""

    split: List[Dict[str, Any]] = []
    for raw in groups:
        turn_urls = providers.filter_urls_for_kind(raw["urls"], "turn")
        if not turn_urls:
            continue
        split.append(
            {
                "turn_urls": turn_urls,
                "username": raw["username"],
                "credential": raw["credential"],
                "expires_at": int(raw["expires_at"]),
            }
        )
    if not split:
        # A response without any usable TURN URL is not an issuance.
        return providers.ERR_PROVIDER_MALFORMED
    plan["cloudflare_groups"] = split
    return None


def _ensure_single_representable_group(plan: Dict[str, Any]) -> None:
    """Legacy format can project exactly one credential pair -- never merge two."""

    groups = plan.get("cloudflare_groups") or []
    distinct = {(g["username"], g["credential"]) for g in groups}
    if len(distinct) > 1:
        raise SessionError(
            ERR_MULTIPLE_TURN_GROUPS,
            "provider returned multiple TURN credential groups; use format=ice-servers",
            http_status=409,
        )


def _legacy_turn_projection(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Coalesce the vendor groups into the one flat TURN group (equal creds only)."""

    groups = plan["cloudflare_groups"]
    urls: List[str] = []
    for group in groups:
        urls.extend(group["turn_urls"])
    return {
        "urls": list(dict.fromkeys(urls)),
        "username": groups[0]["username"],
        "credential": groups[0]["credential"],
        "expires_at": min(g["expires_at"] for g in groups),
        # Cloudflare answers carry no node metadata and no key reference.
        "realm": None,
        "region": None,
        "key_version": None,
        "secret_ref": None,
    }


def _issue_via_cloudflare(
    db: Session,
    plan: Dict[str, Any],
    *,
    installation_id: str,
    token: str,
    format: Optional[str],
) -> IceCredentialsResponse:
    """Run the vendor exchange lock-free, then re-check under the policy lock."""

    snapshot = plan["service"]
    provider_error: Optional[str] = None
    try:
        groups = providers.issue_cloudflare(
            snapshot["credential_ref"], str(snapshot["key_version"])
        )
    except providers.ProviderError as exc:
        provider_error = exc.code
    else:
        provider_error = _ingest_groups(plan, groups)

    # Post-flight, fresh view: re-authenticate the exact device token,
    # re-authorize the participant, then lock the policy row and re-check the
    # revision/counters.  A stale or denied result is discarded and never
    # overwrites the (possibly newer) configuration row.
    try:
        db.expire_all()
        if authenticate_device(db, token) is None:
            raise SessionError(
                "token_invalid", "device credential is no longer valid", http_status=401
            )
        sessions_repo.authorize_session_participant(
            db, session_id=plan["session_id"], installation_id=installation_id
        )
        service = _lock_service(db)
        if not _policy_unchanged(service, snapshot):
            raise SessionError(
                ERR_POLICY_CHANGED,
                "ICE policy changed while issuance was in flight; discarded, retry",
                http_status=409,
            )
    except ControlPlaneError as error:
        if error.state_changed:
            db.commit()
        else:
            db.rollback()
        raise _fail(error) from error

    stamp = sessions_repo.now_seconds()
    if provider_error is not None:
        # Valid authorization and revision: the failure code is a safe
        # diagnostic; the STUN fallback is delivered when STUN is usable.
        _mark_issue(service, provider_error, stamp=stamp)
        _commit_or_fail_closed(db)
        if plan["stun_urls"]:
            return _render(plan, format=format)
        raise _fail(
            TurnError(
                provider_error,
                "TURN relay is temporarily unavailable for this service",
                http_status=503,
            )
        )

    if format != FORMAT_GROUPED:
        try:
            _ensure_single_representable_group(plan)
        except SessionError as error:
            # Issuance itself succeeded; record it before the contract refusal.
            _mark_issue(service, sessions_repo.ICE_ISSUE_STATUS_SUCCESS, stamp=stamp)
            _commit_or_fail_closed(db)
            raise _fail(error) from error
        plan["turn"] = _legacy_turn_projection(plan)

    _mark_issue(service, sessions_repo.ICE_ISSUE_STATUS_SUCCESS, stamp=stamp)
    _commit_or_fail_closed(db)
    return _render(plan, format=format)


# --------------------------------------------------------------------------- #
# Rendering -- model instances with explicit fields (unset fields are omitted)
# --------------------------------------------------------------------------- #


def _render(plan: Dict[str, Any], *, format: Optional[str]) -> IceCredentialsResponse:
    if format == FORMAT_GROUPED:
        return _render_grouped(plan)
    return _render_legacy(plan)


def _render_legacy(plan: Dict[str, Any]) -> IceCredentialsLegacy:
    turn = plan.get("turn")
    return IceCredentialsLegacy(
        servers=[IceServerEntry(**entry) for entry in plan["servers"]],
        urls=list(plan["stun_urls"]) + (list(turn["urls"]) if turn else []),
        username=turn["username"] if turn else None,
        credential=turn["credential"] if turn else None,
        expires_at=turn["expires_at"] if turn else None,
        realm=turn["realm"] if turn else None,
        region=turn["region"] if turn else None,
        key_version=turn["key_version"] if turn else None,
        secret_ref=turn["secret_ref"] if turn else None,
        turn_available=turn is not None,
        role=plan["role"],
        session_id=plan["session_id"],
    )


def _render_grouped(plan: Dict[str, Any]) -> IceCredentialsGrouped:
    ice_servers: List[IceServerGroup] = []
    if plan["stun_urls"]:
        # STUN group: urls only -- username/credential stay unset and are
        # omitted from the serialized response.
        ice_servers.append(IceServerGroup(urls=list(plan["stun_urls"])))
    expires_at: Optional[int] = None
    turn_available = False

    turn = plan.get("turn")
    if plan["mode"] == "coturn" and turn is not None:
        ice_servers.append(
            IceServerGroup(
                urls=list(turn["urls"]),
                username=turn["username"],
                credential=turn["credential"],
            )
        )
        expires_at = turn["expires_at"]
        turn_available = True
    elif plan["mode"] == "cloudflare" and plan.get("cloudflare_groups"):
        # Grouped path renders the vendor groups directly; no flat projection.
        for group in plan["cloudflare_groups"]:
            ice_servers.append(
                IceServerGroup(
                    urls=list(group["turn_urls"]),
                    username=group["username"],
                    credential=group["credential"],
                )
            )
        expires_at = min(g["expires_at"] for g in plan["cloudflare_groups"])
        turn_available = True

    return IceCredentialsGrouped(
        iceServers=ice_servers,
        expires_at=expires_at,
        turn_available=turn_available,
        role=plan["role"],
        session_id=plan["session_id"],
    )


# --------------------------------------------------------------------------- #
# Endpoint
# --------------------------------------------------------------------------- #


@router.post(
    "/sessions/{session_id}/ice-credentials",
    response_model=IceCredentialsResponse,
    response_model_exclude_unset=True,
)
def ice_credentials(
    device: Annotated[Any, Depends(current_device)],
    db: Annotated[Session, Depends(get_db)],
    session_id: str = Path(min_length=1, max_length=36),
    preferred_region: Optional[str] = Query(
        default=None,
        max_length=32,
        description=(
            "Optional region hint used only to order coturn TURN node selection. "
            "There is no automatic region detection; priority is the fallback."
        ),
    ),
    format: Optional[Literal["ice-servers"]] = Query(
        default=None,
        description=(
            "Response contract: omit for the legacy flat shape; "
            "'ice-servers' selects the named grouped model."
        ),
    ),
) -> IceCredentialsResponse:
    """Either party of a *live* session receives STUN/TURN credentials.

    The service policy decides between STUN-only, local coturn signing and
    Cloudflare server-side issuance; the caller can only choose the response
    contract.  Authorization (device binding, participant role, grant, lease,
    key versions) is checked before *and* after any vendor exchange, and the
    credential lifetime stays 600 seconds regardless of the issuer.
    """

    installation_id = _installation_id(device)
    token = str(getattr(device, "token", "") or "")

    # Phase 1 -- authorization first: refusals here leave the service
    # diagnostics untouched (no denial mutation by outsiders).
    try:
        _session, role = sessions_repo.authorize_session_participant(
            db, session_id=session_id, installation_id=installation_id
        )
    except ControlPlaneError as error:
        if error.state_changed:
            db.commit()
        else:
            db.rollback()
        raise _fail(error) from error

    try:
        plan = _plan_policy(
            db, role=role, session_id=session_id, preferred_region=preferred_region
        )
    except ControlPlaneError as error:
        # Policy refusals here are local domain decisions, not DB errors. Keep
        # the policy lock and the spent issuance budget until recording them;
        # a rollback + second transaction could overwrite a newer revision.
        _record_failure_code(db, sessions_repo.ICE_SERVICE_DEFAULT_ID, error.code)
        raise _fail(error) from error

    _commit_or_fail_closed(db)

    if plan["mode"] == "cloudflare":
        return _issue_via_cloudflare(
            db, plan, installation_id=installation_id, token=token, format=format
        )

    # Local paths: everything (including the coturn diagnostic) was committed
    # once above.  Pure-STUN answers deliberately record no ``issued`` state.
    return _render(plan, format=format)
