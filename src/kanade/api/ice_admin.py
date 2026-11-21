"""ICE service policy and node administration (Kanade WebUI configuration API).

Mounted by the application as ``/v1`` + this router.  Authorization accepts
**either** the same-origin admin web session cookie **or** the historical
device-bound-token-plus-admin check (see :mod:`kanade.api.admin_web_auth`),
so existing sidecars keep working while the browser stops needing a fake
device identity.  Nothing here issues TURN credentials or mints tokens.

Wire contract::

    GET   /admin/ice-services/{id}               -> 200 IceServiceOut
    PATCH /admin/ice-services/{id}               -> 200 IceServiceOut
    GET   /admin/ice-servers                     -> 200 {"ice_servers": [...]}
    POST  /admin/ice-servers                     -> 201 {"ice_server": {...}}
    PATCH /admin/ice-servers/{server_id}         -> 200 {"ice_server": {...}}
    DELETE /admin/ice-servers/{server_id}        -> 204

Service policy semantics (KANADE-WEBUI.md sections 1 and 3):

* ``GET/PATCH`` address the server-scoped default service directly; the id in
  the path must equal :data:`ICE_SERVICE_DEFAULT_ID`.  Every accepted PATCH
  bumps ``revision`` and resets the read-only last-issue state, so an
  in-flight issuance can detect the policy change and discard its result.
* Enabling Relay on the ``cloudflare`` provider requires a credential
  reference whose ``(ref, key_version)`` pair is actually present in the
  server-side secret store (:func:`cloudflare_configured` reports a boolean
  only -- never a value).  Disabling is always allowed, even when the
  reference is missing.
* Node writes lock the single service policy row first (grant -> policy ->
  node order), bump ``revision`` and reset last-issue state, validate every
  URL against the row's own ``kind`` (a ``stun`` row can never smuggle a
  ``turn:`` URL past a closed Relay switch), and refuse to delete or disable
  the last valid configured STUN node while the service still has STUN
  enabled -- clear the service-level STUN setting first, or add a replacement
  node.

Read-only status codes (``status`` field of the service view):

* ``disabled``           -- STUN and Relay both off; nothing is served.
* ``stun_only``          -- Relay off (the independent STUN lane stays on).
* ``credential_missing`` -- Relay on, Cloudflare provider selected, but the
  reference/version pair is absent from the secret store.
* ``no_turn_node``       -- Relay on, coturn provider selected, but no
  enabled TURN node exists to sign with.
* ``issue_failed``       -- Relay on and the provider is usable, but the most
  recent issuance attempt failed (vendor error code in ``last_issue_status``
  detail is kept on the row by the signing lane).
* ``issued``             -- Relay on, provider usable, last issuance succeeded.
* ``ready``              -- Relay on, provider usable, never issued since the
  last configuration change ("configured, not yet issued").

These describe the *control plane* only: none of them claims that public
streaming works.

Secrets: responses carry ``credential_ref`` / ``secret_ref`` names and
versions, never values.  No browser endpoint reads or displays secret
material.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from kanade.api.admin_web_auth import (
    ConfigAdminPrincipal,
    require_config_admin,
    require_config_admin_write,
)
from kanade.domain.ice_providers import (
    filter_urls_for_kind,
    validate_ice_url,
    cloudflare_configured,
)
from kanade.domain.turn import secret_is_configured, validate_secret_ref
from kanade.persistence.db import get_db
from kanade.persistence.sessions import (
    ICE_ISSUE_STATUS_NEVER_ISSUED,
    ICE_ISSUE_STATUS_SUCCESS,
    ICE_PROVIDER_CLOUDFLARE,
    ICE_PROVIDER_COTURN,
    ICE_SERVICE_DEFAULT_ID,
    DEFAULT_STUN_FALLBACK_URL,
    ControlPlaneError,
    IceServer,
    IceService,
    new_id,
    now_seconds,
)

__all__ = ["router"]

router = APIRouter(tags=["admin-ice"])

ICeServerKind = Literal["stun", "turn"]

_ERR_SERVICE_NOT_FOUND = "ice_service_not_found"
_ERR_ICE_SERVER_NOT_FOUND = "ice_server_not_found"
_ERR_ICE_SERVER_INVALID = "ice_server_invalid"
_ERR_CREDENTIAL_NOT_CONFIGURED = "credential_not_configured"
_ERR_TURN_NOT_CONFIGURED = "turn_not_configured"
_ERR_LAST_STUN_NODE = "last_stun_node"


def _fail(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


def _validated_secret_ref(secret_ref: Optional[str]) -> Optional[str]:
    """Validate a reference *name*; the referenced value is never touched.

    Refusals keep the historical ``400`` status of the old node routes.
    """

    if not secret_ref:
        return None
    try:
        return validate_secret_ref(secret_ref)
    except ControlPlaneError as error:
        raise _fail(
            status.HTTP_400_BAD_REQUEST, "secret_ref_invalid", error.message
        ) from error


# --------------------------------------------------------------------------- #
# Service policy helpers
# --------------------------------------------------------------------------- #


def _get_service(db: Session, service_id: str) -> IceService:
    """Resolve the *single* server-scoped policy row.

    One Kanade deployment manages exactly one service in this version; any
    other id is a 404, and no code path here can read or mutate a second row
    even if one somehow appeared in the table.
    """

    if service_id != ICE_SERVICE_DEFAULT_ID:
        raise _fail(
            status.HTTP_404_NOT_FOUND, _ERR_SERVICE_NOT_FOUND, "ICE service not found"
        )
    service = db.get(IceService, service_id)
    if service is None:
        raise _fail(
            status.HTTP_404_NOT_FOUND, _ERR_SERVICE_NOT_FOUND, "ICE service not found"
        )
    return service


def _lock_service_policy(db: Session) -> Optional[IceService]:
    """``SELECT ... FOR UPDATE`` on the single service policy row.

    Every node write locks the policy first so the issuance lane's revision
    recheck observes node and policy changes through the one counter.
    """

    return db.execute(
        select(IceService)
        .where(IceService.id == ICE_SERVICE_DEFAULT_ID)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def _cloudflare_ready(service: IceService) -> bool:
    """Boolean only: whether the referenced (ref, version) pair is deployed."""

    if service.provider != ICE_PROVIDER_CLOUDFLARE:
        return False
    if not service.credential_ref or service.key_version is None:
        return False
    return cloudflare_configured(service.credential_ref, str(service.key_version))


def _service_nodes(db: Session, service_id: str) -> List[IceServer]:
    stmt = (
        select(IceServer)
        .where(IceServer.service_id == service_id)
        .order_by(IceServer.priority.asc(), IceServer.id.asc())
    )
    return list(db.execute(stmt).scalars())


def _enabled_stun_with_valid_urls(db: Session, service_id: str) -> List[IceServer]:
    nodes = []
    for node in _service_nodes(db, service_id):
        if not node.enabled or str(node.kind).lower() != "stun":
            continue
        if filter_urls_for_kind(node.url_list(), "stun"):
            nodes.append(node)
    return nodes


def _enabled_turn_nodes(db: Session, service_id: str) -> List[IceServer]:
    return [
        node
        for node in _service_nodes(db, service_id)
        if node.enabled and str(node.kind).lower() == "turn"
    ]


def _turn_node_ready(node: IceServer) -> bool:
    """Whether a TURN node can actually sign: valid TURN URLs + a deployed
    shared secret (the value is never read -- presence boolean only)."""

    if not node.enabled or str(node.kind).lower() != "turn":
        return False
    if not filter_urls_for_kind(node.url_list(), "turn"):
        return False
    return secret_is_configured(node.secret_ref)


def _turn_ready(db: Session, service_id: str) -> bool:
    return any(_turn_node_ready(node) for node in _enabled_turn_nodes(db, service_id))


def _status_code(service: IceService, db: Session) -> str:
    """Read-only control-plane status of the effective configuration.

    The signing lane records ``last_issue_status`` as ``issued``
    (:data:`ICE_ISSUE_STATUS_SUCCESS`) on success or a specific vendor error
    code on failure, so anything set that is neither success nor
    ``never_issued`` maps onto ``issue_failed`` here while the raw code stays
    visible in the ``last_issue_status`` field.
    """

    if not service.stun_enabled and not service.relay_enabled:
        return "disabled"
    if not service.relay_enabled:
        return "stun_only"
    if service.provider == ICE_PROVIDER_CLOUDFLARE:
        if not _cloudflare_ready(service):
            return "credential_missing"
    else:
        if not _turn_ready(db, service.id):
            return "no_turn_node"
    last = service.last_issue_status
    if last == ICE_ISSUE_STATUS_SUCCESS:
        return "issued"
    if last and last != ICE_ISSUE_STATUS_NEVER_ISSUED:
        return "issue_failed"
    return "ready"


def _service_view(service: IceService, db: Session) -> Dict[str, Any]:
    """Direct-object service view: names and versions only, never values."""

    stun_nodes = _enabled_stun_with_valid_urls(db, service.id)
    return {
        "id": service.id,
        "provider": service.provider,
        "relay_enabled": bool(service.relay_enabled),
        "stun_enabled": bool(service.stun_enabled),
        "credential_ref": service.credential_ref,
        "key_version": service.key_version,
        "revision": int(service.revision),
        "status": _status_code(service, db),
        "stun": {
            "enabled": bool(service.stun_enabled),
            "node_count": len(stun_nodes),
            # Fallback applies at issuance time when STUN is on but the
            # service has no usable STUN node of its own.
            "fallback_url": (
                DEFAULT_STUN_FALLBACK_URL
                if service.stun_enabled and not stun_nodes
                else None
            ),
        },
        "relay": {
            "enabled": bool(service.relay_enabled),
            # Recomputed at read time: a reference or secret that disappears
            # from the secret store after enablement shows up here immediately.
            "provider_ready": (
                _cloudflare_ready(service)
                if service.provider == ICE_PROVIDER_CLOUDFLARE
                else _turn_ready(db, service.id)
            ),
        },
        "last_issue_status": service.last_issue_status or ICE_ISSUE_STATUS_NEVER_ISSUED,
        "last_issue_at": service.last_issue_at,
        "created_at": int(service.created_at),
        "updated_at": int(service.updated_at),
    }


def _touch_policy(service: IceService, *, now: int) -> None:
    """Bump the revision and reset read-only issue state after a config write."""

    service.revision = int(service.revision) + 1
    service.updated_at = int(now)
    service.last_issue_status = ICE_ISSUE_STATUS_NEVER_ISSUED
    service.last_issue_at = None


# --------------------------------------------------------------------------- #
# Node helpers
# --------------------------------------------------------------------------- #


def _validate_kind_urls(kind: str, urls: List[str]) -> List[str]:
    """Every URL must be a safe ICE URL of exactly the row's own kind.

    The scheme sets for ``stun`` and ``turn`` are disjoint, so a static row
    can never smuggle a ``turn:`` URL past a closed Relay switch.
    """

    cleaned: List[str] = []
    for url in urls:
        text = (url or "").strip()
        if not validate_ice_url(text, kind):
            raise _fail(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                _ERR_ICE_SERVER_INVALID,
                f"each url must be a valid {kind}: or {kind}s: ICE URL",
            )
        cleaned.append(text)
    return cleaned


def _ice_server_view(server: IceServer) -> Dict[str, Any]:
    """Admin view of a node: reference names only, never secret values."""

    return {
        "id": server.id,
        "kind": server.kind,
        "service_id": server.service_id,
        "urls": server.url_list(),
        "region": server.region,
        "priority": int(server.priority),
        "enabled": bool(server.enabled),
        "realm": server.realm,
        "secret_ref": server.secret_ref,
        "key_version": server.key_version,
        "created_at": int(server.created_at),
        "updated_at": int(server.updated_at),
        "secret_configured": secret_is_configured(server.secret_ref),
    }


def _get_node(db: Session, server_id: str) -> IceServer:
    """Resolve a node owned by the default service; anything else is a 404.

    ``db.get`` is deliberately not used here: the service-scope predicate is
    part of the lookup, so a row of a second (unexpected) service can never
    be observed or mutated through this API.
    """

    server = db.execute(
        select(IceServer)
        .where(
            IceServer.id == server_id,
            IceServer.service_id == ICE_SERVICE_DEFAULT_ID,
        )
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if server is None:
        raise _fail(
            status.HTTP_404_NOT_FOUND, _ERR_ICE_SERVER_NOT_FOUND, "ICE server not found"
        )
    return server


def _guard_last_stun_node(
    db: Session, service: IceService, node: IceServer, *, removing: bool
) -> None:
    """Refuse to leave the service with no valid STUN node while STUN is on.

    ``removing`` is True for a delete, or for a PATCH that disables the node
    or strips its last valid STUN URL (including a kind change).  When the
    service-level STUN setting is explicitly off, clearing every node is
    allowed.
    """

    if not service.stun_enabled or str(node.kind).lower() != "stun" or not node.enabled:
        return
    others = [n for n in _enabled_stun_with_valid_urls(db, service.id) if n.id != node.id]
    if others:
        return
    if removing:
        raise _fail(
            status.HTTP_409_CONFLICT,
            _ERR_LAST_STUN_NODE,
            "cannot remove the last valid configured STUN node while STUN is "
            "enabled; add a replacement node first or turn STUN off",
        )


# --------------------------------------------------------------------------- #
# Service policy endpoints
# --------------------------------------------------------------------------- #


class IceServicePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Optional[Literal["coturn", "cloudflare"]] = None
    relay_enabled: Optional[bool] = None
    stun_enabled: Optional[bool] = None
    #: Reference *name*; explicit ``null`` clears it.  Never a value.
    credential_ref: Optional[str] = Field(default=None, max_length=48)
    key_version: Optional[int] = Field(default=None, ge=1, le=1_000_000)


@router.get("/admin/ice-services/{service_id}", summary="Read the service-level ICE policy")
def read_ice_service(
    principal: Annotated[ConfigAdminPrincipal, Depends(require_config_admin)],
    db: Annotated[Session, Depends(get_db)],
    service_id: str = Path(min_length=1, max_length=16),
) -> Dict[str, Any]:
    """Direct-object view of the service policy plus derived status.

    Reading never triggers issuance; ``last_issue_status`` is whatever the
    signing lane last recorded.
    """

    del principal  # authorization applied by the dependency
    service = _get_service(db, service_id)
    return _service_view(service, db)


@router.patch("/admin/ice-services/{service_id}", summary="Update the service-level ICE policy")
def update_ice_service(
    payload: IceServicePatch,
    principal: Annotated[ConfigAdminPrincipal, Depends(require_config_admin_write)],
    db: Annotated[Session, Depends(get_db)],
    service_id: str = Path(min_length=1, max_length=16),
) -> Dict[str, Any]:
    """Patch the policy; every accepted change bumps ``revision``.

    The effective (resultant) configuration is validated, not the delta:
    enabling Relay with the Cloudflare provider requires the referenced
    ``(credential_ref, key_version)`` pair to be present in the secret store,
    while disabling always succeeds even when the reference is missing.
    """

    del principal  # authorization applied by the dependency

    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        service = _get_service(db, service_id)
        return _service_view(service, db)

    # Non-nullable policy fields reject explicit null before any write.
    if any(
        key in updates and updates[key] is None
        for key in ("provider", "relay_enabled", "stun_enabled")
    ):
        raise _fail(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_ice_service",
            "provider, relay_enabled and stun_enabled do not accept null",
        )
    if "credential_ref" in updates:
        updates["credential_ref"] = _validated_secret_ref(updates["credential_ref"])

    # The single policy row is locked before any write so two concurrent
    # PATCHes serialize and both revision bumps land.
    service = _lock_service_policy(db) if service_id == ICE_SERVICE_DEFAULT_ID else None
    if service is None:
        raise _fail(
            status.HTTP_404_NOT_FOUND, _ERR_SERVICE_NOT_FOUND, "ICE service not found"
        )

    relay_turned_on = updates.get("relay_enabled") is True and not service.relay_enabled
    switched_to_coturn = (
        updates.get("provider") == ICE_PROVIDER_COTURN
        and service.provider != ICE_PROVIDER_COTURN
    )
    for key, value in updates.items():
        setattr(service, key, value)

    # Effective-enablement validation of the *resultant* row.  Disabling is
    # always allowed, even when the reference or secrets are already gone.
    if service.relay_enabled and service.provider == ICE_PROVIDER_CLOUDFLARE:
        if (
            not service.credential_ref
            or service.key_version is None
            or not cloudflare_configured(service.credential_ref, str(service.key_version))
        ):
            db.rollback()
            raise _fail(
                status.HTTP_409_CONFLICT,
                _ERR_CREDENTIAL_NOT_CONFIGURED,
                "enabling Relay with the Cloudflare provider requires a "
                "credential_ref whose (ref, key_version) pair is deployed in "
                "the server secret store",
            )
    if (
        service.relay_enabled
        and service.provider == ICE_PROVIDER_COTURN
        and (relay_turned_on or switched_to_coturn)
        and not _turn_ready(db, service.id)
    ):
        db.rollback()
        raise _fail(
            status.HTTP_409_CONFLICT,
            _ERR_TURN_NOT_CONFIGURED,
            "enabling Relay with the coturn provider requires at least one "
            "enabled TURN node with valid turn: URLs and a deployed shared "
            "secret (KANADE_TURN_SECRET_<REF>)",
        )

    _touch_policy(service, now=now_seconds())
    db.commit()
    return _service_view(service, db)


# --------------------------------------------------------------------------- #
# Node administration (moved from kanade.api.sessions; shapes unchanged)
# --------------------------------------------------------------------------- #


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

    @property
    def validated_urls(self) -> List[str]:
        return _validate_kind_urls(self.kind, self.urls)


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


@router.get("/admin/ice-servers", summary="List configured STUN/TURN nodes")
def list_ice_servers(
    principal: Annotated[ConfigAdminPrincipal, Depends(require_config_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> Dict[str, Any]:
    """List nodes of the default service, including disabled ones.

    Responses carry ``secret_ref`` (a name) and a boolean
    ``secret_configured`` -- never a shared secret value.
    """

    del principal  # authorization applied by the dependency
    servers = _service_nodes(db, ICE_SERVICE_DEFAULT_ID)
    return {"ice_servers": [_ice_server_view(server) for server in servers]}


@router.post("/admin/ice-servers", status_code=status.HTTP_201_CREATED, summary="Create a node")
def create_ice_server(
    payload: IceServerCreateRequest,
    principal: Annotated[ConfigAdminPrincipal, Depends(require_config_admin_write)],
    db: Annotated[Session, Depends(get_db)],
) -> Dict[str, Any]:
    """Create a node owned by the default service policy.

    ``secret_ref`` is a validated name resolved from the environment at
    signing time; the value is never read or echoed here.
    """

    del principal  # authorization applied by the dependency
    policy = _lock_service_policy(db)
    secret_ref = _validated_secret_ref(payload.secret_ref)
    urls = payload.validated_urls

    now = now_seconds()
    server = IceServer(
        id=new_id(),
        kind=payload.kind,
        service_id=ICE_SERVICE_DEFAULT_ID,
        urls=list(urls),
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
    if policy is not None:
        _touch_policy(policy, now=now)
    db.commit()
    return {"ice_server": _ice_server_view(server)}


@router.patch("/admin/ice-servers/{server_id}", summary="Update a node")
def update_ice_server(
    payload: IceServerUpdateRequest,
    principal: Annotated[ConfigAdminPrincipal, Depends(require_config_admin_write)],
    db: Annotated[Session, Depends(get_db)],
    server_id: str = Path(min_length=1, max_length=36),
) -> Dict[str, Any]:
    """Update priority, enablement, URLs or the referenced secret name.

    The *resultant* row is validated: URLs must match the resulting ``kind``,
    and disabling or hollowing out the last valid configured STUN node is
    refused while the service still has STUN enabled.
    """

    del principal  # authorization applied by the dependency
    policy = _lock_service_policy(db)
    server = _get_node(db, server_id)

    updates = payload.model_dump(exclude_unset=True)
    if any(
        key in updates and updates[key] is None
        for key in ("kind", "priority", "enabled", "urls")
    ):
        raise _fail(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_ice_server",
            "kind, priority, enabled and urls do not accept null",
        )

    new_kind = updates.get("kind", server.kind)
    if "urls" in updates:
        updates["urls"] = _validate_kind_urls(new_kind, updates["urls"])
    elif "kind" in updates:
        # Kind change without fresh URLs: the existing URLs must fit the new
        # kind, otherwise the row would become a smuggling vector.
        updates["urls"] = _validate_kind_urls(new_kind, server.url_list())

    if "secret_ref" in updates:
        updates["secret_ref"] = _validated_secret_ref(updates["secret_ref"])

    strips_last_stun = False
    if server.enabled and str(server.kind).lower() == "stun":
        losing_valid_urls = False
        if "urls" in updates:
            losing_valid_urls = not filter_urls_for_kind(updates["urls"], "stun")
        if "kind" in updates and updates["kind"] != "stun":
            losing_valid_urls = True
        being_disabled = updates.get("enabled") is False
        strips_last_stun = bool(losing_valid_urls or being_disabled)
    if strips_last_stun and policy is not None:
        _guard_last_stun_node(db, policy, server, removing=True)

    for key, value in updates.items():
        setattr(server, key, value)
    server.updated_at = now_seconds()
    if policy is not None:
        _touch_policy(policy, now=now_seconds())
    db.commit()
    return {"ice_server": _ice_server_view(server)}


@router.delete("/admin/ice-servers/{server_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a node")
def delete_ice_server(
    principal: Annotated[ConfigAdminPrincipal, Depends(require_config_admin_write)],
    db: Annotated[Session, Depends(get_db)],
    server_id: str = Path(min_length=1, max_length=36),
) -> Response:
    """Delete a node; already-issued credentials live out their own TTL.

    Deleting the last valid configured STUN node is refused while the service
    still has STUN enabled (add a replacement first, or turn STUN off).
    """

    del principal  # authorization applied by the dependency
    policy = _lock_service_policy(db)
    server = _get_node(db, server_id)
    if policy is not None:
        _guard_last_stun_node(db, policy, server, removing=True)
    db.delete(server)
    if policy is not None:
        _touch_policy(policy, now=now_seconds())
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
