"""Migration 0002_ice_services: seeding, upgrades and the admin web session table.

These tests run against real PostgreSQL migrations only (the ``db`` /
``isolated_database`` fixtures create a fresh private schema and run
``alembic upgrade head``).  Upgrade scenarios downgrade to ``0001_m1``, seed
rows the way a pre-WebUI deployment would have had them, and upgrade again --
never touching a running database or service.
"""

import hashlib
import hmac as hmac_mod
import importlib.util
import json
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session

from kanade.persistence import sessions as sessions_repo
from kanade.persistence.db import engine
from kanade.persistence.sessions import (
    ICE_ISSUE_STATUS_NEVER_ISSUED,
    ICE_PROVIDER_CLOUDFLARE,
    ICE_PROVIDER_COTURN,
    ICE_SERVICE_DEFAULT_ID,
    AdminWebSession,
    IceServer,
    IceService,
    derive_admin_csrf_token,
    hash_admin_web_token,
    issue_admin_web_session,
)

ALEMBIC_CONFIG = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
pytestmark = pytest.mark.usefixtures("isolated_database")

M1 = "0001_m1"
HEAD = "head"
PRE_MIGRATION_REVISION_ATTRIBUTE = "kanade_pre_migration_revision"

M1_ICE_SERVERS_COLUMNS = (
    "id, kind, urls, region, priority, enabled, realm, secret_ref,"
    " key_version, created_at, updated_at"
)


def _to_m1() -> None:
    command.downgrade(ALEMBIC_CONFIG, M1)


def _to_head() -> None:
    command.upgrade(ALEMBIC_CONFIG, HEAD)


def _seed_m1_user(conn) -> str:
    user_id = sessions_repo.new_id()
    conn.execute(
        text(
            "INSERT INTO users (id, login, login_norm, password_hash, role,"
            " disabled_at, created_at, updated_at)"
            " VALUES (:id, :login, :login, 'argon2-placeholder', 'admin',"
            " NULL, 1, 1)"
        ),
        {"id": user_id, "login": f"user-{user_id}@example.test"},
    )
    return user_id


def _seed_m1_ice_server(
    conn,
    *,
    kind: str,
    urls: list,
    region: str,
    priority: int,
    enabled: bool,
    realm=None,
    secret_ref=None,
    key_version=None,
    server_id=None,
) -> str:
    server_id = server_id or sessions_repo.new_id()
    conn.execute(
        text(
            f"INSERT INTO ice_servers ({M1_ICE_SERVERS_COLUMNS}) VALUES ("
            " :id, :kind, CAST(:urls AS json), :region, :priority, :enabled,"
            " :realm, :secret_ref, :key_version, 1, 1)"
        ),
        {
            "id": server_id,
            "kind": kind,
            "urls": json.dumps(urls),
            "region": region,
            "priority": priority,
            "enabled": enabled,
            "realm": realm,
            "secret_ref": secret_ref,
            "key_version": key_version,
        },
    )
    return server_id


def _service_row(db: Session) -> IceService:
    return db.execute(select(IceService)).scalar_one()


# --------------------------------------------------------------------------- #
# Fresh installs
# --------------------------------------------------------------------------- #


def test_fresh_install_seeds_single_cloudflare_default_service(db: Session) -> None:
    service = _service_row(db)
    assert service.id == ICE_SERVICE_DEFAULT_ID
    # First-version defaults: Cloudflare provider, STUN on, Relay off.
    assert service.provider == ICE_PROVIDER_CLOUDFLARE
    assert service.stun_enabled is True
    assert service.relay_enabled is False
    # No credential injected yet; counters at rest.
    assert service.credential_ref is None
    assert service.key_version is None
    assert service.revision == 1
    assert service.last_issue_status == ICE_ISSUE_STATUS_NEVER_ISSUED
    assert service.last_issue_at is None


def test_fresh_install_creates_no_fake_cloudflare_node(db: Session) -> None:
    # Cloudflare STUN is a runtime fallback (applied when STUN is enabled and
    # the service has no node of its own), never a fabricated catalogue row.
    assert db.execute(select(IceServer)).scalars().all() == []
    service = _service_row(db)
    assert service.stun_enabled is True


def test_ice_server_defaults_to_default_service(db: Session) -> None:
    node = IceServer(
        id=sessions_repo.new_id(),
        kind="stun",
        urls=["stun:stun.example.test:3478"],
        region=None,
        priority=100,
        enabled=True,
        created_at=1,
        updated_at=1,
    )
    db.add(node)
    db.flush()
    assert node.service_id == ICE_SERVICE_DEFAULT_ID


# --------------------------------------------------------------------------- #
# Upgrades
# --------------------------------------------------------------------------- #


def test_upgrade_preserves_nodes_ordering_and_turn_availability() -> None:
    _to_m1()
    with engine().begin() as conn:
        _seed_m1_user(conn)
        stun_id = _seed_m1_ice_server(
            conn, kind="stun", urls=["stun:stun.example.test:3478"],
            region="cn", priority=10, enabled=True,
        )
        turn_id = _seed_m1_ice_server(
            conn, kind="turn", urls=["turns:turn.example.test:443?transport=tcp"],
            region="cn", priority=20, enabled=True,
            realm="turn.example.test", secret_ref="TEST_REALM", key_version=1,
        )
        before = conn.execute(
            text("SELECT id, kind, urls, region, priority, enabled, realm, secret_ref, key_version FROM ice_servers ORDER BY priority, id")
        ).mappings().all()
    _to_head()

    with Session(engine(), expire_on_commit=False) as db:
        service = _service_row(db)
        # No automatic provider switch: an existing deployment stays coturn.
        assert service.provider == ICE_PROVIDER_COTURN
        # Enabled TURN kept signing before, so Relay stays available; the
        # enabled STUN node keeps STUN on.
        assert service.relay_enabled is True
        assert service.stun_enabled is True
        assert service.credential_ref is None
        assert service.revision == 1

        after = db.execute(
            text("SELECT id, kind, urls, region, priority, enabled, realm, secret_ref, key_version FROM ice_servers ORDER BY priority, id")
        ).mappings().all()
        # No node lost, none re-ordered, nothing beyond service_id changed.
        assert [dict(row) for row in after] == [dict(row) for row in before]
        assert {row["id"] for row in after} == {stun_id, turn_id}
        owners = db.execute(
            select(IceServer.id, IceServer.service_id)
        ).all()
        assert all(service_id == ICE_SERVICE_DEFAULT_ID for _, service_id in owners)


def test_upgrade_with_only_disabled_turn_stays_off() -> None:
    _to_m1()
    with engine().begin() as conn:
        _seed_m1_user(conn)
        _seed_m1_ice_server(
            conn, kind="turn", urls=["turn:turn.example.test:3478"],
            region="cn", priority=20, enabled=False,
            realm="turn.example.test", secret_ref="TEST_REALM", key_version=1,
        )
    _to_head()

    with Session(engine(), expire_on_commit=False) as db:
        service = _service_row(db)
        assert service.provider == ICE_PROVIDER_COTURN
        assert service.relay_enabled is False
        assert service.stun_enabled is False


def test_old_empty_deployment_at_0001_upgrades_with_coturn_defaults() -> None:
    # A deployment that already sat at 0001_m1 -- even with zero data rows --
    # is recognised via the env.py baseline attribute as an upgrade: it keeps
    # the coturn provider and nothing is silently enabled.
    _to_m1()
    _to_head()

    # env.py recorded the pre-migration revision for the seeding migration.
    assert ALEMBIC_CONFIG.attributes[PRE_MIGRATION_REVISION_ATTRIBUTE] == M1

    with Session(engine(), expire_on_commit=False) as db:
        service = _service_row(db)
        assert service.provider == ICE_PROVIDER_COTURN
        assert service.relay_enabled is False
        assert service.stun_enabled is False
        assert db.execute(select(IceServer)).scalars().all() == []


def test_fresh_install_uses_env_baseline_absence() -> None:
    # The conftest fixture already ran ``upgrade head`` on a brand-new schema
    # (no alembic_version row), which env.py records as a None baseline.
    with Session(engine(), expire_on_commit=False) as db:
        service = _service_row(db)
        assert service.provider == ICE_PROVIDER_CLOUDFLARE
        assert service.stun_enabled is True
        assert service.relay_enabled is False


def _load_migration_module():
    path = (
        Path(__file__).resolve().parents[1]
        / "migrations" / "versions" / "0002_ice_services.py"
    )
    spec = importlib.util.spec_from_file_location("kanade_mig_0002", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_data_fallback_probes_rows_only_without_baseline_attribute(
    db: Session, monkeypatch
) -> None:
    # Without the env.py attribute (offline SQL, ad-hoc op usage) detection
    # falls back to an EXISTS probe over catalogue/business tables.
    mig = _load_migration_module()
    monkeypatch.setattr(mig, "_baseline_revision", lambda: mig._MISSING)
    with Session(engine()) as probe:
        assert mig._fresh_install(probe.connection()) is True
    db.execute(
        text(
            "INSERT INTO users (id, login, login_norm, password_hash, role,"
            " disabled_at, created_at, updated_at)"
            " VALUES (:id, :login, :login, 'argon2-placeholder', 'admin',"
            " NULL, 1, 1)"
        ),
        {"id": sessions_repo.new_id(), "login": "fallback@example.test"},
    )
    db.commit()
    with Session(engine()) as probe:
        assert mig._fresh_install(probe.connection()) is False


def test_upgrade_never_creates_nodes(db: Session) -> None:
    # Whatever the upgrade path, seeding must not fabricate catalogue rows.
    assert db.execute(select(IceServer)).scalars().all() == []


# --------------------------------------------------------------------------- #
# Admin web sessions
# --------------------------------------------------------------------------- #


def test_admin_web_session_table_shape(db: Session) -> None:
    columns = {column["name"] for column in inspect(engine()).get_columns("admin_web_sessions")}
    assert {"token_hash", "user_id", "issued_at", "expires_at", "revoked_at"} <= columns
    pk = inspect(engine()).get_pk_constraint("admin_web_sessions")["constrained_columns"]
    assert pk == ["token_hash"]
    fks = inspect(engine()).get_foreign_keys("admin_web_sessions")
    assert any(fk["referred_table"] == "users" for fk in fks)


def test_issue_admin_web_session_stores_digest_and_short_ttl(db: Session, monkeypatch) -> None:
    monkeypatch.setattr(sessions_repo, "now_seconds", lambda: 1000)
    user_id = db.execute(
        text(
            "INSERT INTO users (id, login, login_norm, password_hash, role,"
            " disabled_at, created_at, updated_at)"
            " VALUES (:id, :login, :login, 'argon2-placeholder', 'admin',"
            " NULL, 1, 1) RETURNING id"
        ),
        {"id": sessions_repo.new_id(), "login": "admin@example.test"},
    ).scalar_one()
    row, token = issue_admin_web_session(db, user_id=user_id, now=1000)
    assert row.token_hash == hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert row.issued_at == 1000
    assert row.expires_at == 1000 + sessions_repo.ADMIN_WEB_SESSION_TTL_SECONDS
    assert row.revoked_at is None
    assert row.is_live is True


def test_admin_csrf_token_is_hmac_derived_and_session_bound(db: Session) -> None:
    first = hash_admin_web_token("token-one")
    second = hash_admin_web_token("token-two")
    csrf_one = derive_admin_csrf_token(first)
    # Deterministic, session-bound, opaque, and not a raw digest.
    assert csrf_one == derive_admin_csrf_token(first)
    assert csrf_one != derive_admin_csrf_token(second)
    assert csrf_one != first
    assert len(csrf_one) == 64
    # Independently reproducible with the server secret (HMAC-SHA256).
    expected = hmac_mod.new(
        sessions_repo.settings().secret,
        b"kanade-admin-web-csrf:" + first.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    assert csrf_one == expected
