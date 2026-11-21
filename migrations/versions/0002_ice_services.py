"""ICE service policy, node ownership and admin web sessions (Kanade WebUI).

Adds, in order:

* ``ice_services`` -- one service-level ICE policy per deployment (id
  ``default``): default provider, independent ``relay_enabled`` /
  ``stun_enabled``, Cloudflare ``credential_ref`` name, ``key_version`` /
  ``revision`` counters and read-only last-issue state.
* ``admin_web_sessions`` -- short-lived same-origin admin web sessions for
  the configuration surface only (token SHA-256 digest as PK, user FK,
  expiry, server-side revocation; CSRF is derived by HMAC, not stored).
* ``ice_servers.service_id`` -- every node is owned by the default service.
  The column is added in phases (nullable add, backfill, ``NOT NULL``,
  foreign key) instead of relying on a magic server default; existing rows
  change only in this one new column -- no re-ordering, no enable/disable
  flips, no fake Cloudflare node.

Seeding policy (decision 2026-11-21):

* A **new install** (no baseline revision when the upgrade command starts)
  gets the first-version defaults: provider ``cloudflare``, STUN on, Relay
  off, no credential reference yet, and **no** ``ice_servers`` row -- the
  Cloudflare STUN fallback (``stun:stun.cloudflare.com:3478``) is applied at
  issuance time when STUN is enabled and the service has no STUN node of its
  own.
* An **upgrade** -- detected from the ``kanade_pre_migration_revision``
  attribute recorded by ``migrations/env.py`` -- keeps the previous
  behaviour even when every data table is empty.  The provider stays
  ``coturn`` (never auto-switched); ``relay_enabled`` is true iff at least
  one *enabled* ``turn`` node exists (an installation whose only TURN nodes
  are disabled stays off), and ``stun_enabled`` is true iff at least one
  *enabled* ``stun`` node exists.  Node rows keep their urls, regions,
  priorities and enabled flags exactly.

Fallback and residual ambiguity: when the migration runs without the env.py
attribute (offline SQL generation, ad-hoc ``op`` usage), detection falls back
to an ``EXISTS`` probe over the catalogue/business tables.  In that mode an
old-but-empty deployment (a ``0001_m1`` schema with zero rows) is
indistinguishable from a fresh install and receives the new-install
defaults; run through ``env.py`` it is correctly recognised as an upgrade.
"""

import time

from alembic import op
import sqlalchemy as sa

revision = "0002_ice_services"
down_revision = "0001_m1"
branch_labels = None
depends_on = None

ICE_SERVICE_DEFAULT_ID = "default"
ICE_PROVIDER_COTURN = "coturn"
ICE_PROVIDER_CLOUDFLARE = "cloudflare"

#: Attribute recorded by migrations/env.py before any migration runs.
PRE_MIGRATION_REVISION_ATTRIBUTE = "kanade_pre_migration_revision"

#: Row-existence probe used only when the env.py baseline attribute is
#: unavailable.  Any row in any of these tables proves the deployment
#: already existed before this migration.
CATALOGUE_AND_BUSINESS_TABLES = (
    "ice_servers",
    "users",
    "installations",
    "access_tokens",
    "refresh_sessions",
    "hosts",
    "pair_requests",
    "grants",
    "connection_sessions",
)

_MISSING = object()


def _baseline_revision():
    """Revision stored in ``alembic_version`` when the command started.

    Returns the revision id (``str``) for an existing deployment, ``None``
    for a brand-new database, or the ``_MISSING`` sentinel when env.py did
    not record anything (offline / ad-hoc runs) and the caller must fall
    back to data probing.
    """

    try:
        config = op.get_context().config
    except Exception:
        return _MISSING
    if config is None:
        return _MISSING
    return config.attributes.get(PRE_MIGRATION_REVISION_ATTRIBUTE, _MISSING)


def _deployment_is_empty(bind) -> bool:
    """Data-level fallback: ``EXISTS`` probe instead of ``count(*)``."""

    inspector = sa.inspect(bind)
    present = set(inspector.get_table_names())
    for name in CATALOGUE_AND_BUSINESS_TABLES:
        if name not in present:
            continue
        if bind.execute(
            sa.text(f"SELECT EXISTS (SELECT 1 FROM {name} LIMIT 1)")
        ).scalar():
            return False
    return True


def _fresh_install(bind) -> bool:
    baseline = _baseline_revision()
    if baseline is _MISSING:
        return _deployment_is_empty(bind)
    # An explicit baseline -- even one pointing at an empty deployment --
    # means upgrade; only the absence of a version row means fresh install.
    return baseline is None


def _any_enabled_node(bind, *, kind: str) -> bool:
    return bool(
        bind.execute(
            sa.text(
                "SELECT EXISTS (SELECT 1 FROM ice_servers"
                " WHERE kind = :kind AND enabled LIMIT 1)"
            ),
            {"kind": kind},
        ).scalar()
    )


def _seed_default_service(bind, *, fresh_install: bool) -> None:
    stamp = int(time.time())
    if fresh_install:
        provider = ICE_PROVIDER_CLOUDFLARE
        stun_enabled = True
        relay_enabled = False
    else:
        # Upgrade: preserve prior behaviour; never switch providers or flip
        # a node.  Only enabled nodes could sign before, so only they keep
        # their lane on.
        provider = ICE_PROVIDER_COTURN
        stun_enabled = _any_enabled_node(bind, kind="stun")
        relay_enabled = _any_enabled_node(bind, kind="turn")
    bind.execute(
        sa.text(
            "INSERT INTO ice_services ("
            " id, provider, relay_enabled, stun_enabled, credential_ref,"
            " key_version, revision, last_issue_status, last_issue_at,"
            " created_at, updated_at"
            ") VALUES ("
            " :id, :provider, :relay, :stun, NULL,"
            " NULL, 1, 'never_issued', NULL, :stamp, :stamp)"
        ),
        {
            "id": ICE_SERVICE_DEFAULT_ID,
            "provider": provider,
            "relay": relay_enabled,
            "stun": stun_enabled,
            "stamp": stamp,
        },
    )


def upgrade():
    bind = op.get_bind()
    # Decide new-install vs upgrade BEFORE any seeding touches the data.
    fresh = _fresh_install(bind)

    op.create_table(
        "ice_services",
        sa.Column("id", sa.String(16), primary_key=True),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("relay_enabled", sa.Boolean, nullable=False),
        sa.Column("stun_enabled", sa.Boolean, nullable=False),
        sa.Column("credential_ref", sa.String(64), nullable=True),
        sa.Column("key_version", sa.Integer, nullable=True),
        sa.Column("revision", sa.Integer, nullable=False, server_default=sa.text("1")),
        sa.Column("last_issue_status", sa.String(32), nullable=True),
        sa.Column("last_issue_at", sa.Integer, nullable=True),
        sa.Column("created_at", sa.Integer, nullable=False),
        sa.Column("updated_at", sa.Integer, nullable=False),
        sa.CheckConstraint(
            f"provider IN ('{ICE_PROVIDER_COTURN}', '{ICE_PROVIDER_CLOUDFLARE}')",
            name="ck_ice_services_provider",
        ),
    )

    op.create_table(
        "admin_web_sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(36),
            sa.ForeignKey("users.id", name="fk_admin_web_sessions_user_id"),
            nullable=False,
        ),
        sa.Column("issued_at", sa.Integer, nullable=False),
        sa.Column("expires_at", sa.Integer, nullable=False),
        sa.Column("revoked_at", sa.Integer, nullable=True),
    )
    op.create_index(
        "ix_admin_web_sessions_user_id", "admin_web_sessions", ["user_id"]
    )

    # The parent row must exist before existing node rows point at it.
    _seed_default_service(bind, fresh_install=fresh)

    # Phased attach of ice_servers.service_id: nullable add, explicit
    # backfill, then constrain -- no server-side magic default.
    op.add_column(
        "ice_servers",
        sa.Column("service_id", sa.String(16), nullable=True),
    )
    bind.execute(
        sa.text(
            "UPDATE ice_servers SET service_id = :default WHERE service_id IS NULL"
        ),
        {"default": ICE_SERVICE_DEFAULT_ID},
    )
    op.alter_column(
        "ice_servers",
        "service_id",
        existing_type=sa.String(16),
        nullable=False,
    )
    op.create_foreign_key(
        "fk_ice_servers_service_id",
        "ice_servers",
        "ice_services",
        ["service_id"],
        ["id"],
    )
    op.create_index("ix_ice_servers_service_id", "ice_servers", ["service_id"])


def downgrade():
    op.drop_index("ix_ice_servers_service_id", table_name="ice_servers")
    with op.batch_alter_table("ice_servers") as batch_op:
        batch_op.drop_constraint("fk_ice_servers_service_id", type_="foreignkey")
        batch_op.drop_column("service_id")
    op.drop_index("ix_admin_web_sessions_user_id", table_name="admin_web_sessions")
    op.drop_table("admin_web_sessions")
    op.drop_table("ice_services")
