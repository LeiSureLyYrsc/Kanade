"""Add the owner account role without changing legacy identities.

This migration is intentionally schema-only.  An ``admin`` historically meant
access to service configuration, not proof of ownership, so even a lone legacy
admin stays an admin until a trusted local operator explicitly claims an
active admin account.
"""

import sqlalchemy as sa

from alembic import op

revision = "0004_owner_roles"
down_revision = "0003_session_activations"
branch_labels = None
depends_on = None


def upgrade():
    op.create_check_constraint(
        "ck_users_role",
        "users",
        "role IN ('user', 'admin', 'owner')",
    )
    # There may be no more than one owner-role account. Disabled owners remain
    # retained and occupy the single owner slot, so this is not a partial index
    # on account state.
    op.create_index(
        "uq_users_single_owner",
        "users",
        ["role"],
        unique=True,
        postgresql_where=sa.text("role = 'owner'"),
        sqlite_where=sa.text("role = 'owner'"),
    )


def downgrade():
    # Do not silently leave an owner-role account for an older binary that only
    # understands user/admin. A normal ownership transfer still leaves an
    # owner, so it is not a downgrade procedure. Restore a matching pre-0004
    # database backup, or use a separately approved operator rollback.
    bind = op.get_bind()
    owners = bind.execute(
        sa.text("SELECT count(*) FROM users WHERE role = 'owner'")
    ).scalar_one()
    if owners:
        raise RuntimeError(
            "cannot downgrade an owner-role database safely; restore a matching "
            "pre-0004 database backup or use a separately approved operator rollback"
        )
    op.drop_index("uq_users_single_owner", table_name="users")
    op.drop_constraint("ck_users_role", "users", type_="check")
