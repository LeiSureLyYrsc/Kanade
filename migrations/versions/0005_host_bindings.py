"""Add hashed, short-lived portal host bindings."""

import sqlalchemy as sa
from alembic import op

revision = "0005_host_bindings"
down_revision = "0004_owner_roles"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "host_bindings",
        sa.Column("code_hash", sa.String(64), primary_key=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("public_key", sa.String(44), nullable=False),
        sa.Column("label", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("installation_id", sa.String(36), sa.ForeignKey("installations.id", ondelete="CASCADE")),
    )
    op.create_index("ix_host_bindings_owner_expiry", "host_bindings", ["owner_id", "expires_at"])
    op.create_index("ix_host_bindings_expiry", "host_bindings", ["expires_at"])
    op.create_index("ix_installations_public_key", "installations", ["public_key"])


def downgrade():
    op.drop_index("ix_installations_public_key", table_name="installations")
    op.drop_table("host_bindings")
