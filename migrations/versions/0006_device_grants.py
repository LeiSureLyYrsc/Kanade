"""Add short-lived device authorization grants."""

import sqlalchemy as sa
from alembic import op

revision = "0006_device_grants"
down_revision = "0005_host_bindings"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "device_grants",
        sa.Column("device_hash", sa.String(64), primary_key=True),
        sa.Column("user_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("public_key", sa.String(44), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("label", sa.String(64)),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE")),
        sa.Column("installation_id", sa.String(36), sa.ForeignKey("installations.id", ondelete="CASCADE")),
    )
    op.create_index("ix_device_grants_public_key", "device_grants", ["public_key"])
    op.create_index("ix_device_grants_expires_at", "device_grants", ["expires_at"])


def downgrade():
    op.drop_table("device_grants")
