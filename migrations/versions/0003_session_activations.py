"""Session activations (contract session-activation-v1).

Adds exactly one table: ``session_activations`` records, per session and per
role, the proof that one participant activated its side of the session over
one channel-binding digest (see ``kanade.security.session_activation`` and
``contracts/session-activation-v1.md``).  Only contract-required columns are
added -- no backfill, no rewrites of existing rows:

* at most one activation per ``(session_id, role)`` and one per spent ticket;
* identity fields (role, installation, key version) are derived server-side
  from the locked session row, so the caller's request never supplies them;
* the stored ``channel_binding`` is the lowercase hex digest, not the wire
  base64url spelling, and is never echoed by the API.

Downgrade drops the table; every other table keeps its data and shape.
"""

import sqlalchemy as sa

from alembic import op

revision = "0003_session_activations"
down_revision = "0002_ice_services"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "session_activations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "session_id",
            sa.String(36),
            sa.ForeignKey(
                "connection_sessions.id", name="fk_session_activations_session_id"
            ),
            nullable=False,
        ),
        sa.Column("role", sa.String(8), nullable=False),
        sa.Column(
            "installation_id",
            sa.String(36),
            sa.ForeignKey(
                "installations.id", name="fk_session_activations_installation_id"
            ),
            nullable=False,
        ),
        sa.Column("key_version", sa.Integer, nullable=False),
        sa.Column(
            "ticket_id",
            sa.String(36),
            sa.ForeignKey(
                "session_tickets.id", name="fk_session_activations_ticket_id"
            ),
            nullable=False,
        ),
        sa.Column("channel_binding", sa.String(64), nullable=False),
        sa.Column("activated_at", sa.Integer, nullable=False),
        sa.CheckConstraint(
            "role IN ('host', 'client')", name="ck_session_activations_role"
        ),
        sa.UniqueConstraint(
            "session_id", "role", name="uq_session_activations_session_role"
        ),
        sa.UniqueConstraint("ticket_id", name="uq_session_activations_ticket_id"),
    )
    op.create_index(
        "ix_session_activations_session_id", "session_activations", ["session_id"]
    )


def downgrade():
    op.drop_index(
        "ix_session_activations_session_id", table_name="session_activations"
    )
    op.drop_table("session_activations")
