"""Short-lived per-participant candidates for accepted managed sessions."""
from alembic import op
import sqlalchemy as sa

revision = '0007_transport_endpoints'
down_revision = '0006_device_grants'
branch_labels = None
depends_on = None


def upgrade():
    for name in ('client_transport', 'host_transport'):
        op.add_column('connection_sessions', sa.Column(name, sa.JSON(none_as_null=True), nullable=True))


def downgrade():
    for name in ('host_transport', 'client_transport'):
        op.drop_column('connection_sessions', name)
