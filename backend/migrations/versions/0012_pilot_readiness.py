"""sprint11: nested directory groups, unknown RADIUS devices

Existing directories keep looking at direct memberships only: turning nested groups on can let more people in.

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op

revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('directories', sa.Column('nested_groups', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        'unknown_radius_clients',
        sa.Column('address', sa.String(45), primary_key=True),
        sa.Column('first_seen_at', sa.DateTime(), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(), nullable=False),
    )


def downgrade():
    op.drop_table('unknown_radius_clients')
    with op.batch_alter_table('directories') as batch:
        batch.drop_column('nested_groups')
