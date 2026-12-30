"""sprint12: limit on failed sign-ins per RADIUS caller, with a switch per device

Revision ID: 0013
Revises: 0012
"""
import sqlalchemy as sa
from alembic import op

revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('radius_clients', sa.Column('limit_callers', sa.Boolean(), nullable=False, server_default=sa.true()))


def downgrade():
    with op.batch_alter_table('radius_clients') as batch:
        batch.drop_column('limit_callers')
