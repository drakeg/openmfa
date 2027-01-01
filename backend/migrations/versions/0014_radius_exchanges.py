"""sprint13: what each RADIUS device asked and was answered, for the pilot report

Revision ID: 0014
Revises: 0013
"""
import sqlalchemy as sa
from alembic import op

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'radius_exchanges',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        sa.Column('ms', sa.Integer(), nullable=False),
        sa.Column('client', sa.String(100), nullable=False),
        sa.Column('username', sa.String(150), nullable=False),
        sa.Column('caller', sa.String(64), nullable=False),
        sa.Column('password_kind', sa.String(20), nullable=False),
        sa.Column('continues', sa.Boolean(), nullable=False),
        sa.Column('flow', sa.String(64), nullable=False),
        sa.Column('waited', sa.Boolean(), nullable=False),
        sa.Column('answer', sa.String(20), nullable=False),
        sa.Column('method', sa.String(20), nullable=False),
        sa.Column('reason', sa.String(300), nullable=False),
        sa.Column('message', sa.String(300), nullable=False),
    )
    for col in ('started_at', 'client', 'flow'):
        op.create_index(f'ix_radius_exchanges_{col}', 'radius_exchanges', [col])


def downgrade():
    op.drop_table('radius_exchanges')
