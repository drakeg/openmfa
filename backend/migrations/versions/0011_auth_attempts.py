"""sprint9: attempt slots shared by all workers

Revision ID: 0011
Revises: 0010
"""
import sqlalchemy as sa
from alembic import op

revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'auth_attempts',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('key', sa.String(200), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_auth_attempts_key', 'auth_attempts', ['key'])


def downgrade():
    op.drop_index('ix_auth_attempts_key', table_name='auth_attempts')
    op.drop_table('auth_attempts')
