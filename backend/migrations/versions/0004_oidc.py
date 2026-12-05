"""sprint4: OpenID Connect identity provider

Revision ID: 0004
Revises: 0003
"""
import sqlalchemy as sa
from alembic import op

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'oidc_clients',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(150), nullable=False),
        sa.Column('client_id', sa.String(64), nullable=False),
        sa.Column('secret_hash', sa.String(128), nullable=False),
        sa.Column('public', sa.Boolean(), nullable=False),
        sa.Column('redirect_uris', sa.JSON(), nullable=False),
        sa.Column('group_ids', sa.JSON(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_oidc_clients_client_id', 'oidc_clients', ['client_id'], unique=True)
    op.create_table(
        'oidc_codes',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('code_hash', sa.String(128), nullable=False, unique=True),
        sa.Column('client_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
        sa.Column('redirect_uri', sa.String(1000), nullable=False),
        sa.Column('scope', sa.String(500), nullable=False),
        sa.Column('nonce', sa.String(500), nullable=False),
        sa.Column('code_challenge', sa.String(128), nullable=False),
        sa.Column('auth_time', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('used', sa.Boolean(), nullable=False),
    )


def downgrade():
    op.drop_table('oidc_codes')
    op.drop_index('ix_oidc_clients_client_id', table_name='oidc_clients')
    op.drop_table('oidc_clients')
