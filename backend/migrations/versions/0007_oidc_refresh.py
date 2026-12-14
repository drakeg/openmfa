"""sprint5: OIDC refresh tokens, logout and consent

Revision ID: 0007
Revises: 0006
"""
import sqlalchemy as sa
from alembic import op

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('oidc_clients') as b:
        b.add_column(sa.Column('post_logout_uris', sa.JSON(), nullable=False, server_default='[]'))
        b.add_column(sa.Column('allow_refresh', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.add_column(sa.Column('refresh_days', sa.Integer(), nullable=False, server_default='30'))
        b.add_column(sa.Column('require_consent', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        'oidc_refresh_tokens',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('token_hash', sa.String(128), nullable=False, unique=True, index=True),
        sa.Column('family', sa.String(64), nullable=False, index=True),
        sa.Column('client_id', sa.String(64), nullable=False, index=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('scope', sa.String(500), nullable=False),
        sa.Column('auth_time', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('rotated', sa.Boolean(), nullable=False),
        sa.Column('revoked', sa.Boolean(), nullable=False),
    )
    op.create_table(
        'oidc_consents',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('client_id', sa.String(64), nullable=False),
        sa.Column('scopes', sa.JSON(), nullable=False),
        sa.Column('granted_at', sa.DateTime(), nullable=False),
    )


def downgrade():
    op.drop_table('oidc_consents')
    op.drop_table('oidc_refresh_tokens')
    with op.batch_alter_table('oidc_clients') as b:
        for c in ('require_consent', 'refresh_days', 'allow_refresh', 'post_logout_uris'):
            b.drop_column(c)
