"""sprint6: SAML encrypted assertions and OIDC back-channel logout

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('saml_apps') as b:
        b.add_column(sa.Column('encrypt_assertions', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.add_column(sa.Column('sp_encryption_cert', sa.Text(), nullable=False, server_default=''))
    with op.batch_alter_table('oidc_clients') as b:
        b.add_column(sa.Column('backchannel_logout_uri', sa.String(1000), nullable=False, server_default=''))
        b.add_column(sa.Column('backchannel_logout_session_required', sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table('oidc_codes') as b:
        b.add_column(sa.Column('sid', sa.String(64), nullable=False, server_default=''))
    with op.batch_alter_table('oidc_refresh_tokens') as b:
        b.add_column(sa.Column('sid', sa.String(64), nullable=False, server_default=''))
        b.create_index('ix_oidc_refresh_tokens_sid', ['sid'])
    op.create_table(
        'oidc_sessions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('sid', sa.String(64), nullable=False, index=True),
        sa.Column('client_id', sa.String(64), nullable=False, index=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('ended_at', sa.DateTime(), nullable=True),
        sa.Column('end_reason', sa.String(30), nullable=False, server_default=''),
    )
    op.create_table(
        'oidc_logout_deliveries',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('client_id', sa.String(64), nullable=False, index=True),
        sa.Column('client_name', sa.String(150), nullable=False, server_default=''),
        sa.Column('uri', sa.String(1000), nullable=False),
        sa.Column('sub', sa.String(64), nullable=False),
        sa.Column('sid', sa.String(64), nullable=False, server_default=''),
        sa.Column('username', sa.String(150), nullable=False, server_default=''),
        sa.Column('reason', sa.String(30), nullable=False, server_default=''),
        sa.Column('status', sa.String(12), nullable=False, server_default='pending', index=True),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('next_attempt_at', sa.DateTime(), nullable=False, index=True),
        sa.Column('last_error', sa.String(300), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('finished_at', sa.DateTime(), nullable=True),
    )


def downgrade():
    op.drop_table('oidc_logout_deliveries')
    op.drop_table('oidc_sessions')
    with op.batch_alter_table('oidc_refresh_tokens') as b:
        b.drop_index('ix_oidc_refresh_tokens_sid')
        b.drop_column('sid')
    with op.batch_alter_table('oidc_codes') as b:
        b.drop_column('sid')
    with op.batch_alter_table('oidc_clients') as b:
        b.drop_column('backchannel_logout_session_required')
        b.drop_column('backchannel_logout_uri')
    with op.batch_alter_table('saml_apps') as b:
        b.drop_column('sp_encryption_cert')
        b.drop_column('encrypt_assertions')
