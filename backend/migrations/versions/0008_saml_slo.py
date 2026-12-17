"""sprint5: SAML signed AuthnRequests and single logout

Revision ID: 0008
Revises: 0007
"""
import sqlalchemy as sa
from alembic import op

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('saml_apps') as b:
        b.add_column(sa.Column('sp_cert', sa.Text(), nullable=False, server_default=''))
        b.add_column(sa.Column('require_signed_requests', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.add_column(sa.Column('slo_url', sa.String(1000), nullable=False, server_default=''))
        b.add_column(sa.Column('slo_binding', sa.String(10), nullable=False, server_default='redirect'))
    op.create_table(
        'saml_sessions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('app_id', sa.Integer(), sa.ForeignKey('saml_apps.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('name_id', sa.String(500), nullable=False),
        sa.Column('nameid_format', sa.String(20), nullable=False),
        sa.Column('session_index', sa.String(100), nullable=False, unique=True, index=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('ended_at', sa.DateTime(), nullable=True),
    )
    op.create_table(
        'saml_logout_flows',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('token_hash', sa.String(128), nullable=False, unique=True, index=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=True),
        sa.Column('origin_app_id', sa.Integer(), nullable=True),
        sa.Column('origin_request_id', sa.String(200), nullable=False),
        sa.Column('origin_relay_state', sa.String(1024), nullable=False),
        sa.Column('pending', sa.JSON(), nullable=False),
        sa.Column('current_app_id', sa.Integer(), nullable=True),
        sa.Column('current_request_id', sa.String(100), nullable=False, index=True),
        sa.Column('notified', sa.JSON(), nullable=False),
        sa.Column('failed', sa.JSON(), nullable=False),
        sa.Column('partial', sa.Boolean(), nullable=False),
        sa.Column('done', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
    )


def downgrade():
    op.drop_table('saml_logout_flows')
    op.drop_table('saml_sessions')
    with op.batch_alter_table('saml_apps') as b:
        for c in ('slo_binding', 'slo_url', 'require_signed_requests', 'sp_cert'):
            b.drop_column(c)
