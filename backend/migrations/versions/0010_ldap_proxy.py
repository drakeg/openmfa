"""sprint7: LDAP proxy apps

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op

revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'ldap_apps',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('description', sa.String(300), nullable=False, server_default=''),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('allowed_networks', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('directory_id', sa.Integer(), sa.ForeignKey('directories.id', ondelete='SET NULL'), nullable=True),
        sa.Column('policy_id', sa.Integer(), sa.ForeignKey('policies.id', ondelete='SET NULL'), nullable=True),
        sa.Column('group_ids', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('mfa_mode', sa.String(20), nullable=False, server_default='append_or_push'),
        sa.Column('service_account_dns', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('require_tls', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('allow_search', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('allow_user_search', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('search_base_dn', sa.String(500), nullable=False, server_default=''),
        sa.Column('max_search_results', sa.Integer(), nullable=False, server_default='1000'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(), nullable=True),
        sa.UniqueConstraint('name', name='uq_ldap_apps_name'),
    )


def downgrade():
    op.drop_table('ldap_apps')
