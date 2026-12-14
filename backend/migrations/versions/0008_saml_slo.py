"""sprint5: SAML signed requests and single logout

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


def downgrade():
    with op.batch_alter_table('saml_apps') as b:
        for c in ('slo_binding', 'slo_url', 'require_signed_requests', 'sp_cert'):
            b.drop_column(c)
