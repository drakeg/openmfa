"""sprint4: SAML 2.0 identity provider

Revision ID: 0005
Revises: 0004
"""
import sqlalchemy as sa
from alembic import op

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'saml_apps',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(150), nullable=False),
        sa.Column('entity_id', sa.String(500), nullable=False),
        sa.Column('acs_url', sa.String(1000), nullable=False),
        sa.Column('nameid_format', sa.String(20), nullable=False),
        sa.Column('sign_response', sa.Boolean(), nullable=False),
        sa.Column('group_ids', sa.JSON(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_saml_apps_entity_id', 'saml_apps', ['entity_id'], unique=True)


def downgrade():
    op.drop_index('ix_saml_apps_entity_id', table_name='saml_apps')
    op.drop_table('saml_apps')
