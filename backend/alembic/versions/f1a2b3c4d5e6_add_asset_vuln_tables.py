"""add tenant_assets and tenant_vulnerabilities tables

Revision ID: f1a2b3c4d5e6
Revises: e3f4a5b6c7d8
Create Date: 2026-07-03
"""
from alembic import op
import sqlalchemy as sa

revision = 'f1a2b3c4d5e6'
down_revision = 'e3f4a5b6c7d8'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'tenant_assets',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('scan_id', sa.String(), nullable=True),
        sa.Column('raw_id', sa.String(512), nullable=False),
        sa.Column('display_name', sa.String(512), nullable=True),
        sa.Column('asset_type', sa.String(64), nullable=True),
        sa.Column('platform', sa.String(64), nullable=True),
        sa.Column('ip_address', sa.String(64), nullable=True),
        sa.Column('fqdn', sa.String(512), nullable=True),
        sa.Column('os_version', sa.String(255), nullable=True),
        sa.Column('is_internet_facing', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('criticality', sa.String(32), nullable=True),
        sa.Column('provider', sa.String(64), nullable=True),
        sa.Column('technology_stack', sa.JSON(), nullable=True),
        sa.Column('first_seen_at', sa.DateTime(), nullable=True),
        sa.Column('last_seen_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_tenant_assets_tenant_id', 'tenant_assets', ['tenant_id'])
    op.create_index('ix_tenant_assets_ip_address', 'tenant_assets', ['ip_address'])

    op.create_table(
        'tenant_vulnerabilities',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('scan_id', sa.String(), nullable=True),
        sa.Column('asset_raw_id', sa.String(512), nullable=False),
        sa.Column('asset_ip', sa.String(64), nullable=True),
        sa.Column('asset_name', sa.String(512), nullable=True),
        sa.Column('cve', sa.String(64), nullable=False),
        sa.Column('cvss_score', sa.Float(), nullable=True),
        sa.Column('severity', sa.String(32), nullable=True),
        sa.Column('is_kev', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('name', sa.String(512), nullable=True),
        sa.Column('port', sa.Integer(), nullable=True),
        sa.Column('plugin_id', sa.String(64), nullable=True),
        sa.Column('exploitability', sa.Float(), nullable=True),
        sa.Column('provider', sa.String(64), nullable=True),
        sa.Column('first_seen_at', sa.DateTime(), nullable=True),
        sa.Column('last_seen_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_tenant_vulnerabilities_tenant_id', 'tenant_vulnerabilities', ['tenant_id'])
    op.create_index('ix_tenant_vulnerabilities_cve', 'tenant_vulnerabilities', ['cve'])


def downgrade() -> None:
    op.drop_index('ix_tenant_vulnerabilities_cve', table_name='tenant_vulnerabilities')
    op.drop_index('ix_tenant_vulnerabilities_tenant_id', table_name='tenant_vulnerabilities')
    op.drop_table('tenant_vulnerabilities')
    op.drop_index('ix_tenant_assets_ip_address', table_name='tenant_assets')
    op.drop_index('ix_tenant_assets_tenant_id', table_name='tenant_assets')
    op.drop_table('tenant_assets')
