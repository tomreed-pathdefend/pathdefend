"""add tenant_alerts table

Revision ID: a1b2c3d4e5f6
Revises: f1a2b3c4d5e6
Create Date: 2026-07-03
"""
from alembic import op
import sqlalchemy as sa

revision = 'a1b2c3d4e5f6'
down_revision = 'f1a2b3c4d5e6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'tenant_alerts',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('scan_id', sa.String(), nullable=True),
        sa.Column('asset_raw_id', sa.String(512), nullable=False),
        sa.Column('asset_ip', sa.String(64), nullable=True),
        sa.Column('asset_name', sa.String(512), nullable=True),
        sa.Column('mitre_technique', sa.String(32), nullable=False),
        sa.Column('category', sa.String(255), nullable=True),
        sa.Column('severity', sa.String(32), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=True),
        sa.Column('provider', sa.String(64), nullable=True),
        sa.Column('first_seen_at', sa.DateTime(), nullable=True),
        sa.Column('last_seen_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_tenant_alerts_tenant_id', 'tenant_alerts', ['tenant_id'])
    op.create_index('ix_tenant_alerts_mitre_technique', 'tenant_alerts', ['mitre_technique'])
    op.create_index('ix_tenant_alerts_severity', 'tenant_alerts', ['severity'])


def downgrade() -> None:
    op.drop_index('ix_tenant_alerts_severity', table_name='tenant_alerts')
    op.drop_index('ix_tenant_alerts_mitre_technique', table_name='tenant_alerts')
    op.drop_index('ix_tenant_alerts_tenant_id', table_name='tenant_alerts')
    op.drop_table('tenant_alerts')
