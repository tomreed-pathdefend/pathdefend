"""add source_alert_id and detected_at to tenant_alerts

Revision ID: c3d4e5f6a7b8
Revises: b8c9d0e1f2a3
Create Date: 2026-07-14
"""
from alembic import op
import sqlalchemy as sa

revision = 'c3d4e5f6a7b8'
down_revision = 'b8c9d0e1f2a3'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('tenant_alerts', sa.Column('source_alert_id', sa.String(256), nullable=True))
    op.add_column('tenant_alerts', sa.Column('detected_at', sa.DateTime(), nullable=True))
    op.create_index('ix_tenant_alerts_source_alert_id', 'tenant_alerts', ['source_alert_id'])


def downgrade() -> None:
    op.drop_index('ix_tenant_alerts_source_alert_id', table_name='tenant_alerts')
    op.drop_column('tenant_alerts', 'detected_at')
    op.drop_column('tenant_alerts', 'source_alert_id')
