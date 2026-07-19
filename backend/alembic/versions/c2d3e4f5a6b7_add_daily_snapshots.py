"""add daily_snapshots table

Revision ID: c2d3e4f5a6b7
Revises: b2c3d4e5f6a1
Create Date: 2026-07-06
"""
from alembic import op
import sqlalchemy as sa

revision = 'c2d3e4f5a6b7'
down_revision = 'b2c3d4e5f6a1'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'daily_snapshots',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('snapshot_date', sa.Date(), nullable=False),
        sa.Column('scan_ids', sa.JSON(), nullable=True),
        sa.Column('scan_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('assets_total', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('vulnerabilities_total', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('alerts_total', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('connections_total', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('risk_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('parse_errors', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('attack_paths', sa.JSON(), nullable=True),
        sa.Column('attack_path_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('new_paths', sa.JSON(), nullable=True),
        sa.Column('resolved_paths', sa.JSON(), nullable=True),
        sa.Column('new_assets', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'snapshot_date', name='uq_daily_snapshot_tenant_date'),
    )
    op.create_index(
        'ix_daily_snapshots_tenant_date',
        'daily_snapshots',
        ['tenant_id', sa.text('snapshot_date DESC')],
    )


def downgrade() -> None:
    op.drop_index('ix_daily_snapshots_tenant_date', 'daily_snapshots')
    op.drop_table('daily_snapshots')
