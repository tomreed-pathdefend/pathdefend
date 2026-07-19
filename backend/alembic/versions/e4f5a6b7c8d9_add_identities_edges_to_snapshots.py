"""add identities_total and edges_total to daily_snapshots

Revision ID: e4f5a6b7c8d9
Revises: d3e4f5a6b7c8
Create Date: 2026-07-07
"""
from alembic import op
import sqlalchemy as sa

revision = 'e4f5a6b7c8d9'
down_revision = 'd3e4f5a6b7c8'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('daily_snapshots',
        sa.Column('identities_total', sa.Integer(), nullable=False, server_default='0'))
    op.add_column('daily_snapshots',
        sa.Column('edges_total', sa.Integer(), nullable=False, server_default='0'))


def downgrade() -> None:
    op.drop_column('daily_snapshots', 'edges_total')
    op.drop_column('daily_snapshots', 'identities_total')
