"""add knowledge_packages table

Revision ID: a3f2c1b4d5e6
Revises: 128fe3d6d623
Create Date: 2026-06-21
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = 'a3f2c1b4d5e6'
down_revision = '128fe3d6d623'
branch_labels = None
depends_on = None


def upgrade():
    op.execute("DROP TABLE IF EXISTS knowledge_packages CASCADE")
    op.create_table(
        'knowledge_packages',
        sa.Column('id', sa.String(), primary_key=True),
        sa.Column('tenant_id', sa.String(), nullable=False, index=True),
        sa.Column('generated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('local_stack_version', sa.String(20), nullable=False, server_default='1.0.0'),
        sa.Column('node_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('edge_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('internet_facing_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('node_type_distribution', JSONB(), nullable=False, server_default='{}'),
        sa.Column('edge_type_distribution', JSONB(), nullable=False, server_default='{}'),
        sa.Column('attack_patterns', JSONB(), nullable=False, server_default='[]'),
        sa.Column('mitre_techniques', JSONB(), nullable=False, server_default='[]'),
        sa.Column('cves', JSONB(), nullable=False, server_default='[]'),
        sa.Column('technology_stack', JSONB(), nullable=False, server_default='[]'),
        sa.Column('risk_features', JSONB(), nullable=False, server_default='{}'),
        sa.Column('derived_context', JSONB(), nullable=False, server_default='{}'),
    )
    op.create_index('ix_knowledge_packages_tenant_id', 'knowledge_packages', ['tenant_id'])


def downgrade():
    op.drop_index('ix_knowledge_packages_tenant_id', 'knowledge_packages')
    op.drop_table('knowledge_packages')
