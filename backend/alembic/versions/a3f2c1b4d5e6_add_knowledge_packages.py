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
    # Use raw SQL so the migration is idempotent — safe to re-run
    op.execute("""
        CREATE TABLE IF NOT EXISTS knowledge_packages (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            generated_at TIMESTAMPTZ NOT NULL,
            received_at TIMESTAMPTZ NOT NULL,
            local_stack_version VARCHAR(20) NOT NULL DEFAULT '1.0.0',
            node_count INTEGER NOT NULL DEFAULT 0,
            edge_count INTEGER NOT NULL DEFAULT 0,
            internet_facing_count INTEGER NOT NULL DEFAULT 0,
            node_type_distribution JSONB NOT NULL DEFAULT '{}',
            edge_type_distribution JSONB NOT NULL DEFAULT '{}',
            attack_patterns JSONB NOT NULL DEFAULT '[]',
            mitre_techniques JSONB NOT NULL DEFAULT '[]',
            cves JSONB NOT NULL DEFAULT '[]',
            technology_stack JSONB NOT NULL DEFAULT '[]',
            risk_features JSONB NOT NULL DEFAULT '{}',
            derived_context JSONB NOT NULL DEFAULT '{}'
        )
    """)
    op.execute("""
        CREATE INDEX IF NOT EXISTS ix_knowledge_packages_tenant_id
        ON knowledge_packages (tenant_id)
    """)


def downgrade():
    op.execute("DROP INDEX IF EXISTS ix_knowledge_packages_tenant_id")
    op.execute("DROP TABLE IF EXISTS knowledge_packages")
