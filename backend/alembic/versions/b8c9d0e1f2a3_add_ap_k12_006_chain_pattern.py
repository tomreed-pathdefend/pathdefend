"""add AP-K12-006 two-stage chain pattern

Revision ID: b8c9d0e1f2a3
Revises: f5a6b7c8d9e0
Create Date: 2026-07-12
"""
from alembic import op
import uuid
from datetime import datetime

revision = 'b8c9d0e1f2a3'
down_revision = 'f5a6b7c8d9e0'
branch_labels = None
depends_on = None


def upgrade() -> None:
    now = datetime.utcnow().isoformat()
    op.execute(f"""
        INSERT INTO attack_patterns (id, pattern_id, industry, name, description, cypher_variant, enabled, created_at)
        VALUES (
            '{uuid.uuid4()}',
            'AP-K12-006',
            'k12',
            'Two-Stage Compromise Chain (Pivot to Secondary Target)',
            'An initial critical node (e.g. domain controller) is used as a launch point to reach a second critical target (e.g. SIS or database). Models post-DC-compromise lateral movement.',
            6,
            true,
            '{now}'
        )
        ON CONFLICT (pattern_id) DO NOTHING
    """)


def downgrade() -> None:
    op.execute("DELETE FROM attack_patterns WHERE pattern_id = 'AP-K12-006'")
