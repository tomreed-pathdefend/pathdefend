"""add AP-K12-008 observed traffic pattern

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-07-20
"""
from alembic import op
import uuid
from datetime import datetime

revision = 'f6a7b8c9d0e1'
down_revision = 'e5f6a7b8c9d0'
branch_labels = None
depends_on = None


def upgrade() -> None:
    now = datetime.utcnow().isoformat()
    op.execute(f"""
        INSERT INTO attack_patterns (id, pattern_id, industry, name, description, cypher_variant, enabled, created_at)
        VALUES (
            '{uuid.uuid4()}',
            'AP-K12-008',
            'k12',
            'Student VLAN \u2192 Server VLAN (Observed Traffic)',
            'Confirmed network traffic from a student endpoint to a critical server — not just inferred subnet reachability. Flat network misconfiguration verified by real Meraki/FortiGate telemetry.',
            8,
            true,
            '{now}'
        )
        ON CONFLICT (pattern_id) DO NOTHING
    """)


def downgrade() -> None:
    op.execute("DELETE FROM attack_patterns WHERE pattern_id = 'AP-K12-008'")
