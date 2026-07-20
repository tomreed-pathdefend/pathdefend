"""add AP-K12-009, AP-K12-016, AP-K12-017 attack patterns

Revision ID: a7b8c9d0e1f2
Revises: f6a7b8c9d0e1
Create Date: 2026-07-20

AP-K12-009: Direct Database Port Access to SIS
  Cypher pattern already exists (variant 9 in attack_path_runner.py).
  Only DB row was missing — insert here to enable it.

AP-K12-016: RDP Brute Force → Remote Desktop Gateway
  New pattern: observed (non-inferred) RDP port 3389 connection to a
  critical server. Fires when Meraki/FortiGate logs show RDP traffic to
  Domain Controllers or SIS servers, indicating brute-force or
  credential-stuffing attack surface.

AP-K12-017: Over-Permissioned Service Account → Critical Server
  New pattern: Identity node with service account naming convention
  (svc.* or svc-*) holding Domain Admin or equivalent group membership
  and therefore holding HAS_ACCESS to critical servers. Common K-12 risk —
  backup service accounts routinely placed in Domain Admins.
"""
from alembic import op
import uuid
from datetime import datetime

revision = 'a7b8c9d0e1f2'
down_revision = 'f6a7b8c9d0e1'
branch_labels = None
depends_on = None


def upgrade() -> None:
    now = datetime.utcnow().isoformat()
    op.execute(f"""
        INSERT INTO attack_patterns (id, pattern_id, industry, name, description, cypher_variant, enabled, created_at)
        VALUES
        (
            '{uuid.uuid4()}',
            'AP-K12-009',
            'k12',
            'Direct Database Port Access to SIS',
            'Observed non-inferred network connection on a SQL port (1433/3306/5432/1521) directly to a critical server. Bypasses all application-layer controls — attacker can query the student records database without going through the SIS web tier.',
            9,
            true,
            '{now}'
        ),
        (
            '{uuid.uuid4()}',
            'AP-K12-016',
            'k12',
            'RDP Brute Force \u2192 Remote Desktop Gateway',
            'Observed RDP (port 3389) connection to a critical server from a non-privileged host, correlated with brute-force or credential-stuffing activity. Remote Desktop is a common initial foothold for ransomware operators targeting school districts.',
            10,
            true,
            '{now}'
        ),
        (
            '{uuid.uuid4()}',
            'AP-K12-017',
            'k12',
            'Over-Permissioned Service Account \u2192 Critical Server',
            'Service account (svc.* naming) with Domain Admin or equivalent group membership has implicit access to all critical servers. A compromised backup or integration service account grants domain-wide access — common misconfiguration in K-12 environments.',
            11,
            true,
            '{now}'
        )
        ON CONFLICT (pattern_id) DO NOTHING
    """)


def downgrade() -> None:
    op.execute("""
        DELETE FROM attack_patterns
        WHERE pattern_id IN ('AP-K12-009', 'AP-K12-016', 'AP-K12-017')
    """)
