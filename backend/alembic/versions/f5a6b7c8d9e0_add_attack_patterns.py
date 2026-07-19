"""add attack_patterns table

Revision ID: f5a6b7c8d9e0
Revises: e4f5a6b7c8d9
Create Date: 2026-07-12
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
import uuid
from datetime import datetime

revision = 'f5a6b7c8d9e0'
down_revision = 'e4f5a6b7c8d9'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'attack_patterns',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('pattern_id', sa.String(), nullable=False),
        sa.Column('industry', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.String(), nullable=True),
        sa.Column('cypher_variant', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.text('NOW()')),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('pattern_id', name='uq_attack_patterns_pattern_id'),
    )
    op.create_index('ix_attack_patterns_industry', 'attack_patterns', ['industry'])
    op.create_index('ix_attack_patterns_enabled', 'attack_patterns', ['enabled'])

    # Seed K-12 patterns
    now = datetime.utcnow().isoformat()
    op.execute(f"""
        INSERT INTO attack_patterns (id, pattern_id, industry, name, description, cypher_variant, enabled, created_at) VALUES
        ('{uuid.uuid4()}', 'AP-K12-001', 'k12', 'Staff Phishing → AD → FERPA Data Breach',
         'Internet-facing endpoint compromised via phishing; attacker laterally moves to AD then to student records database.',
         1, true, '{now}'),
        ('{uuid.uuid4()}', 'AP-K12-002', 'k12', 'Vendor VPN → Ransomware (PowerSchool-style)',
         'Vendor or staff remote access (VPN/RDP gateway) exploited to reach critical infrastructure, enabling ransomware deployment.',
         1, true, '{now}'),
        ('{uuid.uuid4()}', 'AP-K12-003', 'k12', 'Unpatched SIS → Direct Database Dump',
         'Internet-facing Student Information System server exploited via known CVE; attacker dumps student FERPA data directly.',
         1, true, '{now}'),
        ('{uuid.uuid4()}', 'AP-K12-004', 'k12', 'Student Device → Administrative Network Pivot',
         'Student-controlled device on flat network pivots to administrative VLAN; reaches domain controller or data servers.',
         2, true, '{now}'),
        ('{uuid.uuid4()}', 'AP-K12-005', 'k12', 'Compromised Staff Credential → Domain Controller',
         'Phished or leaked staff AD credential used to authenticate to domain controller via Kerberos; enables pass-the-hash, ticket attacks.',
         5, true, '{now}')
    """)


def downgrade() -> None:
    op.drop_index('ix_attack_patterns_enabled', 'attack_patterns')
    op.drop_index('ix_attack_patterns_industry', 'attack_patterns')
    op.drop_table('attack_patterns')
