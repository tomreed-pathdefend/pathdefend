"""rename AP-K12-005 to High-Value Server

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-07-18

"""
from alembic import op

revision = 'e5f6a7b8c9d0'
down_revision = 'd4e5f6a7b8c9'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE attack_patterns SET name = 'Compromised Staff Credential → High-Value Server' "
        "WHERE pattern_id = 'AP-K12-005'"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE attack_patterns SET name = 'Compromised Staff Credential → Domain Controller' "
        "WHERE pattern_id = 'AP-K12-005'"
    )
