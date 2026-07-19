"""add upload and template to cloudprovider enum

Revision ID: d2e3f4a5b6c7
Revises: c1d2e3f4a5b6
Create Date: 2026-06-27
"""
from alembic import op

revision = 'd2e3f4a5b6c7'
down_revision = 'c1d2e3f4a5b6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TYPE cloudprovider ADD VALUE IF NOT EXISTS 'upload'")
    op.execute("ALTER TYPE cloudprovider ADD VALUE IF NOT EXISTS 'template'")


def downgrade() -> None:
    # PostgreSQL does not support removing enum values
    pass
