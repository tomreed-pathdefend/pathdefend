"""add scan_date to scans

Revision ID: d3e4f5a6b7c8
Revises: c2d3e4f5a6b7
Down revision: c2d3e4f5a6b7
Create Date: 2026-07-07

scan_date: optional date representing the data date of the scan (sim time for
AI tenants, null for real tenants who use created_at instead).
"""
from alembic import op
import sqlalchemy as sa

revision = "d3e4f5a6b7c8"
down_revision = "c2d3e4f5a6b7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("scan_date", sa.Date(), nullable=True))
    op.create_index("ix_scans_tenant_scan_date", "scans", ["tenant_id", "scan_date"])


def downgrade() -> None:
    op.drop_index("ix_scans_tenant_scan_date", table_name="scans")
    op.drop_column("scans", "scan_date")
