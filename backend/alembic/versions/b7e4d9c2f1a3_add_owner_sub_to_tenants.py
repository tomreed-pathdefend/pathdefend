"""add owner_sub to tenants

Revision ID: b7e4d9c2f1a3
Revises: a3f2c1b4d5e6
Create Date: 2024-01-01 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa

revision = 'b7e4d9c2f1a3'
down_revision = 'a3f2c1b4d5e6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('tenants', sa.Column('owner_sub', sa.String(255), nullable=True, unique=True))


def downgrade() -> None:
    op.drop_column('tenants', 'owner_sub')
