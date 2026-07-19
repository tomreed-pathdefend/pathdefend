"""add tenant_members table

Revision ID: c1d2e3f4a5b6
Revises: b7e4d9c2f1a3
Create Date: 2026-06-27
"""
from alembic import op
import sqlalchemy as sa

revision = 'c1d2e3f4a5b6'
down_revision = 'b7e4d9c2f1a3'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'tenant_members',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('user_sub', sa.String(255), nullable=True),
        sa.Column('email', sa.String(255), nullable=False),
        sa.Column('role', sa.Enum('owner', 'admin', 'analyst', 'viewer', name='memberrole'), nullable=False),
        sa.Column('invited_by', sa.String(255), nullable=True),
        sa.Column('status', sa.Enum('active', 'invited', 'suspended', name='memberstatus'), nullable=False, server_default='active'),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'user_sub', name='uq_tenant_user_sub'),
        sa.UniqueConstraint('tenant_id', 'email', name='uq_tenant_email'),
    )
    op.create_index('ix_tenant_members_tenant_id', 'tenant_members', ['tenant_id'])


def downgrade() -> None:
    op.drop_index('ix_tenant_members_tenant_id', table_name='tenant_members')
    op.drop_table('tenant_members')
    op.execute("DROP TYPE IF EXISTS memberrole")
    op.execute("DROP TYPE IF EXISTS memberstatus")
