"""add public_chat_sessions table

Revision ID: b2c3d4e5f6a1
Revises: a1b2c3d4e5f6
Create Date: 2026-07-06
"""
from alembic import op
import sqlalchemy as sa

revision = 'b2c3d4e5f6a1'
down_revision = 'a1b2c3d4e5f6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'public_chat_sessions',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=False),
        sa.Column('page', sa.String(64), nullable=True),
        sa.Column('messages', sa.JSON(), nullable=True),
        sa.Column('message_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('last_message_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('session_id', name='uq_public_chat_session_id'),
    )
    op.create_index('ix_public_chat_sessions_session_id', 'public_chat_sessions', ['session_id'])
    op.create_index('ix_public_chat_sessions_last_message_at', 'public_chat_sessions', ['last_message_at'])


def downgrade() -> None:
    op.drop_index('ix_public_chat_sessions_last_message_at', 'public_chat_sessions')
    op.drop_index('ix_public_chat_sessions_session_id', 'public_chat_sessions')
    op.drop_table('public_chat_sessions')
