"""add hnydaqd release state columns

Add nullable release-state columns for HNYDAQD protected context:
chat_message.protection_class and chat_message.release_status, and
chat_response_checkpoint.execution_epoch. Existing rows stay NULL, which the
application reads as unknown. No backfill, no CHECK constraint, no default.

Revision ID: f244726fb59c
Revises: ff11c4042c42
Create Date: 2026-12-29 00:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "f244726fb59c"
down_revision = "ff11c4042c42"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "chat_message",
        sa.Column("protection_class", sa.String(length=19), nullable=True),
    )
    op.add_column(
        "chat_message",
        sa.Column("release_status", sa.String(length=9), nullable=True),
    )
    op.add_column(
        "chat_response_checkpoint",
        sa.Column("execution_epoch", sa.BigInteger(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("chat_response_checkpoint", "execution_epoch")
    op.drop_column("chat_message", "release_status")
    op.drop_column("chat_message", "protection_class")
