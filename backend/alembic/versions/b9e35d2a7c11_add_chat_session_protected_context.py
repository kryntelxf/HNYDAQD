"""add chat session protected context

Add chat_session.protected_context. Existing rows get false, so legacy sessions
keep their current behavior. Sessions created after this revision are set to
true by application code. No backfill and no CHECK constraint.

Revision ID: b9e35d2a7c11
Revises: f244726fb59c
Create Date: 2026-12-29 00:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "b9e35d2a7c11"
down_revision = "f244726fb59c"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "chat_session",
        sa.Column(
            "protected_context",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
    )


def downgrade() -> None:
    op.drop_column("chat_session", "protected_context")
