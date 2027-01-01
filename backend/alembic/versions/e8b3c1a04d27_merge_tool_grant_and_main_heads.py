"""merge heads: main line and HNYDAQD tool grant line

Joins c7bf5721733e (main) and c4f1d8a92b30 (HNYDAQD). No schema change. The merge
keeps the chain at one head so `alembic upgrade head` runs.

Revision ID: e8b3c1a04d27
Revises: c7bf5721733e, c4f1d8a92b30
Create Date: 2026-12-31 00:00:02.000000

"""

# revision identifiers, used by Alembic.
revision = "e8b3c1a04d27"
down_revision = ("c7bf5721733e", "c4f1d8a92b30")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
