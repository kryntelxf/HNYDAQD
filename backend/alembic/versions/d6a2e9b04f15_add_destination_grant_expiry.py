"""add expiry to destination authorization

Adds a nullable expires_at column. Existing grants keep NULL, which means no expiry,
so no row changes meaning. No row is inserted or backfilled.

Revision ID: d6a2e9b04f15
Revises: e8b3c1a04d27
Create Date: 2026-12-31 00:00:03.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "d6a2e9b04f15"
down_revision = "e8b3c1a04d27"
branch_labels = None
depends_on = None

_TABLE = "hnydaqd_destination_authorization"


def upgrade() -> None:
    op.add_column(
        _TABLE,
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column(_TABLE, "expires_at")
