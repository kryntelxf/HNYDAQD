"""add expiry to destination authorization

Adds a nullable expires_at column. No row is inserted or backfilled. A grant with a
NULL expiry is refused at runtime, so an existing grant must be granted again with an
expiry before it permits anything.

Downgrade drops the expiry column. It refuses while any active grant exists, because
dropping the column would turn those grants into grants that never expire.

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
    active = (
        op.get_bind()
        .execute(sa.text(f"SELECT count(*) FROM {_TABLE} WHERE revoked_at IS NULL"))
        .scalar_one()
    )
    if active:
        raise RuntimeError(
            f"Refusing to drop destination grant expiry: {active} active grant(s) "
            "exist. Revoke them first."
        )
    op.drop_column(_TABLE, "expires_at")
