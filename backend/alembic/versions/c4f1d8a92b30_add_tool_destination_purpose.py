"""add tool purpose to destination authorization

Widens the purpose check so a grant can cover external tool transmission.
No row is inserted, promoted, or backfilled. A grant for another purpose
never covers tool transmission.

Downgrade stops when a 'tool' grant exists. Dropping those rows would erase
authorization history, so an operator must remove them first.

Revision ID: c4f1d8a92b30
Revises: 5a9c2f14e7d8
Create Date: 2026-12-31 00:00:02.000000

"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "c4f1d8a92b30"
down_revision = "5a9c2f14e7d8"
branch_labels = None
depends_on = None

_TABLE = "hnydaqd_destination_authorization"
_CONSTRAINT = "ck_hnydaqd_destination_auth_purpose"


def upgrade() -> None:
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "purpose IN ('embedding','generation','tool')",
    )


def downgrade() -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE} WHERE purpose = 'tool') THEN
                RAISE EXCEPTION 'Remove tool destination grants before downgrade';
            END IF;
        END $$;
        """
    )
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "purpose IN ('embedding','generation')",
    )
