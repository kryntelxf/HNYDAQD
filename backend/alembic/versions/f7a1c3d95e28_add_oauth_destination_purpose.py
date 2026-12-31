"""add oauth purpose to destination authorization

Widens the purpose check so a grant can cover OAuth provider communication.
No row is inserted, promoted, or backfilled. A TOOL or other grant never covers
OAuth traffic.

Downgrade stops when an 'oauth' grant exists. Dropping those rows would erase
authorization history, so an operator must remove them first.

Revision ID: f7a1c3d95e28
Revises: d6a2e9b04f15
Create Date: 2026-12-31 00:00:03.000000

"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "f7a1c3d95e28"
down_revision = "d6a2e9b04f15"
branch_labels = None
depends_on = None

_TABLE = "hnydaqd_destination_authorization"
_CONSTRAINT = "ck_hnydaqd_destination_auth_purpose"


def upgrade() -> None:
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "purpose IN ('embedding','generation','tool','oauth')",
    )


def downgrade() -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE} WHERE purpose = 'oauth') THEN
                RAISE EXCEPTION 'Remove OAuth destination grants before downgrade';
            END IF;
        END $$;
        """
    )
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "purpose IN ('embedding','generation','tool')",
    )
