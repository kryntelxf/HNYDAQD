"""add credential purpose to destination authorization

Widens the purpose check so a grant can cover credentials sent to an MCP server.
No row is inserted, promoted, or backfilled. TOOL and OAUTH grants never cover
credential transmission.

Downgrade stops when a 'credential' grant exists. Dropping those rows would erase
authorization history, so an operator must remove them first.

Revision ID: a9c2e7f41b06
Revises: f7a1c3d95e28
Create Date: 2026-12-31 00:00:04.000000

"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "a9c2e7f41b06"
down_revision = "f7a1c3d95e28"
branch_labels = None
depends_on = None

_TABLE = "hnydaqd_destination_authorization"
_CONSTRAINT = "ck_hnydaqd_destination_auth_purpose"


def upgrade() -> None:
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "purpose IN ('embedding','generation','tool','oauth','credential')",
    )


def downgrade() -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE} WHERE purpose = 'credential') THEN
                RAISE EXCEPTION 'Remove credential destination grants before downgrade';
            END IF;
        END $$;
        """
    )
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "purpose IN ('embedding','generation','tool','oauth')",
    )
