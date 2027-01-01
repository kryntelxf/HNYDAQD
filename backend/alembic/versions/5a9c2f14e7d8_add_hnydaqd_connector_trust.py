"""add hnydaqd connector trust, destination authorization, and audit

Creates four empty tables and widens permission_grant.permission so the new
HNYDAQD permission names fit. No row is inserted, promoted, or backfilled.
Existing documents keep their current classification handling.

hnydaqd_trust_audit rejects UPDATE, DELETE, and TRUNCATE with a trigger.

Downgrade drops the new tables and the trigger function. The widened column
stays wide: narrowing it again could truncate values and is not done
automatically.

Revision ID: 5a9c2f14e7d8
Revises: b9e35d2a7c11
Create Date: 2026-12-31 00:00:01.000000

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "5a9c2f14e7d8"
down_revision = "b9e35d2a7c11"
branch_labels = None
depends_on = None

_LEVELS = "'PUBLIC','INTERNAL','CONFIDENTIAL','HIGHLY_CONFIDENTIAL','RAW_SECRET'"


def upgrade() -> None:
    op.alter_column(
        "permission_grant",
        "permission",
        existing_nullable=False,
        type_=sa.String(length=64),
    )

    op.create_table(
        "hnydaqd_connector_trust",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cc_pair_id", sa.Integer(), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("max_level", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("revoked_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            f"max_level IN ({_LEVELS})",
            name="ck_hnydaqd_connector_trust_level",
        ),
        sa.ForeignKeyConstraint(
            ["cc_pair_id"],
            ["connector_credential_pair.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_hnydaqd_connector_trust_active_pair",
        "hnydaqd_connector_trust",
        ["cc_pair_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "hnydaqd_destination_authorization",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("endpoint", sa.String(length=512), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("max_level", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("revoked_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            f"max_level IN ({_LEVELS})",
            name="ck_hnydaqd_destination_auth_level",
        ),
        sa.CheckConstraint(
            "purpose IN ('embedding','generation')",
            name="ck_hnydaqd_destination_auth_purpose",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_hnydaqd_destination_auth_active",
        "hnydaqd_destination_authorization",
        ["tenant_id", "provider", "endpoint", "purpose"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "hnydaqd_trust_audit",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_kind", sa.String(length=32), nullable=False),
        sa.Column("operation", sa.String(length=64), nullable=False),
        sa.Column("target_table", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("detail", postgresql.JSONB(), nullable=False),
        sa.CheckConstraint(
            "actor_kind IN ('user','anonymous','offline_recovery','system')"
            " AND (actor_kind <> 'user' OR actor_user_id IS NOT NULL)",
            name="ck_hnydaqd_trust_audit_actor",
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION hnydaqd_trust_audit_block_change()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'hnydaqd_trust_audit is append-only';
            END;
            $$
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER hnydaqd_trust_audit_no_update_delete
            BEFORE UPDATE OR DELETE ON hnydaqd_trust_audit
            FOR EACH ROW EXECUTE FUNCTION hnydaqd_trust_audit_block_change()
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER hnydaqd_trust_audit_no_truncate
            BEFORE TRUNCATE ON hnydaqd_trust_audit
            FOR EACH STATEMENT EXECUTE FUNCTION hnydaqd_trust_audit_block_change()
            """
        )
    )

    op.create_table(
        "hnydaqd_permission_assignment",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("granted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("granted_via", sa.String(length=32), nullable=False),
        sa.Column(
            "granted_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("revoked_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "permission IN ('hnydaqd.connector_trust.read',"
            " 'hnydaqd.connector_trust.manage',"
            " 'hnydaqd.destination_authorization.manage')",
            name="ck_hnydaqd_permission_assignment_permission",
        ),
        sa.CheckConstraint(
            "granted_via IN ('user','offline_recovery')"
            " AND ((granted_via = 'user') = (granted_by IS NOT NULL))",
            name="ck_hnydaqd_permission_assignment_grantor",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_hnydaqd_permission_assignment_active",
        "hnydaqd_permission_assignment",
        ["user_id", "permission"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    # Per-permission guard row. Every path that can remove an active holder locks it
    # first: the service, the row trigger below for direct SQL, and emergency recovery.
    # The row lives in the tenant schema, so the lock is tenant-scoped.
    op.create_table(
        "hnydaqd_permission_guard",
        sa.Column("permission", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "permission IN ('hnydaqd.connector_trust.read',"
            " 'hnydaqd.connector_trust.manage',"
            " 'hnydaqd.destination_authorization.manage')",
            name="ck_hnydaqd_permission_guard_permission",
        ),
        sa.PrimaryKeyConstraint("permission"),
    )
    # Functions reference tables through TG_TABLE_SCHEMA, not a bare name. A bare name
    # would resolve through the caller's search_path, which tenant sessions do not set.
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION hnydaqd_holder_row_guard() RETURNS trigger
            LANGUAGE plpgsql AS $$
            BEGIN
              IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL
                 AND (NEW.user_id <> OLD.user_id OR NEW.permission <> OLD.permission) THEN
                RAISE EXCEPTION 'identity of an active holder cannot change'
                  USING ERRCODE = 'check_violation';
              END IF;
              IF (TG_OP = 'DELETE' AND OLD.revoked_at IS NULL)
                 OR (TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) THEN
                EXECUTE format(
                  'INSERT INTO %I.hnydaqd_permission_guard (permission) VALUES ($1)'
                  ' ON CONFLICT (permission) DO NOTHING', TG_TABLE_SCHEMA)
                  USING OLD.permission;
                EXECUTE format(
                  'SELECT permission FROM %I.hnydaqd_permission_guard'
                  ' WHERE permission = $1 FOR UPDATE', TG_TABLE_SCHEMA)
                  USING OLD.permission;
              END IF;
              IF TG_OP = 'DELETE' THEN
                RETURN OLD;
              END IF;
              RETURN NEW;
            END
            $$;
            """
        )
    )
    # Runs after the statement, so it sees every row the statement changed. It also sees
    # committed state, because the row trigger above already holds the guard lock.
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION hnydaqd_holder_statement_guard() RETURNS trigger
            LANGUAGE plpgsql AS $$
            DECLARE
              affected RECORD;
              still_held boolean;
            BEGIN
              FOR affected IN
                SELECT DISTINCT permission FROM old_rows WHERE revoked_at IS NULL
              LOOP
                EXECUTE format(
                  'SELECT EXISTS (SELECT 1 FROM %I.hnydaqd_permission_assignment'
                  ' WHERE permission = $1 AND revoked_at IS NULL)', TG_TABLE_SCHEMA)
                  INTO still_held USING affected.permission;
                IF NOT still_held THEN
                  RAISE EXCEPTION 'last active holder cannot be revoked'
                    USING ERRCODE = 'check_violation';
                END IF;
              END LOOP;
              RETURN NULL;
            END
            $$;
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION hnydaqd_block_truncate() RETURNS trigger
            LANGUAGE plpgsql AS $$
            BEGIN
              RAISE EXCEPTION 'TRUNCATE is refused for HNYDAQD permission tables'
                USING ERRCODE = 'check_violation';
            END
            $$;
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER hnydaqd_holder_row_guard_trg"
            " BEFORE UPDATE OR DELETE ON hnydaqd_permission_assignment"
            " FOR EACH ROW EXECUTE FUNCTION hnydaqd_holder_row_guard()"
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER hnydaqd_holder_update_statement_trg"
            " AFTER UPDATE ON hnydaqd_permission_assignment"
            " REFERENCING OLD TABLE AS old_rows"
            " FOR EACH STATEMENT EXECUTE FUNCTION hnydaqd_holder_statement_guard()"
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER hnydaqd_holder_delete_statement_trg"
            " AFTER DELETE ON hnydaqd_permission_assignment"
            " REFERENCING OLD TABLE AS old_rows"
            " FOR EACH STATEMENT EXECUTE FUNCTION hnydaqd_holder_statement_guard()"
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER hnydaqd_holder_no_truncate_trg"
            " BEFORE TRUNCATE ON hnydaqd_permission_assignment"
            " FOR EACH STATEMENT EXECUTE FUNCTION hnydaqd_block_truncate()"
        )
    )


def downgrade() -> None:
    # Audit history is the evidence of trust changes. Refuse to drop it silently.
    audit_rows = (
        op.get_bind()
        .execute(sa.text("SELECT count(*) FROM hnydaqd_trust_audit"))
        .scalar()
    )
    if audit_rows:
        raise RuntimeError(
            "Refusing to downgrade: hnydaqd_trust_audit contains audit rows. "
            "Export them before dropping the table."
        )
    op.drop_index(
        "uq_hnydaqd_permission_assignment_active",
        table_name="hnydaqd_permission_assignment",
    )
    op.drop_table("hnydaqd_permission_assignment")
    op.drop_table("hnydaqd_permission_guard")
    op.execute(sa.text("DROP FUNCTION IF EXISTS hnydaqd_holder_row_guard()"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS hnydaqd_holder_statement_guard()"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS hnydaqd_block_truncate()"))
    op.execute(
        sa.text(
            "DROP TRIGGER IF EXISTS hnydaqd_trust_audit_no_truncate ON hnydaqd_trust_audit"
        )
    )
    op.execute(
        sa.text(
            "DROP TRIGGER IF EXISTS hnydaqd_trust_audit_no_update_delete"
            " ON hnydaqd_trust_audit"
        )
    )
    op.execute(sa.text("DROP FUNCTION IF EXISTS hnydaqd_trust_audit_block_change()"))
    op.drop_table("hnydaqd_trust_audit")
    op.drop_index(
        "uq_hnydaqd_destination_auth_active",
        table_name="hnydaqd_destination_authorization",
    )
    op.drop_table("hnydaqd_destination_authorization")
    op.drop_index(
        "uq_hnydaqd_connector_trust_active_pair",
        table_name="hnydaqd_connector_trust",
    )
    op.drop_table("hnydaqd_connector_trust")
