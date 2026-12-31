"""PostgreSQL migration lifecycle for the destination grant expiry revision.

Runs in its own database, created for this test. The CI database is never changed.
The test runs alembic as a subprocess, because the revisions read their connection
from the environment. It asserts the revision and the data after each step.

Chain: upgrade head -> downgrade refused while an active grant exists -> revoke ->
downgrade -> upgrade head. Audit rows must survive every step.
"""

import os
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from onyx.db.engine.sql_engine import build_connection_string

BACKEND = Path(__file__).resolve().parents[2]
HEAD = "d6a2e9b04f15"
PREVIOUS = "e8b3c1a04d27"
TIMEOUT_S = 900


def _admin_engine():
    return create_engine(
        build_connection_string(db_api="psycopg2", db="postgres"),
        isolation_level="AUTOCOMMIT",
    )


def _alembic(db_name: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "POSTGRES_DB": db_name}
    return subprocess.run(
        ["alembic", *args],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_S,
        check=False,
    )


def _current(db_name: str) -> str:
    result = _alembic(db_name, "current")
    assert result.returncode == 0, result.stderr
    return result.stdout.split()[0]


@pytest.fixture
def migration_db() -> str:
    name = f"hnydaqd_mig_{uuid.uuid4().hex[:12]}"
    admin = _admin_engine()
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield name
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_upgrade_downgrade_upgrade_keeps_grants_and_audit(migration_db: str) -> None:
    up = _alembic(migration_db, "upgrade", "head")
    assert up.returncode == 0, up.stderr
    assert _current(migration_db) == HEAD

    engine = create_engine(build_connection_string(db_api="psycopg2", db=migration_db))
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO hnydaqd_destination_authorization "
                    "(tenant_id, provider, endpoint, purpose, max_level, reason, "
                    "created_by, created_at, expires_at) VALUES "
                    "('t1', 'mcp', 'https://a.example.test', 'tool', 'INTERNAL', "
                    "'migration test', gen_random_uuid(), now(), now() + interval '30 days')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO hnydaqd_trust_audit "
                    "(occurred_at, actor_kind, operation, target_table, target_id, detail) "
                    "VALUES (now(), 'system', 'migration.test', 'x', 'x', '{}')"
                )
            )
        with engine.connect() as conn:
            audit_before = conn.execute(
                text("SELECT count(*) FROM hnydaqd_trust_audit")
            ).scalar_one()

        # An active grant must block the downgrade, and nothing may change.
        refused = _alembic(migration_db, "downgrade", "-1")
        assert refused.returncode != 0
        assert "Refusing to drop destination grant expiry" in (
            refused.stderr + refused.stdout
        )
        assert _current(migration_db) == HEAD
        with engine.connect() as conn:
            expiry = conn.execute(
                text(
                    "SELECT expires_at FROM hnydaqd_destination_authorization "
                    "WHERE tenant_id = 't1'"
                )
            ).scalar_one()
        assert expiry is not None

        # Revoke the grant, then the downgrade may run.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE hnydaqd_destination_authorization SET revoked_at = now() "
                    "WHERE tenant_id = 't1'"
                )
            )
        down = _alembic(migration_db, "downgrade", "-1")
        assert down.returncode == 0, down.stderr
        assert _current(migration_db) == PREVIOUS
        with engine.connect() as conn:
            column = conn.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_name = 'hnydaqd_destination_authorization' "
                    "AND column_name = 'expires_at'"
                )
            ).scalar_one()
            audit_after_down = conn.execute(
                text("SELECT count(*) FROM hnydaqd_trust_audit")
            ).scalar_one()
        assert column == 0
        assert audit_after_down == audit_before

        up_again = _alembic(migration_db, "upgrade", "head")
        assert up_again.returncode == 0, up_again.stderr
        assert _current(migration_db) == HEAD
        with engine.connect() as conn:
            kept = conn.execute(
                text(
                    "SELECT count(*), count(revoked_at), count(expires_at) "
                    "FROM hnydaqd_destination_authorization WHERE tenant_id = 't1'"
                )
            ).one()
            audit_final = conn.execute(
                text("SELECT count(*) FROM hnydaqd_trust_audit")
            ).scalar_one()
        # The grant row survives. Its expiry was dropped by the downgrade and is now
        # NULL, so the runtime refuses it until it is granted again.
        assert kept == (1, 1, 0)
        assert audit_final == audit_before
    finally:
        engine.dispose()
