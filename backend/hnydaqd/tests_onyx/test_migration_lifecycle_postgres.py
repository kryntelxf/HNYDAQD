"""PostgreSQL migration lifecycle for the destination grant revisions.

Runs in its own database, created for this test. The CI database is never changed.
The test runs alembic as a subprocess, because the revisions read their connection
from the environment. It asserts the revision and the data after each step.

Chain, with no grant row deleted:
  1. upgrade head (credential purpose)
  2. downgrade the credential revision with only a TOOL grant: allowed
  3. downgrade the OAuth revision with only a TOOL grant: allowed
  4. downgrade the expiry revision with an active TOOL grant: refused
  5. upgrade head again
  6. downgrade with an active credential grant present: refused, nothing changes
A second database checks that an OAuth grant blocks the OAuth downgrade.
Audit rows and grant rows must survive every step.
"""

import os
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from onyx.db.engine.sql_engine import build_connection_string

BACKEND = Path(__file__).resolve().parents[2]
HEAD = "a9c2e7f41b06"
BEFORE_CREDENTIAL = "f7a1c3d95e28"
BEFORE_OAUTH = "d6a2e9b04f15"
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


def _count(engine, sql: str) -> int:
    with engine.connect() as conn:
        return conn.execute(text(sql)).scalar_one()


def _insert_grant(
    engine, provider: str, endpoint: str, purpose: str, level: str
) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO hnydaqd_destination_authorization "
                "(tenant_id, provider, endpoint, purpose, max_level, reason, "
                "created_by, created_at, expires_at) VALUES "
                "('t1', :provider, :endpoint, :purpose, :level, "
                "'migration test', gen_random_uuid(), now(), "
                "now() + interval '30 days')"
            ),
            {
                "provider": provider,
                "endpoint": endpoint,
                "purpose": purpose,
                "level": level,
            },
        )


def test_downgrades_are_refused_while_grants_exist_and_data_survives(
    migration_db: str,
) -> None:
    up = _alembic(migration_db, "upgrade", "head")
    assert up.returncode == 0, up.stderr
    assert _current(migration_db) == HEAD

    engine = create_engine(build_connection_string(db_api="psycopg2", db=migration_db))
    try:
        _insert_grant(engine, "mcp", "https://a.example.test", "tool", "INTERNAL")
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO hnydaqd_trust_audit "
                    "(occurred_at, actor_kind, operation, target_table, target_id, detail) "
                    "VALUES (now(), 'system', 'migration.test', 'x', 'x', '{}')"
                )
            )
        audit_before = _count(engine, "SELECT count(*) FROM hnydaqd_trust_audit")

        # 2. Only a TOOL grant exists, so the credential purpose revision may drop.
        down_credential = _alembic(migration_db, "downgrade", "-1")
        assert down_credential.returncode == 0, down_credential.stderr
        assert _current(migration_db) == BEFORE_CREDENTIAL

        # 3. The OAuth purpose revision may drop too, with only a TOOL grant.
        down_oauth = _alembic(migration_db, "downgrade", "-1")
        assert down_oauth.returncode == 0, down_oauth.stderr
        assert _current(migration_db) == BEFORE_OAUTH
        assert (
            _count(engine, "SELECT count(*) FROM hnydaqd_trust_audit") == audit_before
        )

        # 4. An active TOOL grant blocks the expiry revision.
        refused_expiry = _alembic(migration_db, "downgrade", "-1")
        assert refused_expiry.returncode != 0
        assert "Refusing to drop destination grant expiry" in (
            refused_expiry.stderr + refused_expiry.stdout
        )
        assert _current(migration_db) == BEFORE_OAUTH

        # 5. Upgrade again. The grant and the audit history are unchanged.
        up_again = _alembic(migration_db, "upgrade", "head")
        assert up_again.returncode == 0, up_again.stderr
        assert _current(migration_db) == HEAD
        assert (
            _count(engine, "SELECT count(*) FROM hnydaqd_trust_audit") == audit_before
        )

        # 6. A credential grant blocks the credential revision, even when revoked.
        _insert_grant(
            engine, "mcp", "https://a.example.test", "credential", "RAW_SECRET"
        )
        refused_credential = _alembic(migration_db, "downgrade", "-1")
        assert refused_credential.returncode != 0
        assert "Remove credential destination grants before downgrade" in (
            refused_credential.stderr + refused_credential.stdout
        )
        assert _current(migration_db) == HEAD
        assert (
            _count(
                engine,
                "SELECT count(*) FROM hnydaqd_destination_authorization "
                "WHERE purpose = 'credential'",
            )
            == 1
        )
        assert (
            _count(engine, "SELECT count(*) FROM hnydaqd_trust_audit") == audit_before
        )
        assert (
            _count(
                engine,
                "SELECT count(*) FROM hnydaqd_destination_authorization "
                "WHERE purpose = 'tool'",
            )
            == 1
        )
    finally:
        engine.dispose()


def test_oauth_grant_blocks_oauth_downgrade_after_credential_revision(
    migration_db: str,
) -> None:
    up = _alembic(migration_db, "upgrade", "head")
    assert up.returncode == 0, up.stderr

    engine = create_engine(build_connection_string(db_api="psycopg2", db=migration_db))
    try:
        _insert_grant(
            engine, "oauth", "https://auth.example.test/token", "oauth", "RAW_SECRET"
        )
        down_credential = _alembic(migration_db, "downgrade", "-1")
        assert down_credential.returncode == 0, down_credential.stderr
        assert _current(migration_db) == BEFORE_CREDENTIAL

        refused_oauth = _alembic(migration_db, "downgrade", "-1")
        assert refused_oauth.returncode != 0
        assert "Remove OAuth destination grants before downgrade" in (
            refused_oauth.stderr + refused_oauth.stdout
        )
        assert _current(migration_db) == BEFORE_CREDENTIAL
        assert (
            _count(
                engine,
                "SELECT count(*) FROM hnydaqd_destination_authorization "
                "WHERE purpose = 'oauth'",
            )
            == 1
        )
    finally:
        engine.dispose()
