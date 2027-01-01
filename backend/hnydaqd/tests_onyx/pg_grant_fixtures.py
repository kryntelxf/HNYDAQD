"""Shared PostgreSQL fixtures and helpers for destination-grant tests.

Import the fixtures into a test module. The session comes from the database that the
Onyx Integration job migrated with alembic. It never skips.

The only redirection is the session factory used by the recheck, the audit writer,
and the sandbox resolver. Each yields the test session, so grant and audit rows are
written to the CI database.
"""

import contextlib
import os
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, update
from sqlalchemy.orm import Session, sessionmaker

from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.tests_onyx.pg_support import make_user
from onyx.db.engine.sql_engine import build_connection_string
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import (
    revoke_destination_authorization__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import (
    HnydaqdDestinationAuthorization,
    HnydaqdPermissionAssignment,
    User,
)
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR

RECHECK_SESSION = "onyx.tools.hnydaqd_egress_guard.get_session_with_current_tenant"
AUDIT_SESSION = "onyx.db.hnydaqd_connector_trust.get_session_with_tenant"
SANDBOX_SESSION = "onyx.sandbox_proxy.resolvers.mcp_server.get_session_with_tenant"
OUTBOUND_SESSION = (
    "onyx.server.features.mcp.hnydaqd_outbound.get_session_with_current_tenant"
)
MCP_API_SESSION = "onyx.server.features.mcp.api.get_session_with_current_tenant"
MCP_TOOL_SESSION = (
    "onyx.tools.tool_implementations.mcp.mcp_tool.get_session_with_current_tenant"
)


def open_migrated_session() -> Session:
    url = os.environ.get("HNYDAQD_PG_URL", "").strip() or build_connection_string(
        db_api="psycopg2"
    )
    return sessionmaker(bind=create_engine(url))()


@pytest.fixture(scope="module")
def db() -> Iterator[Session]:
    session = open_migrated_session()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def tenant() -> Iterator[str]:
    tenant_id = f"tenant-{uuid.uuid4().hex[:12]}"
    token = CURRENT_TENANT_ID_CONTEXTVAR.set(tenant_id)
    try:
        yield tenant_id
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(token)


@pytest.fixture
def same_session(db: Session) -> Iterator[None]:
    @contextlib.contextmanager
    def _yield_db(*_args: object, **_kwargs: object) -> Iterator[Session]:
        yield db

    with (
        patch(RECHECK_SESSION, side_effect=_yield_db),
        patch(AUDIT_SESSION, side_effect=_yield_db),
        patch(SANDBOX_SESSION, side_effect=_yield_db),
        patch(OUTBOUND_SESSION, side_effect=_yield_db),
        patch(MCP_API_SESSION, side_effect=_yield_db),
        patch(MCP_TOOL_SESSION, side_effect=_yield_db),
    ):
        yield


@contextlib.contextmanager
def in_tenant(tenant_id: str) -> Iterator[None]:
    token = CURRENT_TENANT_ID_CONTEXTVAR.set(tenant_id)
    try:
        yield
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(token)


def user_with(db: Session, label: str, permissions: list[Permission]) -> User:
    user = make_user(f"{label}-{uuid.uuid4().hex[:8]}@example.com")
    db.add(user)
    db.flush()
    for permission in permissions:
        db.add(
            HnydaqdPermissionAssignment(
                user_id=user.id,
                permission=permission.value,
                reason="pg test setup",
                granted_by=user.id,
                granted_via="user",
            )
        )
    db.flush()
    db.commit()
    return user


def plain_user(db: Session, label: str, permissions: list[Permission]) -> User:
    """A user with ordinary permissions. Those never go in the restricted table."""
    user = make_user(f"{label}-{uuid.uuid4().hex[:8]}@example.com")
    user.effective_permissions = [permission.value for permission in permissions]
    db.add(user)
    db.commit()
    return user


def grant(db: Session, manager: User, provider: str, endpoint: str) -> None:
    set_destination_authorization__no_commit(
        db,
        actor=manager,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.TOOL,
        max_level="INTERNAL",
        reason="pg test grant",
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    )
    db.commit()


def grant_credential(db: Session, manager: User, endpoint: str) -> None:
    """Credential grant for an MCP server at RAW_SECRET. TOOL grants never cover it."""
    grant_for(
        db,
        manager,
        provider="mcp",
        endpoint=endpoint,
        purpose=DestinationPurpose.CREDENTIAL,
        max_level="RAW_SECRET",
    )


def revoke_credential(db: Session, manager: User, endpoint: str) -> None:
    revoke_destination_authorization__no_commit(
        db,
        actor=manager,
        provider="mcp",
        endpoint=endpoint,
        purpose=DestinationPurpose.CREDENTIAL,
        reason="pg test revoke credential",
    )
    db.commit()


def revoke(db: Session, manager: User, provider: str, endpoint: str) -> None:
    revoke_destination_authorization__no_commit(
        db,
        actor=manager,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.TOOL,
        reason="pg test revoke",
    )
    db.commit()


def grant_for(
    db: Session,
    manager: User,
    *,
    provider: str,
    endpoint: str,
    purpose: DestinationPurpose,
    max_level: str,
) -> None:
    """Create an active grant for any purpose and level. Expiry is 30 days."""
    set_destination_authorization__no_commit(
        db,
        actor=manager,
        provider=provider,
        endpoint=endpoint,
        purpose=purpose,
        max_level=max_level,
        reason="pg test grant",
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    )
    db.commit()


def expire(db: Session, endpoint: str) -> None:
    # Direct update: the service refuses a past expiry, and the runtime check must still deny.
    db.execute(
        update(HnydaqdDestinationAuthorization)
        .where(HnydaqdDestinationAuthorization.endpoint == endpoint)
        .values(expires_at=datetime.now(timezone.utc) - timedelta(days=1))
    )
    db.commit()


def new_endpoint() -> str:
    return f"https://{uuid.uuid4().hex[:12]}.example.test"
