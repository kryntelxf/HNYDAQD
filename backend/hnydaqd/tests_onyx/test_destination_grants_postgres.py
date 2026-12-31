"""PostgreSQL proof for destination grants, revocation, audit, and tenant isolation.

Runs in the Onyx Integration job, which sets HNYDAQD_PG_REQUIRED=1. Grant rows and
audit rows are real rows in the CI database. The only redirection is the session
factory used by the recheck and the audit writer, which yields the test session.

Each test uses its own tenant, endpoint, and tool label, so tests do not share state.
"""

import contextlib
import os
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session, sessionmaker

from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.policy.tool_destination import make_tool_destination
from hnydaqd.tests_onyx.pg_support import make_user
from onyx.db.engine.sql_engine import build_connection_string
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import (
    require_restricted_permission,
    revoke_destination_authorization__no_commit,
    revoke_restricted_permission__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import (
    HnydaqdDestinationAuthorization,
    HnydaqdPermissionAssignment,
    HnydaqdTrustAudit,
    User,
)
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.tools.hnydaqd_egress_guard import hnydaqd_external_tool_blocked
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR

pytestmark = pytest.mark.usefixtures("tenant", "same_session")

_RECHECK_SESSION = "onyx.tools.hnydaqd_egress_guard.get_session_with_current_tenant"
_AUDIT_SESSION = "onyx.db.hnydaqd_connector_trust.get_session_with_tenant"
_LLM_PROVIDER = "openai"
_LEVEL_MAX = "INTERNAL"


def _open_session() -> Session:
    """Session on the database the Onyx Integration job migrated with alembic.

    Uses HNYDAQD_PG_URL when set, else the Onyx connection settings from the job
    environment. It never skips: a missing database fails the test. The schema is not
    created here, because alembic already built it.
    """
    url = os.environ.get("HNYDAQD_PG_URL", "").strip() or build_connection_string(
        db_api="psycopg2"
    )
    return sessionmaker(bind=create_engine(url))()


@pytest.fixture(scope="module")
def db() -> Iterator[Session]:
    session = _open_session()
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
    """Route the recheck and the audit writer to the test session."""

    @contextlib.contextmanager
    def _yield_db(*_args: object, **_kwargs: object) -> Iterator[Session]:
        yield db

    with (
        patch(_RECHECK_SESSION, side_effect=_yield_db),
        patch(_AUDIT_SESSION, side_effect=_yield_db),
    ):
        yield


def _user(db: Session, label: str) -> User:
    user = make_user(f"{label}-{uuid.uuid4().hex[:8]}@example.com")
    db.add(user)
    db.flush()
    return user


def _assign(db: Session, user: User, permission: Permission) -> None:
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


def _manager(db: Session) -> User:
    user = _user(db, "dest-manager")
    _assign(db, user, Permission.HNYDAQD_DESTINATION_AUTH_MANAGE)
    db.commit()
    return user


def _endpoint() -> str:
    return f"https://{uuid.uuid4().hex[:12]}.example.test"


def _grant(db: Session, manager: User, endpoint: str, *, provider: str = "mcp") -> None:
    set_destination_authorization__no_commit(
        db,
        actor=manager,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.TOOL,
        max_level=_LEVEL_MAX,
        reason="pg test grant",
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    )
    db.commit()


def _blocked(
    db: Session, user: User, label: str, endpoint: str, provider: str = "mcp"
) -> bool:
    destination = make_tool_destination(provider, endpoint)
    assert destination is not None
    return hnydaqd_external_tool_blocked(
        db,
        user_id=str(user.id),
        llm_provider=_LLM_PROVIDER,
        tool_label=label,
        destinations=[destination],
    )


def _audit_ops(db: Session, label: str) -> list[str]:
    rows = db.scalars(
        select(HnydaqdTrustAudit).where(HnydaqdTrustAudit.target_id == "mcp")
    ).all()
    return [row.operation for row in rows if row.detail.get("tool") == label]


# Grant creation, expiry, and revocation


def test_grant_permits_tool_and_audits_acceptance(
    db: Session,
) -> None:
    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    label = f"accept-{uuid.uuid4().hex[:8]}"
    _grant(db, manager, endpoint)

    assert _blocked(db, user, label, endpoint) is False
    assert "tool_destination.accepted" in _audit_ops(db, label)


def test_missing_grant_is_refused_and_audited(
    db: Session,
) -> None:
    user = _user(db, "member")
    endpoint = _endpoint()
    label = f"missing-{uuid.uuid4().hex[:8]}"

    assert _blocked(db, user, label, endpoint) is True
    assert "tool_destination.refused" in _audit_ops(db, label)


def test_expired_grant_is_refused(db: Session) -> None:
    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    _grant(db, manager, endpoint)
    # Direct update: set_destination_authorization__no_commit refuses past expiry.
    db.execute(
        update(HnydaqdDestinationAuthorization)
        .where(HnydaqdDestinationAuthorization.endpoint == endpoint)
        .values(expires_at=datetime.now(timezone.utc) - timedelta(days=1))
    )
    db.commit()

    assert _blocked(db, user, f"expired-{uuid.uuid4().hex[:8]}", endpoint) is True


def test_revoked_grant_is_refused(db: Session) -> None:
    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    _grant(db, manager, endpoint)
    revoke_destination_authorization__no_commit(
        db,
        actor=manager,
        provider="mcp",
        endpoint=endpoint,
        purpose=DestinationPurpose.TOOL,
        reason="pg test revoke",
    )
    db.commit()

    assert _blocked(db, user, f"revoked-{uuid.uuid4().hex[:8]}", endpoint) is True


# Tenant isolation


def test_grant_from_another_tenant_is_refused(
    db: Session,
) -> None:
    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    _grant(db, manager, endpoint)

    other_tenant = f"tenant-{uuid.uuid4().hex[:12]}"
    token = CURRENT_TENANT_ID_CONTEXTVAR.set(other_tenant)
    try:
        assert _blocked(db, user, f"cross-{uuid.uuid4().hex[:8]}", endpoint) is True
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(token)


# Audit failure


def test_audit_failure_denies_even_with_a_valid_grant(
    db: Session,
) -> None:
    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    _grant(db, manager, endpoint)

    with patch(_AUDIT_SESSION, side_effect=RuntimeError("audit store down")):
        blocked = _blocked(db, user, f"audit-{uuid.uuid4().hex[:8]}", endpoint)
    assert blocked is True


# Tool execution after revocation (real recheck, real grants)


def _custom_tool_setup(user: User, endpoint: str):
    from onyx.tools.hnydaqd_egress_guard import build_tool_egress_guard
    from onyx.tools.hnydaqd_tool_gate import openapi_destinations
    from onyx.tools.tool_implementations.custom.custom_tool import (
        build_custom_tools_from_openapi_schema_and_headers,
    )

    schema = {
        "openapi": "3.0.0",
        "info": {"title": "Ping", "version": "1.0.0"},
        "servers": [{"url": endpoint}],
        "paths": {
            "/ping": {
                "get": {
                    "operationId": "ping",
                    "summary": "Ping",
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    destinations = openapi_destinations(schema)
    label = f"custom-{uuid.uuid4().hex[:8]}"
    guard = build_tool_egress_guard(
        user_id=str(user.id),
        llm_provider=_LLM_PROVIDER,
        tool_label=label,
        destinations=destinations,
    )
    tool = build_custom_tools_from_openapi_schema_and_headers(
        tool_id=-1, openapi_schema=schema, egress_guard=guard
    )[0]
    return tool, label


def _run_tool(tool):
    from onyx.agents.tools import ToolInvocation
    from onyx.llm.cancellation import CancellationSignal
    from onyx.tools.models import ToolContext

    return tool.run(
        invocation=ToolInvocation(
            call_id="pg",
            arguments={},
            cancellation=CancellationSignal(),
            update=lambda _progress: None,
        ),
        context=ToolContext(),
    )


def _ssrf_response() -> MagicMock:
    response = MagicMock()
    response.status_code = 200
    response.is_redirect = False
    response.headers = {"Content-Type": "application/json"}
    response.content = b"{}"
    response.text = "{}"
    response.json.return_value = {}
    return response


def test_tool_execution_after_committed_revocation_is_refused(
    db: Session,
) -> None:
    from onyx.server.security.models import SSRFProtectionLevel

    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    _grant(db, manager, endpoint, provider="openapi")
    tool, _label = _custom_tool_setup(user, endpoint)
    settings = MagicMock()
    settings.ssrf_protection_level = SSRFProtectionLevel.VALIDATE_ALL

    with (
        patch(
            "onyx.tools.tool_implementations.custom.custom_tool.get_security_settings",
            return_value=settings,
        ),
        patch("onyx.tools.tool_implementations.custom.custom_tool.MULTI_TENANT", False),
        patch(
            "onyx.tools.tool_implementations.custom.custom_tool.ssrf_safe_request",
            return_value=_ssrf_response(),
        ) as request,
    ):
        first = _run_tool(tool)
        assert not first.is_error
        assert request.call_count == 1

        revoker = Session(bind=db.get_bind())
        try:
            revoke_destination_authorization__no_commit(
                revoker,
                actor=manager,
                provider="openapi",
                endpoint=endpoint,
                purpose=DestinationPurpose.TOOL,
                reason="pg test revoke before execution",
            )
            revoker.commit()
        finally:
            revoker.close()

        result = _run_tool(tool)
        assert result.is_error
        assert "not authorized" in result.text
        assert request.call_count == 1


def test_uncommitted_revocation_does_not_stop_a_check_in_flight(
    db: Session,
) -> None:
    """Linearization point: only a committed revocation is seen by the check."""
    from onyx.server.security.models import SSRFProtectionLevel

    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    _grant(db, manager, endpoint, provider="openapi")
    tool, _label = _custom_tool_setup(user, endpoint)
    settings = MagicMock()
    settings.ssrf_protection_level = SSRFProtectionLevel.VALIDATE_ALL

    revoker = Session(bind=db.get_bind())
    try:
        revoke_destination_authorization__no_commit(
            revoker,
            actor=manager,
            provider="openapi",
            endpoint=endpoint,
            purpose=DestinationPurpose.TOOL,
            reason="pg test uncommitted revoke",
        )
        with (
            patch(
                "onyx.tools.tool_implementations.custom.custom_tool.get_security_settings",
                return_value=settings,
            ),
            patch(
                "onyx.tools.tool_implementations.custom.custom_tool.MULTI_TENANT",
                False,
            ),
            patch(
                "onyx.tools.tool_implementations.custom.custom_tool.ssrf_safe_request",
                return_value=_ssrf_response(),
            ) as request,
        ):
            first = _run_tool(tool)
            assert not first.is_error
            assert request.call_count == 1
    finally:
        revoker.rollback()
        revoker.close()


# MCP authorization at the database boundary


def test_mcp_destination_needs_its_own_grant(
    db: Session,
) -> None:
    manager = _manager(db)
    user = _user(db, "member")
    endpoint = _endpoint()
    label = f"mcp-{uuid.uuid4().hex[:8]}"

    assert _blocked(db, user, label, endpoint) is True
    _grant(db, manager, endpoint)
    assert _blocked(db, user, label, endpoint) is False


# Restricted permissions and last-holder protection


def test_restricted_permission_denied_without_assignment_and_audited(
    db: Session,
) -> None:
    user = _user(db, "no-permission")
    db.commit()

    with pytest.raises(OnyxError) as excinfo:
        require_restricted_permission(
            db, user, Permission.HNYDAQD_DESTINATION_AUTH_MANAGE
        )
    assert excinfo.value.error_code == OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    rows = db.scalars(
        select(HnydaqdTrustAudit).where(
            HnydaqdTrustAudit.operation == "permission_check.denied"
        )
    ).all()
    assert any(row.detail.get("reason") == "no_active_assignment" for row in rows)


def test_last_active_holder_cannot_be_revoked(
    db: Session,
) -> None:
    """Other tests may leave holders behind, so revoke until one remains."""
    actor = _user(db, "trust-manager")
    _assign(db, actor, Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE)
    holder_a = _user(db, "holder-a")
    holder_b = _user(db, "holder-b")
    _assign(db, holder_a, Permission.HNYDAQD_DESTINATION_AUTH_MANAGE)
    _assign(db, holder_b, Permission.HNYDAQD_DESTINATION_AUTH_MANAGE)
    db.commit()

    while True:
        active = db.scalars(
            select(HnydaqdPermissionAssignment).where(
                HnydaqdPermissionAssignment.permission
                == Permission.HNYDAQD_DESTINATION_AUTH_MANAGE.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
            )
        ).all()
        if len(active) <= 1:
            break
        target = next(row for row in active if row.user_id != actor.id)
        revoke_restricted_permission__no_commit(
            db,
            actor=actor,
            target_user_id=target.user_id,
            permission=Permission.HNYDAQD_DESTINATION_AUTH_MANAGE,
            reason="pg test trim holders",
        )
    db.commit()

    last = db.scalars(
        select(HnydaqdPermissionAssignment).where(
            HnydaqdPermissionAssignment.permission
            == Permission.HNYDAQD_DESTINATION_AUTH_MANAGE.value,
            HnydaqdPermissionAssignment.revoked_at.is_(None),
        )
    ).one()
    with pytest.raises(OnyxError) as excinfo:
        revoke_restricted_permission__no_commit(
            db,
            actor=actor,
            target_user_id=last.user_id,
            permission=Permission.HNYDAQD_DESTINATION_AUTH_MANAGE,
            reason="pg test last holder",
        )
    assert excinfo.value.error_code == OnyxErrorCode.CONFLICT
    db.rollback()
