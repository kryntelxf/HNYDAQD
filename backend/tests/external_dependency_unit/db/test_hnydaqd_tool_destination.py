"""PostgreSQL tests for external tool destination grants (purpose TOOL).

Unverified until the external-dependency PostgreSQL run passes. Each test commits
its own setup, so every test uses fresh provider names and endpoints.
"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.policy.tool_destination import ToolDestination, make_tool_destination
from sqlalchemy import select
from sqlalchemy.orm import Session

from onyx.db import hnydaqd_connector_trust
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import (
    check_tool_destination,
    revoke_destination_authorization__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import (
    HnydaqdDestinationAuthorization,
    HnydaqdPermissionAssignment,
    HnydaqdTrustAudit,
    User,
)
from onyx.tools.hnydaqd_egress_guard import hnydaqd_external_tool_blocked
from tests.external_dependency_unit.conftest import create_test_user

_GATE_ENV = "HNYDAQD_RETRIEVAL_GATE"


def _future_expiry() -> datetime:
    """Return an expiry 30 days ahead, well inside the allowed lifetime."""
    return datetime.now(timezone.utc) + timedelta(days=30)


@pytest.fixture(autouse=True)
def _enforce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_GATE_ENV, "enforce")


def _holder(db_session: Session) -> User:
    """Actor with the destination manage permission. Test setup only."""
    user = create_test_user(db_session, "tool_dest_holder", assign_default_group=False)
    db_session.add(
        HnydaqdPermissionAssignment(
            user_id=user.id,
            permission=Permission.HNYDAQD_DESTINATION_AUTH_MANAGE.value,
            reason="test setup",
            granted_by=user.id,
            granted_via="user",
        )
    )
    db_session.commit()
    return user


def _destination() -> ToolDestination:
    destination = make_tool_destination(
        f"mcp-{uuid4().hex[:10]}", f"https://tools-{uuid4().hex[:8]}.example.test/sse"
    )
    assert destination is not None
    return destination


def _grant(
    db_session: Session,
    holder: User,
    destination: ToolDestination,
    *,
    purpose: DestinationPurpose = DestinationPurpose.TOOL,
    max_level: str = "INTERNAL",
) -> None:
    set_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider=destination.provider,
        endpoint=destination.endpoint,
        purpose=purpose,
        max_level=max_level,
        reason="tool destination test",
        expires_at=_future_expiry(),
    )
    db_session.commit()


def _audit_operations(db_session: Session, destination_provider: str) -> list[str]:
    rows = db_session.scalars(
        select(HnydaqdTrustAudit).where(
            HnydaqdTrustAudit.target_id == destination_provider[:64]
        )
    ).all()
    return [row.operation for row in rows]


@pytest.mark.usefixtures("tenant_context")
def test_approved_grant_is_accepted_and_audited(db_session: Session) -> None:
    holder = _holder(db_session)
    destination = _destination()
    _grant(db_session, holder, destination)

    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=destination,
            tool_label="mcp-tool",
        )
        is True
    )
    assert "tool_destination.accepted" in _audit_operations(
        db_session, destination.provider
    )


@pytest.mark.usefixtures("tenant_context")
def test_audit_detail_never_stores_the_raw_endpoint(db_session: Session) -> None:
    holder = _holder(db_session)
    destination = _destination()
    _grant(db_session, holder, destination)
    check_tool_destination(
        db_session,
        level=ClassificationLevel.INTERNAL.value,
        destination=destination,
        tool_label="mcp-tool",
    )
    rows = db_session.scalars(
        select(HnydaqdTrustAudit).where(
            HnydaqdTrustAudit.target_id == destination.provider[:64]
        )
    ).all()
    assert rows
    assert all(destination.endpoint not in str(row.detail) for row in rows)


@pytest.mark.usefixtures("tenant_context")
def test_missing_grant_is_refused_and_audited(db_session: Session) -> None:
    destination = _destination()
    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=destination,
            tool_label="mcp-tool",
        )
        is False
    )
    assert "tool_destination.refused" in _audit_operations(
        db_session, destination.provider
    )


@pytest.mark.usefixtures("tenant_context")
def test_missing_identity_is_refused_and_audited(db_session: Session) -> None:
    label = f"WebFetch-{uuid4().hex[:8]}"
    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=None,
            tool_label=label,
        )
        is False
    )
    rows = db_session.scalars(
        select(HnydaqdTrustAudit).where(
            HnydaqdTrustAudit.operation == "tool_destination.refused_no_identity",
            HnydaqdTrustAudit.target_id == label[:64],
        )
    ).all()
    assert len(rows) == 1


@pytest.mark.usefixtures("tenant_context")
def test_revoked_grant_is_refused(db_session: Session) -> None:
    holder = _holder(db_session)
    destination = _destination()
    _grant(db_session, holder, destination)
    revoke_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider=destination.provider,
        endpoint=destination.endpoint,
        purpose=DestinationPurpose.TOOL,
        reason="tool destination test",
    )
    db_session.commit()
    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=destination,
            tool_label="mcp-tool",
        )
        is False
    )


@pytest.mark.usefixtures("tenant_context")
def test_grant_from_another_tenant_is_not_visible(db_session: Session) -> None:
    destination = _destination()
    db_session.add(
        HnydaqdDestinationAuthorization(
            tenant_id=f"other-tenant-{uuid4().hex[:8]}",
            provider=destination.provider,
            endpoint=destination.endpoint,
            purpose=DestinationPurpose.TOOL.value,
            max_level="INTERNAL",
            reason="tool destination test",
            created_by=_holder(db_session).id,
        )
    )
    db_session.commit()
    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=destination,
            tool_label="mcp-tool",
        )
        is False
    )


@pytest.mark.usefixtures("tenant_context")
def test_generation_grant_does_not_cover_a_tool(db_session: Session) -> None:
    holder = _holder(db_session)
    destination = _destination()
    _grant(db_session, holder, destination, purpose=DestinationPurpose.GENERATION)
    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=destination,
            tool_label="mcp-tool",
        )
        is False
    )


@pytest.mark.usefixtures("tenant_context")
def test_protected_level_is_refused_even_with_a_raw_grant(db_session: Session) -> None:
    holder = _holder(db_session)
    destination = _destination()
    _grant(db_session, holder, destination, max_level="RAW_SECRET")
    assert (
        check_tool_destination(
            db_session,
            level=ClassificationLevel.CONFIDENTIAL.value,
            destination=destination,
            tool_label="mcp-tool",
        )
        is False
    )


@pytest.mark.usefixtures("tenant_context")
def test_gate_removes_tool_on_refusal_and_keeps_it_on_grant(
    db_session: Session,
) -> None:
    holder = _holder(db_session)
    destination = _destination()
    assert (
        hnydaqd_external_tool_blocked(
            db_session,
            user_id=str(holder.id),
            llm_provider="openai",
            tool_label="mcp-tool",
            destinations=[destination],
        )
        is True
    )
    _grant(db_session, holder, destination)
    assert (
        hnydaqd_external_tool_blocked(
            db_session,
            user_id=str(holder.id),
            llm_provider="openai",
            tool_label="mcp-tool",
            destinations=[destination],
        )
        is False
    )


@pytest.mark.usefixtures("tenant_context")
def test_gate_fails_closed_when_the_audit_write_fails(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    holder = _holder(db_session)
    destination = _destination()
    _grant(db_session, holder, destination)

    def _broken_audit(**_: object) -> None:
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(hnydaqd_connector_trust, "_record_audit_event", _broken_audit)
    assert (
        hnydaqd_external_tool_blocked(
            db_session,
            user_id=str(holder.id),
            llm_provider="openai",
            tool_label="mcp-tool",
            destinations=[destination],
        )
        is True
    )
