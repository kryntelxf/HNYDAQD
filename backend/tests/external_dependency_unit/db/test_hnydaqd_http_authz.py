"""PostgreSQL tests for the HNYDAQD restricted-permission HTTP dependency.

Each test calls the real dependency with a real user row and the real tenant schema.
Only the audit write is fault-injected, and only in the success-audit test.
"""

import asyncio
from collections.abc import Callable, Coroutine, Generator
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from onyx.auth.hnydaqd_restricted_permissions import (
    require_hnydaqd_restricted_permission,
)
from onyx.db import hnydaqd_connector_trust as trust_service
from onyx.db.engine.sql_engine import get_session_with_tenant
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import revoke_restricted_permission__no_commit
from onyx.db.models import HnydaqdPermissionAssignment, HnydaqdTrustAudit, User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR
from tests.external_dependency_unit.conftest import create_test_user

CHECK_PERMISSION = Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE


def _dependency() -> Callable[..., Coroutine[Any, Any, User]]:
    return require_hnydaqd_restricted_permission(CHECK_PERMISSION, operation="test.op")


def _run(user: User) -> User:
    return asyncio.run(_dependency()(user=user))


def _assign(db_session: Session, user: User, permission: Permission) -> None:
    db_session.add(
        HnydaqdPermissionAssignment(
            user_id=user.id,
            permission=permission.value,
            reason="test setup",
            granted_by=user.id,
            granted_via="user",
        )
    )
    db_session.commit()


def _audit_rows(db_session: Session, actor: User, operation: str) -> int:
    return len(
        db_session.scalars(
            select(HnydaqdTrustAudit).where(
                HnydaqdTrustAudit.actor_user_id == actor.id,
                HnydaqdTrustAudit.operation == operation,
            )
        ).all()
    )


@pytest.fixture
def second_tenant(db_session: Session) -> Generator[str, None, None]:
    """Tenant B with the two tables this dependency reads and writes."""
    tenant_b = f"hnydaqd_authz_{uuid4().hex[:8]}"
    db_session.execute(text(f'CREATE SCHEMA "{tenant_b}"'))
    for table in ("hnydaqd_permission_assignment", "hnydaqd_trust_audit"):
        db_session.execute(
            text(
                f'CREATE TABLE "{tenant_b}"."{table}" '
                f'(LIKE public."{table}" INCLUDING ALL)'
            )
        )
    db_session.commit()
    try:
        yield tenant_b
    finally:
        db_session.rollback()
        db_session.execute(text(f'DROP SCHEMA IF EXISTS "{tenant_b}" CASCADE'))
        db_session.commit()


@pytest.mark.usefixtures("tenant_context")
def test_admin_without_explicit_grant_is_denied(db_session: Session) -> None:
    admin = create_test_user(db_session, "authz_admin", is_admin=True)
    db_session.commit()

    with pytest.raises(OnyxError) as raised:
        _run(admin)

    assert raised.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    assert _audit_rows(db_session, admin, "permission_check.denied") == 1


@pytest.mark.usefixtures("tenant_context")
def test_superuser_without_explicit_grant_is_denied(db_session: Session) -> None:
    user = create_test_user(db_session, "authz_superuser", assign_default_group=False)
    user.is_superuser = True
    db_session.commit()

    with pytest.raises(OnyxError) as raised:
        _run(user)

    assert raised.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS


@pytest.mark.usefixtures("tenant_context")
def test_group_member_without_explicit_grant_is_denied(db_session: Session) -> None:
    # The effective_permissions column stands in for a group-derived value. The
    # group path itself is refused by the 2N group-exclusion tests.
    member = create_test_user(db_session, "authz_group_member")
    member.effective_permissions = [CHECK_PERMISSION.value]
    db_session.commit()

    with pytest.raises(OnyxError) as raised:
        _run(member)

    assert raised.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS


@pytest.mark.usefixtures("tenant_context")
def test_explicit_assignment_authorizes_and_is_audited(db_session: Session) -> None:
    user = create_test_user(db_session, "authz_holder", assign_default_group=False)
    _assign(db_session, user, CHECK_PERMISSION)

    returned = _run(user)

    assert returned.id == user.id
    assert _audit_rows(db_session, user, "permission_check.allowed") == 1


@pytest.mark.usefixtures("tenant_context")
def test_revocation_takes_effect(db_session: Session) -> None:
    holder = create_test_user(db_session, "authz_revoker", assign_default_group=False)
    target = create_test_user(db_session, "authz_revoked", assign_default_group=False)
    _assign(db_session, holder, CHECK_PERMISSION)
    _assign(db_session, target, CHECK_PERMISSION)
    _run(target)

    revoke_restricted_permission__no_commit(
        db_session,
        actor=holder,
        target_user_id=target.id,
        permission=CHECK_PERMISSION,
        reason="revocation test",
    )
    db_session.commit()

    with pytest.raises(OnyxError) as raised:
        _run(target)
    assert raised.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS


@pytest.mark.usefixtures("tenant_context")
def test_assignment_in_other_tenant_does_not_authorize(
    db_session: Session, second_tenant: str
) -> None:
    user = create_test_user(
        db_session, "authz_cross_tenant", assign_default_group=False
    )
    _assign(db_session, user, CHECK_PERMISSION)  # assignment exists in tenant A only

    token = CURRENT_TENANT_ID_CONTEXTVAR.set(second_tenant)
    try:
        with pytest.raises(OnyxError) as raised:
            _run(user)
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(token)

    assert raised.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    # The refusal is audited in tenant B, not in tenant A.
    with get_session_with_tenant(tenant_id=second_tenant) as tenant_b_session:
        assert _audit_rows(tenant_b_session, user, "permission_check.denied") == 1
    assert _audit_rows(db_session, user, "permission_check.denied") == 0


@pytest.mark.usefixtures("tenant_context")
def test_success_audit_failure_fails_closed(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = create_test_user(db_session, "authz_audit_fault", assign_default_group=False)
    _assign(db_session, user, CHECK_PERMISSION)
    original = trust_service._append_audit__no_commit

    def fail_on_success_audit(db_session_arg: Session, **kwargs: Any) -> None:
        if kwargs["operation"] == "permission_check.allowed":
            raise RuntimeError("injected audit failure")
        original(db_session_arg, **kwargs)

    monkeypatch.setattr(
        trust_service, "_append_audit__no_commit", fail_on_success_audit
    )

    with pytest.raises(OnyxError) as raised:
        _run(user)

    assert raised.value.error_code is OnyxErrorCode.INTERNAL_ERROR


def test_non_restricted_permission_is_rejected_at_build_time() -> None:
    with pytest.raises(ValueError):
        require_hnydaqd_restricted_permission(
            Permission.FULL_ADMIN_PANEL_ACCESS, operation="test.op"
        )
