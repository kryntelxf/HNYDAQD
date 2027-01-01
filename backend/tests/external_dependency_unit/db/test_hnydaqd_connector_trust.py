"""PostgreSQL tests for HNYDAQD connector trust, destination authorization, and
sensitive permission assignment.

These tests need the external-dependency PostgreSQL run in CI. They have not run
yet in this environment, so they are unverified until that run passes.
"""

import hashlib
import json
import os
import secrets
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import DestinationPurpose, DestinationRequest
from sqlalchemy import delete, event, func, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from onyx.configs.constants import DocumentSource
from onyx.db.enums import (
    AccessType,
    ConnectorCredentialPairStatus,
    GrantSource,
    InputType,
    Permission,
)
from onyx.db.hnydaqd_connector_trust import (
    EMERGENCY_RECOVERY_SHA256_ENV,
    assign_restricted_permission__no_commit,
    effective_connector_level,
    emergency_restore_holder__no_commit,
    get_active_connector_trust,
    is_destination_permitted,
    require_restricted_permission,
    revoke_connector_trust__no_commit,
    revoke_destination_authorization__no_commit,
    revoke_restricted_permission__no_commit,
    set_connector_trust__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import (
    Connector,
    ConnectorCredentialPair,
    Credential,
    HnydaqdConnectorTrust,
    HnydaqdPermissionAssignment,
    HnydaqdTrustAudit,
    PermissionGrant,
    User,
    User__UserGroup,
    UserGroup,
)
from onyx.db.permissions import recompute_user_permissions__no_commit
from onyx.db.user_group import assert_group_permissions_editable
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from shared_configs.contextvars import get_current_tenant_id
from tests.external_dependency_unit.conftest import create_test_user

_CEILING_PATCH_TARGET = "hnydaqd.policy.connector_trust.SOURCE_TRUST_CEILINGS"
_MANAGE = Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE
_READ = Permission.HNYDAQD_CONNECTOR_TRUST_READ
_DEST = Permission.HNYDAQD_DESTINATION_AUTH_MANAGE


def _future_expiry() -> datetime:
    """Return an expiry 30 days ahead, well inside the allowed lifetime."""
    return datetime.now(timezone.utc) + timedelta(days=30)


@pytest.fixture
def ceilings() -> Generator[None, None, None]:
    with patch.dict(
        _CEILING_PATCH_TARGET,
        {DocumentSource.FILE.value: ClassificationLevel.INTERNAL},
    ):
        yield


_RECOVERY_SECRET = secrets.token_hex(32)  # 256 random bits, fresh per run


@pytest.fixture
def recovery_secret() -> Generator[str, None, None]:
    """Configure the recovery hash for this test only, and return the secret."""
    digest = hashlib.sha256(_RECOVERY_SECRET.encode()).hexdigest()
    with patch.dict(os.environ, {EMERGENCY_RECOVERY_SHA256_ENV: digest}):
        yield _RECOVERY_SECRET


def _audit_rows(db_session: Session, operation: str) -> list[HnydaqdTrustAudit]:
    return list(
        db_session.scalars(
            select(HnydaqdTrustAudit).where(HnydaqdTrustAudit.operation == operation)
        ).all()
    )


def _active_holder_count(
    db_session: Session, permission: Permission, user_ids: list[UUID] | None = None
) -> int:
    statement = (
        select(func.count())
        .select_from(HnydaqdPermissionAssignment)
        .where(
            HnydaqdPermissionAssignment.permission == permission.value,
            HnydaqdPermissionAssignment.revoked_at.is_(None),
        )
    )
    if user_ids is not None:
        statement = statement.where(HnydaqdPermissionAssignment.user_id.in_(user_ids))
    return db_session.scalar(statement) or 0


def _user(db_session: Session, *, superuser: bool = False) -> User:
    user = create_test_user(db_session, "trust_actor", assign_default_group=False)
    user.is_superuser = superuser
    db_session.flush()
    return user


def _assign_directly(
    db_session: Session, user: User, permissions: list[Permission]
) -> None:
    """Test setup only. Production code uses assign_restricted_permission__no_commit."""
    for permission in permissions:
        db_session.add(
            HnydaqdPermissionAssignment(
                user_id=user.id,
                permission=permission.value,
                reason="test setup",
                granted_by=user.id,
                granted_via="user",
            )
        )
    db_session.flush()


def _cc_pair(db_session: Session) -> ConnectorCredentialPair:
    connector = Connector(
        name=f"trust {uuid4().hex[:8]}",
        source=DocumentSource.FILE,
        input_type=InputType.LOAD_STATE,
        connector_specific_config={},
    )
    credential = Credential(
        source=DocumentSource.FILE, credential_json={}, admin_public=True
    )
    db_session.add_all([connector, credential])
    db_session.flush()
    pair = ConnectorCredentialPair(
        connector_id=connector.id,
        credential_id=credential.id,
        name=connector.name,
        status=ConnectorCredentialPairStatus.ACTIVE,
        access_type=AccessType.PUBLIC,
    )
    db_session.add(pair)
    db_session.flush()
    return pair


def _audit_by(db_session: Session, actor: User) -> list[HnydaqdTrustAudit]:
    return list(
        db_session.scalars(
            select(HnydaqdTrustAudit).where(HnydaqdTrustAudit.actor_user_id == actor.id)
        ).all()
    )


def _tenant() -> str:
    return get_current_tenant_id()


# --- Authorization on the server --------------------------------------------


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_manage_without_assignment_is_denied(db_session: Session) -> None:
    pair = _cc_pair(db_session)
    reader = _user(db_session)
    _assign_directly(db_session, reader, [_READ])
    with pytest.raises(OnyxError):
        set_connector_trust__no_commit(
            db_session,
            actor=reader,
            cc_pair_id=pair.id,
            max_level="INTERNAL",
            reason="test",
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_admin_override_does_not_grant_restricted_permissions(
    db_session: Session,
) -> None:
    pair = _cc_pair(db_session)
    admin = create_test_user(db_session, "trust_admin", is_admin=True)
    with pytest.raises(OnyxError):
        set_connector_trust__no_commit(
            db_session,
            actor=admin,
            cc_pair_id=pair.id,
            max_level="INTERNAL",
            reason="test",
        )


@pytest.mark.usefixtures("tenant_context")
def test_missing_or_inactive_actor_is_denied(db_session: Session) -> None:
    with pytest.raises(OnyxError):
        require_restricted_permission(db_session, None, _READ)
    inactive = _user(db_session)
    _assign_directly(db_session, inactive, [_READ])
    inactive.is_active = False
    db_session.flush()
    with pytest.raises(OnyxError):
        require_restricted_permission(db_session, inactive, _READ)


@pytest.mark.usefixtures("tenant_context")
def test_read_and_manage_are_independent(db_session: Session) -> None:
    pair = _cc_pair(db_session)
    reader = _user(db_session)
    _assign_directly(db_session, reader, [_READ])
    assert (
        get_active_connector_trust(db_session, actor=reader, cc_pair_id=pair.id) is None
    )
    with pytest.raises(OnyxError):
        revoke_connector_trust__no_commit(
            db_session, actor=reader, cc_pair_id=pair.id, reason="x"
        )


@pytest.mark.usefixtures("tenant_context")
def test_group_self_grant_does_not_satisfy_restricted_permission(
    db_session: Session,
) -> None:
    """Regression: a group grant of a restricted permission must not reach the user."""
    pair = _cc_pair(db_session)
    user = _user(db_session)
    group = UserGroup(name=f"self_grant_{uuid4().hex[:8]}", is_default=False)
    db_session.add(group)
    db_session.flush()
    db_session.add(User__UserGroup(user_id=user.id, user_group_id=group.id))
    db_session.add(
        PermissionGrant(
            group_id=group.id,
            permission=_MANAGE,
            grant_source=GrantSource.USER,
            granted_by=user.id,
        )
    )
    db_session.flush()
    recompute_user_permissions__no_commit(user.id, db_session)
    db_session.flush()
    db_session.refresh(user)

    assert _MANAGE.value not in user.effective_permissions
    with pytest.raises(OnyxError):
        set_connector_trust__no_commit(
            db_session,
            actor=user,
            cc_pair_id=pair.id,
            max_level="INTERNAL",
            reason="self grant",
        )


@pytest.mark.usefixtures("tenant_context")
def test_group_guard_refuses_restricted_permission_for_any_group(
    db_session: Session,
) -> None:
    custom = UserGroup(name=f"custom_{uuid4().hex[:8]}", is_default=False)
    db_session.add(custom)
    db_session.flush()
    with pytest.raises(OnyxError):
        assert_group_permissions_editable(custom, [_MANAGE])
    with pytest.raises(OnyxError):
        assert_group_permissions_editable(custom, [_DEST])


@pytest.mark.usefixtures("tenant_context")
def test_restricted_permission_denied_without_and_allowed_with_assignment(
    db_session: Session,
) -> None:
    user = _user(db_session)
    for permission in (_READ, _MANAGE, _DEST):
        with pytest.raises(OnyxError):
            require_restricted_permission(db_session, user, permission)
    _assign_directly(db_session, user, [_READ])
    require_restricted_permission(db_session, user, _READ)
    with pytest.raises(OnyxError):
        require_restricted_permission(db_session, user, _DEST)


# --- Assignment path ---------------------------------------------------------


@pytest.mark.usefixtures("tenant_context")
def test_holder_assigns_and_revokes_with_audit(db_session: Session) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE])
    other_reader = _user(db_session)
    _assign_directly(db_session, other_reader, [_READ])
    target = _user(db_session)

    assign_restricted_permission__no_commit(
        db_session,
        actor=manager,
        target_user_id=target.id,
        permission=_READ,
        reason="reviewer",
    )
    db_session.flush()
    require_restricted_permission(db_session, target, _READ)

    revoke_restricted_permission__no_commit(
        db_session,
        actor=manager,
        target_user_id=target.id,
        permission=_READ,
        reason="rotated",
    )
    db_session.flush()
    with pytest.raises(OnyxError):
        require_restricted_permission(db_session, target, _READ)

    operations = sorted(row.operation for row in _audit_by(db_session, manager))
    assert operations == [
        "permission_assignment.assign",
        "permission_assignment.revoke",
    ]


@pytest.mark.usefixtures("tenant_context")
def test_self_assignment_is_refused(db_session: Session) -> None:
    holder = _user(db_session)
    _assign_directly(db_session, holder, [_MANAGE])
    with pytest.raises(OnyxError):
        assign_restricted_permission__no_commit(
            db_session,
            actor=holder,
            target_user_id=holder.id,
            permission=_READ,
            reason="self",
        )


@pytest.mark.usefixtures("tenant_context")
def test_non_holder_cannot_assign(db_session: Session) -> None:
    outsider = _user(db_session)
    target = _user(db_session)
    with pytest.raises(OnyxError):
        assign_restricted_permission__no_commit(
            db_session,
            actor=outsider,
            target_user_id=target.id,
            permission=_READ,
            reason="no authority",
        )


@pytest.mark.usefixtures("tenant_context")
def test_emergency_recovery_restores_only_when_no_holder_exists(
    db_session: Session, recovery_secret: str
) -> None:
    first_target = _user(db_session)
    second_target = _user(db_session)

    row = emergency_restore_holder__no_commit(
        db_session,
        recovery_secret=recovery_secret,
        operator_label="test-operator",
        target_user_id=first_target.id,
        permission=_READ,
        reason="all holders lost",
    )
    db_session.flush()
    require_restricted_permission(db_session, first_target, _READ)
    db_session.refresh(row)
    assert row.granted_by is None
    assert row.granted_via == "offline_recovery"
    recovery_audit = _audit_rows(db_session, "permission_assignment.emergency_restore")
    assert [audit.actor_kind for audit in recovery_audit] == ["offline_recovery"]

    with pytest.raises(OnyxError) as exc_info:
        emergency_restore_holder__no_commit(
            db_session,
            recovery_secret=recovery_secret,
            operator_label="test-operator",
            target_user_id=second_target.id,
            permission=_READ,
            reason="second recovery",
        )
    assert exc_info.value.error_code is OnyxErrorCode.CONFLICT
    assert _audit_rows(db_session, "permission_assignment.refused_holder_exists")


@pytest.mark.usefixtures("tenant_context")
def test_superuser_flag_and_admin_role_grant_no_restricted_authority(
    db_session: Session,
) -> None:
    superuser = _user(db_session, superuser=True)
    admin = create_test_user(db_session, "plain_admin", is_admin=True)
    target = _user(db_session)
    for actor in (superuser, admin):
        with pytest.raises(OnyxError) as exc_info:
            assign_restricted_permission__no_commit(
                db_session,
                actor=actor,
                target_user_id=target.id,
                permission=_READ,
                reason="no authority",
            )
        assert exc_info.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS


# --- Trust record lifecycle --------------------------------------------------


@pytest.mark.usefixtures("tenant_context")
def test_source_without_ceiling_cannot_receive_trust(db_session: Session) -> None:
    pair = _cc_pair(db_session)
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE])
    with patch.dict(_CEILING_PATCH_TARGET, {}, clear=True):
        with pytest.raises(OnyxError):
            set_connector_trust__no_commit(
                db_session,
                actor=manager,
                cc_pair_id=pair.id,
                max_level="INTERNAL",
                reason="test",
            )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_level_above_ceiling_and_invalid_level_are_refused(
    db_session: Session,
) -> None:
    pair = _cc_pair(db_session)
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE])
    with pytest.raises(OnyxError):
        set_connector_trust__no_commit(
            db_session,
            actor=manager,
            cc_pair_id=pair.id,
            max_level="CONFIDENTIAL",
            reason="above ceiling",
        )
    with pytest.raises(OnyxError):
        set_connector_trust__no_commit(
            db_session,
            actor=manager,
            cc_pair_id=pair.id,
            max_level="internal",
            reason="case differs",
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_resetting_trust_revokes_previous_row(db_session: Session) -> None:
    pair = _cc_pair(db_session)
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE, _READ])
    first = set_connector_trust__no_commit(
        db_session, actor=manager, cc_pair_id=pair.id, max_level="PUBLIC", reason="a"
    )
    second = set_connector_trust__no_commit(
        db_session, actor=manager, cc_pair_id=pair.id, max_level="INTERNAL", reason="b"
    )
    db_session.flush()
    assert first.revoked_at is not None
    assert second.revoked_at is None
    active = get_active_connector_trust(db_session, actor=manager, cc_pair_id=pair.id)
    assert active is not None
    assert active.id == second.id


# --- Destination authorization -----------------------------------------------


@pytest.mark.usefixtures("tenant_context")
def test_destination_permits_exact_match_only(db_session: Session) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_DEST])
    endpoint = f"https://embed.example/{uuid4().hex[:6]}"
    set_destination_authorization__no_commit(
        db_session,
        actor=manager,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
        reason="approved",
        expires_at=_future_expiry(),
    )
    db_session.flush()
    tenant = _tenant()
    exact = DestinationRequest(
        tenant_id=tenant,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
    )
    assert is_destination_permitted(
        db_session, level="INTERNAL", request=exact, provider_clearance="INTERNAL"
    )
    assert not is_destination_permitted(
        db_session,
        level="CONFIDENTIAL",
        request=exact,
        provider_clearance="CONFIDENTIAL",
    )
    wrong_purpose = DestinationRequest(
        tenant_id=tenant,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.GENERATION,
    )
    assert not is_destination_permitted(
        db_session,
        level="INTERNAL",
        request=wrong_purpose,
        provider_clearance="INTERNAL",
    )
    wrong_tenant = DestinationRequest(
        tenant_id="other_tenant",
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
    )
    assert not is_destination_permitted(
        db_session,
        level="INTERNAL",
        request=wrong_tenant,
        provider_clearance="INTERNAL",
    )


@pytest.mark.usefixtures("tenant_context")
def test_revoked_and_missing_destination_authorization_deny(
    db_session: Session,
) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_DEST])
    endpoint = f"https://embed.example/{uuid4().hex[:6]}"
    request = DestinationRequest(
        tenant_id=_tenant(),
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
    )
    assert not is_destination_permitted(
        db_session, level="PUBLIC", request=request, provider_clearance="INTERNAL"
    )
    set_destination_authorization__no_commit(
        db_session,
        actor=manager,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
        reason="approved",
        expires_at=_future_expiry(),
    )
    db_session.flush()
    revoke_destination_authorization__no_commit(
        db_session,
        actor=manager,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        reason="withdrawn",
    )
    db_session.flush()
    assert not is_destination_permitted(
        db_session, level="PUBLIC", request=request, provider_clearance="INTERNAL"
    )


@pytest.mark.usefixtures("tenant_context")
def test_connector_trust_holder_cannot_set_destination_authorization(
    db_session: Session,
) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE])
    with pytest.raises(OnyxError):
        set_destination_authorization__no_commit(
            db_session,
            actor=manager,
            provider="openai",
            endpoint="https://x.example",
            purpose=DestinationPurpose.EMBEDDING,
            max_level="PUBLIC",
            reason="wrong permission",
            expires_at=_future_expiry(),
        )


# --- Audit integrity ---------------------------------------------------------


@pytest.mark.usefixtures("tenant_context")
def test_audit_rejects_update_and_delete(db_session: Session) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_DEST])
    set_destination_authorization__no_commit(
        db_session,
        actor=manager,
        provider="openai",
        endpoint=f"https://audit.example/{uuid4().hex[:6]}",
        purpose=DestinationPurpose.EMBEDDING,
        max_level="PUBLIC",
        reason="audit row",
        expires_at=_future_expiry(),
    )
    db_session.flush()
    row = _audit_by(db_session, manager)[0]

    with db_session.begin_nested():
        with pytest.raises(DBAPIError):
            db_session.execute(
                update(HnydaqdTrustAudit)
                .where(HnydaqdTrustAudit.id == row.id)
                .values(reason="tampered")
            )
    with db_session.begin_nested():
        with pytest.raises(DBAPIError):
            db_session.execute(
                HnydaqdTrustAudit.__table__.delete().where(
                    HnydaqdTrustAudit.__table__.c.id == row.id
                )
            )


@pytest.mark.usefixtures("tenant_context")
def test_full_flow_writes_audit_only_by_insert(db_session: Session) -> None:
    """Drive assign, revoke, and set flows. Then check the statements sent to PostgreSQL."""
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE, _DEST])
    other_reader = _user(db_session)
    _assign_directly(db_session, other_reader, [_READ])
    target = _user(db_session)
    engine = db_session.get_bind()
    statements: list[str] = []

    def _record(*args: object) -> None:
        # Event args: conn, cursor, statement, parameters, context, executemany.
        statements.append(str(args[2]))

    event.listen(engine, "before_cursor_execute", _record)
    try:
        assign_restricted_permission__no_commit(
            db_session,
            actor=manager,
            target_user_id=target.id,
            permission=_READ,
            reason="flow",
        )
        revoke_restricted_permission__no_commit(
            db_session,
            actor=manager,
            target_user_id=target.id,
            permission=_READ,
            reason="flow",
        )
        set_destination_authorization__no_commit(
            db_session,
            actor=manager,
            provider="openai",
            endpoint=f"https://flow.example/{uuid4().hex[:6]}",
            purpose=DestinationPurpose.EMBEDDING,
            max_level="PUBLIC",
            reason="flow",
            expires_at=_future_expiry(),
        )
        db_session.flush()
    finally:
        event.remove(engine, "before_cursor_execute", _record)

    audit_statements = [s for s in statements if "hnydaqd_trust_audit" in s.lower()]
    assert audit_statements, "the flow should have written audit rows"
    for statement in audit_statements:
        assert statement.lstrip().upper().startswith("INSERT"), statement
    assert _audit_by(db_session, manager), "INSERT audit rows must be persisted"


# --- Behavioral tests added in Sprint 2N verification ------------------------


def _run_concurrently(bind: Engine, jobs: list[Callable[[Session], None]]) -> list[str]:
    """Run each job in its own session and transaction. Return 'ok' or an error code name."""
    barrier = Barrier(len(jobs))

    def run(job: Callable[[Session], None]) -> str:
        with Session(bind=bind) as session:
            barrier.wait(timeout=10)
            try:
                job(session)
                session.commit()
                return "ok"
            except OnyxError as exc:
                session.rollback()
                return exc.error_code.name
            except DBAPIError:
                session.rollback()
                return "db_refused"

    with ThreadPoolExecutor(max_workers=len(jobs)) as workers:
        return list(workers.map(run, jobs))


@pytest.fixture
def committed_users(db_session: Session) -> Generator[list[UUID], None, None]:
    """Users committed for concurrency tests. Their assignment rows are removed afterwards.

    Audit rows stay: the table is append-only by design.
    """
    ids: list[UUID] = []
    yield ids
    if not ids:
        return
    with Session(bind=db_session.get_bind()) as cleanup:
        cleanup.execute(
            delete(HnydaqdPermissionAssignment).where(
                HnydaqdPermissionAssignment.user_id.in_(ids)
            )
        )
        cleanup.commit()


def _committed_user(
    db_session: Session, ids: list[UUID], *, superuser: bool = False
) -> UUID:
    user = _user(db_session, superuser=superuser)
    db_session.commit()
    ids.append(user.id)
    return user.id


@pytest.mark.usefixtures("tenant_context")
def test_revoked_permission_denies_subsequent_operations(db_session: Session) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_MANAGE])
    other_reader = _user(db_session)
    _assign_directly(db_session, other_reader, [_READ])
    target = _user(db_session)
    assign_restricted_permission__no_commit(
        db_session,
        actor=manager,
        target_user_id=target.id,
        permission=_READ,
        reason="temporary",
    )
    db_session.flush()
    revoke_restricted_permission__no_commit(
        db_session,
        actor=manager,
        target_user_id=target.id,
        permission=_READ,
        reason="ended",
    )
    db_session.flush()
    cc_pair = _cc_pair(db_session)
    with pytest.raises(OnyxError) as exc_info:
        get_active_connector_trust(db_session, actor=target, cc_pair_id=cc_pair.id)
    assert exc_info.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS


@pytest.mark.usefixtures("tenant_context")
def test_emergency_recovery_refuses_wrong_or_unconfigured_secret(
    db_session: Session, recovery_secret: str
) -> None:
    target = _user(db_session)
    with pytest.raises(OnyxError) as wrong_exc:
        emergency_restore_holder__no_commit(
            db_session,
            recovery_secret="wrong-secret",
            operator_label="test-operator",
            target_user_id=target.id,
            permission=_READ,
            reason="guess",
        )
    assert wrong_exc.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    assert _audit_rows(db_session, "permission_assignment.refused_recovery_secret")

    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop(EMERGENCY_RECOVERY_SHA256_ENV, None)
        with pytest.raises(OnyxError) as unset_exc:
            emergency_restore_holder__no_commit(
                db_session,
                recovery_secret=recovery_secret,
                operator_label="test-operator",
                target_user_id=target.id,
                permission=_READ,
                reason="unconfigured",
            )
    assert unset_exc.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    db_session.flush()
    assert (
        db_session.scalar(
            select(HnydaqdPermissionAssignment.id).where(
                HnydaqdPermissionAssignment.user_id == target.id
            )
        )
        is None
    )


@pytest.mark.usefixtures("tenant_context")
def test_last_holder_cannot_revoke_self(db_session: Session) -> None:
    sole = _user(db_session)
    _assign_directly(db_session, sole, [_MANAGE])
    with pytest.raises(OnyxError) as exc_info:
        revoke_restricted_permission__no_commit(
            db_session,
            actor=sole,
            target_user_id=sole.id,
            permission=_MANAGE,
            reason="step down",
        )
    assert exc_info.value.error_code is OnyxErrorCode.CONFLICT
    db_session.flush()
    require_restricted_permission(db_session, sole, _MANAGE)
    refusals = _audit_rows(db_session, "permission_assignment.refused_last_holder")
    assert any(audit.detail.get("self_revoke") is True for audit in refusals)


@pytest.mark.usefixtures("tenant_context")
def test_database_trigger_refuses_last_holder_revocation_without_service(
    db_session: Session,
) -> None:
    """A raw UPDATE that skips the service must still fail in PostgreSQL."""
    holder = _user(db_session)
    _assign_directly(db_session, holder, [_READ])
    row = db_session.scalar(
        select(HnydaqdPermissionAssignment).where(
            HnydaqdPermissionAssignment.user_id == holder.id,
            HnydaqdPermissionAssignment.permission == _READ.value,
        )
    )
    assert row is not None
    with db_session.begin_nested():
        with pytest.raises(DBAPIError) as exc_info:
            db_session.execute(
                update(HnydaqdPermissionAssignment)
                .where(HnydaqdPermissionAssignment.id == row.id)
                .values(revoked_at=func.now())
            )
    assert "last active holder" in str(exc_info.value)
    db_session.expire_all()
    still_active = db_session.scalar(
        select(HnydaqdPermissionAssignment.id).where(
            HnydaqdPermissionAssignment.id == row.id,
            HnydaqdPermissionAssignment.revoked_at.is_(None),
        )
    )
    assert still_active == row.id


@pytest.mark.usefixtures("tenant_context")
def test_trust_audit_rejects_truncate(db_session: Session) -> None:
    with db_session.begin_nested():
        with pytest.raises(DBAPIError):
            db_session.execute(text("TRUNCATE hnydaqd_trust_audit"))


@pytest.mark.usefixtures("tenant_context")
def test_concurrent_emergency_recovery_admits_exactly_one_holder(
    db_session: Session, committed_users: list[UUID], recovery_secret: str
) -> None:
    target_one = _committed_user(db_session, committed_users)
    target_two = _committed_user(db_session, committed_users)
    bind = db_session.get_bind()

    def recover(target_id: UUID) -> Callable[[Session], None]:
        def job(session: Session) -> None:
            emergency_restore_holder__no_commit(
                session,
                recovery_secret=recovery_secret,
                operator_label="test-operator",
                target_user_id=target_id,
                permission=_READ,
                reason="race",
            )

        return job

    outcomes = _run_concurrently(bind, [recover(target_one), recover(target_two)])
    assert sorted(outcomes) == ["CONFLICT", "ok"]
    with Session(bind=bind) as check:
        holders = check.scalars(
            select(HnydaqdPermissionAssignment.user_id).where(
                HnydaqdPermissionAssignment.permission == _READ.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
                HnydaqdPermissionAssignment.user_id.in_([target_one, target_two]),
            )
        ).all()
    assert len(holders) == 1


@pytest.mark.usefixtures("tenant_context")
def test_concurrent_revocation_of_last_two_holders_keeps_one(
    db_session: Session, committed_users: list[UUID]
) -> None:
    manager = _committed_user(db_session, committed_users)
    holder_one = _committed_user(db_session, committed_users)
    holder_two = _committed_user(db_session, committed_users)
    manager_user = db_session.get(User, manager)
    assert manager_user is not None
    _assign_directly(db_session, manager_user, [_MANAGE])
    for holder in (holder_one, holder_two):
        db_session.add(
            HnydaqdPermissionAssignment(
                user_id=holder,
                permission=_READ.value,
                reason="race setup",
                granted_by=manager,
                granted_via="user",
            )
        )
    db_session.commit()
    bind = db_session.get_bind()

    def revoke(target_id: UUID) -> Callable[[Session], None]:
        def job(session: Session) -> None:
            revoke_restricted_permission__no_commit(
                session,
                actor=session.get(User, manager),
                target_user_id=target_id,
                permission=_READ,
                reason="race",
            )

        return job

    outcomes = _run_concurrently(bind, [revoke(holder_one), revoke(holder_two)])
    assert sorted(outcomes) == ["CONFLICT", "ok"]
    with Session(bind=bind) as check:
        active = check.scalars(
            select(HnydaqdPermissionAssignment.user_id).where(
                HnydaqdPermissionAssignment.permission == _READ.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
                HnydaqdPermissionAssignment.user_id.in_([holder_one, holder_two]),
            )
        ).all()
    assert len(active) == 1


@pytest.mark.usefixtures("tenant_context")
def test_concurrent_assignment_and_revocation_leave_consistent_holders(
    db_session: Session, committed_users: list[UUID]
) -> None:
    manager = _committed_user(db_session, committed_users)
    reader = _committed_user(db_session, committed_users)
    leaving = _committed_user(db_session, committed_users)
    joining = _committed_user(db_session, committed_users)
    manager_user = db_session.get(User, manager)
    assert manager_user is not None
    _assign_directly(db_session, manager_user, [_MANAGE])
    for holder in (reader, leaving):
        db_session.add(
            HnydaqdPermissionAssignment(
                user_id=holder,
                permission=_READ.value,
                reason="race setup",
                granted_by=manager,
                granted_via="user",
            )
        )
    db_session.commit()
    bind = db_session.get_bind()

    def revoke_leaving(session: Session) -> None:
        revoke_restricted_permission__no_commit(
            session,
            actor=session.get(User, manager),
            target_user_id=leaving,
            permission=_READ,
            reason="race",
        )

    def assign_joining(session: Session) -> None:
        assign_restricted_permission__no_commit(
            session,
            actor=session.get(User, manager),
            target_user_id=joining,
            permission=_READ,
            reason="race",
        )

    outcomes = _run_concurrently(bind, [revoke_leaving, assign_joining])
    assert sorted(outcomes) == ["ok", "ok"]
    with Session(bind=bind) as check:
        active = set(
            check.scalars(
                select(HnydaqdPermissionAssignment.user_id).where(
                    HnydaqdPermissionAssignment.permission == _READ.value,
                    HnydaqdPermissionAssignment.revoked_at.is_(None),
                    HnydaqdPermissionAssignment.user_id.in_([reader, leaving, joining]),
                )
            ).all()
        )
    assert active == {reader, joining}


@pytest.mark.usefixtures("tenant_context")
def test_destination_request_from_other_tenant_is_denied_and_audited(
    db_session: Session,
) -> None:
    manager = _user(db_session)
    _assign_directly(db_session, manager, [_DEST])
    tenant = get_current_tenant_id()
    endpoint = f"https://tenant.example/{uuid4().hex[:6]}"
    set_destination_authorization__no_commit(
        db_session,
        actor=manager,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="PUBLIC",
        reason="tenant check",
        expires_at=_future_expiry(),
    )
    db_session.flush()
    foreign = DestinationRequest(
        tenant_id="foreign_tenant_for_test",
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
    )
    assert (
        is_destination_permitted(
            db_session,
            level="PUBLIC",
            request=foreign,
            provider_clearance="INTERNAL",
        )
        is False
    )
    refusals = _audit_rows(
        db_session, "destination_authorization.refused_tenant_mismatch"
    )
    assert any(
        audit.detail.get("request_tenant") == "foreign_tenant_for_test"
        for audit in refusals
    )
    assert tenant != "foreign_tenant_for_test"


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_indexing_resolution_never_promotes_and_audits_policy_violation(
    db_session: Session,
) -> None:
    manager = _user(db_session)
    within = _cc_pair(db_session)
    db_session.add(
        HnydaqdConnectorTrust(
            cc_pair_id=within.id,
            source_type=DocumentSource.FILE.value,
            max_level="INTERNAL",
            reason="within ceiling",
            created_by=manager.id,
        )
    )
    stale = _cc_pair(db_session)
    stale_trust = HnydaqdConnectorTrust(
        cc_pair_id=stale.id,
        source_type=DocumentSource.FILE.value,
        max_level="CONFIDENTIAL",
        reason="ceiling was lowered later",
        created_by=manager.id,
    )
    db_session.add(stale_trust)
    unmanaged = _cc_pair(db_session)
    db_session.flush()

    def level(cc_pair_id: int, document: str | None) -> ClassificationLevel:
        return effective_connector_level(
            db_session, cc_pair_id=cc_pair_id, document_level=document
        )

    assert level(within.id, "PUBLIC") is ClassificationLevel.PUBLIC
    assert level(within.id, "INTERNAL") is ClassificationLevel.INTERNAL
    assert level(within.id, "CONFIDENTIAL") is ClassificationLevel.RAW_SECRET
    assert level(within.id, None) is ClassificationLevel.RAW_SECRET
    assert level(unmanaged.id, "PUBLIC") is ClassificationLevel.RAW_SECRET
    assert level(stale.id, "PUBLIC") is ClassificationLevel.RAW_SECRET
    violations = _audit_rows(db_session, "connector_trust.policy_violation")
    assert any(audit.target_id == str(stale_trust.id) for audit in violations)


def test_no_http_route_imports_the_recovery_or_trust_service() -> None:
    """Static reachability check: no server module imports the trust or recovery service."""
    backend = Path(__file__).resolve().parents[3]
    server_paths = [
        backend / "onyx" / "server",
        backend / "ee" / "onyx" / "server",
        backend / "onyx" / "main.py",
        backend / "ee" / "onyx" / "main.py",
    ]
    files = [
        candidate
        for path in server_paths
        for candidate in (path.rglob("*.py") if path.is_dir() else [path])
        if candidate.is_file()
    ]
    offenders = [
        str(candidate.relative_to(backend))
        for candidate in files
        if "hnydaqd_connector_trust" in candidate.read_text()
    ]
    assert offenders == []


# --- Direct SQL cannot bypass the holder invariant ---------------------------


@pytest.mark.usefixtures("tenant_context")
def test_direct_delete_of_last_holder_is_refused(db_session: Session) -> None:
    holder = _user(db_session)
    _assign_directly(db_session, holder, [_READ])
    db_session.flush()
    with db_session.begin_nested():
        with pytest.raises(DBAPIError) as exc_info:
            db_session.execute(
                delete(HnydaqdPermissionAssignment).where(
                    HnydaqdPermissionAssignment.user_id == holder.id,
                    HnydaqdPermissionAssignment.permission == _READ.value,
                )
            )
    assert "last active holder" in str(exc_info.value)
    db_session.expire_all()
    assert _active_holder_count(db_session, _READ, [holder.id]) == 1


@pytest.mark.usefixtures("tenant_context")
def test_direct_update_cannot_move_an_active_holder_to_another_user(
    db_session: Session,
) -> None:
    holder = _user(db_session)
    other = _user(db_session)
    _assign_directly(db_session, holder, [_READ])
    db_session.flush()
    with db_session.begin_nested():
        with pytest.raises(DBAPIError) as exc_info:
            db_session.execute(
                update(HnydaqdPermissionAssignment)
                .where(
                    HnydaqdPermissionAssignment.user_id == holder.id,
                    HnydaqdPermissionAssignment.permission == _READ.value,
                )
                .values(user_id=other.id)
            )
    assert "identity of an active holder" in str(exc_info.value)
    db_session.expire_all()
    assert _active_holder_count(db_session, _READ, [holder.id]) == 1
    assert _active_holder_count(db_session, _READ, [other.id]) == 0


@pytest.mark.usefixtures("tenant_context")
def test_bulk_update_revoking_every_holder_in_one_statement_is_refused(
    db_session: Session,
) -> None:
    first = _user(db_session)
    second = _user(db_session)
    _assign_directly(db_session, first, [_READ])
    _assign_directly(db_session, second, [_READ])
    db_session.flush()
    with db_session.begin_nested():
        with pytest.raises(DBAPIError) as exc_info:
            db_session.execute(
                update(HnydaqdPermissionAssignment)
                .where(
                    HnydaqdPermissionAssignment.user_id.in_([first.id, second.id]),
                    HnydaqdPermissionAssignment.permission == _READ.value,
                )
                .values(revoked_at=func.now())
            )
    assert "last active holder" in str(exc_info.value)
    db_session.expire_all()
    assert _active_holder_count(db_session, _READ, [first.id, second.id]) == 2


@pytest.mark.usefixtures("tenant_context")
def test_direct_update_of_reason_on_sole_holder_is_allowed(
    db_session: Session,
) -> None:
    """The statement guard must not block updates that keep the holder active."""
    holder = _user(db_session)
    _assign_directly(db_session, holder, [_READ])
    db_session.flush()
    db_session.execute(
        update(HnydaqdPermissionAssignment)
        .where(
            HnydaqdPermissionAssignment.user_id == holder.id,
            HnydaqdPermissionAssignment.permission == _READ.value,
        )
        .values(reason="annotated")
    )
    db_session.flush()
    assert _active_holder_count(db_session, _READ, [holder.id]) == 1


@pytest.mark.usefixtures("tenant_context")
def test_truncate_of_assignment_table_is_refused(db_session: Session) -> None:
    holder = _user(db_session)
    _assign_directly(db_session, holder, [_READ])
    db_session.flush()
    with db_session.begin_nested():
        with pytest.raises(DBAPIError):
            db_session.execute(text("TRUNCATE hnydaqd_permission_assignment"))
    db_session.expire_all()
    assert _active_holder_count(db_session, _READ, [holder.id]) == 1


def test_concurrent_direct_sql_and_service_revocation_keep_one_holder(
    db_session: Session, committed_users: list[UUID]
) -> None:
    manager = _committed_user(db_session, committed_users)
    holder_one = _committed_user(db_session, committed_users)
    holder_two = _committed_user(db_session, committed_users)
    manager_user = db_session.get(User, manager)
    assert manager_user is not None
    _assign_directly(db_session, manager_user, [_MANAGE])
    for holder in (holder_one, holder_two):
        db_session.add(
            HnydaqdPermissionAssignment(
                user_id=holder,
                permission=_READ.value,
                reason="race setup",
                granted_by=manager,
                granted_via="user",
            )
        )
    db_session.commit()
    bind = db_session.get_bind()

    def service_revoke(session: Session) -> None:
        revoke_restricted_permission__no_commit(
            session,
            actor=session.get(User, manager),
            target_user_id=holder_one,
            permission=_READ,
            reason="service path",
        )

    def direct_sql_revoke(session: Session) -> None:
        session.execute(
            update(HnydaqdPermissionAssignment)
            .where(
                HnydaqdPermissionAssignment.user_id == holder_two,
                HnydaqdPermissionAssignment.permission == _READ.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
            )
            .values(revoked_at=func.now(), revoked_by=manager)
        )

    outcomes = _run_concurrently(bind, [service_revoke, direct_sql_revoke])
    assert outcomes.count("ok") == 1, outcomes
    assert set(outcomes) - {"ok"} <= {"CONFLICT", "db_refused"}, outcomes
    with Session(bind=bind) as check:
        active = check.scalar(
            select(func.count())
            .select_from(HnydaqdPermissionAssignment)
            .where(
                HnydaqdPermissionAssignment.permission == _READ.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
                HnydaqdPermissionAssignment.user_id.in_([holder_one, holder_two]),
            )
        )
    assert active == 1


# --- Refusal audit: transaction, rollback, and failure behavior ---------------


@pytest.mark.usefixtures("tenant_context")
def test_refusal_audit_survives_rollback_of_the_denied_operation(
    db_session: Session,
) -> None:
    sole = _user(db_session)
    sole_id = sole.id
    _assign_directly(db_session, sole, [_MANAGE])
    db_session.flush()
    with pytest.raises(OnyxError):
        revoke_restricted_permission__no_commit(
            db_session,
            actor=sole,
            target_user_id=sole_id,
            permission=_MANAGE,
            reason="step down",
        )
    db_session.rollback()
    refusals = _audit_rows(db_session, "permission_assignment.refused_last_holder")
    assert any(audit.actor_user_id == sole_id for audit in refusals)


@pytest.mark.usefixtures("tenant_context")
def test_audit_write_failure_refuses_operation_and_claims_no_audit(
    db_session: Session,
) -> None:
    sole = _user(db_session)
    _assign_directly(db_session, sole, [_MANAGE])
    db_session.flush()
    before = len(_audit_rows(db_session, "permission_assignment.refused_last_holder"))
    with patch(
        "onyx.db.hnydaqd_connector_trust.get_session_with_tenant",
        side_effect=RuntimeError("audit store unavailable"),
    ):
        with pytest.raises(OnyxError) as exc_info:
            revoke_restricted_permission__no_commit(
                db_session,
                actor=sole,
                target_user_id=sole.id,
                permission=_MANAGE,
                reason="step down",
            )
    assert exc_info.value.error_code is OnyxErrorCode.INTERNAL_ERROR
    db_session.expire_all()
    assert _active_holder_count(db_session, _MANAGE, [sole.id]) == 1
    after = len(_audit_rows(db_session, "permission_assignment.refused_last_holder"))
    assert after == before


# --- Recovery secret: missing, invalid, malformed, and valid cases ------------


@pytest.mark.usefixtures("tenant_context", "recovery_secret")
def test_recovery_refuses_human_password_shaped_secret(db_session: Session) -> None:
    target = _user(db_session)
    with pytest.raises(OnyxError) as exc_info:
        emergency_restore_holder__no_commit(
            db_session,
            recovery_secret="correct horse battery staple",
            target_user_id=target.id,
            permission=_READ,
            reason="human password",
            operator_label="test-operator",
        )
    assert exc_info.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    db_session.flush()
    assert _active_holder_count(db_session, _READ, [target.id]) == 0
    refusals = _audit_rows(db_session, "permission_assignment.refused_recovery_secret")
    assert any(audit.detail.get("secret_well_formed") is False for audit in refusals)


@pytest.mark.usefixtures("tenant_context")
def test_recovery_fails_closed_on_malformed_configuration(
    db_session: Session, recovery_secret: str
) -> None:
    target = _user(db_session)
    with patch.dict(os.environ, {EMERGENCY_RECOVERY_SHA256_ENV: "not-a-sha256"}):
        with pytest.raises(OnyxError) as exc_info:
            emergency_restore_holder__no_commit(
                db_session,
                recovery_secret=recovery_secret,
                target_user_id=target.id,
                permission=_READ,
                reason="bad config",
                operator_label="test-operator",
            )
    assert exc_info.value.error_code is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    db_session.flush()
    assert _active_holder_count(db_session, _READ, [target.id]) == 0


@pytest.mark.usefixtures("tenant_context")
def test_recovery_audit_never_contains_the_secret(
    db_session: Session, recovery_secret: str
) -> None:
    wrong_target = _user(db_session)
    target = _user(db_session)
    with pytest.raises(OnyxError):
        emergency_restore_holder__no_commit(
            db_session,
            recovery_secret="f" * 64,
            target_user_id=wrong_target.id,
            permission=_READ,
            reason="wrong secret",
            operator_label="test-operator",
        )
    emergency_restore_holder__no_commit(
        db_session,
        recovery_secret=recovery_secret,
        target_user_id=target.id,
        permission=_READ,
        reason="valid recovery",
        operator_label="test-operator",
    )
    db_session.flush()
    rows = _audit_rows(db_session, "permission_assignment.emergency_restore")
    rows += _audit_rows(db_session, "permission_assignment.refused_recovery_secret")
    assert rows
    dumped = json.dumps([row.detail for row in rows], default=str)
    assert recovery_secret not in dumped
    restored = [
        row
        for row in rows
        if row.operation == "permission_assignment.emergency_restore"
    ]
    assert restored and restored[0].actor_kind == "offline_recovery"
    assert restored[0].actor_user_id is None
