"""PostgreSQL test: a revocation that is not yet committed blocks a concurrent assign.

Ordering guaranteed by _require_locked: the assign waits on the manage guard.
After the revocation commits, the assign re-checks the actor and is refused.
Without the guard lock, the assign would pass its check and commit.
"""

import contextvars
import threading
import time
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from onyx.db.engine.sql_engine import get_session_with_current_tenant
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import (
    assign_restricted_permission__no_commit,
    revoke_restricted_permission__no_commit,
)
from onyx.db.models import HnydaqdPermissionAssignment, User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from tests.external_dependency_unit.conftest import create_test_user

MANAGE = Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE
DEST_MANAGE = Permission.HNYDAQD_DESTINATION_AUTH_MANAGE


def _grant(db_session: Session, user: User, permission: Permission) -> None:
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


def _active_rows(db_session: Session, user_id: UUID, permission: Permission) -> int:
    return len(
        db_session.scalars(
            select(HnydaqdPermissionAssignment).where(
                HnydaqdPermissionAssignment.user_id == user_id,
                HnydaqdPermissionAssignment.permission == permission.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
            )
        ).all()
    )


@pytest.mark.usefixtures("tenant_context")
def test_uncommitted_revocation_blocks_concurrent_assign(db_session: Session) -> None:
    holder = create_test_user(db_session, "race_holder", assign_default_group=False)
    actor = create_test_user(db_session, "race_actor", assign_default_group=False)
    target = create_test_user(db_session, "race_target", assign_default_group=False)
    _grant(db_session, holder, MANAGE)
    _grant(db_session, actor, MANAGE)
    db_session.commit()

    revoked_locked = threading.Event()
    release_revoke = threading.Event()
    outcome: dict[str, object] = {}

    def revoke() -> None:
        with get_session_with_current_tenant() as session:
            revoke_restricted_permission__no_commit(
                session,
                actor=holder,
                target_user_id=actor.id,
                permission=MANAGE,
                reason="race test revoke",
            )
            revoked_locked.set()  # The manage guard is now held by this transaction.
            release_revoke.wait(timeout=30)
            session.commit()

    def assign() -> None:
        try:
            with get_session_with_current_tenant() as session:
                assign_restricted_permission__no_commit(
                    session,
                    actor=actor,
                    target_user_id=target.id,
                    permission=DEST_MANAGE,
                    reason="race test assign",
                )
                session.commit()
            outcome["result"] = "committed"
        except OnyxError as exc:
            outcome["result"] = exc.error_code

    revoker = threading.Thread(target=contextvars.copy_context().run, args=(revoke,))
    revoker.start()
    assert revoked_locked.wait(timeout=30)

    assigner = threading.Thread(target=contextvars.copy_context().run, args=(assign,))
    assigner.start()
    time.sleep(1.0)
    assert assigner.is_alive(), "assign must wait for the revocation to finish"
    assert "result" not in outcome

    release_revoke.set()
    revoker.join(timeout=30)
    assigner.join(timeout=30)

    assert outcome["result"] is OnyxErrorCode.INSUFFICIENT_PERMISSIONS
    assert _active_rows(db_session, target.id, DEST_MANAGE) == 0
    assert _active_rows(db_session, actor.id, MANAGE) == 0
