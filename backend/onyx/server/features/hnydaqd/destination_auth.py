"""HTTP API for HNYDAQD destination grants.

Only an explicit HNYDAQD_DESTINATION_AUTH_MANAGE assignment passes. The route
uses the restricted-permission dependency alone. It never uses the standard
permission checks, superuser status, or FULL_ADMIN_PANEL_ACCESS. The service
layer checks the actor again in the same transaction as the write.

Every accepted and refused call is audited. An audit failure fails the call.
"""

from collections.abc import Callable
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends
from hnydaqd.policy.connector_trust import DestinationPurpose
from pydantic import BaseModel
from sqlalchemy.orm import Session

from onyx.auth.hnydaqd_restricted_permissions import (
    require_hnydaqd_restricted_permission,
)
from onyx.auth.users import current_user
from onyx.db.engine.sql_engine import get_session_with_current_tenant
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import (
    record_destination_rejection,
    revoke_destination_authorization__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import User
from onyx.error_handling.exceptions import OnyxError

router = APIRouter(
    prefix="/hnydaqd/destination-authorizations",
    tags=["hnydaqd-destination-auth"],
)

_manage_guard = require_hnydaqd_restricted_permission(
    Permission.HNYDAQD_DESTINATION_AUTH_MANAGE,
    operation="destination_authorization.manage",
)


class DestinationAuthorizationCreate(BaseModel):
    provider: str
    endpoint: str
    purpose: DestinationPurpose
    max_level: str
    reason: str
    # Timezone-aware. Checked against the database clock by the service.
    expires_at: datetime


class DestinationAuthorizationRevoke(BaseModel):
    provider: str
    endpoint: str
    purpose: DestinationPurpose
    reason: str


def _execute(
    user: User,
    operation: str,
    action: Callable[[Session], dict[str, Any]],
) -> dict[str, Any]:
    """Run one mutation in its own transaction and audit a refusal on failure."""
    with get_session_with_current_tenant() as db_session:
        try:
            result = action(db_session)
            db_session.commit()
        except Exception as error:
            db_session.rollback()
            code = (
                error.error_code.code if isinstance(error, OnyxError) else "UNEXPECTED"
            )
            # Raises INTERNAL_ERROR when the audit write fails, so the refusal stays closed.
            record_destination_rejection(
                actor_id=user.id,
                operation=operation,
                detail={"error_code": code},
            )
            raise
    return result


@router.post("")
def create_destination_authorization(
    body: DestinationAuthorizationCreate,
    # Onyx's startup check reads only direct user dependencies, so the route lists
    # current_user itself. The permission check is _manage_guard.
    user: User = Depends(current_user),
    _guard: User = Depends(_manage_guard),
) -> dict[str, Any]:
    def action(db_session: Session) -> dict[str, Any]:
        record = set_destination_authorization__no_commit(
            db_session,
            actor=user,
            provider=body.provider,
            endpoint=body.endpoint,
            purpose=body.purpose,
            max_level=body.max_level,
            reason=body.reason,
            expires_at=body.expires_at,
        )
        return {"id": str(record.id), "expires_at": body.expires_at.isoformat()}

    return _execute(user, "destination_authorization.api_set", action)


@router.post("/revoke")
def revoke_destination(
    body: DestinationAuthorizationRevoke,
    user: User = Depends(current_user),
    _guard: User = Depends(_manage_guard),
) -> dict[str, Any]:
    def action(db_session: Session) -> dict[str, Any]:
        revoked_id = revoke_destination_authorization__no_commit(
            db_session,
            actor=user,
            provider=body.provider,
            endpoint=body.endpoint,
            purpose=body.purpose,
            reason=body.reason,
        )
        return {"revoked": revoked_id is not None}

    return _execute(user, "destination_authorization.api_revoke", action)
