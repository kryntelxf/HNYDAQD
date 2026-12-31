"""FastAPI dependency for HNYDAQD restricted permissions.

Only an explicit, active HNYDAQD assignment authorizes a request. Admin status,
superuser status, FULL_ADMIN_PANEL_ACCESS and group grants do not count. The
check runs in the current tenant schema. If the success audit write fails, the
request is refused before the handler runs.

This dependency is a route guard only. It runs in its own transaction, so a
revocation that commits later is not seen. A sensitive mutation must not rely on
it. The mutation services (onyx/db/hnydaqd_connector_trust.py) take the manage
guard lock and check the actor in the same transaction as the write.
"""

from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Depends
from hnydaqd.policy.connector_trust import RESTRICTED_PERMISSION_VALUES

from onyx.auth.users import current_user
from onyx.db.engine.sql_engine import get_session_with_current_tenant
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import (
    record_permission_check_allowed,
    require_restricted_permission,
)
from onyx.db.models import User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from shared_configs.contextvars import get_current_tenant_id


def require_hnydaqd_restricted_permission(
    permission: Permission, *, operation: str
) -> Callable[..., Coroutine[Any, Any, User]]:
    """Build a dependency that requires an explicit assignment of ``permission``.

    Raises at import time when ``permission`` is not a restricted HNYDAQD permission,
    so a route cannot silently use this dependency for an ordinary permission.
    """
    if permission.value not in RESTRICTED_PERMISSION_VALUES:
        raise ValueError(f"{permission.value} is not a restricted HNYDAQD permission.")

    async def dependency(user: User = Depends(current_user)) -> User:
        if not get_current_tenant_id():
            raise OnyxError(
                OnyxErrorCode.UNAUTHENTICATED, "Tenant context is required."
            )
        with get_session_with_current_tenant() as db_session:
            actor_id = require_restricted_permission(db_session, user, permission)
        # Audit before the handler runs. A failed write raises INTERNAL_ERROR.
        record_permission_check_allowed(
            actor_id=actor_id, permission=permission, operation=operation
        )
        return user

    return dependency
