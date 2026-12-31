"""Mount the HNYDAQD status API into the Onyx app, behind admin permission.

Fail closed: if the admin permission dependency cannot be built, the router is
NOT mounted. It is never mounted without authentication.

The privileged-action audit middleware is installed here too, regardless of
whether the status API mounts, so admin mutations are always recorded.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from fastapi import APIRouter

from hnydaqd.api.security_status import router as status_router

logger = logging.getLogger(__name__)


def _admin_dependency() -> Any:
    """FastAPI dependency requiring the Onyx full-admin permission."""
    from fastapi import Depends

    from onyx.auth.permissions import require_permission
    from onyx.db.enums import Permission

    return Depends(require_permission(Permission.FULL_ADMIN_PANEL_ACCESS))


def mount_hnydaqd_api(
    application: Any,
    include_router: Callable[..., None],
    router: APIRouter = status_router,
) -> bool:
    """Mount the status API. Returns True only if it was mounted with auth."""
    from hnydaqd.audit.admin_actions import AdminActionAuditMiddleware

    if hasattr(application, "add_middleware"):
        application.add_middleware(AdminActionAuditMiddleware)

    try:
        dependency = _admin_dependency()
    except Exception:  # noqa: BLE001 - never mount without authentication
        logger.error(
            "HNYDAQD: admin permission dependency unavailable; "
            "status API NOT mounted",
            exc_info=True,
        )
        return False
    include_router(application, router, dependencies=[dependency])
    return True


def mount_destination_auth_api(
    application: Any,
    include_router: Callable[..., None],
) -> None:
    """Mount the destination grant API with its restricted-permission guard only.

    The guard is applied per route in the router itself. This function never adds
    the admin-panel dependency, so admin status cannot open these routes.
    """
    from onyx.server.features.hnydaqd.destination_auth import (
        router as destination_auth_router,
    )

    include_router(application, destination_auth_router)
