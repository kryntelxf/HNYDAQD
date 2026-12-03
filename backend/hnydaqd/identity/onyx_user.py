"""Adapter: resolve the HNYDAQD role from a real Onyx User object.

The Onyx User model has no `is_admin` attribute (authorization is permission
based), so reading `getattr(user, "is_admin", False)` always yields False.
This adapter asks Onyx's permission system instead. Onyx is imported lazily so
the rest of hnydaqd stays importable without Onyx.
"""

import logging
from typing import Any

from hnydaqd.identity.roles import UserRole
from hnydaqd.identity.session import determine_role

logger = logging.getLogger(__name__)


def _is_onyx_full_admin(user: Any) -> bool:
    try:
        from onyx.auth.permissions import has_global_permission
        from onyx.db.enums import Permission

        return bool(has_global_permission(user, Permission.FULL_ADMIN_PANEL_ACCESS))
    except Exception:  # noqa: BLE001 - failure must demote, never promote
        logger.warning(
            "HNYDAQD: could not evaluate Onyx admin permission; "
            "treating user as non-admin",
            exc_info=True,
        )
        return False


def resolve_hnydaqd_role(user: Any) -> UserRole:
    return determine_role(
        is_admin=_is_onyx_full_admin(user),
        email=getattr(user, "email", None),
        is_verified=bool(getattr(user, "is_verified", False)),
    )
