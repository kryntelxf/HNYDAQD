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


ANONYMOUS_EMAIL = "anonymous@onyx.app"  # mirrors onyx.configs.constants


def _is_anonymous(user: Any) -> bool:
    account_type = getattr(user, "account_type", None)
    value = getattr(account_type, "value", account_type)
    if value is not None and str(value).strip().upper() == "ANONYMOUS":
        return True
    email = getattr(user, "email", None)
    return bool(email) and str(email).strip().lower() == ANONYMOUS_EMAIL


def resolve_hnydaqd_role(user: Any) -> UserRole:
    # Anonymous callers (for example the Slack bot in a public channel) are the
    # lowest role. Onyx ACL may let them read "public" documents, but HNYDAQD
    # classification still applies: they get PUBLIC content only.
    if _is_anonymous(user):
        return UserRole.ANONYMOUS
    return determine_role(
        is_admin=_is_onyx_full_admin(user),
        email=getattr(user, "email", None),
        is_verified=bool(getattr(user, "is_verified", False)),
    )
