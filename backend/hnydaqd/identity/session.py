"""Map an authenticated Onyx user to an HNYDAQD role.

Security rules:
- Roles never come from chat content.
- Roles never come from email substrings (self-registered emails are
  attacker-controlled). Only exact, verified, operator-configured allow-lists
  can raise a user above INVESTOR.
"""

import logging
import os
from typing import Optional

from hnydaqd.identity.roles import UserRole

logger = logging.getLogger(__name__)

OWNER_EMAILS_ENV = "HNYDAQD_OWNER_EMAILS"
SCIENTIST_EMAILS_ENV = "HNYDAQD_SCIENTIST_EMAILS"
AUDITOR_EMAILS_ENV = "HNYDAQD_AUDITOR_EMAILS"


def _allowlist(name: str) -> frozenset[str]:
    raw = os.environ.get(name, "")
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def determine_role(
    is_admin: bool,
    email: Optional[str],
    *,
    is_verified: bool = False,
) -> UserRole:
    """Return the HNYDAQD role. Default is least privilege (INVESTOR).

    - OWNER: Onyx full admin. If HNYDAQD_OWNER_EMAILS is set, the admin must
      ALSO be in that list and verified; otherwise the admin is not OWNER.
    - SCIENTIST / AUDITOR: exact verified email in the operator allow-list.
    """
    normalized = email.strip().lower() if email else None

    if is_admin:
        owners = _allowlist(OWNER_EMAILS_ENV)
        if not owners:
            return UserRole.OWNER
        if is_verified and normalized in owners:
            return UserRole.OWNER

    if normalized and is_verified:
        if normalized in _allowlist(SCIENTIST_EMAILS_ENV):
            return UserRole.SCIENTIST
        if normalized in _allowlist(AUDITOR_EMAILS_ENV):
            return UserRole.AUDITOR

    return UserRole.INVESTOR
