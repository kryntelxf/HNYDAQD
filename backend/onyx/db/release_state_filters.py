"""SQL release-state filter for message reads.

Use it in every query that selects ChatMessage joined to ChatSession. It
mirrors display_readable() in hnydaqd/policy/release_state.py. Keep the two in
step.
"""

from hnydaqd.policy.release_state import ReleaseStatus
from sqlalchemy import ColumnElement, and_, or_

from onyx.db.models import ChatMessage, ChatSession


def release_display_filter() -> ColumnElement[bool]:
    """Messages that a reader of their session may see.

    HELD, DISCARDED, and unknown statuses never match, whatever the session
    flag. NULL matches only in a non-protected session, and never counts as
    RELEASED. A protected session needs a known class and RELEASED.
    """
    released = ChatMessage.release_status == ReleaseStatus.RELEASED.value
    return or_(
        and_(
            ChatSession.protected_context.is_(False),
            or_(ChatMessage.release_status.is_(None), released),
        ),
        and_(ChatMessage.protection_class.is_not(None), released),
    )
