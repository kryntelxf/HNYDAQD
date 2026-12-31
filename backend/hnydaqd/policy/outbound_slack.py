"""Outbound gate for Slack. Pure, no database (SD-021).

A message may leave for Slack only when every condition holds:
- the destination is authorized by a verified server-side decision;
- the origin is known and trusted;
- the session is verified non-protected;
- the classification is known and PUBLIC;
- the release status is RELEASED.

RELEASED alone never permits Slack. RAW_SECRET never passes without a verified destination
authorization. Authentication of a Slack user or workspace is not destination authorization.
"""

from __future__ import annotations

from enum import Enum

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.release_state import ReleaseStatus


class ContentOrigin(str, Enum):
    """Where a message came from. Assigned by server code, never by a client."""

    USER_PROVIDED = "USER_PROVIDED"
    MODEL_GENERATED = "MODEL_GENERATED"
    SYSTEM_GENERATED = "SYSTEM_GENERATED"
    COMPACTION_SUMMARY = "COMPACTION_SUMMARY"
    COPIED = "COPIED"
    UNKNOWN = "UNKNOWN"


# Classes that count as ordinary content. Owner decision still open: only PUBLIC
# is named here, so no other class can establish ordinary content.
ORDINARY_CLASSES: frozenset[ClassificationLevel] = frozenset(
    {ClassificationLevel.PUBLIC}
)

# Origins that can establish ordinary content. Unknown origin never can.
TRUSTED_ORIGINS: frozenset[ContentOrigin] = frozenset(
    {ContentOrigin.SYSTEM_GENERATED, ContentOrigin.MODEL_GENERATED}
)


def slack_destination_authorized() -> bool:
    """Whether a verified server-side decision authorizes Slack as a destination.

    No such decision exists yet. The schema has no Slack clearance, and the
    configuration has no verified approval. Until one exists, this returns False.
    Do not replace it with a check on the workspace, the token, or a user.
    """
    return False


def slack_outbound_allowed(
    *,
    origin: ContentOrigin,
    classification: str | None,
    release_status: str | None,
    session_protected: bool,
    destination_authorized: bool,
) -> bool:
    """True only when every outbound condition holds. Unknown input denies."""
    if not destination_authorized:
        return False
    if origin not in TRUSTED_ORIGINS:
        return False
    if session_protected:
        return False
    if classification is None:
        return False
    try:
        klass = ClassificationLevel(classification)
        status = ReleaseStatus(release_status) if release_status is not None else None
    except ValueError:
        return False
    if klass not in ORDINARY_CLASSES:
        return False
    return status is ReleaseStatus.RELEASED
