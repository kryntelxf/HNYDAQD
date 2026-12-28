"""Release state and classification rules for HNYDAQD (Stage B1).

Three axes stay separate:
- protection_class: how sensitive the content is.
- release_status: whether protected content may be read or forwarded.
- clearance: whether the destination may receive the content.

Unknown values fail closed. A missing classification counts as RAW_SECRET.
A missing release status counts as HELD. Unknown never becomes PUBLIC.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum

from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel


class ReleaseStatus(str, Enum):
    HELD = "HELD"
    RELEASED = "RELEASED"
    DISCARDED = "DISCARDED"


def effective_class(level: ClassificationLevel | None) -> ClassificationLevel:
    """Map a missing classification to the most restrictive level."""
    return ClassificationLevel.RAW_SECRET if level is None else level


def effective_release(status: ReleaseStatus | None) -> ReleaseStatus:
    """Map a missing release status to HELD, which blocks reads."""
    return ReleaseStatus.HELD if status is None else status


def most_restrictive(
    levels: Iterable[ClassificationLevel | None],
) -> ClassificationLevel:
    """Return the strictest level among the inputs. An empty input is an error."""
    items = [effective_class(level) for level in levels]
    if not items:
        raise ValueError("Output classification needs at least one input class")
    return max(items, key=lambda level: CLASSIFICATION_RANK[level])


def read_allowed(
    *,
    protected_context: bool,
    protection_class: ClassificationLevel | None,
    release_status: ReleaseStatus | None,
    has_clearance: bool,
) -> bool:
    """Decide whether content may be read in the given context.

    Outside a protected context this predicate does not restrict access, and
    normal Onyx authorization still applies. Inside a protected context, only
    RELEASED content with a known class and parent clearance may be read.
    """
    if not protected_context:
        return True
    if protection_class is None:
        return False
    if effective_release(release_status) is not ReleaseStatus.RELEASED:
        return False
    return has_clearance
