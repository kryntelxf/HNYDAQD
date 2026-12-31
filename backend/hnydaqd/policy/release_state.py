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


# Stage 1 decision: every provider is protected in the MVP.
ALL_PROVIDERS_PROTECTED = True

# Text that replaces withheld child output. It holds no output, summary, or
# citation, and no error detail.
WITHHELD_AGENT_ANSWER = "Output of this agent is not available in protected context."


def child_output_readable(
    protection_class: str | None,
    release_status: str | None,
    *,
    has_clearance: bool = False,
) -> bool:
    """Decide whether a child's stored output may reach its parent.

    Stored values are strings. An invalid value fails closed. Stage B2 has no
    clearance source, so callers pass has_clearance=False.
    """
    try:
        klass = (
            None if protection_class is None else ClassificationLevel(protection_class)
        )
        status = None if release_status is None else ReleaseStatus(release_status)
    except ValueError:
        return False
    return read_allowed(
        protected_context=ALL_PROVIDERS_PROTECTED,
        protection_class=klass,
        release_status=status,
        has_clearance=has_clearance,
    )


# Stage B3: messages written in a session get this stamp. No classifier exists
# yet, so the stamp uses RAW_SECRET, which is the most restrictive class. A
# stamp of RELEASED lets the same session read the message back. It grants no
# clearance to other sessions, children, or outputs.
STAMP_PROTECTION = ClassificationLevel.RAW_SECRET
STAMP_STATUS = ReleaseStatus.RELEASED


def _parse_stored(
    protection_class: str | None, release_status: str | None
) -> tuple[ClassificationLevel | None, ReleaseStatus | None] | None:
    """Parse stored strings. Return None when a value is invalid."""
    try:
        klass = (
            None if protection_class is None else ClassificationLevel(protection_class)
        )
        status = None if release_status is None else ReleaseStatus(release_status)
    except ValueError:
        return None
    return klass, status


def history_readable(
    protection_class: str | None,
    release_status: str | None,
    *,
    session_protected: bool,
) -> bool:
    """Decide whether a stored message may enter model history for its own session.

    This predicate feeds provider context. NULL denies in every session: no
    authorization proves that unclassified history may leave HNYDAQD. HELD,
    DISCARDED, and unknown values deny too. A RELEASED message is readable
    outside a protected session. Inside one, it needs a known class.
    """
    parsed = _parse_stored(protection_class, release_status)
    if parsed is None:
        return False
    klass, status = parsed
    if status is None or status in (ReleaseStatus.HELD, ReleaseStatus.DISCARDED):
        return False
    if not session_protected:
        return True
    return read_allowed(
        protected_context=True,
        protection_class=klass,
        release_status=status,
        has_clearance=True,
    )


def external_destination_readable(
    protection_class: str | None,
    release_status: str | None,
    *,
    session_protected: bool,
) -> bool:
    """Decide whether content may leave HNYDAQD for an external destination.

    An external destination such as Slack has no clearance. Protected content
    never goes there, even when RELEASED. NULL, HELD, DISCARDED, and unknown
    values deny in every session.
    """
    parsed = _parse_stored(protection_class, release_status)
    if parsed is None:
        return False
    klass, status = parsed
    if status is None or status in (ReleaseStatus.HELD, ReleaseStatus.DISCARDED):
        return False
    if not session_protected:
        return True
    return read_allowed(
        protected_context=True,
        protection_class=klass,
        release_status=status,
        has_clearance=False,
    )


def copy_provenance(
    protection_class: str | None,
    release_status: str | None,
) -> tuple[str, str]:
    """Return the classification and status that a copied message keeps.

    A copy keeps its source's values. It never gains a higher classification, and
    it never gets a new release decision. Only RELEASED content with a known class
    may be copied. Any other source raises before the caller writes a row (SD-020).
    """
    if not history_readable(protection_class, release_status, session_protected=True):
        raise ValueError("Source message may not be copied")
    parsed = _parse_stored(protection_class, release_status)
    if parsed is None:
        raise ValueError("Source message may not be copied")
    klass, status = parsed
    if klass is None or status is None:
        raise ValueError("Source message may not be copied")
    return klass.value, status.value


def display_readable(
    protection_class: str | None,
    release_status: str | None,
    *,
    session_protected: bool,
) -> bool:
    """Decide whether a stored message may be shown to a reader of its session.

    This mirrors release_display_filter() in onyx/db/release_state_filters.py.
    Display of legacy NULL history is kept for ACL-checked reads. NULL never
    counts as RELEASED, and it never enters provider context.
    HELD, DISCARDED, and unknown values stay hidden everywhere.
    """
    parsed = _parse_stored(protection_class, release_status)
    if parsed is None:
        return False
    klass, status = parsed
    if status is None:
        return not session_protected
    if status is ReleaseStatus.RELEASED:
        return not session_protected or klass is not None
    return False
