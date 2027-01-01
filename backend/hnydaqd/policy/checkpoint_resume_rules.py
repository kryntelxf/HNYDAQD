"""Resume gate for protected checkpoints. Pure, no database.

A checkpoint stores copies of message content, not references to message rows. A message
that becomes DISCARDED after the checkpoint is written therefore stays inside the
checkpoint. Removing it is not possible, so the resume path refuses instead.

Rules:
- A protected session with any DISCARDED message refuses the resume.
- A missing (NULL) release status refuses the resume in every session. A resume
  sends the restored content to a model, and no authorization proves that
  unclassified content may do so (SD-019).
- HELD, DISCARDED, and unknown values refuse in every session. A session flag never
  overrides them.

A refused resume leaves the response parked. Nothing is revived. Only an explicit
decision by the owner can change that, and that decision is outside this rule.
"""

from __future__ import annotations

from collections.abc import Iterable

from hnydaqd.policy.release_state import ReleaseStatus


def checkpoint_resume_allowed(
    *,
    session_protected: bool,
    release_statuses: Iterable[str | None],
) -> bool:
    """True only when no message of the session blocks the resume."""
    # The rule no longer depends on the session flag. Callers still pass it.
    del session_protected
    for raw in release_statuses:
        if raw is None:
            return False
        try:
            status = ReleaseStatus(raw)
        except ValueError:
            return False
        if status in (ReleaseStatus.HELD, ReleaseStatus.DISCARDED):
            return False
    return True
