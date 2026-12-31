"""Resume gate for protected checkpoints. Pure, no database.

A checkpoint stores copies of message content, not references to message rows. A message
that becomes DISCARDED after the checkpoint is written therefore stays inside the
checkpoint. Removing it is not possible, so the resume path refuses instead.

Rules:
- A protected session with any DISCARDED message refuses the resume.
- A protected session with a missing or unknown release status refuses the resume.
- HELD and DISCARDED refuse in every session. A session flag never overrides them.
- An unprotected session keeps its legacy behavior for missing statuses. Unknown
  values refuse, because nothing may be restored from them.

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
    for raw in release_statuses:
        if raw is None:
            if session_protected:
                return False
            continue
        try:
            status = ReleaseStatus(raw)
        except ValueError:
            return False
        if status in (ReleaseStatus.HELD, ReleaseStatus.DISCARDED):
            return False
    return True
