"""MVP boundary decisions for HNYDAQD (Stage 1).

Every provider is protected in the MVP. No PRIVATE treatment exists, so the
restricted operations are denied for every provider. Decisions are pure:
enforcement points call `decide` and raise their own error.

Unknown operations are denied. Only the operations in `_ALLOWED` pass.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class BoundaryOperation(str, Enum):
    ROOT_CHAT_TURN = "root_chat_turn"
    SUBMIT_MESSAGE = "submit_message"
    CHILD_RUN_START = "child_run_start"
    CHILD_HANDOFF = "child_handoff"
    INCOGNITO_START = "incognito_start"
    PARK_RUN = "park_run"
    RESUME_RUN = "resume_run"
    RESUME_STREAM = "resume_stream"


_ALLOWED: frozenset[BoundaryOperation] = frozenset({BoundaryOperation.ROOT_CHAT_TURN})


@dataclass(frozen=True)
class BoundaryDecision:
    allowed: bool
    reason: str


def decide(operation: BoundaryOperation) -> BoundaryDecision:
    if operation in _ALLOWED:
        return BoundaryDecision(allowed=True, reason="allowed")
    return BoundaryDecision(
        allowed=False,
        reason=f"{operation.value} is not available for protected providers in the MVP",
    )


def is_child_run(agent_id: str, root_agent_id: str, parent_run_id: str | None) -> bool:
    """A run is a child run when it has a parent or belongs to a non-root agent."""
    return parent_run_id is not None or agent_id != root_agent_id
