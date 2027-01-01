"""Trusted egress context for one chat turn (SD-024). Pure, no database.

Facts come from server code that already verified the session: `_load_session`
loads the session with the requesting user's id, and `load_message_branch` checks
every history message. This module only turns those facts into an EgressContext.

Missing or inconsistent facts return None, so the gate denies with "no egress context".
Nothing here sets provenance_trusted to True: no stored origin evidence exists yet.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from collections.abc import Generator as GeneratorABC
from dataclasses import dataclass
from typing import TypeVar
from uuid import UUID

from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy.llm_egress import (
    EgressContext,
    EgressPurpose,
    LlmDestination,
    llm_egress_scope,
    payload_all_released,
)

T = TypeVar("T")


@dataclass(frozen=True)
class ChatEgressFacts:
    """Facts read by trusted server code for one turn. Not client input."""

    tenant_id: str | None
    requesting_user_id: UUID | None
    session_owner_id: UUID | None
    session_protected: bool | None
    # One entry per message in the payload, including the new user message.
    history_classes: tuple[str | None, ...]
    history_statuses: tuple[str | None, ...]


def _payload_class(facts: ChatEgressFacts) -> ClassificationLevel | None:
    # A protected session is RAW_SECRET for the whole payload. The stored stamp is
    # the same conservative value, so this never lowers a class.
    if facts.session_protected:
        return ClassificationLevel.RAW_SECRET
    levels: list[ClassificationLevel] = []
    for raw in facts.history_classes:
        if raw is None:
            return None
        try:
            levels.append(ClassificationLevel(raw))
        except ValueError:
            return None
    if not levels:
        return None
    return max(levels, key=lambda level: CLASSIFICATION_RANK[level])


def derive_chat_egress_context(
    facts: ChatEgressFacts, destination: LlmDestination
) -> EgressContext | None:
    """Build the context for one LLM in a turn, or None when any fact is unverifiable."""
    if not facts.tenant_id:
        return None
    if facts.requesting_user_id is None or facts.session_owner_id is None:
        return None
    if facts.requesting_user_id != facts.session_owner_id:
        return None
    if facts.session_protected is None:
        return None
    return EgressContext(
        tenant_id=facts.tenant_id,
        purpose=EgressPurpose.CHAT_COMPLETION,
        destination=destination,
        protection_class=_payload_class(facts),
        all_released=payload_all_released(list(facts.history_statuses)),
        # No stored origin evidence exists (SD-021, SD-023). Provenance is untrusted.
        provenance_trusted=False,
    )


def iter_under_egress(
    context: EgressContext | None, factory: Callable[[], Iterator[T]]
) -> Iterator[T]:
    """Iterate a provider stream with the context active only inside provider work.

    The factory and every next() run under the scope. The scope is never active while
    the consumer runs between yields, so it cannot leak into consumer code. Closing
    this wrapper closes the inner stream under the same scope.
    """
    inner: Iterator[T] | None = None
    try:
        with llm_egress_scope(context):
            inner = factory()
        while True:
            with llm_egress_scope(context):
                try:
                    item = next(inner)
                except StopIteration:
                    return
            yield item
    finally:
        if inner is not None and isinstance(inner, GeneratorABC):
            with llm_egress_scope(context):
                inner.close()
