"""Behavior tests for child-output holdback (Stage B2).

Tests cover the pure predicate and the sanitizers that hide agent-result text.
Wiring in the DB reader and the run store is checked in
test_child_holdback_wiring.py. The DB reader itself needs PostgreSQL, so it is
BLOCKED BY ENVIRONMENT here.
"""

from __future__ import annotations

import json

from hnydaqd.policy.release_state import (
    WITHHELD_AGENT_ANSWER,
    child_output_readable,
)
from onyx.agents.models import (
    AGENT_RESULT_PREFIX,
    ExecutionStatus,
    InputMessageMetadata,
    InputSource,
    RunState,
    RunStatus,
    StepRecord,
    withhold_agent_result_message,
    withhold_restored_run_inputs,
)
from onyx.llm.models import AssistantMessage, UserMessage

SECRET = "CHILD-SECRET-TEXT"


def _agent_result(run_id: str = "run-1") -> UserMessage:
    return UserMessage(
        id=f"agent-result:{run_id}",
        content=AGENT_RESULT_PREFIX
        + json.dumps({"run_id": run_id, "answer": SECRET}, ensure_ascii=False),
        metadata=InputMessageMetadata(
            source=InputSource.AGENT_RESULT,
            source_run_id=run_id,
            content_metadata=None,
        ),
    )


def _human(text: str) -> UserMessage:
    return UserMessage(
        id="human-1",
        content=text,
        metadata=InputMessageMetadata(
            source=InputSource.HUMAN,
            source_run_id="run-1",
            content_metadata=None,
        ),
    )


def test_unknown_or_held_child_output_is_not_readable() -> None:
    assert not child_output_readable(None, None)
    assert not child_output_readable("PUBLIC", "HELD")
    assert not child_output_readable("PUBLIC", "DISCARDED")
    assert not child_output_readable("PUBLIC", "RELEASED")


def test_invalid_stored_value_fails_closed() -> None:
    assert not child_output_readable("NOT_A_CLASS", "RELEASED", has_clearance=True)
    assert not child_output_readable("PUBLIC", "NOT_A_STATUS", has_clearance=True)


def test_withheld_message_drops_secret_and_keeps_identity() -> None:
    sanitized = withhold_agent_result_message(_agent_result())

    assert SECRET not in sanitized.content
    assert sanitized.id == "agent-result:run-1"
    assert sanitized.metadata.source == InputSource.AGENT_RESULT
    assert sanitized.metadata.source_run_id == "run-1"
    assert sanitized.metadata.content_metadata is None
    payload = json.loads(sanitized.content.removeprefix(AGENT_RESULT_PREFIX))
    assert payload == {"run_id": "run-1", "answer": WITHHELD_AGENT_ANSWER}


def test_human_message_passes_through_unchanged() -> None:
    message = _human("plain question")
    assert withhold_agent_result_message(message) is message


def test_restored_run_inputs_sanitize_run_and_step_copies() -> None:
    step_message = AssistantMessage(id="step-1", content=[])
    state = RunState(
        run_id="run-1",
        status=RunStatus.SUSPENDED,
        input_messages=[_agent_result("child-a")],
        steps=[
            StepRecord(
                message=step_message,
                generation_status=ExecutionStatus.RUNNING,
                input_messages=[_agent_result("child-b")],
            )
        ],
    )

    restored = withhold_restored_run_inputs(state)

    dumped = restored.model_dump_json()
    assert SECRET not in dumped
    assert restored.input_messages[0].metadata.source_run_id == "child-a"
    assert restored.steps[0].input_messages[0].metadata.source_run_id == "child-b"
    # The original state is untouched.
    assert SECRET in state.model_dump_json()
