"""Sprint 2E: missing input metadata never becomes InputSource.HUMAN.

Pure tests import onyx.agents.models only. chat_response and presentation need
sqlalchemy and redis, which are not installed here, so those modules are checked
at source level. No database, no provider, no egress decision is exercised here.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import BaseModel

from onyx.agents.compaction import CompactionMetadata
from onyx.agents.models import (
    InputMessageMetadata,
    InputSource,
    input_source_of,
    shows_as_user_message,
    source_may_change,
)

BACKEND = Path(__file__).resolve().parents[2]


def _source(relative: str) -> str:
    return (BACKEND / relative).read_text(encoding="utf-8")


def _function(relative: str, name: str) -> ast.FunctionDef:
    tree = ast.parse(_source(relative))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found in {relative}")


# 1. Existing behavior: PromptMetadata-style metadata was labelled HUMAN.


def test_prompt_style_metadata_is_not_human() -> None:
    # convert_chat_history builds first-turn user text with PromptMetadata, a
    # CompactionMetadata subclass that is not InputMessageMetadata. The old
    # fallback recorded it as HUMAN. It must not now.
    assert input_source_of(CompactionMetadata()) is InputSource.UNKNOWN


def test_old_fallback_value_is_gone_from_accepted_inputs() -> None:
    # Source-level: the old inline fallback `else InputSource.HUMAN` is removed.
    fn = _function("onyx/db/chat_response.py", "_accepted_inputs")
    body = ast.get_source_segment(_source("onyx/db/chat_response.py"), fn) or ""
    assert "else InputSource.HUMAN" not in body
    assert "input_source_of(" in body


# 2. PromptMetadata-style metadata produces UNKNOWN.


def test_missing_metadata_is_unknown() -> None:
    assert input_source_of(None) is InputSource.UNKNOWN


def test_unrecognized_metadata_is_unknown() -> None:
    assert input_source_of({"source": "human"}) is InputSource.UNKNOWN
    assert input_source_of(object()) is InputSource.UNKNOWN


class _LookalikeMetadata(BaseModel):
    # Carries a source-like field but is not InputMessageMetadata.
    source: InputSource = InputSource.HUMAN


def test_lookalike_with_human_source_is_unknown() -> None:
    assert input_source_of(_LookalikeMetadata()) is InputSource.UNKNOWN


# 3. Valid InputMessageMetadata with server-established HUMAN stays HUMAN.


def test_server_human_metadata_stays_human() -> None:
    assert (
        input_source_of(InputMessageMetadata(source=InputSource.HUMAN))
        is InputSource.HUMAN
    )


class _SubclassMetadata(InputMessageMetadata):
    # Stands in for ChatInputMetadata, which lives in onyx.chat.models (needs redis).
    mentions: list[str] = []


def test_subclass_of_input_metadata_keeps_its_source() -> None:
    assert (
        input_source_of(_SubclassMetadata(source=InputSource.HUMAN))
        is InputSource.HUMAN
    )


# 4. Agent metadata remains AGENT and AGENT_RESULT.


def test_agent_metadata_stays_agent() -> None:
    assert (
        input_source_of(InputMessageMetadata(source=InputSource.AGENT))
        is InputSource.AGENT
    )


def test_agent_result_metadata_stays_agent_result() -> None:
    assert (
        input_source_of(
            InputMessageMetadata(source=InputSource.AGENT_RESULT, source_run_id="r1")
        )
        is InputSource.AGENT_RESULT
    )


# 5. Missing or unrecognized metadata cannot become HUMAN (covered above), and
# the new value is a distinct, non-human enum member with the expected JSON form.


def test_unknown_is_distinct_from_human() -> None:
    assert InputSource.UNKNOWN is not InputSource.HUMAN
    assert InputSource.UNKNOWN.value == "unknown"


def test_existing_stored_values_still_parse() -> None:
    # Rows written before this change keep their values. Old readers do not
    # parse "unknown"; see SD-026 rolling-deploy note.
    for raw in ("human", "agent", "agent_result"):
        assert InputSource(raw).value == raw


# 6. Slack and anonymous first-turn input cannot acquire trusted HUMAN here.


def test_first_turn_user_text_is_built_with_prompt_metadata() -> None:
    # The first-turn user message on the send path (and so the Slack and
    # anonymous paths, which call the same handler) has no InputMessageMetadata.
    source = _source("onyx/chat/chat_utils.py")
    assert "metadata=PromptMetadata(" in source
    assert 'id=f"chat:{chat_message.id}"' in source


def test_slack_and_anonymous_share_the_send_path_without_input_metadata() -> None:
    # run_chat_turn is the only in-process caller that Slack uses. It forwards to
    # the same handler as the HTTP send route. Neither builds InputMessageMetadata.
    slack = _source("onyx/onyxbot/slack/handlers/handle_regular_answer.py")
    assert "run_chat_turn(" in slack
    assert "InputMessageMetadata" not in slack
    process = _source("onyx/chat/process_message.py")
    assert "InputMessageMetadata(" not in process


# Display: the user's own message keeps showing, but only for HUMAN and UNKNOWN.


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (InputSource.HUMAN, True),
        (InputSource.UNKNOWN, True),
        (InputSource.AGENT, False),
        (InputSource.AGENT_RESULT, False),
    ],
)
def test_user_message_display_set(source: InputSource, expected: bool) -> None:
    assert shows_as_user_message(source) is expected


def test_presentation_uses_the_display_predicate() -> None:
    fn = _function("onyx/chat/presentation.py", "user_message_packets")
    body = ast.get_source_segment(_source("onyx/chat/presentation.py"), fn) or ""
    assert "shows_as_user_message(" in body
    assert "!= InputSource.HUMAN" not in body


# Storage: re-saving a response may downgrade a legacy HUMAN fallback, never upgrade.


@pytest.mark.parametrize(
    ("stored", "incoming", "allowed"),
    [
        (InputSource.HUMAN, InputSource.HUMAN, True),
        (InputSource.AGENT, InputSource.AGENT, True),
        (InputSource.HUMAN, InputSource.UNKNOWN, True),  # legacy fallback downgraded
        (InputSource.UNKNOWN, InputSource.UNKNOWN, True),
        (InputSource.UNKNOWN, InputSource.HUMAN, False),  # never upgraded
        (InputSource.AGENT, InputSource.UNKNOWN, False),
        (InputSource.AGENT_RESULT, InputSource.HUMAN, False),
        (InputSource.HUMAN, InputSource.AGENT, False),
    ],
)
def test_source_change_rules(
    stored: InputSource, incoming: InputSource, allowed: bool
) -> None:
    assert source_may_change(stored, incoming) is allowed


def test_saved_inputs_guard_uses_source_change_rule() -> None:
    writer = _function("onyx/db/chat_response.py", "write_response_items")
    writer_body = (
        ast.get_source_segment(_source("onyx/db/chat_response.py"), writer) or ""
    )
    assert "_same_accepted_inputs(" in writer_body
    helper = _function("onyx/db/chat_response.py", "_same_accepted_inputs")
    helper_body = (
        ast.get_source_segment(_source("onyx/db/chat_response.py"), helper) or ""
    )
    assert "source_may_change(" in helper_body


# Egress: the input source is not an egress input.


def test_input_source_is_not_an_egress_input() -> None:
    for relative in ("hnydaqd/policy/llm_egress.py", "hnydaqd/policy/llm_scope.py"):
        assert "InputSource" not in _source(relative), relative
