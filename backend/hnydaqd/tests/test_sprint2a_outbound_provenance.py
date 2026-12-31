"""Outbound Slack gate and copy ordering checks (SD-021).

Pure predicates and source-order wiring. Nothing here runs SQL or Slack. Database and
Slack integration tests are still required before acceptance.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.outbound_slack import (
    ContentOrigin,
    slack_destination_authorized,
    slack_outbound_allowed,
)
from hnydaqd.policy.release_state import ReleaseStatus

BACKEND = Path(__file__).resolve().parents[2]
RELEASED = ReleaseStatus.RELEASED.value
PUBLIC = ClassificationLevel.PUBLIC.value


def _allowed(**overrides: object) -> bool:
    inputs: dict[str, object] = {
        "origin": ContentOrigin.MODEL_GENERATED,
        "classification": PUBLIC,
        "release_status": RELEASED,
        "session_protected": False,
        "destination_authorized": True,
    }
    inputs.update(overrides)
    return slack_outbound_allowed(**inputs)  # type: ignore[arg-type]


# The real configuration: no verified destination authorization exists.


def test_no_verified_slack_authorization_exists() -> None:
    assert slack_destination_authorized() is False


def test_ordinary_message_denied_without_destination_authorization() -> None:
    assert not _allowed(destination_authorized=False)


# Positive path: only with explicit destination authorization and trusted provenance.


def test_ordinary_public_message_allowed_with_authorized_destination() -> None:
    assert _allowed()


# Protected and RAW_SECRET content.


def test_protected_session_denied_even_when_authorized() -> None:
    assert not _allowed(session_protected=True)


@pytest.mark.parametrize("destination_authorized", [False, True])
def test_raw_secret_denied_even_when_released(destination_authorized: bool) -> None:
    assert not _allowed(
        classification=ClassificationLevel.RAW_SECRET.value,
        destination_authorized=destination_authorized,
    )


@pytest.mark.parametrize(
    "klass",
    [ClassificationLevel.INTERNAL.value, ClassificationLevel.CONFIDENTIAL.value],
)
def test_non_public_class_denied_until_owner_names_it_ordinary(klass: str) -> None:
    assert not _allowed(classification=klass)


# Release status.


@pytest.mark.parametrize(
    "status",
    [ReleaseStatus.HELD.value, ReleaseStatus.DISCARDED.value, None, "PENDING"],
)
def test_blocking_or_unknown_status_denied(status: str | None) -> None:
    assert not _allowed(release_status=status)


# Unknown provenance, classification, and input.


@pytest.mark.parametrize(
    "origin",
    [ContentOrigin.UNKNOWN, ContentOrigin.USER_PROVIDED, ContentOrigin.COPIED],
)
def test_untrusted_origin_denied(origin: ContentOrigin) -> None:
    assert not _allowed(origin=origin)


def test_missing_classification_denied() -> None:
    assert not _allowed(classification=None)


def test_unknown_classification_string_denied() -> None:
    assert not _allowed(classification="SECRET_PLUS")


# Source-text wiring: the gate must come before any Slack send or row write.


def _source(relative: str) -> str:
    return (BACKEND / relative).read_text(encoding="utf-8")


def test_regular_answer_gate_precedes_block_build() -> None:
    source = _source("onyx/onyxbot/slack/handlers/handle_regular_answer.py")
    gate = source.index("if not slack_outbound_allowed(")
    build = source.index("all_blocks = build_slack_response_blocks(")
    assert gate < build


def test_regular_answer_sends_notice_when_denied() -> None:
    source = _source("onyx/onyxbot/slack/handlers/handle_regular_answer.py")
    assert "text=PROTECTED_ANSWER_NOTICE" in source


def test_button_gate_precedes_message_translation() -> None:
    source = _source("onyx/onyxbot/slack/handlers/handle_buttons.py")
    gate = source.index("slack_outbound_allowed(")
    translate = source.index(
        "translate_db_message_to_chat_message_detail(chat_message)"
    )
    assert gate < translate


def test_copy_provenance_runs_before_row_is_added() -> None:
    tree = ast.parse(_source("onyx/db/chat.py"))
    creator = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "create_new_chat_message"
    )
    provenance_line = next(
        node.lineno
        for node in ast.walk(creator)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "copy_provenance"
    )
    add_line = next(
        node.lineno
        for node in ast.walk(creator)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "add"
    )
    assert provenance_line < add_line
