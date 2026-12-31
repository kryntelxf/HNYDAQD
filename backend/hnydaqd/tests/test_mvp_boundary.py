"""Unit tests for the Stage 1 MVP boundary decisions.

These prove the pure decision functions only. Server-side enforcement at the
Onyx call sites is covered by integration tests, which are BLOCKED in this
environment when Onyx dependencies are missing.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from hnydaqd.policy.mvp_boundary import BoundaryOperation, decide, is_child_run

RESTRICTED = [op for op in BoundaryOperation if op != BoundaryOperation.ROOT_CHAT_TURN]


def test_root_chat_turn_is_allowed() -> None:
    decision = decide(BoundaryOperation.ROOT_CHAT_TURN)
    assert decision.allowed is True
    assert decision.reason == "allowed"


@pytest.mark.parametrize("operation", RESTRICTED, ids=lambda op: op.value)
def test_every_restricted_operation_is_denied(operation: BoundaryOperation) -> None:
    decision = decide(operation)
    assert decision.allowed is False
    assert operation.value in decision.reason


def test_restricted_set_covers_all_stage1_points() -> None:
    # Fail-closed inventory: a new operation is denied by default, and this
    # test names the points that Stage 1 must restrict.
    assert {
        BoundaryOperation.SUBMIT_MESSAGE,
        BoundaryOperation.CHILD_RUN_START,
        BoundaryOperation.CHILD_HANDOFF,
        BoundaryOperation.INCOGNITO_START,
        BoundaryOperation.PARK_RUN,
        BoundaryOperation.RESUME_RUN,
        BoundaryOperation.RESUME_STREAM,
    } == set(RESTRICTED)


def test_root_run_without_parent_is_not_a_child() -> None:
    assert is_child_run("chat-1", "chat-1", None) is False


def test_non_root_agent_is_a_child() -> None:
    assert is_child_run("agent-2", "chat-1", None) is True


def test_run_with_parent_is_a_child_even_for_root_agent() -> None:
    assert is_child_run("chat-1", "chat-1", "42") is True


_RUN_STORE = (
    pathlib.Path(__file__).resolve().parents[2] / "onyx" / "chat" / "run_store.py"
)


def _method_source(method: str) -> str:
    """Source of a ChatRunStore method, read without importing Onyx."""
    tree = ast.parse(_RUN_STORE.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "ChatRunStore":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == method:
                    return ast.get_source_segment(_RUN_STORE.read_text(), item) or ""
    raise AssertionError(f"ChatRunStore.{method} not found")


def test_static_wiring_submit_message_is_gated() -> None:
    # Static wiring check only: it reads source and does not run the endpoint.
    assert "_require_allowed(BoundaryOperation.SUBMIT_MESSAGE)" in _method_source(
        "submit_message"
    )


def test_static_wiring_child_run_start_is_gated_and_root_is_not() -> None:
    source = _method_source("reserve_run_id")
    assert "is_child_run(agent.id, str(self.chat_session_id), parent_run_id)" in source
    assert "_require_allowed(BoundaryOperation.CHILD_RUN_START)" in source
