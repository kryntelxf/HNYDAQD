"""Static wiring checks for child-output holdback (Stage B2).

These tests parse source files. They do not run the DB reader or the run
store, because those modules need SQLAlchemy and FastAPI. Behavior of the
reader needs PostgreSQL and stays BLOCKED BY ENVIRONMENT. A passing check here
shows only that the call sites exist.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _function(path: str, name: str) -> ast.FunctionDef:
    tree = ast.parse((BACKEND / path).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found in {path}")


def _calls(node: ast.AST, name: str) -> list[ast.Call]:
    found: list[ast.Call] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func = child.func
        if isinstance(func, ast.Name) and func.id == name:
            found.append(child)
        elif isinstance(func, ast.Attribute) and func.attr == name:
            found.append(child)
    return found


def _attributes(node: ast.AST) -> set[str]:
    return {
        f"{child.value.id}.{child.attr}"
        for child in ast.walk(node)
        if isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name)
    }


def test_db_reader_loads_release_columns_and_checks_each_row() -> None:
    body = _function("onyx/db/chat_subagents.py", "read_agent_completions")
    attrs = _attributes(body)
    assert "ChatMessage.protection_class" in attrs
    assert "ChatMessage.release_status" in attrs
    assert _calls(body, "child_output_readable")


def test_db_reader_withholds_output_and_citations_before_returning() -> None:
    body = _function("onyx/db/chat_subagents.py", "read_agent_completions")
    assert "withheld" in _attributes(body) or any(
        isinstance(node, ast.Name) and node.id == "withheld" for node in ast.walk(body)
    )
    assert _calls(body, "AgentCompletion")
    names = {node.id for node in ast.walk(body) if isinstance(node, ast.Name)}
    assert "WITHHELD_AGENT_ANSWER" in names


def test_agent_result_message_has_a_second_withheld_check() -> None:
    body = _function("onyx/chat/run_store.py", "agent_result_message")
    assert "completion.withheld" in _attributes(body)
    names = {node.id for node in ast.walk(body) if isinstance(node, ast.Name)}
    assert "WITHHELD_AGENT_ANSWER" in names


def test_resume_sanitizes_restored_agent_results() -> None:
    source = (BACKEND / "onyx/chat/run_store.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    resume_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "withhold_restored_run_inputs"
    ]
    assert resume_calls, "resume path must sanitize restored checkpoint inputs"
