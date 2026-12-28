"""Static wiring checks for protected sessions and message stamps (Stage B3).

These tests parse source files. They do not run the DB layer, which needs
SQLAlchemy and PostgreSQL. Behavior of the DB layer stays BLOCKED BY
ENVIRONMENT. A passing check here shows only that the call sites exist.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
STAMPED_FILES = ("onyx/db/chat.py", "onyx/db/chat_response.py")


def _tree(path: str) -> ast.Module:
    return ast.parse((BACKEND / path).read_text(encoding="utf-8"))


def _function(tree: ast.Module, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found")


def _calls_named(node: ast.AST, name: str) -> list[ast.Call]:
    return [
        child
        for child in ast.walk(node)
        if isinstance(child, ast.Call)
        and isinstance(child.func, ast.Name)
        and child.func.id == name
    ]


def _names(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def test_every_chat_message_construction_is_stamped() -> None:
    for path in STAMPED_FILES:
        for call in _calls_named(_tree(path), "ChatMessage"):
            keywords = {keyword.arg for keyword in call.keywords}
            assert {"protection_class", "release_status"} <= keywords, (
                f"{path}:{call.lineno} creates a ChatMessage without a stamp"
            )


def test_new_chat_sessions_are_protected() -> None:
    db_chat = _tree("onyx/db/chat.py")
    create = _function(db_chat, "create_chat_session")
    session_calls = _calls_named(create, "ChatSession")
    assert session_calls
    assert any(
        keyword.arg == "protected_context"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for call in session_calls
        for keyword in call.keywords
    )

    child_calls = _calls_named(_tree("onyx/db/chat_response.py"), "ChatSession")
    assert any(
        keyword.arg == "protected_context"
        for call in child_calls
        for keyword in call.keywords
    ), "child sessions must also be protected"


def test_history_load_checks_every_message_and_denies_the_turn() -> None:
    body = _function(_tree("onyx/db/chat.py"), "load_message_branch")
    assert _calls_named(body, "_select_message_branch")
    assert _calls_named(body, "history_readable")
    assert "PROTECTED_CONTEXT_DENIED" in _names(body) or any(
        isinstance(node, ast.Attribute) and node.attr == "PROTECTED_CONTEXT_DENIED"
        for node in ast.walk(body)
    )


def test_summary_lookup_checks_readability_before_returning() -> None:
    body = _function(_tree("onyx/db/chat.py"), "find_summary_for_branch")
    assert _calls_named(body, "history_readable")
