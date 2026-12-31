"""Static wiring checks for external destinations and search (Stage B4).

These tests parse source files. They do not run Slack or the DB. Behavior needs
PostgreSQL or a Slack workspace, so it stays BLOCKED BY ENVIRONMENT.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _tree(path: str) -> ast.Module:
    return ast.parse((BACKEND / path).read_text(encoding="utf-8"))


def _function(tree: ast.Module, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found")


def _call_lines(tree: ast.AST, name: str) -> list[int]:
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == name
    ]


def test_slack_gate_runs_before_message_text_is_translated() -> None:
    tree = _tree("onyx/onyxbot/slack/handlers/handle_buttons.py")
    gate = _call_lines(tree, "external_destination_readable")
    translate = _call_lines(tree, "translate_db_message_to_chat_message_detail")
    assert gate, "Slack handler must check external destination readability"
    assert translate
    assert min(gate) < min(translate), "gate must run before text is read"


def test_cross_user_search_excludes_protected_sessions() -> None:
    body = _function(_tree("onyx/db/chat_search.py"), "search_chat_sessions")
    attrs = {
        f"{node.value.id}.{node.attr}"
        for node in ast.walk(body)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
    }
    assert "ChatSession.protected_context" in attrs
    names = {node.id for node in ast.walk(body) if isinstance(node, ast.Name)}
    assert "release_display_filter" in names
