"""Static wiring checks for file access and file-producing tools (Stage B5).

These tests parse source files. The access module needs SQLAlchemy, which is
not installed here, so access behavior stays BLOCKED BY ENVIRONMENT.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _tree(path: str) -> ast.Module:
    return ast.parse((BACKEND / path).read_text(encoding="utf-8"))


def _function(tree: ast.AST, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found")


def _names(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _not_protected_checks(node: ast.AST) -> int:
    return sum(
        1
        for child in ast.walk(node)
        if isinstance(child, ast.UnaryOp)
        and isinstance(child.op, ast.Not)
        and isinstance(child.operand, ast.Name)
        and child.operand.id == "ALL_PROVIDERS_PROTECTED"
    )


def test_python_and_custom_tools_are_disabled_for_protected_providers() -> None:
    body = _function(_tree("onyx/tools/tool_constructor.py"), "_construct_tools_impl")
    assert _not_protected_checks(body) >= 2, (
        "Python and OpenAPI tool branches must both check ALL_PROVIDERS_PROTECTED"
    )


def test_chat_file_owner_branch_requires_released_message() -> None:
    # Owner and share both pass the shared release filter (SD-019).
    body = _function(_tree("onyx/access/access.py"), "user_can_access_chat_file")
    assert "release_display_filter" in _names(body)


def test_public_share_never_exposes_a_protected_session() -> None:
    access = _tree("onyx/access/access.py")
    for name in ("user_can_access_chat_file", "_user_can_access_chat_image_gen_file"):
        body = _function(access, name)
        assert "protected_context" in {
            node.attr for node in ast.walk(body) if isinstance(node, ast.Attribute)
        }, f"{name} must exclude protected sessions from PUBLIC shares"


def _is_provenance_guard(test: ast.expr) -> bool:
    """True for ``raw_session_id is None or raw_message_id is None``.

    Matches the guard by meaning: an OR of ``is None`` checks that covers both
    provenance keys. The guard's exact Python shape may change.
    """
    if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or)):
        return False
    checked: set[str] = set()
    for value in test.values:
        if (
            isinstance(value, ast.Compare)
            and isinstance(value.left, ast.Name)
            and len(value.ops) == 1
            and isinstance(value.ops[0], ast.Is)
            and len(value.comparators) == 1
            and isinstance(value.comparators[0], ast.Constant)
            and value.comparators[0].value is None
        ):
            checked.add(value.left.id)
    return {"raw_session_id", "raw_message_id"} <= checked


def test_legacy_unstamped_image_file_is_denied() -> None:
    body = _function(
        _tree("onyx/access/access.py"), "_user_can_access_chat_image_gen_file"
    )
    for node in ast.walk(body):
        if isinstance(node, ast.If) and _is_provenance_guard(node.test):
            returns = [child for child in node.body if isinstance(child, ast.Return)]
            assert returns and isinstance(returns[0].value, ast.Constant)
            assert returns[0].value.value is False
            return
    raise AssertionError("legacy branch for unstamped files not found")
