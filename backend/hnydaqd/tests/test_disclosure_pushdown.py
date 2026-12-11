"""Structural checks (source order) that disclosure is applied in SQL, before LIMIT.

These are not behavioural proof. They guard against a regression where the predicate
is moved back after the query. Behavioural SQL proof needs Postgres.
"""

import ast
import os

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _text(rel):
    with open(os.path.join(BACKEND, rel), encoding="utf-8") as handle:
        return handle.read()


def _func(rel, name):
    for node in ast.walk(ast.parse(_text(rel))):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"{name} not in {rel}")


def test_document_predicate_is_applied_before_limit() -> None:
    fn = _func("onyx/db/document.py", "get_accessible_documents_for_hierarchy_node_paginated")
    segment = ast.get_source_segment(_text("onyx/db/document.py"), fn) or ""
    assert "disclosable_clause" in segment
    assert segment.index("disclosable_clause if disclosable_clause") < segment.index("stmt.limit(")


def test_shared_tag_rule_is_applied_before_find_tags_returns() -> None:
    fn = _func("onyx/db/tag.py", "find_tags")
    segment = ast.get_source_segment(_text("onyx/db/tag.py"), fn) or ""
    assert "restricted.exists()" in segment
    assert segment.index("restricted.exists()") < segment.index("return")


def test_python_post_filters_are_no_longer_on_the_request_path() -> None:
    assert "filter_documents_by_disclosure" not in _text("onyx/server/features/hierarchy/api.py")
    assert "filter_tags_by_disclosure" not in _text("onyx/server/query_and_chat/query_backend.py")


def test_documents_endpoint_fails_closed_without_a_predicate() -> None:
    assert "sql_false()" in _text("onyx/db/document.py")
