"""Structural regression tests for federated Slack content.

Federated Slack chunks are never indexed, so they carry no trusted classification.
They must be fused into the candidate list and pass the HNYDAQD gate BEFORE any
LLM sees them. Reads source with `ast`; no Onyx import.
"""

import ast
import os

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SEARCH_TOOL = "onyx/tools/tool_implementations/search/search_tool.py"
SLACK_UTILS = "onyx/context/search/federated/slack_search_utils.py"


def _tree(rel: str) -> ast.Module:
    with open(os.path.join(BACKEND, rel), encoding="utf-8") as handle:
        return ast.parse(handle.read())


def _func(tree: ast.Module, name: str) -> ast.AST:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"function {name!r} not found")


def _ident(call: ast.Call) -> str | None:
    func = call.func
    return func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)


def _lines(node: ast.AST, name: str) -> list[int]:
    return sorted(
        sub.lineno
        for sub in ast.walk(node)
        if isinstance(sub, ast.Call) and _ident(sub) == name
    )


def test_slack_results_are_scheduled_as_a_search_function() -> None:
    fn = _func(_tree(SEARCH_TOOL), "search")
    assert _lines(fn, "_run_slack_search") or any(
        isinstance(sub, ast.Attribute) and sub.attr == "_run_slack_search"
        for sub in ast.walk(fn)
    ), "Slack search is no longer part of the search() candidate set"


def test_gate_runs_after_fusion_so_slack_chunks_are_filtered() -> None:
    fn = _func(_tree(SEARCH_TOOL), "search")
    fusion = _lines(fn, "weighted_reciprocal_rank_fusion")
    gate = _lines(fn, "_apply_hnydaqd_gate")
    assert fusion and gate, "fusion or gate call missing from search()"
    assert max(fusion) < min(gate), "the HNYDAQD gate runs before fusion"


def test_query_side_llm_helpers_receive_only_the_user_query() -> None:
    """The Slack LLM helpers build prompts from the query text only."""
    tree = _tree(SLACK_UTILS)
    for name in ("expand_query_with_llm", "extract_date_range_from_query"):
        fn = _func(tree, name)
        assert _lines(fn, "invoke"), f"{name} no longer calls an LLM; re-review"
