"""Structural regression tests for the indexing-time image summarization path.

Reads source with `ast` only (no Onyx import). Proves that the vision-LLM call is
reachable only through the policy guard, in the order the guard requires.
"""

import ast
import os

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
INDEXING = "onyx/indexing/indexing_pipeline.py"


def _tree() -> ast.Module:
    with open(os.path.join(BACKEND, INDEXING), encoding="utf-8") as handle:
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


def test_image_guard_is_defined_and_enforces_policy() -> None:
    fn = _func(_tree(), "_enforce_image_summarization_policy")
    assert _lines(fn, "assert_indexing_llm_allowed"), "guard does not enforce policy"


def test_image_guard_runs_before_any_image_is_read_or_summarized() -> None:
    fn = _func(_tree(), "_process_image_sections")
    guard = _lines(fn, "_enforce_image_summarization_policy")
    assert guard, "_process_image_sections does not call the image guard"
    first_use = min(
        _lines(fn, "read_file") + _lines(fn, "run_functions_tuples_in_parallel")
    )
    assert min(guard) < first_use, "an image is read or summarized before the guard"


def test_vision_llm_is_called_only_inside_the_guarded_function() -> None:
    tree = _tree()
    guarded = _func(tree, "_process_image_sections")
    start, end = guarded.lineno, guarded.end_lineno
    calls = [
        sub.lineno
        for sub in ast.walk(tree)
        if isinstance(sub, ast.Call) and _ident(sub) == "summarize_image_with_error_handling"
    ]
    assert calls, "expected the vision call inside _process_image_sections"
    assert all(start <= line <= end for line in calls), (
        "summarize_image_with_error_handling is called outside the guarded function"
  )
