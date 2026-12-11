"""Structural regression tests for B1 (admin search) and B2 (Contextual RAG).

These read the Onyx source with `ast` and do not import Onyx, so they run in the
lightweight workflow. They prove the ORDER of calls: the gate runs before the
data leaves, and every LLM call on document content is preceded by the guard.
Behavioural tests with real objects live in tests_onyx/.
"""

import ast
import os

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
QUERY_BACKEND = "onyx/server/query_and_chat/query_backend.py"
CHAT_BACKEND = "onyx/server/query_and_chat/chat_backend.py"
INDEXING = "onyx/indexing/indexing_pipeline.py"


def _source(rel: str) -> str:
    with open(os.path.join(BACKEND, rel), encoding="utf-8") as handle:
        return handle.read()


def _tree(rel: str) -> ast.Module:
    return ast.parse(_source(rel))


def _func(tree: ast.Module, name: str) -> ast.AST:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"function {name!r} not found")


def _ident(call: ast.Call) -> str | None:
    func = call.func
    return func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)


def _all_calls(node: ast.AST, name: str) -> list[int]:
    """Line numbers of every call to `name` in the subtree, nested functions included."""
    return sorted(
        sub.lineno
        for sub in ast.walk(node)
        if isinstance(sub, ast.Call) and _ident(sub) == name
    )


def _own_calls(fn: ast.AST, name: str) -> list[int]:
    """Calls to `name` made directly by `fn`, excluding nested function bodies."""
    lines: list[int] = []
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Call) and _ident(node) == name:
            lines.append(node.lineno)
        stack.extend(ast.iter_child_nodes(node))
    return sorted(lines)


# ---- B1: /admin/search --------------------------------------------------------

def test_admin_search_gates_before_serialization() -> None:
    fn = _func(_tree(QUERY_BACKEND), "admin_search")
    gate = _all_calls(fn, "gate_chunks_for_user")
    serialize = _all_calls(fn, "from_chunks_or_sections")
    assert gate and serialize, "gate or serialization call missing from admin_search"
    assert max(gate) < min(serialize), "chunks are serialized before the HNYDAQD gate"


def test_both_admin_retrieval_paths_pass_through_the_gate() -> None:
    fn = _func(_tree(QUERY_BACKEND), "admin_search")
    retrieval = _all_calls(fn, "random_retrieval") + _all_calls(fn, "keyword_retrieval")
    gate = _all_calls(fn, "gate_chunks_for_user")
    assert len(retrieval) == 2, "expected random_retrieval and keyword_retrieval"
    assert gate and min(gate) > max(retrieval), "a retrieval path bypasses the gate"


def test_onyx_acl_filters_are_still_built_for_admin_search() -> None:
    fn = _func(_tree(QUERY_BACKEND), "admin_search")
    assert _all_calls(fn, "build_access_filters_for_user"), "Onyx ACL removed"


def test_chat_log_does_not_claim_an_active_gate() -> None:
    assert "policy gate aktif" not in _source(CHAT_BACKEND)


# ---- B2: Contextual RAG -------------------------------------------------------

def test_guard_is_defined_and_calls_the_indexing_policy() -> None:
    fn = _func(_tree(INDEXING), "_enforce_contextual_rag_policy")
    assert _all_calls(fn, "assert_contextual_rag_provider_allowed"), "guard does not enforce policy"


def test_only_known_llm_invoke_sites_exist() -> None:
    """Any new llm.invoke in this file must be reviewed and added here on purpose."""
    tree = _tree(INDEXING)
    holders = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _own_calls(node, "invoke"):
                holders.add(node.name)
    assert holders == {"_summarize_document", "assign_context"}, holders


def test_guard_runs_before_any_llm_call_in_each_entry_point() -> None:
    tree = _tree(INDEXING)
    for name in ("add_document_summaries", "add_chunk_summaries"):
        fn = _func(tree, name)
        guard = _own_calls(fn, "_enforce_contextual_rag_policy")
        assert guard, f"{name} does not call _enforce_contextual_rag_policy directly"
        llm_calls = _all_calls(fn, "invoke") + _all_calls(fn, "_summarize_document")
        assert llm_calls, (
            f"{name} no longer reaches an LLM call; update this test if the "
            "contextual path was intentionally restructured"
        )
        assert guard[0] < min(llm_calls), f"{name} reaches an LLM before the guard"


def test_contextual_entry_point_uses_only_guarded_functions() -> None:
    fn = _func(_tree(INDEXING), "add_contextual_summaries")
    assert _all_calls(fn, "add_document_summaries")
    assert _all_calls(fn, "add_chunk_summaries")
    assert _all_calls(fn, "invoke") == [], "add_contextual_summaries calls an LLM directly"
