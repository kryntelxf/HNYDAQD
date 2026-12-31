"""Structural tests for the Sprint 2O indexing egress integration.

Reads source with `ast` only (no Onyx import). Proves the gate is wired into the
runtime paths, and that it runs before any model call. Behavior with a real
database is covered by
tests/external_dependency_unit/db/test_hnydaqd_indexing_egress.py.
"""

import ast
import os

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PIPELINE = "onyx/indexing/indexing_pipeline.py"
EMBEDDER = "onyx/indexing/embedder.py"
EGRESS = "onyx/indexing/hnydaqd_egress.py"


def _tree(path: str) -> ast.Module:
    with open(os.path.join(BACKEND, path), encoding="utf-8") as handle:
        return ast.parse(handle.read())


def _func(tree: ast.AST, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"function {name!r} not found")


def _method(tree: ast.AST, cls: str, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == cls:
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == name:
                    return item
    raise AssertionError(f"{cls}.{name} not found")


def _call_name(call: ast.Call) -> str | None:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _call_lines(node: ast.AST, name: str) -> list[int]:
    return sorted(
        sub.lineno
        for sub in ast.walk(node)
        if isinstance(sub, ast.Call) and _call_name(sub) == name
    )


def _encode_lines(node: ast.AST) -> list[int]:
    """Lines of `self.embedding_model.encode(...)`: the only model call there."""
    lines: list[int] = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call) or not isinstance(sub.func, ast.Attribute):
            continue
        target = sub.func.value
        if sub.func.attr == "encode" and isinstance(target, ast.Attribute):
            if target.attr == "embedding_model":
                lines.append(sub.lineno)
    return sorted(lines)


def _bind_with(fn: ast.FunctionDef) -> ast.With | None:
    for node in ast.walk(fn):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            if isinstance(item.context_expr, ast.Call) and (
                _call_name(item.context_expr) == "bind_indexing_cc_pair"
            ):
                return node
    return None


# --- Source binding ------------------------------------------------------


def test_run_indexing_pipeline_binds_connector_pair_around_all_work() -> None:
    fn = _func(_tree(PIPELINE), "run_indexing_pipeline")
    bind = _bind_with(fn)
    assert bind is not None, "run_indexing_pipeline does not bind the connector pair"
    assert _call_lines(bind, "index_doc_batch_with_handler"), (
        "the retry/index handler runs outside the bound connector-pair scope"
    )


def test_bind_runs_before_any_search_settings_lookup() -> None:
    fn = _func(_tree(PIPELINE), "run_indexing_pipeline")
    bind = _bind_with(fn)
    assert bind is not None
    settings_lines = _call_lines(fn, "get_search_settings_by_id")
    assert settings_lines, "expected a search-settings lookup in the pipeline"
    assert min(settings_lines) > bind.lineno, (
        "work happens before the connector pair is bound"
    )


def test_pair_resolution_queries_the_server_database() -> None:
    fn = _func(_tree(PIPELINE), "_resolve_cc_pair_id")
    assert _call_lines(fn, "get_connector_credential_pair"), (
        "pair resolution must query the server database"
    )


# --- Embedding gate ------------------------------------------------------


def test_embedder_gate_runs_before_the_embedding_model() -> None:
    tree = _tree(EMBEDDER)
    fn = _method(tree, "DefaultIndexingEmbedder", "embed_chunks")
    gate = _call_lines(fn, "assert_indexing_embedding_allowed")
    encode = _encode_lines(fn)
    assert gate, "embed_chunks does not call the indexing embedding gate"
    assert encode, "expected the embedding model call in embed_chunks"
    assert max(gate) < min(encode), "chunk text reaches the model before the gate"


def test_embedder_no_longer_uses_the_provider_only_gate() -> None:
    tree = _tree(EMBEDDER)
    assert not _call_lines(tree, "assert_onyx_embedding_provider_allowed")


# --- LLM gates -----------------------------------------------------------


def test_image_guard_passes_the_llm_object_not_only_a_provider_name() -> None:
    fn = _func(_tree(PIPELINE), "_enforce_image_summarization_policy")
    calls = [
        sub
        for sub in ast.walk(fn)
        if isinstance(sub, ast.Call)
        and _call_name(sub) == "assert_indexing_llm_allowed"
    ]
    assert calls, "image guard does not call the indexing LLM gate"
    second = calls[0].args[1]
    assert isinstance(second, ast.Name) and second.id == "llm", (
        "gate receives a provider string; endpoint and purpose would be lost"
    )


def test_contextual_guard_passes_the_llm_object_not_only_a_provider_name() -> None:
    fn = _func(_tree(PIPELINE), "_enforce_contextual_rag_policy")
    calls = [
        sub
        for sub in ast.walk(fn)
        if isinstance(sub, ast.Call)
        and _call_name(sub) == "assert_contextual_rag_provider_allowed"
    ]
    assert calls, "contextual guard does not call the contextual RAG gate"
    second = calls[0].args[1]
    assert isinstance(second, ast.Name) and second.id == "llm"


# --- Gate ordering -------------------------------------------------------


def test_gate_checks_provider_class_before_destination_authorization() -> None:
    fn = _func(_tree(EGRESS), "_enforce")
    provider_lines = _call_lines(fn, "assert_provider_allowed")
    destination_lines = _call_lines(fn, "is_destination_permitted")
    assert provider_lines and destination_lines
    assert max(provider_lines) < min(destination_lines)


def test_destination_check_applies_to_every_non_private_provider() -> None:
    fn = _func(_tree(EGRESS), "_enforce")
    guards = [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and any(
            isinstance(op, ast.IsNot) for op in node.test.ops
        )
        and any(
            isinstance(comp, ast.Attribute) and comp.attr == "PRIVATE"
            for comp in node.test.comparators
        )
    ]
    assert guards, "destination check is not conditioned on the PRIVATE class"
    guard_lines = {node.lineno for node in guards}
    destination_lines = _call_lines(fn, "is_destination_permitted")
    assert any(
        line > min(guard_lines) for line in destination_lines
    ), "destination check is not under the non-private branch"


def test_gate_never_reads_the_document_as_a_source_of_trust() -> None:
    fn = _func(_tree(EGRESS), "_enforce")
    names = {sub.id for sub in ast.walk(fn) if isinstance(sub, ast.Name)}
    assert "_BOUND_CC_PAIR_ID" in names
    assert "cc_pair_id" not in {
        sub.attr for sub in ast.walk(fn) if isinstance(sub, ast.Attribute)
    }


def test_gate_module_uses_no_getattr() -> None:
    tree = _tree(EGRESS)
    assert not _call_lines(tree, "getattr")
