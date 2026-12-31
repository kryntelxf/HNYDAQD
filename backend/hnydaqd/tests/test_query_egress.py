"""Pure tests for the query embedding egress rule and its call-site placement."""

import ast
from pathlib import Path

import pytest

from hnydaqd.policy.query_egress import assert_query_transmission_allowed
from hnydaqd.providers.router import ProviderRoutingError

BACKEND = Path(__file__).resolve().parents[2]
SEARCH_NLP = BACKEND / "onyx" / "natural_language_processing" / "search_nlp_models.py"


@pytest.fixture(autouse=True)
def _clean_provider_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS", raising=False)
    monkeypatch.delenv("HNYDAQD_ENTERPRISE_SAFE_EMBEDDING_PROVIDERS", raising=False)


def test_third_party_provider_refuses_query_text() -> None:
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed("openai")


def test_enterprise_safe_provider_still_refuses_query_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Query text is RAW_SECRET; ENTERPRISE_SAFE tops out at CONFIDENTIAL.
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_EMBEDDING_PROVIDERS", "openai")
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed("openai")


def test_declared_private_provider_accepts_query_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS", "bifrost")
    assert_query_transmission_allowed("bifrost")


def _encode_function() -> ast.FunctionDef:
    tree = ast.parse(SEARCH_NLP.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "EmbeddingModel":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "encode":
                    return item
    raise AssertionError("EmbeddingModel.encode not found")


def test_query_gate_precedes_every_batch_dispatch_in_encode() -> None:
    encode = _encode_function()
    gate_lines = [
        n.lineno
        for n in ast.walk(encode)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "assert_query_transmission_allowed"
    ]
    dispatch_lines = [
        n.lineno
        for n in ast.walk(encode)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "_batch_encode_texts"
    ]
    assert gate_lines, "encode must call assert_query_transmission_allowed"
    assert dispatch_lines, "encode must dispatch to _batch_encode_texts"
    assert max(gate_lines) < min(dispatch_lines)


def test_gate_is_limited_to_query_text_to_a_provider() -> None:
    encode = _encode_function()
    source = ast.get_source_segment(SEARCH_NLP.read_text(encoding="utf-8"), encode)
    assert source is not None
    assert (
        "text_type == EmbedTextType.QUERY and self.provider_type is not None" in source
    )


def test_direct_provider_calls_are_reachable_only_through_encode() -> None:
    # Every direct API call must sit under _batch_encode_texts, which encode guards.
    tree = ast.parse(SEARCH_NLP.read_text(encoding="utf-8"))
    cls = next(
        n
        for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == "EmbeddingModel"
    )
    batch = next(
        n
        for n in cls.body
        if isinstance(n, ast.FunctionDef) and n.name == "_batch_encode_texts"
    )
    inside_batch = {
        n.lineno
        for n in ast.walk(batch)
        if isinstance(n, ast.Attribute) and n.attr == "_make_direct_api_call"
    }
    everywhere = {
        n.lineno
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and n.attr == "_make_direct_api_call"
    }
    assert everywhere == inside_batch
