"""Behavioural regression tests for B2: Contextual RAG data egress.

Real: the Onyx indexing functions and the HNYDAQD policy. The only stand-ins are
the LLM (a model boundary, counted on every call) and the tokenizer. A forbidden
send therefore shows up as calls == 1 where the test expects 0.
"""

from types import SimpleNamespace

import pytest

from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.providers.router import ProviderRoutingError


class CountingLLM:
    def __init__(self, provider):
        self.config = SimpleNamespace(
            model_provider=provider, api_base=None, max_input_tokens=100000
        )
        self.calls = 0

    def invoke(self, request, context=None):
        self.calls += 1
        return SimpleNamespace(text="synthetic summary")


class FakeTokenizer:
    def encode(self, text):
        return text.split()

    def decode(self, tokens):
        return " ".join(tokens)


def _chunks(metadata):
    doc = SimpleNamespace(
        id="doc-1",
        metadata=metadata,
        get_text_content=lambda: "synthetic body text for the document",
    )
    chunk = SimpleNamespace(
        source_document=doc,
        contextual_rag_reserved_tokens=50,
        doc_summary=None,
        chunk_context=None,
        content="synthetic chunk",
    )
    return [chunk]


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in (
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
        "HNYDAQD_RETRIEVAL_GATE",
    ):
        monkeypatch.delenv(name, raising=False)


def _managed(level):
    return {MANAGED: "true", CLS: level}


def _document_summary(chunks, llm):
    from onyx.indexing.indexing_pipeline import add_document_summaries

    return add_document_summaries(chunks, llm, FakeTokenizer(), 1000)


def _chunk_summary(chunks, llm):
    from onyx.indexing.indexing_pipeline import add_chunk_summaries

    return add_chunk_summaries(chunks, llm, FakeTokenizer(), 1000, None)


# RAW_SECRET must never reach an external provider, on either entry point.
def test_raw_secret_blocked_for_external_document_summary() -> None:
    llm = CountingLLM("openai")
    with pytest.raises(ProviderRoutingError):
        _document_summary(_chunks(_managed("RAW_SECRET")), llm)
    assert llm.calls == 0


def test_raw_secret_blocked_for_external_chunk_summary() -> None:
    llm = CountingLLM("openai")
    with pytest.raises(ProviderRoutingError):
        _chunk_summary(_chunks(_managed("RAW_SECRET")), llm)
    assert llm.calls == 0


def test_confidential_blocked_for_external_provider() -> None:
    llm = CountingLLM("openai")
    with pytest.raises(ProviderRoutingError):
        _document_summary(_chunks(_managed("CONFIDENTIAL")), llm)
    assert llm.calls == 0


# Missing or forged classification cannot lower the level.
def test_unmanaged_metadata_is_treated_as_raw_secret() -> None:
    llm = CountingLLM("openai")
    with pytest.raises(ProviderRoutingError):
        _document_summary(_chunks({CLS: "PUBLIC"}), llm)
    assert llm.calls == 0


def test_unknown_provider_is_external_and_blocks_raw_secret() -> None:
    llm = CountingLLM("mystery-provider")
    with pytest.raises(ProviderRoutingError):
        _document_summary(_chunks(_managed("RAW_SECRET")), llm)
    assert llm.calls == 0


# Without a connector binding, the level is unknown, so the document is RAW_SECRET.
# An INTERNAL label cannot lift that. It is refused before any LLM request.
def test_internal_document_without_binding_is_refused_on_external_provider() -> None:
    llm = CountingLLM("openai")
    chunks = _chunks(_managed("INTERNAL"))
    with pytest.raises(ProviderRoutingError):
        _document_summary(chunks, llm)
    assert llm.calls == 0
    assert chunks[0].doc_summary is None


# A label never lets RAW_SECRET reach a model. The refusal happens before the call.
def test_raw_secret_label_refuses_before_any_llm_call(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    llm = CountingLLM("ollama")
    chunks = _chunks(_managed("RAW_SECRET"))
    with pytest.raises(ProviderRoutingError):
        _document_summary(chunks, llm)
    assert llm.calls == 0
