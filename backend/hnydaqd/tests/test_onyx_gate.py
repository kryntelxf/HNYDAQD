"""Tests for the Onyx-facing gate helpers (synthetic data, duck-typed Onyx)."""

from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.onyx_gate import (
    DECISION_MODEL_PROVIDER,
    UNKNOWN_PROVIDER,
    gate_chunks_for_user,
    llm_provider_name,
)


@dataclass
class FakeChunk:
    document_id: str
    metadata: dict = field(default_factory=dict)


def _chunk(doc: str, level: str) -> FakeChunk:
    return FakeChunk(doc, {MANAGED: "true", CLS: level})


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_OWNER_EMAILS",
    ):
        monkeypatch.delenv(name, raising=False)


def _user() -> SimpleNamespace:
    # No `is_admin`, like the real Onyx User; admin lookup fails closed.
    return SimpleNamespace(id="u-1", email="someone@example.com", is_verified=True)


def test_llm_provider_name_fails_closed_to_unknown() -> None:
    assert llm_provider_name(object()) == UNKNOWN_PROVIDER
    assert (
        llm_provider_name(SimpleNamespace(config=SimpleNamespace(model_provider="openai")))
        == "openai"
    )


def test_unknown_provider_is_treated_as_external() -> None:
    chunks = [_chunk("a", "INTERNAL"), _chunk("b", "CONFIDENTIAL")]
    out = gate_chunks_for_user(
        chunks, user=_user(), llm_providers=[UNKNOWN_PROVIDER], purpose="t"
    )
    assert [c.document_id for c in out] == ["a"]


def test_decision_model_private_only_when_operator_declares_it(monkeypatch) -> None:
    from hnydaqd.config import ClassificationLevel
    from hnydaqd.policy.retrieval import provider_ceiling

    assert provider_ceiling(DECISION_MODEL_PROVIDER) == ClassificationLevel.INTERNAL
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", DECISION_MODEL_PROVIDER)
    assert provider_ceiling(DECISION_MODEL_PROVIDER) == ClassificationLevel.RAW_SECRET


def test_direct_display_uses_role_clearance_only() -> None:
    # No LLM providers: only the role ceiling (INVESTOR => INTERNAL) applies.
    chunks = [_chunk("a", "INTERNAL"), _chunk("b", "RAW_SECRET")]
    out = gate_chunks_for_user(
        chunks, user=_user(), llm_providers=[], purpose="chunk_info_api"
    )
    assert [c.document_id for c in out] == ["a"]


def test_anonymous_user_is_still_gated() -> None:
    anon = SimpleNamespace(id=None, email=None)
    out = gate_chunks_for_user(
        [_chunk("a", "RAW_SECRET")], user=anon, llm_providers=[], purpose="t"
    )
    assert out == []
