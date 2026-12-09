"""Tests for the Onyx-facing gate helpers (synthetic data, duck-typed Onyx)."""

from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.onyx_gate import (
    CLIENT_HEADER,
    CLIENT_MCP,
    DECISION_MODEL_PROVIDER,
    MCP_CLIENT_PROVIDER,
    UNKNOWN_PROVIDER,
    client_providers,
    gate_chunks_for_user,
    llm_provider_name,
)
from hnydaqd.policy.retrieval import gate_retrieved_chunks, provider_ceiling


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


def test_client_providers_only_when_the_header_is_present() -> None:
    assert client_providers(None) == []
    assert client_providers("") == []
    assert client_providers("   ") == []
    assert client_providers(CLIENT_MCP) == [MCP_CLIENT_PROVIDER]
    assert CLIENT_HEADER == "X-HNYDAQD-Client"


def test_mcp_client_is_external_unless_declared_private(monkeypatch) -> None:
    from hnydaqd.config import ClassificationLevel

    assert provider_ceiling(MCP_CLIENT_PROVIDER) == ClassificationLevel.INTERNAL
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", MCP_CLIENT_PROVIDER)
    assert provider_ceiling(MCP_CLIENT_PROVIDER) == ClassificationLevel.RAW_SECRET


def test_owner_results_sent_to_an_mcp_client_are_capped(monkeypatch) -> None:
    # Retrieval-only used to mean "role clearance only". Through the MCP server the
    # result leaves for the client's model, so the OWNER is capped like any
    # external model.
    chunks = [_chunk("int", "INTERNAL"), _chunk("raw", "RAW_SECRET")]
    own_screen = gate_retrieved_chunks(
        chunks, user_id="o", user_role=UserRole.OWNER, llm_providers=[]
    )
    via_mcp = gate_retrieved_chunks(
        chunks, user_id="o", user_role=UserRole.OWNER, llm_providers=client_providers("mcp")
    )
    assert {c.document_id for c in own_screen.allowed} == {"int", "raw"}
    assert {c.document_id for c in via_mcp.allowed} == {"int"}
