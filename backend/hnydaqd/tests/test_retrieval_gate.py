"""Tests for the retrieval-time classification gate (synthetic data only)."""

from dataclasses import dataclass, field

import pytest

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import ClassificationLevel
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.retrieval import (
    classification_from_metadata,
    effective_ceiling,
    gate_retrieved_chunks,
)

SYNTHETIC_SECRET = "HNYDAQD-SYNTHETIC-SECRET-ALPHA-73921"


@dataclass
class FakeChunk:
    document_id: str
    content: str
    metadata: dict = field(default_factory=dict)


def managed(level: str) -> dict:
    return {MANAGED: "true", CLS: level}


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


def _corpus() -> list[FakeChunk]:
    return [
        FakeChunk("pub", "public text", managed("PUBLIC")),
        FakeChunk("int", "internal text", managed("INTERNAL")),
        FakeChunk("conf", "confidential text", managed("CONFIDENTIAL")),
        FakeChunk("raw", SYNTHETIC_SECRET, managed("RAW_SECRET")),
        FakeChunk("unmanaged", "no hnydaqd metadata", {}),
    ]


def _ids(decision) -> set[str]:
    return {c.document_id for c in decision.allowed}


def test_missing_metadata_fails_closed() -> None:
    assert classification_from_metadata(None) == ClassificationLevel.RAW_SECRET
    assert classification_from_metadata({}) == ClassificationLevel.RAW_SECRET


def test_unmanaged_classification_is_not_trusted() -> None:
    # A source system that sets only the classification key must not be trusted.
    assert (
        classification_from_metadata({CLS: "PUBLIC"}) == ClassificationLevel.RAW_SECRET
    )
    assert (
        classification_from_metadata({MANAGED: "false", CLS: "PUBLIC"})
        == ClassificationLevel.RAW_SECRET
    )


def test_malformed_classification_fails_closed() -> None:
    assert (
        classification_from_metadata(managed("NOT_A_LEVEL"))
        == ClassificationLevel.RAW_SECRET
    )


def test_list_values_use_strictest() -> None:
    meta = {MANAGED: ["true"], CLS: ["PUBLIC", "CONFIDENTIAL"]}
    assert classification_from_metadata(meta) == ClassificationLevel.CONFIDENTIAL


def test_investor_on_private_provider_sees_only_internal_and_below(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    d = gate_retrieved_chunks(
        _corpus(), user_id="u1", user_role=UserRole.INVESTOR, llm_providers=["ollama"]
    )
    assert _ids(d) == {"pub", "int"}


def test_owner_with_external_provider_is_capped_at_internal() -> None:
    # Role clearance alone must not push RAW_SECRET to an external LLM.
    d = gate_retrieved_chunks(
        _corpus(), user_id="owner", user_role=UserRole.OWNER, llm_providers=["openai"]
    )
    assert _ids(d) == {"pub", "int"}
    assert SYNTHETIC_SECRET not in " ".join(c.content for c in d.allowed)


def test_owner_label_on_private_name_does_not_see_raw_secret(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    d = gate_retrieved_chunks(
        _corpus(), user_id="owner", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    assert _ids(d) == {"pub", "int"}


def test_owner_with_verified_local_llm_sees_raw_secret(
    monkeypatch, verified_local_llm
) -> None:
    d = gate_retrieved_chunks(
        _corpus(), user_id="owner", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    assert _ids(d) == {"pub", "int", "conf", "raw", "unmanaged"}


def test_weakest_provider_wins(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    ceiling = effective_ceiling(UserRole.OWNER, ["ollama", "openai"])
    assert ceiling == ClassificationLevel.INTERNAL


def test_scientist_enterprise_safe_label_does_not_get_confidential(monkeypatch) -> None:
    # Label alone grants no CONFIDENTIAL ceiling. Destination grants are the path.
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "azure")
    d = gate_retrieved_chunks(
        _corpus(), user_id="s1", user_role=UserRole.SCIENTIST, llm_providers=["azure"]
    )
    assert _ids(d) == {"pub", "int"}


def test_audit_event_has_counts_but_no_content() -> None:
    before = default_audit_sink.count()
    gate_retrieved_chunks(
        _corpus(), user_id="u9", user_role=UserRole.INVESTOR, llm_providers=["openai"]
    )
    assert default_audit_sink.count() == before + 1
    last = default_audit_sink.get_records()[-1]
    assert last["details"]["blocked_count"] == 3
    assert SYNTHETIC_SECRET not in str(last)
    assert default_audit_sink.verify_integrity() is True


def test_audit_mode_logs_but_does_not_filter(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    d = gate_retrieved_chunks(
        _corpus(), user_id="u2", user_role=UserRole.INVESTOR, llm_providers=["openai"]
    )
    assert len(d.allowed) == 5
    assert d.blocked_count == 3
    assert d.enforced is False


def test_off_mode_is_explicit_only(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "garbage")
    d = gate_retrieved_chunks(
        _corpus(), user_id="u3", user_role=UserRole.INVESTOR, llm_providers=["openai"]
    )
    assert d.enforced is True
    assert d.blocked_count == 3


def test_empty_input_is_noop() -> None:
    d = gate_retrieved_chunks(
        [], user_id="u4", user_role=UserRole.OWNER, llm_providers=["openai"]
    )
    assert d.allowed == [] and d.blocked_count == 0


def test_federated_chunk_without_trusted_metadata_is_blocked_on_external() -> None:
    # Federated sources (for example Slack search) return chunks that never went
    # through HNYDAQD ingestion, so they carry no trusted classification.
    chunk = FakeChunk("slack-msg", SYNTHETIC_SECRET, {})
    chunk.is_federated = True
    d = gate_retrieved_chunks(
        [chunk], user_id="u1", user_role=UserRole.OWNER, llm_providers=["openai"]
    )
    assert d.allowed == []
    assert d.blocked_by_level == {"RAW_SECRET": 1}


def test_federated_chunk_label_alone_does_not_release_to_owner(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    chunk = FakeChunk("slack-msg", "x", {})
    chunk.is_federated = True
    owner = gate_retrieved_chunks(
        [chunk], user_id="o", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    assert owner.allowed == []


def test_federated_chunk_reaches_only_a_verified_model_for_the_owner(
    monkeypatch, verified_local_llm
) -> None:
    chunk = FakeChunk("slack-msg", "x", {})
    chunk.is_federated = True
    owner = gate_retrieved_chunks(
        [chunk], user_id="o", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    investor = gate_retrieved_chunks(
        [chunk], user_id="i", user_role=UserRole.INVESTOR, llm_providers=["ollama"]
    )
    assert len(owner.allowed) == 1
    assert investor.allowed == []


@pytest.fixture
def verified_local_llm(monkeypatch):
    """Test stub only: treat the LLM as a verified local model (PRIVATE).

    Production never returns PRIVATE for an LLM. See test_llm_label_never_private.
    """
    import hnydaqd.policy.retrieval as retrieval_module
    from hnydaqd.providers.router import ProviderType

    monkeypatch.setattr(
        retrieval_module,
        "classify_onyx_llm_provider",
        lambda _provider: ProviderType.PRIVATE,
    )
