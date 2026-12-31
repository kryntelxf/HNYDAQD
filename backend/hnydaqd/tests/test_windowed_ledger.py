"""Tests for the windowed cumulative-disclosure ledger (synthetic data only)."""

from dataclasses import dataclass, field

import pytest

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import ClassificationLevel
from hnydaqd.disclosure.window import (
    LedgerLimits,
    WindowedDisclosureLedger,
    default_windowed_ledger,
    ledger_limits,
)
from hnydaqd.dlp.fingerprint import default_registry
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.retrieval import gate_retrieved_chunks


@dataclass
class FakeChunk:
    document_id: str
    chunk_id: int = 0
    content: str = ""
    metadata: dict = field(default_factory=dict)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


LIMITS = LedgerLimits(
    window_seconds=60, max_docs=2, max_chunks=3, level=ClassificationLevel.CONFIDENTIAL
)


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    default_windowed_ledger.clear()
    default_registry.clear()
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_LEDGER_WINDOW_SECONDS",
        "HNYDAQD_LEDGER_MAX_DOCS",
        "HNYDAQD_LEDGER_MAX_CHUNKS",
        "HNYDAQD_LEDGER_LEVEL",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


def test_new_documents_over_budget_are_rejected() -> None:
    ledger = WindowedDisclosureLedger(Clock())
    items = [("d1", "d1:0"), ("d2", "d2:0"), ("d3", "d3:0")]
    assert ledger.admit("u", items, LIMITS) == [True, True, False]


def test_rereading_same_chunk_is_free() -> None:
    ledger = WindowedDisclosureLedger(Clock())
    ledger.admit("u", [("d1", "d1:0"), ("d2", "d2:0")], LIMITS)
    for _ in range(10):
        assert ledger.admit("u", [("d1", "d1:0")], LIMITS) == [True]


def test_chunk_enumeration_of_one_document_is_budgeted() -> None:
    ledger = WindowedDisclosureLedger(Clock())
    items = [("d1", f"d1:{i}") for i in range(5)]
    assert ledger.admit("u", items, LIMITS) == [True, True, True, False, False]


def test_window_expiry_restores_budget() -> None:
    clock = Clock()
    ledger = WindowedDisclosureLedger(clock)
    ledger.admit("u", [("d1", "d1:0"), ("d2", "d2:0")], LIMITS)
    assert ledger.admit("u", [("d3", "d3:0")], LIMITS) == [False]
    clock.now += 61
    assert ledger.admit("u", [("d3", "d3:0")], LIMITS) == [True]


def test_users_are_isolated() -> None:
    ledger = WindowedDisclosureLedger(Clock())
    ledger.admit("a", [("d1", "d1:0"), ("d2", "d2:0")], LIMITS)
    assert ledger.admit("b", [("d9", "d9:0")], LIMITS) == [True]


def test_ledger_stores_hashes_not_ids() -> None:
    ledger = WindowedDisclosureLedger(Clock())
    ledger.admit("u", [("secret-doc-name", "secret-doc-name:0")], LIMITS)
    assert "secret-doc-name" not in repr(ledger._users["u"].docs)


def test_invalid_env_values_do_not_disable_the_control(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "banana")
    monkeypatch.setenv("HNYDAQD_LEDGER_LEVEL", "nonsense")
    limits = ledger_limits()
    assert limits.enabled is True
    assert limits.level == ClassificationLevel.CONFIDENTIAL


def test_zero_disables_explicitly(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "0")
    assert ledger_limits().enabled is False


def _conf(doc: str, chunk: int = 0) -> FakeChunk:
    return FakeChunk(doc, chunk, "x", {MANAGED: "true", CLS: "CONFIDENTIAL"})


def _gate(chunks, user="owner"):
    return gate_retrieved_chunks(
        chunks, user_id=user, user_role=UserRole.OWNER, llm_providers=["ollama"]
    )


def test_gate_drops_chunks_over_budget(monkeypatch, verified_local_llm) -> None:
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "2")
    d = _gate([_conf("d1"), _conf("d2"), _conf("d3")])
    assert [c.document_id for c in d.allowed] == ["d1", "d2"]
    assert d.ledger_blocked_count == 1


def test_gate_budget_is_cumulative_across_calls(
    monkeypatch, verified_local_llm
) -> None:
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "2")
    assert len(_gate([_conf("d1")]).allowed) == 1
    assert len(_gate([_conf("d2")]).allowed) == 1
    assert _gate([_conf("d3")]).allowed == []  # repeated queries cannot bypass


def test_gate_does_not_count_public_or_internal(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "1")
    low = [
        FakeChunk(f"p{i}", 0, "x", {MANAGED: "true", CLS: "INTERNAL"}) for i in range(5)
    ]
    d = _gate(low)
    assert len(d.allowed) == 5 and d.ledger_blocked_count == 0


def test_audit_mode_logs_but_does_not_drop(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "1")
    d = _gate([_conf("d1"), _conf("d2")])
    assert len(d.allowed) == 2
    assert d.ledger_blocked_count == 1


def test_gate_audit_event_for_ledger_has_counts_only(
    monkeypatch, verified_local_llm
) -> None:
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "1")
    _gate([_conf("secret-doc-a"), _conf("secret-doc-b")], user="u-audit")
    last = default_audit_sink.get_records()[-1]
    assert last["details"]["dropped_chunks"] == 1
    assert "secret-doc" not in str(last)
    assert default_audit_sink.verify_integrity() is True


def test_dropped_chunk_is_not_recorded_in_usage(monkeypatch, verified_local_llm) -> None:
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "1")
    _gate([_conf("d1"), _conf("d2")])
    assert default_windowed_ledger.usage("owner") == (1, 1)


@pytest.fixture
def verified_local_llm(monkeypatch):
    """Test stub only: treat the LLM as a verified local model (PRIVATE).

    Production never returns PRIVATE for an LLM. See test_llm_label_never_private.
    This stub keeps the gate mechanics under test at a RAW_SECRET ceiling.
    """
    import hnydaqd.policy.retrieval as retrieval_module
    from hnydaqd.providers.router import ProviderType

    monkeypatch.setattr(
        retrieval_module,
        "classify_onyx_llm_provider",
        lambda _provider: ProviderType.PRIVATE,
    )
