"""Tests for verbatim-leak output DLP (synthetic data only)."""

from dataclasses import dataclass, field

import pytest

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.dlp.fingerprint import (
    ProtectedContentRegistry,
    StreamingLeakScanner,
    default_registry,
    register_protected_text,
)
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.retrieval import gate_retrieved_chunks

SECRET = (
    "HNYDAQD synthetic alpha procedure step one mix seventy three units "
    "of sample zulu at room temperature"
)


@dataclass
class FakeChunk:
    document_id: str
    content: str
    metadata: dict = field(default_factory=dict)


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    default_registry.clear()
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_NO_VERBATIM_LEVEL",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


def _run(scanner: StreamingLeakScanner, parts: list[str]) -> str:
    return "".join(scanner.feed(p) for p in parts) + scanner.flush()


def _registry() -> ProtectedContentRegistry:
    reg = ProtectedContentRegistry()
    reg.register(SECRET)
    return reg


def test_inactive_registry_is_zero_delay_passthrough() -> None:
    scanner = StreamingLeakScanner(ProtectedContentRegistry())
    assert scanner.feed("hello wor") == "hello wor"
    assert scanner.feed("ld") == "ld"
    assert scanner.flush() == ""


def test_verbatim_secret_is_redacted() -> None:
    out = _run(StreamingLeakScanner(_registry()), [f"Answer: {SECRET}. Done."])
    assert "seventy three units" not in out
    assert "[REDACTED]" in out
    assert out.startswith("Answer: ")


def test_secret_split_across_stream_tokens_is_redacted() -> None:
    tokens = [SECRET[i : i + 7] for i in range(0, len(SECRET), 7)]
    out = _run(StreamingLeakScanner(_registry()), ["Here: "] + tokens + [" end"])
    assert "sample zulu" not in out
    assert "[REDACTED]" in out
    assert out.rstrip().endswith("end")


def test_case_and_punctuation_do_not_evade() -> None:
    disguised = SECRET.upper().replace(" ", ",  ")
    out = _run(StreamingLeakScanner(_registry()), [disguised])
    assert "[REDACTED]" in out


def test_unrelated_text_is_untouched_including_whitespace() -> None:
    text = "The weather is fine.\n\nTwo  spaces, punctuation; and more words follow here."
    out = _run(StreamingLeakScanner(_registry()), [text[:10], text[10:]])
    assert out == text


def test_short_overlap_below_shingle_size_is_not_redacted() -> None:
    out = _run(StreamingLeakScanner(_registry()), ["synthetic alpha procedure step one"])
    assert "[REDACTED]" not in out


def test_flush_releases_held_back_tail() -> None:
    scanner = StreamingLeakScanner(_registry())
    first = scanner.feed("one two three")
    assert first == ""  # held back while protected content exists
    assert scanner.flush() == "one two three"


def test_registry_stores_no_plaintext() -> None:
    reg = _registry()
    dump = repr(reg.__dict__)
    assert "synthetic" not in dump and "zulu" not in dump


def test_text_shorter_than_shingle_is_not_registered() -> None:
    assert ProtectedContentRegistry().register("too short") == 0


def test_gate_registers_raw_secret_released_to_private_llm(
    monkeypatch, verified_local_llm
) -> None:
    chunk = FakeChunk("raw", SECRET, {MANAGED: "true", CLS: "RAW_SECRET"})
    d = gate_retrieved_chunks(
        [chunk], user_id="owner", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    assert len(d.allowed) == 1  # authorized to reach the model...
    out = _run(StreamingLeakScanner(), [f"It says {SECRET}"])
    assert "[REDACTED]" in out  # ...but not to be echoed verbatim


def test_gate_does_not_register_blocked_chunks() -> None:
    chunk = FakeChunk("raw", SECRET, {MANAGED: "true", CLS: "RAW_SECRET"})
    d = gate_retrieved_chunks(
        [chunk], user_id="u", user_role=UserRole.INVESTOR, llm_providers=["openai"]
    )
    assert d.allowed == []
    assert default_registry.is_active() is False


def test_confidential_not_registered_by_default(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    chunk = FakeChunk("c", SECRET, {MANAGED: "true", CLS: "CONFIDENTIAL"})
    gate_retrieved_chunks(
        [chunk], user_id="owner", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    assert default_registry.is_active() is False


def test_threshold_can_be_lowered(monkeypatch, verified_local_llm) -> None:
    monkeypatch.setenv("HNYDAQD_NO_VERBATIM_LEVEL", "CONFIDENTIAL")
    chunk = FakeChunk("c", SECRET, {MANAGED: "true", CLS: "CONFIDENTIAL"})
    gate_retrieved_chunks(
        [chunk], user_id="owner", user_role=UserRole.OWNER, llm_providers=["ollama"]
    )
    assert default_registry.is_active() is True


def test_audit_event_has_no_secret_content() -> None:
    _run(StreamingLeakScanner(_registry()), [SECRET])
    last = default_audit_sink.get_records()[-1]
    assert last["event_type"] in ("DLP_REDACTION", "AuditEventType.DLP_REDACTION")
    assert "zulu" not in str(last)
    assert default_audit_sink.verify_integrity() is True


def test_register_helper_uses_default_registry() -> None:
    assert register_protected_text(SECRET) > 0
    assert default_registry.is_active() is True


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
