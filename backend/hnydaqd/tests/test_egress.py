"""Tests for the tool-egress guard (synthetic data only)."""

import json
import logging

import pytest

import hnydaqd.policy.egress as egress_module
from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import (
    GENESIS_HASH,
    AuditIntegrityError,
    AuditSink,
    default_audit_sink,
)
from hnydaqd.audit.verify import verify_audit_file
from hnydaqd.policy.egress import (
    EXTERNAL_IN_CODE_TOOL_NAMES,
    external_tools_blocked,
)


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


def test_external_llm_keeps_tools() -> None:
    # Model can only hold INTERNAL and below, so tools cannot leak more.
    assert external_tools_blocked(user_id="u1", llm_provider="openai") is False


def test_private_llm_removes_external_tools(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    assert external_tools_blocked(user_id="u1", llm_provider="ollama") is True


def test_enterprise_safe_llm_removes_external_tools(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "azure")
    assert external_tools_blocked(user_id="u1", llm_provider="azure") is True


def test_operator_acknowledgement_allows_tools(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM", "true")
    assert external_tools_blocked(user_id="u1", llm_provider="ollama") is False


def test_unknown_provider_never_triggers_removal() -> None:
    # Unknown => EXTERNAL => ceiling INTERNAL => nothing sensitive in context.
    assert external_tools_blocked(user_id="u1", llm_provider="unknown") is False


def test_audit_mode_logs_but_keeps_tools(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    before = default_audit_sink.count()
    assert external_tools_blocked(user_id="u2", llm_provider="ollama") is False
    assert default_audit_sink.count() == before + 1


def test_off_mode_is_silent(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "off")
    before = default_audit_sink.count()
    assert external_tools_blocked(user_id="u3", llm_provider="ollama") is False
    assert default_audit_sink.count() == before


def test_known_external_in_code_tools() -> None:
    assert "WebSearchTool" in EXTERNAL_IN_CODE_TOOL_NAMES
    assert "ImageGenerationTool" in EXTERNAL_IN_CODE_TOOL_NAMES
    assert "SearchTool" not in EXTERNAL_IN_CODE_TOOL_NAMES


def test_audit_chain_stays_valid() -> None:
    external_tools_blocked(user_id="u4", llm_provider="openai")
    assert default_audit_sink.verify_integrity() is True


def test_operator_override_is_audited(monkeypatch) -> None:
    # Regression: the override used to return False without any audit record.
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM", "true")
    seen: list[dict] = []
    monkeypatch.setattr(default_audit_sink, "record", lambda **kw: seen.append(kw))
    assert external_tools_blocked(user_id="u1", llm_provider="ollama") is False
    assert len(seen) == 1
    assert seen[0]["event_type"] == AuditEventType.EXTERNAL_TOOL_OVERRIDE
    assert seen[0]["actor_id"] == "u1"
    assert seen[0]["details"]["provider"] == "ollama"


# --- Real AuditSink persistence (no mock of record()). Temporary files only. ---


def _set_override(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    monkeypatch.setenv("HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM", "true")


def _use_sink(monkeypatch, sink: AuditSink) -> None:
    monkeypatch.setattr(egress_module, "default_audit_sink", sink)


def _read_lines(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_override_persists_single_attributed_record(tmp_path, monkeypatch) -> None:
    _set_override(monkeypatch)
    path = tmp_path / "audit.jsonl"
    sink = AuditSink(persist_path=str(path))
    _use_sink(monkeypatch, sink)

    assert external_tools_blocked(user_id="u1", llm_provider="ollama") is False

    records = _read_lines(path)
    assert len(records) == 1
    rec = records[0]
    assert rec["event_type"] == AuditEventType.EXTERNAL_TOOL_OVERRIDE.value
    assert rec["actor_id"] == "u1"
    assert rec["details"]["purpose"] == "external_tool_egress"
    assert rec["details"]["provider"] == "ollama"
    assert rec["details"]["provider_ceiling"] == egress_module.provider_ceiling("ollama").value
    assert rec["details"]["env"] == egress_module.ALLOW_EXTERNAL_TOOLS_ENV
    assert rec["previous_hash"] == GENESIS_HASH
    assert verify_audit_file(str(path)).records == 1
    assert sink.persist_failures == 0


def test_override_chain_of_three_events_verifies(tmp_path, monkeypatch) -> None:
    _set_override(monkeypatch)
    path = tmp_path / "audit.jsonl"
    sink = AuditSink(persist_path=str(path))
    _use_sink(monkeypatch, sink)

    for user in ("u1", "u2", "u3"):
        assert external_tools_blocked(user_id=user, llm_provider="ollama") is False

    assert verify_audit_file(str(path)).records == 3
    assert [r["actor_id"] for r in _read_lines(path)] == ["u1", "u2", "u3"]
    assert sink.persist_failures == 0


def test_override_persistence_failure_keeps_tools_and_is_counted(
    tmp_path, monkeypatch, caplog
) -> None:
    _set_override(monkeypatch)
    blocker = tmp_path / "not_a_directory"
    blocker.write_text("x", encoding="utf-8")
    sink = AuditSink(persist_path=str(blocker / "audit.jsonl"))
    _use_sink(monkeypatch, sink)

    with caplog.at_level(logging.ERROR, logger="hnydaqd.audit.sink"):
        result = external_tools_blocked(user_id="u1", llm_provider="ollama")

    # SD-011: a write failure never blocks the request. The override still keeps tools.
    assert result is False
    assert sink.persist_failures == 1
    # Residual risk (accepted): the event exists only in memory after this point.
    assert sink.count() == 1
    assert any("failed to persist" in r.getMessage() for r in caplog.records)


def test_override_corrupted_tail_keeps_tools_and_does_not_restart_chain(
    tmp_path, monkeypatch
) -> None:
    _set_override(monkeypatch)
    path = tmp_path / "audit.jsonl"
    sink = AuditSink(persist_path=str(path))
    _use_sink(monkeypatch, sink)

    assert external_tools_blocked(user_id="u1", llm_provider="ollama") is False
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("damaged-line-not-json\n")

    assert external_tools_blocked(user_id="u2", llm_provider="ollama") is False
    assert sink.persist_failures == 1
    # The chain must not silently restart over a damaged tail.
    with pytest.raises(AuditIntegrityError):
        verify_audit_file(str(path))
