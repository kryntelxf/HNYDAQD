"""Tests for the tool-egress guard (synthetic data only)."""

import pytest

from hnydaqd.audit.sink import default_audit_sink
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
