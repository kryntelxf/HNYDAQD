"""Tests for the tool-egress guard (synthetic data only).

Policy: an external tool stays only with an active TOOL grant for its destination.
The provider name, the provider class, and the environment labels grant nothing.
"""

import pytest

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.policy.egress import (
    EXTERNAL_IN_CODE_TOOL_NAMES,
    external_tool_blocked,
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


def test_granted_destination_keeps_tool() -> None:
    assert (
        external_tool_blocked(
            user_id="u1", llm_provider="openai", tool_label="t", authorized=True
        )
        is False
    )


def test_missing_grant_removes_tool_for_external_llm() -> None:
    # Changed in Sprint 2P-tools: an INTERNAL ceiling no longer keeps tools by itself.
    assert (
        external_tool_blocked(
            user_id="u1", llm_provider="openai", tool_label="t", authorized=False
        )
        is True
    )


def test_refused_destination_removes_tool_for_restricted_llm() -> None:
    assert (
        external_tool_blocked(
            user_id="u1", llm_provider="ollama", tool_label="t", authorized=False
        )
        is True
    )


def test_acknowledgement_env_does_not_authorize_a_tool(monkeypatch) -> None:
    # The former operator acknowledgement no longer lifts removal.
    monkeypatch.setenv("HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM", "true")
    assert (
        external_tool_blocked(
            user_id="u1", llm_provider="ollama", tool_label="t", authorized=False
        )
        is True
    )


def test_failed_check_fails_closed_even_in_audit_mode(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    assert (
        external_tool_blocked(
            user_id="u1", llm_provider="openai", tool_label="t", authorized=None
        )
        is True
    )


def test_audit_mode_logs_refusal_but_keeps_tool(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    before = default_audit_sink.count()
    assert (
        external_tool_blocked(
            user_id="u2", llm_provider="ollama", tool_label="t", authorized=False
        )
        is False
    )
    assert default_audit_sink.count() == before + 1


def test_off_mode_is_silent(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "off")
    before = default_audit_sink.count()
    assert (
        external_tool_blocked(
            user_id="u3", llm_provider="ollama", tool_label="t", authorized=False
        )
        is False
    )
    assert default_audit_sink.count() == before


def test_known_external_in_code_tools() -> None:
    assert "WebSearchTool" in EXTERNAL_IN_CODE_TOOL_NAMES
    assert "ImageGenerationTool" in EXTERNAL_IN_CODE_TOOL_NAMES
    assert "SearchTool" not in EXTERNAL_IN_CODE_TOOL_NAMES


def test_audit_chain_stays_valid() -> None:
    external_tool_blocked(
        user_id="u4", llm_provider="openai", tool_label="t", authorized=False
    )
    assert default_audit_sink.verify_integrity() is True
