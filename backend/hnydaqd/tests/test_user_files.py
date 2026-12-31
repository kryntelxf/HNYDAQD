"""Tests for the user-file classification guard (synthetic data only)."""

import pytest

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.user_files import (
    check_user_files_for_providers,
    user_file_classification,
)


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_USER_FILE_CLASSIFICATION",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


def _check(providers, files=1, uid="u1"):
    return check_user_files_for_providers(
        user_id=uid, llm_providers=providers, file_count=files
    )


def test_default_is_confidential() -> None:
    assert user_file_classification() == ClassificationLevel.CONFIDENTIAL


def test_invalid_value_fails_closed(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_USER_FILE_CLASSIFICATION", "banana")
    assert user_file_classification() == ClassificationLevel.RAW_SECRET


def test_external_provider_is_blocked_by_default() -> None:
    d = _check(["openai"])
    assert d.allowed is False
    assert d.blocked_providers == ("openai",)


def test_private_label_does_not_allow_llm(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    assert _check(["ollama"]).allowed is False


def test_enterprise_safe_label_does_not_allow_confidential(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "azure")
    assert _check(["azure"]).allowed is False


def test_every_selected_model_must_pass(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    d = _check(["ollama", "openai"])
    assert d.allowed is False
    assert d.blocked_providers == ("ollama", "openai")


def test_relaxed_to_internal_allows_external(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_USER_FILE_CLASSIFICATION", "INTERNAL")
    assert _check(["openai"]).allowed is True


def test_no_files_never_blocks() -> None:
    assert _check(["openai"], files=0).allowed is True


def test_audit_mode_logs_but_allows(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    before = default_audit_sink.count()
    d = _check(["openai"])
    assert d.allowed is True and d.blocked_providers == ("openai",)
    assert default_audit_sink.count() == before + 1


def test_audit_event_contains_no_file_content() -> None:
    _check(["openai"], files=2, uid="u7")
    last = default_audit_sink.get_records()[-1]
    assert last["details"]["file_count"] == 2
    assert "content" not in str(last["details"]).lower()
    assert default_audit_sink.verify_integrity() is True
