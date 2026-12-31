"""Tool egress must not relax when an LLM trust ceiling drops (pure tests).

Each row is the tool decision that held before Sprint 2P. A row must not change
because a provider lost a PRIVATE or ENTERPRISE_SAFE classification.
"""

import pytest

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy import egress
from hnydaqd.policy.egress import external_tools_blocked, tool_egress_ceiling

_ENVS = (
    "HNYDAQD_PRIVATE_LLM_PROVIDERS",
    "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
    "HNYDAQD_RETRIEVAL_GATE",
    "HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM",
)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _ENVS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "enforce")


# (provider, label env to set, pre-2P tool ceiling, tools blocked before 2P)
_PRE_2P_TABLE = [
    ("ollama", None, ClassificationLevel.RAW_SECRET, True),
    ("ollama_chat", None, ClassificationLevel.RAW_SECRET, True),
    ("lm_studio", None, ClassificationLevel.RAW_SECRET, True),
    ("openai", None, ClassificationLevel.INTERNAL, False),
    ("azure", None, ClassificationLevel.INTERNAL, False),
    ("some_custom_provider", None, ClassificationLevel.INTERNAL, False),
    (
        "openai",
        ("HNYDAQD_PRIVATE_LLM_PROVIDERS", "openai"),
        ClassificationLevel.RAW_SECRET,
        True,
    ),
    (
        "azure",
        ("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "azure"),
        ClassificationLevel.CONFIDENTIAL,
        True,
    ),
    ("decision_model", None, ClassificationLevel.INTERNAL, False),
    (
        "decision_model",
        ("HNYDAQD_PRIVATE_LLM_PROVIDERS", "decision_model"),
        ClassificationLevel.RAW_SECRET,
        True,
    ),
    ("mcp_client", None, ClassificationLevel.INTERNAL, False),
    (
        "mcp_client",
        ("HNYDAQD_PRIVATE_LLM_PROVIDERS", "mcp_client"),
        ClassificationLevel.RAW_SECRET,
        True,
    ),
]


@pytest.mark.parametrize(("provider", "label", "ceiling", "blocked"), _PRE_2P_TABLE)
def test_tool_decision_matches_pre_2p_rule(
    provider: str,
    label: tuple[str, str] | None,
    ceiling: ClassificationLevel,
    blocked: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if label is not None:
        monkeypatch.setenv(label[0], label[1])
    assert tool_egress_ceiling(provider) is ceiling
    assert external_tools_blocked(user_id="u", llm_provider=provider) is blocked


@pytest.mark.parametrize("provider", ["ollama", "ollama_chat", "lm_studio"])
def test_local_names_keep_tools_removed_even_with_enterprise_label(
    provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", provider)
    assert external_tools_blocked(user_id="u", llm_provider=provider) is True


def test_restriction_never_grants_more_than_the_trust_ceiling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The tool ceiling is max(trust, restriction). It cannot go below the trust ceiling.
    from hnydaqd.policy.retrieval import provider_ceiling

    for provider in ["ollama", "openai", "azure", "mcp_client", "decision_model"]:
        assert _rank_at_least(tool_egress_ceiling(provider), provider_ceiling(provider))


def _rank_at_least(tool: ClassificationLevel, trust: ClassificationLevel) -> bool:
    return CLASSIFICATION_RANK[tool] >= CLASSIFICATION_RANK[trust]


def test_acknowledgement_still_lifts_only_the_explicit_operator_choice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM", "true")
    assert external_tools_blocked(user_id="u", llm_provider="ollama") is False


def test_blocked_decision_is_audited_in_enforce_mode() -> None:
    before = default_audit_sink.count()
    assert external_tools_blocked(user_id="u9", llm_provider="ollama") is True
    assert default_audit_sink.count() == before + 1


def test_audit_mode_logs_without_removing_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    before = default_audit_sink.count()
    assert external_tools_blocked(user_id="u8", llm_provider="ollama") is False
    assert default_audit_sink.count() == before + 1


def test_tool_decision_does_not_use_pure_trust_only() -> None:
    # Guard against regressing to the ceiling-only rule.
    import inspect

    source = inspect.getsource(egress.external_tools_blocked)
    assert "tool_egress_ceiling(" in source
    assert "provider_ceiling(" not in source
