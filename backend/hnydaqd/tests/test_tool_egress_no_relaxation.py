"""Tool egress ceiling input must only restrict (pure tests).

The ceiling is the level a turn may hold. It is the input to the destination check.
It never grants access. Each row is a provider and its label environment. The level
must stay at least as strict as the pre-2P restriction, and a label must never
lower it.
"""

import pytest

from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy.egress import tool_egress_ceiling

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


# (provider, label env to set, minimum tool ceiling, pre-2P restriction)
_PRE_2P_TABLE = [
    ("ollama", None, ClassificationLevel.RAW_SECRET),
    ("ollama_chat", None, ClassificationLevel.RAW_SECRET),
    ("lm_studio", None, ClassificationLevel.RAW_SECRET),
    ("openai", None, ClassificationLevel.INTERNAL),
    ("azure", None, ClassificationLevel.INTERNAL),
    ("some_custom_provider", None, ClassificationLevel.INTERNAL),
    (
        "openai",
        ("HNYDAQD_PRIVATE_LLM_PROVIDERS", "openai"),
        ClassificationLevel.RAW_SECRET,
    ),
    (
        "azure",
        ("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "azure"),
        ClassificationLevel.CONFIDENTIAL,
    ),
]


@pytest.mark.parametrize(
    "provider,label,minimum",
    _PRE_2P_TABLE,
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_ceiling_never_drops_below_pre_2p_restriction(
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    label: tuple[str, str] | None,
    minimum: ClassificationLevel,
) -> None:
    if label is not None:
        monkeypatch.setenv(label[0], label[1])
    ceiling = tool_egress_ceiling(provider)
    assert CLASSIFICATION_RANK[ceiling] >= CLASSIFICATION_RANK[minimum]


def test_enterprise_label_never_lowers_a_cloud_ceiling(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "openai")
    assert tool_egress_ceiling("openai") == ClassificationLevel.CONFIDENTIAL


def test_private_name_list_cannot_grant_a_lower_ceiling(monkeypatch) -> None:
    # Clearing the label must not lower the restriction that a name already gives.
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "")
    assert tool_egress_ceiling("ollama") == ClassificationLevel.RAW_SECRET


def test_unknown_provider_is_external_ceiling() -> None:
    assert tool_egress_ceiling("mystery-provider") == ClassificationLevel.INTERNAL
