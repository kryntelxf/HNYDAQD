"""Production LLM classification is fail-closed: no name or label raises trust.

Pure tests. They exercise the real classifier and gate, with no stubs.
"""

import ast
from pathlib import Path

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.retrieval import provider_ceiling
from hnydaqd.providers.onyx import (
    assert_onyx_llm_provider_allowed,
    classify_onyx_llm_provider,
)
from hnydaqd.providers.router import ProviderRoutingError, ProviderType

_NAMES = [
    "ollama",
    "ollama_chat",
    "lm_studio",
    "azure",
    "openai",
    "decision_model",
    "mcp_client",
    "some_custom_provider",
]
_LABEL_ENVS = (
    "HNYDAQD_PRIVATE_LLM_PROVIDERS",
    "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
)


@pytest.fixture
def every_label(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _LABEL_ENVS:
        monkeypatch.setenv(name, ",".join(_NAMES))


@pytest.mark.parametrize("name", _NAMES)
def test_no_llm_name_is_private_even_when_labelled(
    name: str, every_label: None
) -> None:
    assert classify_onyx_llm_provider(name) is ProviderType.EXTERNAL


@pytest.mark.parametrize("name", _NAMES)
def test_no_llm_name_gets_more_than_internal_even_when_labelled(
    name: str, every_label: None
) -> None:
    assert provider_ceiling(name) is ClassificationLevel.INTERNAL


@pytest.mark.parametrize("level", [ClassificationLevel.CONFIDENTIAL,
                                   ClassificationLevel.RAW_SECRET])
@pytest.mark.parametrize("name", _NAMES)
def test_protected_content_is_refused_for_every_llm(
    name: str, level: ClassificationLevel, every_label: None
) -> None:
    with pytest.raises(ProviderRoutingError):
        assert_onyx_llm_provider_allowed(name, level)


def test_classifier_body_has_no_environment_or_private_branch() -> None:
    """The LLM classifier returns EXTERNAL only and reads no configuration."""
    path = Path(__file__).resolve().parents[2] / "hnydaqd" / "providers" / "onyx.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    func = next(
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "classify_onyx_llm_provider"
    )
    code_names = {
        n.attr if isinstance(n, ast.Attribute) else n.id
        for n in ast.walk(func)
        if isinstance(n, (ast.Attribute, ast.Name))
    }
    assert "environ" not in code_names
    assert "PRIVATE" not in code_names
    assert "ENTERPRISE_SAFE" not in code_names
    returned = [
        ast.unparse(n.value) for n in ast.walk(func) if isinstance(n, ast.Return)
    ]
    assert returned == ["ProviderType.EXTERNAL"]


def test_no_builtin_llm_name_list_remains() -> None:
    path = Path(__file__).resolve().parents[2] / "hnydaqd" / "providers" / "onyx.py"
    source = path.read_text(encoding="utf-8")
    assert "_LOCAL_LLM_PROVIDERS" not in source
    assert "_private_llm_providers" not in source
    assert "HNYDAQD_PRIVATE_LLM_PROVIDERS" not in source
