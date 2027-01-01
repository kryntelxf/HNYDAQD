import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.indexing import (
    highest_document_classification,
)
from hnydaqd.providers.onyx import (
    assert_onyx_embedding_provider_allowed,
    assert_onyx_llm_provider_allowed,
)
from hnydaqd.providers.router import ProviderRoutingError


def test_raw_secret_blocks_external_llm() -> None:
    with pytest.raises(ProviderRoutingError):
        assert_onyx_llm_provider_allowed(
            "openai",
            ClassificationLevel.RAW_SECRET,
        )


def test_raw_secret_blocks_external_embedding() -> None:
    with pytest.raises(ProviderRoutingError):
        assert_onyx_embedding_provider_allowed(
            "openai",
            ClassificationLevel.RAW_SECRET,
        )


def test_public_allows_external_llm() -> None:
    provider = assert_onyx_llm_provider_allowed(
        "openai",
        ClassificationLevel.PUBLIC,
    )

    assert provider.value == "EXTERNAL"


def test_internal_allows_external_embedding() -> None:
    provider = assert_onyx_embedding_provider_allowed(
        "openai",
        ClassificationLevel.INTERNAL,
    )

    assert provider.value == "EXTERNAL"


def test_unknown_embedding_model_server_is_not_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(
        "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE",
        raising=False,
    )

    with pytest.raises(ProviderRoutingError):
        assert_onyx_embedding_provider_allowed(
            None,
            ClassificationLevel.RAW_SECRET,
        )


def test_declared_private_embedding_model_server_allows_raw_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE", "true")
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT", "10.0.0.5:9000")

    provider = assert_onyx_embedding_provider_allowed(
        None,
        ClassificationLevel.RAW_SECRET,
        local_endpoint="10.0.0.5:9000",
    )

    assert provider.value == "PRIVATE"


def test_ollama_is_refused_for_raw_secret_without_verification() -> None:
    # Built-in local names no longer grant PRIVATE. No LLM path is verified yet.
    with pytest.raises(ProviderRoutingError):
        assert_onyx_llm_provider_allowed(
            "ollama_chat",
            ClassificationLevel.RAW_SECRET,
        )


def test_missing_document_classification_fails_closed() -> None:
    class DocumentWithoutClassification:
        metadata = {}

    result = highest_document_classification(
        [DocumentWithoutClassification()]
    )

    assert result == ClassificationLevel.RAW_SECRET
