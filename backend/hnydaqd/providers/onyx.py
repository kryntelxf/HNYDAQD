"""HNYDAQD provider enforcement for Onyx LLM and embedding boundaries.

This module intentionally fails closed.

A provider is PRIVATE only when it is a known local runtime or is
explicitly configured as private by the deployment.

Enterprise-safe providers require an explicit allow-list.
"""

from __future__ import annotations

import os

from hnydaqd.config import ClassificationLevel
from hnydaqd.providers.router import (
    ProviderType,
    assert_provider_allowed,
)


_LOCAL_LLM_PROVIDERS = frozenset(
    {
        "ollama",
        "ollama_chat",
        "lm_studio",
    }
)


def _configured_csv(name: str) -> frozenset[str]:
    raw = os.environ.get(name, "")

    return frozenset(
        item.strip().lower()
        for item in raw.split(",")
        if item.strip()
    )


def _enterprise_safe_llm_providers() -> frozenset[str]:
    return _configured_csv(
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS"
    )


def _private_llm_providers() -> frozenset[str]:
    return _configured_csv(
        "HNYDAQD_PRIVATE_LLM_PROVIDERS"
    )


def classify_onyx_llm_provider(provider: str) -> ProviderType:
    """Map an Onyx LLM provider to an HNYDAQD trust class."""

    normalized = provider.strip().lower()

    if normalized in _private_llm_providers():
        return ProviderType.PRIVATE

    if normalized in _LOCAL_LLM_PROVIDERS:
        return ProviderType.PRIVATE

    if normalized in _enterprise_safe_llm_providers():
        return ProviderType.ENTERPRISE_SAFE

    return ProviderType.EXTERNAL


def assert_onyx_llm_provider_allowed(
    provider: str,
    data_level: ClassificationLevel,
) -> ProviderType:
    """Enforce classification policy before using an Onyx LLM."""

    provider_type = classify_onyx_llm_provider(provider)

    assert_provider_allowed(
        provider_type,
        data_level,
    )

    return provider_type


def classify_onyx_embedding_provider(
    provider: str | None,
) -> ProviderType:
    """Map an Onyx embedding provider to an HNYDAQD trust class.

    A None provider means Onyx uses its configured embedding/model server.
    That server is PRIVATE only when the deployment explicitly declares it
    private after verification.
    """

    if provider is None:
        is_private = (
            os.environ.get(
                "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE",
                "",
            ).strip().lower()
            == "true"
        )

        if is_private:
            return ProviderType.PRIVATE

        return ProviderType.EXTERNAL

    normalized = provider.strip().lower()

    private_providers = _configured_csv(
        "HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS"
    )

    enterprise_safe_providers = _configured_csv(
        "HNYDAQD_ENTERPRISE_SAFE_EMBEDDING_PROVIDERS"
    )

    if normalized in private_providers:
        return ProviderType.PRIVATE

    if normalized in enterprise_safe_providers:
        return ProviderType.ENTERPRISE_SAFE

    return ProviderType.EXTERNAL


def assert_onyx_embedding_provider_allowed(
    provider: str | None,
    data_level: ClassificationLevel,
) -> ProviderType:
    """Enforce classification policy before embedding document content."""

    provider_type = classify_onyx_embedding_provider(provider)

    assert_provider_allowed(
        provider_type,
        data_level,
    )

    return provider_type
