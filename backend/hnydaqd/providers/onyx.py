"""HNYDAQD provider enforcement for Onyx LLM and embedding boundaries.

This module intentionally fails closed.

A provider is PRIVATE only when it is a known local runtime or is
explicitly configured as private by the deployment.

Enterprise-safe providers require an explicit allow-list.
"""

from __future__ import annotations

import os

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.local_embedding import local_model_is_private
from hnydaqd.providers.router import (
    ProviderType,
    assert_provider_allowed,
)


def _configured_csv(name: str) -> frozenset[str]:
    raw = os.environ.get(name, "")

    return frozenset(
        item.strip().lower()
        for item in raw.split(",")
        if item.strip()
    )


def classify_onyx_llm_provider(provider: str) -> ProviderType:
    """Map an Onyx LLM provider to an HNYDAQD trust class.

    Every named LLM provider is EXTERNAL. A name, a built-in local name, or an
    operator label never grants a higher class. No LLM endpoint is verified
    as local yet, so none can be PRIVATE. Destination grants still apply to
    indexing calls. Retrieval context stays at the EXTERNAL ceiling.
    """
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
    *,
    local_endpoint: str | None = None,
) -> ProviderType:
    """Map an Onyx embedding provider to an HNYDAQD trust class.

    A None provider means Onyx uses its configured embedding/model server.
    That server is PRIVATE only when the deployment explicitly declares it
    private after verification.
    """

    if provider is None:
        # Undeclared local model: fail closed to EXTERNAL.
        if local_model_is_private(os.environ, local_endpoint or ""):
            return ProviderType.PRIVATE
        return ProviderType.EXTERNAL

    normalized = provider.strip().lower()

    # A named provider never becomes PRIVATE. Only a verified local endpoint can.
    enterprise_safe_providers = _configured_csv(
        "HNYDAQD_ENTERPRISE_SAFE_EMBEDDING_PROVIDERS"
    )

    if normalized in enterprise_safe_providers:
        return ProviderType.ENTERPRISE_SAFE

    return ProviderType.EXTERNAL


def assert_onyx_embedding_provider_allowed(
    provider: str | None,
    data_level: ClassificationLevel,
    *,
    local_endpoint: str | None = None,
) -> ProviderType:
    """Enforce classification policy before embedding document content."""

    provider_type = classify_onyx_embedding_provider(
        provider, local_endpoint=local_endpoint
    )

    assert_provider_allowed(
        provider_type,
        data_level,
    )

    return provider_type
