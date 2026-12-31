"""Egress rule for query embeddings sent to a third-party embedding provider.

A user query has no provenance. Its sensitivity is unknown, so it is treated as
RAW_SECRET. Only a PRIVATE provider class may receive it. No destination grant can
change that, because grants never exceed the provider class ceiling.

Document embeddings use the indexing gate (onyx/indexing/hnydaqd_egress.py), which
needs source trust. Query embeddings do not use that gate.
"""

from hnydaqd.config import ClassificationLevel
from hnydaqd.providers.onyx import classify_onyx_embedding_provider
from hnydaqd.providers.router import assert_provider_allowed

QUERY_TEXT_LEVEL = ClassificationLevel.RAW_SECRET


def assert_query_transmission_allowed(
    provider: str | None, *, local_endpoint: str | None
) -> None:
    """Raise ProviderRoutingError unless the destination may receive query text.

    ``provider`` is None for the local model server. That server is PRIVATE only
    when its declared endpoint matches ``local_endpoint`` (see local_embedding).
    """
    provider_type = classify_onyx_embedding_provider(
        provider, local_endpoint=local_endpoint
    )
    assert_provider_allowed(provider_type, QUERY_TEXT_LEVEL)
