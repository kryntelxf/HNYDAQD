"""HNYDAQD indexing egress gate.

Every indexing-time transmission to a model provider passes through this module.
Three checks run in order:

1. Document level: the strictest managed classification in the batch. Unmanaged
   or malformed metadata counts as RAW_SECRET.
2. Source trust: the server-side trust record for the connector pair. Trust never
   promotes a document. With no bound connector pair, the level is RAW_SECRET.
3. Destination: the provider class must accept the resolved level. Every provider
   except PRIVATE also needs an active destination authorization row.

The connector pair is bound by the server in run_indexing_pipeline. Code that runs
without a bound pair fails closed for every non-private provider.
"""

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import DestinationPurpose, DestinationRequest
from hnydaqd.policy.indexing import highest_document_classification
from hnydaqd.providers.onyx import (
    classify_onyx_embedding_provider,
    classify_onyx_llm_provider,
)
from hnydaqd.providers.router import (
    PROVIDER_MAX_LEVEL,
    ProviderRoutingError,
    ProviderType,
    assert_provider_allowed,
)
from sqlalchemy.orm import Session

from onyx.connectors.models import Document
from onyx.db.engine.sql_engine import get_session_with_current_tenant
from onyx.db.hnydaqd_connector_trust import (
    effective_connector_level,
    is_destination_permitted,
)
from onyx.llm.interfaces import LLM
from shared_configs.contextvars import get_current_tenant_id

_BOUND_CC_PAIR_ID: ContextVar[int | None] = ContextVar(
    "hnydaqd_indexing_cc_pair_id", default=None
)

# Name used when the embedding model is the Onyx model server (no provider string).
_MODEL_SERVER_PROVIDER = "onyx_model_server"


@contextmanager
def bind_indexing_cc_pair(cc_pair_id: int | None) -> Iterator[None]:
    """Bind the server-resolved connector pair for one indexing run."""
    token = _BOUND_CC_PAIR_ID.set(cc_pair_id)
    try:
        yield
    finally:
        _BOUND_CC_PAIR_ID.reset(token)


def _resolve_level(
    db_session: Session,
    cc_pair_id: int | None,
    document_level: ClassificationLevel,
) -> ClassificationLevel:
    if cc_pair_id is None:
        return ClassificationLevel.RAW_SECRET
    return effective_connector_level(
        db_session,
        cc_pair_id=cc_pair_id,
        document_level=document_level,
    )


def _refuse_unbound(
    *,
    provider_type: ProviderType,
    provider_name: str,
    purpose: DestinationPurpose,
) -> ClassificationLevel:
    """Unbound data is RAW_SECRET. Decide it here, with no database session."""
    level = ClassificationLevel.RAW_SECRET
    assert_provider_allowed(provider_type, level)
    if provider_type is not ProviderType.PRIVATE:
        # Unreachable: the assert above refuses RAW_SECRET for every non-PRIVATE class.
        raise ProviderRoutingError(
            f"Unbound data cannot leave for provider {provider_name} "
            f"({purpose.value}); data was not sent."
        )
    return level


def _enforce(
    documents: Iterable[Document],
    *,
    provider_type: ProviderType,
    provider_name: str,
    endpoint: str,
    purpose: DestinationPurpose,
) -> ClassificationLevel:
    """Raise ProviderRoutingError unless this batch may leave for the provider."""
    batch = list(documents)
    if not batch:
        return ClassificationLevel.PUBLIC

    document_level = highest_document_classification(batch)
    cc_pair_id = _BOUND_CC_PAIR_ID.get()
    if cc_pair_id is None:
        return _refuse_unbound(
            provider_type=provider_type,
            provider_name=provider_name,
            purpose=purpose,
        )
    tenant_id = get_current_tenant_id()

    with get_session_with_current_tenant() as db_session:
        level = _resolve_level(db_session, cc_pair_id, document_level)

        assert_provider_allowed(provider_type, level)

        if provider_type is not ProviderType.PRIVATE:
            permitted = is_destination_permitted(
                db_session,
                level=level.value,
                request=DestinationRequest(
                    tenant_id=tenant_id,
                    provider=provider_name,
                    endpoint=endpoint,
                    purpose=purpose,
                ),
                provider_clearance=PROVIDER_MAX_LEVEL[provider_type].value,
            )
            if not permitted:
                raise ProviderRoutingError(
                    f"No active destination authorization for provider "
                    f"{provider_name} ({purpose.value}); data was not sent."
                )

    return level


def assert_indexing_llm_allowed(
    documents: Iterable[Document], llm: LLM
) -> ClassificationLevel:
    """Gate one indexing-time LLM call (image summaries and contextual RAG)."""
    provider = str(llm.config.model_provider or "")
    return _enforce(
        documents,
        provider_type=classify_onyx_llm_provider(provider),
        provider_name=provider.strip().lower(),
        endpoint=llm.config.api_base or "",
        purpose=DestinationPurpose.GENERATION,
    )


def assert_contextual_rag_provider_allowed(
    documents: Iterable[Document], llm: LLM
) -> ClassificationLevel:
    """Contextual RAG is one indexing-time LLM use; same gate as other LLM calls."""
    return assert_indexing_llm_allowed(documents, llm)


def assert_indexing_embedding_allowed(
    documents: Iterable[Document],
    *,
    provider: str | None,
    endpoint: str | None,
    local_endpoint: str | None = None,
) -> ClassificationLevel:
    """Gate one embedding batch before any text is sent to the embedding model."""
    name = (provider or "").strip().lower() or _MODEL_SERVER_PROVIDER
    destination = endpoint or (local_endpoint if provider is None else None) or ""
    return _enforce(
        documents,
        provider_type=classify_onyx_embedding_provider(
            provider, local_endpoint=local_endpoint
        ),
        provider_name=name,
        endpoint=destination,
        purpose=DestinationPurpose.EMBEDDING,
    )
