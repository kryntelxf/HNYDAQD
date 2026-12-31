"""PostgreSQL + listener proof: refused document batches never reach a provider.

Each case runs the real DefaultIndexingEmbedder.embed_chunks with the real
EmbeddingModel transport. The remote end is the local listener from the provider
boundary tests. The gate refuses before any chunk text is read, so the chunks
only need a source_document.
"""

from types import SimpleNamespace
from typing import cast

import pytest
from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.providers.router import ProviderRoutingError
from sqlalchemy.orm import Session

from onyx.indexing.embedder import DefaultIndexingEmbedder
from onyx.indexing.hnydaqd_egress import bind_indexing_cc_pair
from onyx.indexing.models import DocAwareChunk
from shared_configs.enums import EmbeddingProvider
from tests.external_dependency_unit.db.test_hnydaqd_indexing_egress import (  # noqa: F401
    _cc_pair,
    _commit_grant,
    _commit_trust,
    _doc,
    _holder,
    ceilings,
)
from tests.external_dependency_unit.embedding.test_provider_boundary_listener import (  # noqa: F401
    _cloud,
    _Listener,
    _local,
    listener,
)

DOC_MARKER = "document-marker-4410-do-not-send"


@pytest.fixture
def provider(listener: _Listener) -> _Listener:
    return listener


def _chunk(level: str | None) -> DocAwareChunk:
    doc = _doc(level)
    return cast(DocAwareChunk, SimpleNamespace(source_document=doc, content=DOC_MARKER))


def _cloud_embedder(provider: _Listener) -> DefaultIndexingEmbedder:
    model = _cloud(provider.port)
    return DefaultIndexingEmbedder(
        model_name=model.model_name or "",
        normalize=False,
        query_prefix=None,
        passage_prefix=None,
        provider_type=EmbeddingProvider.OPENAI,
        api_key="test-key",
        api_url=model.api_url,
        api_version=None,
        deployment_name=None,
        reduced_dimension=None,
        callback=None,
        embedding_model=model,
    )


def _local_embedder(provider: _Listener) -> DefaultIndexingEmbedder:
    model = _local(provider.port)
    return DefaultIndexingEmbedder(
        model_name="local-model",
        normalize=False,
        query_prefix=None,
        passage_prefix=None,
        provider_type=None,
        api_key=None,
        api_url=None,
        api_version=None,
        deployment_name=None,
        reduced_dimension=None,
        callback=None,
        embedding_model=model,
    )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_missing_source_binding_is_not_transmitted(
    db_session: Session, provider: _Listener
) -> None:
    _holder(db_session)
    embedder = _cloud_embedder(listener)
    # No bind_indexing_cc_pair: the source is unbound, so it is treated as RAW_SECRET.
    with pytest.raises(ProviderRoutingError):
        embedder.embed_chunks([_chunk("INTERNAL")])
    assert provider.received == []


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_missing_destination_authorization_is_not_transmitted(
    db_session: Session, provider: _Listener
) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    embedder = _cloud_embedder(listener)
    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        embedder.embed_chunks([_chunk("INTERNAL")])
    assert provider.received == []


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_protected_document_is_not_transmitted_even_with_a_grant(
    db_session: Session, provider: _Listener
) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=EmbeddingProvider.OPENAI.value,
        endpoint=f"http://127.0.0.1:{provider.port}/v1",
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )
    embedder = _cloud_embedder(listener)
    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        embedder.embed_chunks([_chunk("CONFIDENTIAL")])
    assert provider.received == []


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_undeclared_local_model_is_not_transmitted(
    db_session: Session, provider: _Listener
) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    embedder = _local_embedder(listener)
    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        embedder.embed_chunks([_chunk("RAW_SECRET")])
    assert provider.received == []
    assert not provider.carries(DOC_MARKER)
