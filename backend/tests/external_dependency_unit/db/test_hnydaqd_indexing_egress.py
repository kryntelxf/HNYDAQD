"""PostgreSQL tests for the HNYDAQD indexing egress gate (Sprint 2O).

Unverified until the external-dependency PostgreSQL run passes. The gate reads
committed rows through its own session, so each test commits its setup. Rows
persist across tests; every test uses fresh provider names and connector pairs.
"""

import os
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)
from hnydaqd.providers.router import ProviderRoutingError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from onyx.configs.constants import DocumentSource
from onyx.connectors.models import Document, ImageSection, TextSection
from onyx.db.enums import (
    AccessType,
    ConnectorCredentialPairStatus,
    InputType,
    Permission,
)
from onyx.db.hnydaqd_connector_trust import (
    revoke_destination_authorization__no_commit,
    set_connector_trust__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import (
    Connector,
    ConnectorCredentialPair,
    Credential,
    HnydaqdPermissionAssignment,
    HnydaqdTrustAudit,
    User,
)
from onyx.indexing.embedder import DefaultIndexingEmbedder
from onyx.indexing.hnydaqd_egress import (
    assert_indexing_embedding_allowed,
    assert_indexing_llm_allowed,
    bind_indexing_cc_pair,
)
from onyx.indexing.indexing_pipeline import process_image_sections
from onyx.indexing.models import DocAwareChunk
from onyx.llm.interfaces import LLM
from onyx.natural_language_processing.search_nlp_models import EmbeddingModel
from shared_configs.enums import EmbeddingProvider
from tests.external_dependency_unit.conftest import create_test_user

_CEILING_TARGET = "hnydaqd.policy.connector_trust.SOURCE_TRUST_CEILINGS"
_PRIVATE_ENV = "HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS"
_TRUST_OPERATION = "connector_trust.policy_violation"


def _future_expiry() -> datetime:
    """Return an expiry 30 days ahead, well inside the allowed lifetime."""
    return datetime.now(timezone.utc) + timedelta(days=30)


@pytest.fixture
def ceilings() -> Generator[None, None, None]:
    with patch.dict(
        _CEILING_TARGET,
        {DocumentSource.FILE.value: ClassificationLevel.INTERNAL},
    ):
        yield


def _doc(level: str | None) -> Document:
    """Managed document with a classification marker; None means unmanaged."""
    metadata: dict[str, str] = {}
    if level is not None:
        metadata[HNYDAQD_MANAGED_METADATA_KEY] = HNYDAQD_MANAGED_VALUE
        metadata[HNYDAQD_CLASSIFICATION_METADATA_KEY] = level
    # Only the metadata attribute is read by the gate.
    return cast(Document, SimpleNamespace(metadata=metadata))


def _llm(provider: str, api_base: str) -> LLM:
    return cast(
        LLM,
        SimpleNamespace(
            config=SimpleNamespace(model_provider=provider, api_base=api_base)
        ),
    )


def _holder(db_session: Session) -> User:
    """Actor with both restricted permissions. Test setup only."""
    user = create_test_user(db_session, "egress_holder", assign_default_group=False)
    for permission in (
        Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE,
        Permission.HNYDAQD_DESTINATION_AUTH_MANAGE,
    ):
        db_session.add(
            HnydaqdPermissionAssignment(
                user_id=user.id,
                permission=permission.value,
                reason="test setup",
                granted_by=user.id,
                granted_via="user",
            )
        )
    db_session.flush()
    return user


def _cc_pair(db_session: Session) -> ConnectorCredentialPair:
    connector = Connector(
        name=f"egress {uuid4().hex[:8]}",
        source=DocumentSource.FILE,
        input_type=InputType.LOAD_STATE,
        connector_specific_config={},
    )
    credential = Credential(
        source=DocumentSource.FILE, credential_json={}, admin_public=True
    )
    db_session.add_all([connector, credential])
    db_session.flush()
    pair = ConnectorCredentialPair(
        connector_id=connector.id,
        credential_id=credential.id,
        name=connector.name,
        status=ConnectorCredentialPairStatus.ACTIVE,
        access_type=AccessType.PUBLIC,
    )
    db_session.add(pair)
    db_session.flush()
    return pair


def _provider() -> str:
    return f"egress-{uuid4().hex[:10]}"


def _commit_trust(
    db_session: Session, holder: User, cc_pair_id: int, level: str
) -> None:
    set_connector_trust__no_commit(
        db_session,
        actor=holder,
        cc_pair_id=cc_pair_id,
        max_level=level,
        reason="egress test",
    )
    db_session.commit()


def _commit_grant(
    db_session: Session,
    holder: User,
    *,
    provider: str,
    endpoint: str,
    purpose: DestinationPurpose,
    max_level: str,
) -> None:
    set_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider=provider,
        endpoint=endpoint,
        purpose=purpose,
        max_level=max_level,
        reason="egress test",
        expires_at=_future_expiry(),
    )
    db_session.commit()


# --- Trusted path -----------------------------------------------------------


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_trusted_source_with_matching_grant_is_allowed(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )

    with bind_indexing_cc_pair(pair.id):
        level = assert_indexing_embedding_allowed(
            [_doc("PUBLIC")], provider=provider, endpoint=endpoint
        )

    assert level is ClassificationLevel.PUBLIC


# --- Missing or invalid authorization fails closed --------------------------


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_missing_destination_grant_denies_external(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    _commit_trust(db_session, holder, pair.id, "INTERNAL")

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc("PUBLIC")],
            provider=_provider(),
            endpoint="https://embeddings.example.test",
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_revoked_destination_grant_denies_external(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )
    revoke_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        reason="egress test",
    )
    db_session.commit()

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc("PUBLIC")], provider=provider, endpoint=endpoint
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_grant_for_other_endpoint_denies(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint="https://approved.example.test",
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc("PUBLIC")],
            provider=provider,
            endpoint="https://other.example.test",
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_embedding_grant_does_not_authorize_generation(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://llm.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_llm_allowed([_doc("PUBLIC")], _llm(provider, endpoint))


# --- Source trust --------------------------------------------------------


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_unbound_source_denies_external_even_with_grant(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )

    # No bind_indexing_cc_pair: the source is unknown, so the level is RAW_SECRET.
    with pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc("PUBLIC")], provider=provider, endpoint=endpoint
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_bound_source_without_trust_record_denies_external(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc("PUBLIC")], provider=provider, endpoint=endpoint
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_trust_above_lowered_ceiling_denies_and_audits(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )
    before = db_session.scalar(
        select(func.count())
        .select_from(HnydaqdTrustAudit)
        .where(HnydaqdTrustAudit.operation == _TRUST_OPERATION)
    )

    # The ceiling drops below the stored trust record.
    with (
        patch.dict(
            _CEILING_TARGET, {DocumentSource.FILE.value: ClassificationLevel.PUBLIC}
        ),
        bind_indexing_cc_pair(pair.id),
        pytest.raises(ProviderRoutingError),
    ):
        assert_indexing_embedding_allowed(
            [_doc("PUBLIC")], provider=provider, endpoint=endpoint
        )

    after = db_session.scalar(
        select(func.count())
        .select_from(HnydaqdTrustAudit)
        .where(HnydaqdTrustAudit.operation == _TRUST_OPERATION)
    )
    assert after is not None and before is not None and after > before


# --- Classification stays conservative --------------------------------------


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_unmanaged_document_is_raw_secret_even_with_trust_and_grant(
    db_session: Session,
) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc(None)], provider=provider, endpoint=endpoint
        )


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_document_above_grant_maximum_is_denied(db_session: Session) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    provider = _provider()
    endpoint = "https://embeddings.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=provider,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="PUBLIC",
    )

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        assert_indexing_embedding_allowed(
            [_doc("INTERNAL")], provider=provider, endpoint=endpoint
        )


# --- Labels never grant PRIVATE -----------------------------------------------


@pytest.mark.usefixtures("tenant_context")
def test_private_label_is_refused_for_cloud_without_grant(db_session: Session) -> None:
    # A label never makes a cloud provider PRIVATE. Protected data is refused.
    pair = _cc_pair(db_session)
    provider = _provider()

    with (
        patch.dict(os.environ, {_PRIVATE_ENV: provider}),
        bind_indexing_cc_pair(pair.id),
        pytest.raises(ProviderRoutingError),
    ):
        assert_indexing_embedding_allowed(
            [_doc("RAW_SECRET")], provider=provider, endpoint=None
        )


@pytest.mark.usefixtures("tenant_context")
def test_empty_batch_passes_without_any_destination(db_session: Session) -> None:
    del db_session
    assert (
        assert_indexing_embedding_allowed([], provider=_provider(), endpoint=None)
        is ClassificationLevel.PUBLIC
    )


class _RecordingEmbeddingModel:
    """Counts calls that reach the embedding model, the provider edge in these tests."""

    def __init__(self) -> None:
        self.calls = 0
        self.local_endpoint = "recorder:0"

    def encode(self, **kwargs: object) -> list[list[float]]:
        del kwargs
        self.calls += 1
        return []


class _VectorEmbeddingModel(_RecordingEmbeddingModel):
    """Recording model that returns one vector per input text."""

    def encode(self, **kwargs: object) -> list[list[float]]:
        self.calls += 1
        texts = cast(list[str], kwargs["texts"])
        return [[0.1, 0.2] for _ in texts]


def _embedder(
    endpoint: str, model: _RecordingEmbeddingModel
) -> DefaultIndexingEmbedder:
    """Real embedder method, without __init__ (which would build a model client)."""
    embedder = object.__new__(DefaultIndexingEmbedder)
    embedder.provider_type = EmbeddingProvider.OPENAI
    embedder.api_url = endpoint
    embedder.embedding_model = cast(EmbeddingModel, model)
    return embedder


def _chunk(level: str) -> DocAwareChunk:
    # embed_chunks reads only source_document before the gate can refuse.
    return cast(DocAwareChunk, SimpleNamespace(source_document=_doc(level)))


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_embedder_refuses_before_model_when_destination_is_missing(
    db_session: Session,
) -> None:
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    model = _RecordingEmbeddingModel()
    embedder = _embedder(f"https://{uuid4().hex}.example.test", model)

    with bind_indexing_cc_pair(pair.id), pytest.raises(ProviderRoutingError):
        embedder.embed_chunks([_chunk("PUBLIC")])

    assert model.calls == 0


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_embedder_refuses_unbound_source_before_model(db_session: Session) -> None:
    # Re-embedding (port_reembed, port_copy) calls embed_chunks with no bound pair.
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    endpoint = f"https://{uuid4().hex}.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=EmbeddingProvider.OPENAI.value,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )
    model = _RecordingEmbeddingModel()
    embedder = _embedder(endpoint, model)

    with pytest.raises(ProviderRoutingError):
        embedder.embed_chunks([_chunk("PUBLIC")])

    assert model.calls == 0


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_embedder_embeds_bound_source_with_trust_and_grant(db_session: Session) -> None:
    """Positive path: real binding, source trust, and destination grant all present."""
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    endpoint = f"https://{uuid4().hex}.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider=EmbeddingProvider.OPENAI.value,
        endpoint=endpoint,
        purpose=DestinationPurpose.EMBEDDING,
        max_level="INTERNAL",
    )
    model = _VectorEmbeddingModel()
    embedder = _embedder(endpoint, model)

    with bind_indexing_cc_pair(pair.id):
        result = embedder.embed_chunks([_chunk("PUBLIC")])

    assert len(result) == 1
    assert model.calls == 1


_PIPELINE = "onyx.indexing.indexing_pipeline"


def _file_store(file_ids: list[str]) -> MagicMock:
    """Fake file store that serves the given image ids."""
    store = MagicMock()

    def _read_file_record(file_id: str) -> MagicMock | None:
        if file_id not in file_ids:
            return None
        record = MagicMock()
        record.display_name = file_id
        return record

    store.read_file_record = _read_file_record
    store.read_file.side_effect = lambda _file_id: MagicMock(
        read=MagicMock(return_value=b"image-bytes")
    )
    return store


@pytest.mark.usefixtures("tenant_context", "ceilings")
def test_image_summaries_keep_section_order_with_binding_trust_and_grant(
    db_session: Session,
) -> None:
    """Positive path: real binding, source trust, and generation grant all present."""
    holder = _holder(db_session)
    pair = _cc_pair(db_session)
    endpoint = f"https://{uuid4().hex}.example.test"
    _commit_trust(db_session, holder, pair.id, "INTERNAL")
    _commit_grant(
        db_session,
        holder,
        provider="openai",
        endpoint=endpoint,
        purpose=DestinationPurpose.GENERATION,
        max_level="INTERNAL",
    )
    document = Document(
        id=f"ordered-{uuid4().hex[:8]}",
        title="Ordered",
        semantic_identifier="Ordered",
        source=DocumentSource.FILE,
        sections=[
            TextSection(text="text-0", link=None),
            ImageSection(image_file_id="img-A"),
            TextSection(text="text-2", link=None),
            ImageSection(image_file_id="img-B"),
            TextSection(text="text-4", link=None),
        ],
        metadata={
            HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
            HNYDAQD_CLASSIFICATION_METADATA_KEY: "PUBLIC",
        },
    )

    with (
        patch(
            f"{_PIPELINE}.get_image_extraction_and_analysis_enabled",
            return_value=True,
        ),
        patch(
            f"{_PIPELINE}.get_default_llm_with_vision",
            return_value=_llm("openai", endpoint),
        ),
        patch(
            f"{_PIPELINE}.get_default_file_store",
            return_value=_file_store(["img-A", "img-B"]),
        ),
        patch(
            f"{_PIPELINE}.summarize_image_with_error_handling",
            side_effect=lambda **kwargs: f"summary-of-{kwargs['context_name']}",
        ),
        bind_indexing_cc_pair(pair.id),
    ):
        result = process_image_sections([document])

    texts = [section.text for section in result[0].processed_sections]
    assert texts == [
        "text-0",
        "summary-of-img-A",
        "text-2",
        "summary-of-img-B",
        "text-4",
    ]
