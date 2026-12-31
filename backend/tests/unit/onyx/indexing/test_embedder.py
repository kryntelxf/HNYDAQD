from collections.abc import Generator
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest
from google.auth.credentials import Credentials
from hnydaqd.providers.router import ProviderRoutingError

from onyx.configs.constants import DocumentSource
from onyx.connectors.models import Document, TextSection
from onyx.db.models import CloudEmbeddingProvider, SearchSettings
from onyx.indexing.embedder import DefaultIndexingEmbedder
from onyx.indexing.models import DocAwareChunk
from shared_configs.enums import EmbeddingProvider


def test_saved_workload_identity_is_refused_for_unbound_data_before_any_request() -> (
    None
):
    """Unbound indexing data is RAW_SECRET. Refused before any provider request."""
    settings = SearchSettings(
        model_name="gemini-embedding-2",
        normalize=False,
        query_prefix=None,
        passage_prefix=None,
        provider_type=EmbeddingProvider.GOOGLE,
        reduced_dimension=2,
        cloud_provider=CloudEmbeddingProvider(
            provider_type=EmbeddingProvider.GOOGLE,
            api_key=None,
            vertex_config={
                "auth_method": "workload_identity",
                "project_id": "vertex-project",
                "location": "global",
            },
        ),
    )
    document = Document(
        id="test_doc",
        source=DocumentSource.FILE,
        semantic_identifier="Launch project",
        title="Launch project",
        sections=[TextSection(text="The project is Emerald Heron.", link="")],
        metadata={},
    )
    chunk = DocAwareChunk(
        chunk_id=0,
        blurb="The project is Emerald Heron.",
        content="The project is Emerald Heron.",
        source_links={0: ""},
        section_continuation=False,
        source_document=document,
        title_prefix="",
        metadata_suffix_semantic="",
        metadata_suffix_keyword="",
        mini_chunk_texts=None,
        large_chunk_reference_ids=[],
        large_chunk_id=None,
        image_file_id=None,
        chunk_context="",
        doc_summary="",
        contextual_rag_reserved_tokens=0,
    )
    response = MagicMock()
    response.embeddings = [MagicMock(values=[0.1, 0.2])]
    client = MagicMock()
    client.aio.models.embed_content = AsyncMock(return_value=response)
    client.aio.aclose = AsyncMock()
    with (
        patch(
            "google.auth.default",
            return_value=(MagicMock(spec=Credentials), "cluster-project"),
        ),
        patch("google.genai.Client", return_value=client) as genai,
        patch("onyx.natural_language_processing.search_nlp_models.get_tokenizer"),
    ):
        embedder = DefaultIndexingEmbedder.from_db_search_settings(settings)
        with pytest.raises(ProviderRoutingError):
            embedder.embed_chunks([chunk])

    # The refusal happens before the client sends anything.
    assert client.aio.models.embed_content.call_count == 0
    # Client construction still uses the saved workload identity settings.
    assert genai.call_args.kwargs["project"] == "vertex-project"
    assert genai.call_args.kwargs["location"] == "global"


@pytest.fixture
def mock_embedding_model() -> Generator[Mock, None, None]:
    with patch("onyx.indexing.embedder.EmbeddingModel") as mock:
        yield mock


@pytest.mark.parametrize(
    "chunk_context, doc_summary",
    [("Test chunk context", "Test document summary"), ("", "")],
)
def test_default_indexing_embedder_refuses_unbound_chunks_before_model(
    mock_embedding_model: Mock, chunk_context: str, doc_summary: str
) -> None:
    # Unbound data (no bound connector pair) is RAW_SECRET: no model call.
    # Setup
    embedder = DefaultIndexingEmbedder(
        model_name="test-model",
        normalize=True,
        query_prefix=None,
        passage_prefix=None,
        provider_type=EmbeddingProvider.OPENAI,
    )

    # Mock the encode method of the embedding model
    mock_embedding_model.return_value.encode.side_effect = [
        [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]],  # Main chunk embeddings
    ]

    # Create test input
    source_doc = Document(
        id="test_doc",
        source=DocumentSource.WEB,
        semantic_identifier="Test Document",
        metadata={"tags": ["tag1", "tag2"]},
        doc_updated_at=None,
        sections=[
            TextSection(text="This is a short section.", link="link1"),
        ],
    )
    chunks: list[DocAwareChunk] = [
        DocAwareChunk(
            chunk_id=1,
            blurb="This is a short section.",
            content="Test chunk",
            source_links={0: "link1"},
            section_continuation=False,
            source_document=source_doc,
            title_prefix="Title: ",
            metadata_suffix_semantic="",
            metadata_suffix_keyword="",
            mini_chunk_texts=None,
            large_chunk_reference_ids=[],
            large_chunk_id=None,
            image_file_id=None,
            chunk_context=chunk_context,
            doc_summary=doc_summary,
            contextual_rag_reserved_tokens=200,
        )
    ]

    # Execute: refused before the model
    with pytest.raises(ProviderRoutingError):
        embedder.embed_chunks(chunks)

    # Assert: no model call and no encode request
    mock_embedding_model.return_value.encode.assert_not_called()
