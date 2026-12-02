import time
from abc import ABC, abstractmethod
from collections import defaultdict

import sentry_sdk

from onyx.connectors.models import (
    ConnectorFailure,
    ConnectorStopSignal,
    DocumentFailure,
)
from onyx.db.models import SearchSettings
from onyx.document_index.chunk_content_enrichment import (
    generate_enriched_content_for_chunk_embedding,
)
from onyx.indexing.indexing_heartbeat import IndexingHeartbeatInterface
from onyx.indexing.models import ChunkEmbedding, DocAwareChunk, IndexChunk
from onyx.natural_language_processing.embedding_rate_limit import (
    EmbeddingWaitTimeoutError,
)
from onyx.natural_language_processing.search_nlp_models import EmbeddingModel
from onyx.utils.logger import setup_logger
from onyx.utils.pydantic_util import shallow_model_dump
from onyx.utils.timing import log_function_time
from shared_configs.configs import (
    INDEXING_MODEL_SERVER_HOST,
    INDEXING_MODEL_SERVER_PORT,
)
from shared_configs.enums import EmbeddingProvider, EmbedTextType

from hnydaqd.config import (
    CLASSIFICATION_RANK,
    ClassificationLevel,
)
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
)
from hnydaqd.providers.onyx import (
    assert_onyx_embedding_provider_allowed,
)


logger = setup_logger()


class IndexingEmbedder(ABC):
    """Converts chunks into chunks with embeddings.

    One chunk may have multiple embeddings associated with it.
    """

    def __init__(
        self,
        model_name: str,
        normalize: bool,
        query_prefix: str | None,
        passage_prefix: str | None,
        provider_type: EmbeddingProvider | None,
        api_key: str | None,
        api_url: str | None,
        api_version: str | None,
        deployment_name: str | None,
        reduced_dimension: int | None,
        callback: IndexingHeartbeatInterface | None,
        embedding_model: EmbeddingModel | None = None,
    ):
        self.model_name = model_name
        self.normalize = normalize
        self.query_prefix = query_prefix
        self.passage_prefix = passage_prefix
        self.provider_type = provider_type
        self.api_key = api_key
        self.api_url = api_url
        self.api_version = api_version
        self.deployment_name = deployment_name

        self.embedding_model = embedding_model or EmbeddingModel(
            model_name=model_name,
            query_prefix=query_prefix,
            passage_prefix=passage_prefix,
            normalize=normalize,
            api_key=api_key,
            provider_type=provider_type,
            api_url=api_url,
            api_version=api_version,
            deployment_name=deployment_name,
            reduced_dimension=reduced_dimension,
            server_host=INDEXING_MODEL_SERVER_HOST,
            server_port=INDEXING_MODEL_SERVER_PORT,
            retrim_content=True,
            callback=callback,
        )

    @abstractmethod
    def embed_chunks(
        self,
        chunks: list[DocAwareChunk],
        tenant_id: str | None = None,
        request_id: str | None = None,
    ) -> list[IndexChunk]:
        raise NotImplementedError


class DefaultIndexingEmbedder(IndexingEmbedder):
    def __init__(
        self,
        model_name: str,
        normalize: bool,
        query_prefix: str | None,
        passage_prefix: str | None,
        provider_type: EmbeddingProvider | None = None,
        api_key: str | None = None,
        api_url: str | None = None,
        api_version: str | None = None,
        deployment_name: str | None = None,
        reduced_dimension: int | None = None,
        callback: IndexingHeartbeatInterface | None = None,
        embedding_model: EmbeddingModel | None = None,
    ):
        super().__init__(
            model_name,
            normalize,
            query_prefix,
            passage_prefix,
            provider_type,
            api_key,
            api_url,
            api_version,
            deployment_name,
            reduced_dimension,
            callback,
            embedding_model,
        )

    @staticmethod
    def _highest_hnydaqd_classification(
        chunks: list[DocAwareChunk],
    ) -> ClassificationLevel:
        """Return the strictest classification in the embedding batch.

        Missing or invalid classification must never silently become PUBLIC.
        """

        highest = ClassificationLevel.PUBLIC

        for chunk in chunks:
            metadata = getattr(
                chunk.source_document,
                "metadata",
                None,
            )

            if not isinstance(metadata, dict):
                level = ClassificationLevel.RAW_SECRET
            else:
                raw_level = metadata.get(
                    HNYDAQD_CLASSIFICATION_METADATA_KEY,
                    ClassificationLevel.RAW_SECRET.value,
                )

                try:
                    level = ClassificationLevel(raw_level)
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        "Invalid HNYDAQD classification metadata "
                        f"for chunk {chunk.chunk_id}: {raw_level!r}"
                    ) from exc

            if (
                CLASSIFICATION_RANK[level]
                > CLASSIFICATION_RANK[highest]
            ):
                highest = level

        return highest

    @log_function_time()
    def embed_chunks(
        self,
        chunks: list[DocAwareChunk],
        tenant_id: str | None = None,
        request_id: str | None = None,
    ) -> list[IndexChunk]:
        """Add embeddings to chunks after enforcing HNYDAQD policy."""

        highest_classification = (
            self._highest_hnydaqd_classification(chunks)
        )

        assert_onyx_embedding_provider_allowed(
            (
                self.provider_type.value
                if self.provider_type is not None
                else None
            ),
            highest_classification,
        )

        # All chunks at this point must have some non-empty content.
        flat_chunk_texts: list[str] = []
        large_chunks_present = False

        for chunk in chunks:
            if chunk.large_chunk_reference_ids:
                large_chunks_present = True

            chunk_text = (
                generate_enriched_content_for_chunk_embedding(chunk)
            ) or chunk.source_document.get_title_for_document_index()

            if not chunk_text:
                raise ValueError(
                    f"Chunk has no content: {chunk.to_short_descriptor()}"
                )

            flat_chunk_texts.append(chunk_text)

            if chunk.mini_chunk_texts:
                if chunk.large_chunk_reference_ids:
                    raise RuntimeError(
                        "Large chunk contains mini chunks"
                    )

                flat_chunk_texts.extend(chunk.mini_chunk_texts)

        embeddings = self.embedding_model.encode(
            texts=flat_chunk_texts,
            text_type=EmbedTextType.PASSAGE,
            large_chunks_present=large_chunks_present,
            tenant_id=tenant_id,
            request_id=request_id,
        )

        # Map embeddings back to their original chunks.
        embedded_chunks: list[IndexChunk] = []
        embedding_ind_start = 0

        for chunk in chunks:
            num_embeddings = 1 + (
                len(chunk.mini_chunk_texts)
                if chunk.mini_chunk_texts
                else 0
            )

            chunk_embeddings = embeddings[
                embedding_ind_start:
                embedding_ind_start + num_embeddings
            ]

            new_embedded_chunk = IndexChunk.model_construct(
                **shallow_model_dump(chunk),
                embeddings=ChunkEmbedding(
                    full_embedding=chunk_embeddings[0],
                    mini_chunk_embeddings=chunk_embeddings[1:],
                ),
            )

            embedded_chunks.append(new_embedded_chunk)
            embedding_ind_start += num_embeddings

        return embedded_chunks

    @classmethod
    def from_db_search_settings(
        cls,
        search_settings: SearchSettings,
        callback: IndexingHeartbeatInterface | None = None,
    ) -> "DefaultIndexingEmbedder":
        return cls(
            model_name=search_settings.model_name,
            normalize=search_settings.normalize,
            query_prefix=search_settings.query_prefix,
            passage_prefix=search_settings.passage_prefix,
            provider_type=search_settings.provider_type,
            api_key=search_settings.api_key,
            api_url=search_settings.api_url,
            api_version=search_settings.api_version,
            deployment_name=search_settings.deployment_name,
            reduced_dimension=search_settings.reduced_dimension,
            callback=callback,
            embedding_model=EmbeddingModel.from_db_model(
                search_settings,
                server_host=INDEXING_MODEL_SERVER_HOST,
                server_port=INDEXING_MODEL_SERVER_PORT,
                retrim_content=True,
                callback=callback,
            ),
        )


def embed_chunks_with_failure_handling(
    chunks: list[DocAwareChunk],
    embedder: IndexingEmbedder,
    tenant_id: str | None = None,
    request_id: str | None = None,
) -> tuple[list[IndexChunk], list[ConnectorFailure]]:
    """Embed a batch, then retry individually to isolate failures.

    A rate-limit wait timeout fails every remaining document at once.
    """

    wait_timeout: EmbeddingWaitTimeoutError | None = None

    try:
        return (
            embedder.embed_chunks(
                chunks=chunks,
                tenant_id=tenant_id,
                request_id=request_id,
            ),
            [],
        )
    except ConnectorStopSignal as exc:
        logger.warning(
            "Connector stop signal detected in "
            "embed_chunks_with_failure_handling"
        )
        raise exc
    except EmbeddingWaitTimeoutError as exc:
        logger.error(
            "Embedding rate limit wait timed out; failing the batch: %s",
            exc,
        )
        sentry_sdk.capture_exception(exc)
        wait_timeout = exc
    except Exception:
        logger.exception(
            "Failed to embed chunk batch. Trying individual docs."
        )
        time.sleep(2)

    chunks_by_doc: dict[str, list[DocAwareChunk]] = defaultdict(list)

    for chunk in chunks:
        chunks_by_doc[chunk.source_document.id].append(chunk)

    embedded_chunks: list[IndexChunk] = []
    failures: list[ConnectorFailure] = []

    for doc_id, chunks_for_doc in chunks_by_doc.items():
        if wait_timeout is not None:
            failures.append(
                _document_failure(
                    doc_id,
                    chunks_for_doc,
                    wait_timeout,
                )
            )
            continue

        try:
            doc_embedded_chunks = embedder.embed_chunks(
                chunks=chunks_for_doc,
                tenant_id=tenant_id,
                request_id=request_id,
            )

            embedded_chunks.extend(doc_embedded_chunks)

        except EmbeddingWaitTimeoutError as exc:
            logger.error(
                "Embedding rate limit wait timed out; failing the batch: %s",
                exc,
            )
            sentry_sdk.capture_exception(exc)
            wait_timeout = exc

            failures.append(
                _document_failure(
                    doc_id,
                    chunks_for_doc,
                    exc,
                )
            )

        except Exception as exc:
            with sentry_sdk.new_scope() as scope:
                scope.set_tag("stage", "embedding")
                scope.set_tag("doc_id", doc_id)

                if tenant_id:
                    scope.set_tag("tenant_id", tenant_id)

                scope.fingerprint = [
                    "embedding-failure",
                    type(exc).__name__,
                ]

                sentry_sdk.capture_exception(exc)

            logger.exception(
                "Failed to embed chunks for document '%s'",
                doc_id,
            )

            failures.append(
                _document_failure(
                    doc_id,
                    chunks_for_doc,
                    exc,
                )
            )

    return embedded_chunks, failures


def _document_failure(
    doc_id: str,
    chunks_for_doc: list[DocAwareChunk],
    error: Exception,
) -> ConnectorFailure:
    return ConnectorFailure(
        failed_document=DocumentFailure(
            document_id=doc_id,
            document_link=(
                chunks_for_doc[0].get_link()
                if chunks_for_doc
                else None
            ),
        ),
        failure_message=str(error),
        exception=error,
    )
