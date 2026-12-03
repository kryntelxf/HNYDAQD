"""HNYDAQD policy helpers for Onyx indexing-time LLM processing."""

from __future__ import annotations

from collections.abc import Iterable

from hnydaqd.config import (
    CLASSIFICATION_RANK,
    ClassificationLevel,
)
from hnydaqd.policy.retrieval import classification_from_metadata
from hnydaqd.providers.onyx import (
    assert_onyx_llm_provider_allowed,
)


def _document_classification(
    document: object,
) -> ClassificationLevel:
    """Read classification from a document.

    Uses the same trust rules as the retrieval gate: the document must carry
    the managed marker, and missing/malformed metadata fails closed.
    """

    return classification_from_metadata(getattr(document, "metadata", None))


def highest_document_classification(
    documents: Iterable[object],
) -> ClassificationLevel:
    """Return the strictest classification in a document batch."""

    highest = ClassificationLevel.PUBLIC

    for document in documents:
        level = _document_classification(document)

        if (
            CLASSIFICATION_RANK[level]
            > CLASSIFICATION_RANK[highest]
        ):
            highest = level

    return highest


def assert_contextual_rag_provider_allowed(
    documents: Iterable[object],
    llm_provider: str,
) -> ClassificationLevel:
    """Block an indexing-time LLM that cannot receive the documents."""

    highest = highest_document_classification(documents)

    assert_onyx_llm_provider_allowed(
        llm_provider,
        highest,
    )

    return highest
