"""HNYDAQD policy helpers for Onyx indexing-time LLM processing.

The enforcement gate lives in onyx/indexing/hnydaqd_egress.py. This module only
computes the strictest document classification in a batch.
"""

from __future__ import annotations

from collections.abc import Iterable

from hnydaqd.config import (
    CLASSIFICATION_RANK,
    ClassificationLevel,
)
from hnydaqd.policy.retrieval import classification_from_metadata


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

        if CLASSIFICATION_RANK[level] > CLASSIFICATION_RANK[highest]:
            highest = level

    return highest
