"""Controlled HNYDAQD document ingestion pipeline."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from hnydaqd.config import ClassificationLevel
from hnydaqd.ingestion.validation import (
    classify_document,
    compute_document_hash,
    validate_file,
)
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_CONTENT_HASH_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class IngestionResult:
    """Result produced by the trusted HNYDAQD ingestion boundary."""

    filename: str
    size_bytes: int
    content_hash: str
    classification: ClassificationLevel
    accepted: bool = True

    def build_document_metadata(self) -> dict[str, str]:
        """Build trusted metadata for an Onyx Document."""
        return {
            HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
            HNYDAQD_CLASSIFICATION_METADATA_KEY: self.classification.value,
            HNYDAQD_CONTENT_HASH_METADATA_KEY: self.content_hash,
        }


def build_document_metadata(result: IngestionResult) -> dict[str, str]:
    """Build trusted Onyx metadata from a validated ingestion result."""
    return result.build_document_metadata()


def process_upload(
    filename: str,
    content: bytes,
    *,
    trusted_classification: ClassificationLevel | None = None,
) -> IngestionResult:
    """Validate, hash, and classify a document.

    ``trusted_classification`` must only be supplied by a trusted HNYDAQD
    ingestion workflow. Ordinary user-controlled metadata must never be
    passed through this parameter.
    """
    validate_file(filename, len(content))

    document_hash = compute_document_hash(content)

    classification = classify_document(
        filename,
        trusted_classification=trusted_classification,
    )

    logger.info(
        "HNYDAQD document accepted: filename=%s size=%d hash=%s "
        "classification=%s",
        filename,
        len(content),
        document_hash[:12] + "...",
        classification.value,
    )

    return IngestionResult(
        filename=filename,
        size_bytes=len(content),
        content_hash=document_hash,
        classification=classification,
        accepted=True,
        )
