"""Controlled HNYDAQD document ingestion pipeline."""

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
    """Trusted result produced by the HNYDAQD ingestion pipeline."""

    filename: str
    size_bytes: int
    content_hash: str
    classification: ClassificationLevel
    accepted: bool = True

    def build_document_metadata(self) -> dict[str, str]:
        """Build metadata that identifies this document as HNYDAQD-managed.

        This method must only be called with an IngestionResult produced by
        process_upload(). The metadata is intended to be attached by a
        controlled ingestion caller, not copied from user-provided metadata.
        """
        return {
            HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
            HNYDAQD_CLASSIFICATION_METADATA_KEY: self.classification.value,
            HNYDAQD_CONTENT_HASH_METADATA_KEY: self.content_hash,
        }


def process_upload(filename: str, content: bytes) -> IngestionResult:
    """Validate, hash, classify, and attest a document for HNYDAQD.

    Processing order:

        validate -> hash -> classify -> trusted ingestion result

    The function does not persist the document and does not insert anything
    into Onyx. The caller is responsible for using the returned trusted result
    to construct the controlled Onyx Document metadata.
    """
    validate_file(filename, len(content))

    document_hash = compute_document_hash(content)

    classification = classify_document(filename)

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
