"""Validation and classification primitives for HNYDAQD ingestion."""

from __future__ import annotations

import hashlib
import logging
import os

from hnydaqd.config import ClassificationLevel

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {
    ".pdf",
    ".docx",
    ".pptx",
    ".epub",
    ".html",
    ".htm",
    ".txt",
    ".md",
}

MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024


class IngestionError(Exception):
    """Raised when a document fails HNYDAQD ingestion validation."""


def validate_file(filename: str, file_size_bytes: int) -> None:
    """Validate filename and size before the document is processed."""
    if not filename or not filename.strip():
        raise IngestionError("Filename must not be empty.")

    if file_size_bytes <= 0:
        raise IngestionError("Empty files are not allowed.")

    if file_size_bytes > MAX_FILE_SIZE_BYTES:
        raise IngestionError(
            f"File size {file_size_bytes} bytes exceeds the maximum allowed "
            f"size of {MAX_FILE_SIZE_BYTES} bytes (50 MB)."
        )

    extension = os.path.splitext(filename.lower())[1]

    if extension not in ALLOWED_EXTENSIONS:
        logger.warning(
            "File rejected because extension %s is not allowed.",
            extension,
        )
        raise IngestionError(
            f"File extension '{extension}' is not allowed. "
            f"Allowed extensions: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )


def compute_document_hash(content: bytes) -> str:
    """Return the SHA-256 hash of the exact uploaded bytes."""
    return hashlib.sha256(content).hexdigest()


INGEST_DEFAULT_ENV = "HNYDAQD_INGEST_CLASSIFICATION"
INGEST_BY_CC_PAIR_ENV = "HNYDAQD_INGEST_CLASSIFICATION_BY_CC_PAIR"


def _parse_level(raw: str) -> ClassificationLevel:
    try:
        return ClassificationLevel(raw.strip().upper())
    except ValueError:
        return ClassificationLevel.RAW_SECRET  # fail closed


def ingest_default_classification(
    cc_pair_id: int | None = None,
) -> ClassificationLevel:
    """Operator-controlled classification for newly ingested documents.

    Trust comes from deployment configuration, never from request content:
    - HNYDAQD_INGEST_CLASSIFICATION_BY_CC_PAIR="3=INTERNAL,5=CONFIDENTIAL" maps a
      connector-credential pair to a level (API ingestion only);
    - HNYDAQD_INGEST_CLASSIFICATION sets the default for everything else;
    - when neither applies, or a value is invalid, the result is RAW_SECRET.
    """
    if cc_pair_id is not None:
        for pair in os.environ.get(INGEST_BY_CC_PAIR_ENV, "").split(","):
            key, separator, value = pair.partition("=")
            if separator and key.strip() == str(cc_pair_id):
                return _parse_level(value)

    raw = os.environ.get(INGEST_DEFAULT_ENV, "").strip()
    if not raw:
        return ClassificationLevel.RAW_SECRET
    return _parse_level(raw)


def classify_document(
    filename: str,
    content_preview: str | None = None,
    *,
    trusted_classification: ClassificationLevel | None = None,
) -> ClassificationLevel:
    """Determine classification using trusted input only.

    If a trusted classification is supplied by the HNYDAQD ingestion caller,
    use it. Otherwise use the operator-configured default, which fails closed to
    RAW_SECRET.

    The filename and content preview are intentionally not trusted as
    classification authority.
    """
    del filename
    del content_preview

    if trusted_classification is not None:
        return trusted_classification

    return ingest_default_classification()
