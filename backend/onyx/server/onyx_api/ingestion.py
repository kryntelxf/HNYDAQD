"""Validation and classification primitives for HNYDAQD ingestion."""

from __future__ import annotations

import hashlib
import logging
import os

from hnydaqd.config import ClassificationLevel

logger = logging.getLogger(__name__)

# Environment variable name for controlling ingestion by CC pair
# Ditambahkan untuk memperbaiki ImportError di test_ingest_classification.py
INGEST_BY_CC_PAIR_ENV = "HNYDAQD_INGEST_BY_CC_PAIR"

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


def classify_document(
    filename: str,
    content_preview: str | None = None,
    *,
    trusted_classification: ClassificationLevel | None = None,
) -> ClassificationLevel:
    """Determine classification using trusted input only.

    If a trusted classification is supplied by the HNYDAQD ingestion caller,
    use it. Otherwise fail closed to RAW_SECRET.

    The filename and content preview are intentionally not trusted as
    classification authority.
    """
    del filename
    del content_preview

    if trusted_classification is not None:
        return trusted_classification

    return ClassificationLevel.RAW_SECRET
