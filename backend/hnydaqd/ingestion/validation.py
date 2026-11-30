"""Validation and classification primitives for HNYDAQD ingestion."""

import hashlib
import logging
import os
from typing import Optional

from hnydaqd.config import ClassificationLevel

logger = logging.getLogger(__name__)


# File formats currently accepted by the HNYDAQD ingestion boundary.
#
# This list is intentionally explicit. New formats should be added only after
# their parsing, extraction, malware-handling, and indexing behavior has been
# reviewed.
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


# Maximum size for a single document entering this ingestion boundary.
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024


class IngestionError(Exception):
    """Raised when a document fails HNYDAQD ingestion validation."""


def validate_file(filename: str, file_size_bytes: int) -> None:
    """Validate filename and size before the document is processed.

    Validation is deliberately performed before hashing/classification so that
    rejected files do not proceed further into the HNYDAQD ingestion path.
    """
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
    """Return the SHA-256 digest of the exact uploaded document bytes."""
    return hashlib.sha256(content).hexdigest()


def classify_document(
    filename: str,
    content_preview: Optional[str] = None,
) -> ClassificationLevel:
    """Determine the initial classification for an ingested document.

    Security rule:
    classification must fail closed.

    A document is therefore RAW_SECRET by default. The filename may only
    explicitly classify a document as PUBLIC for clearly marked synthetic/demo
    content. Real confidential data must never become PUBLIC merely because a
    filename happens to contain a word such as "public".

    The optional content preview is currently accepted for API compatibility,
    but is intentionally not trusted as an authoritative classification
    signal.
    """
    del content_preview

    lower_name = filename.lower()

    # PUBLIC is reserved for explicitly marked synthetic/demo material.
    #
    # This is intentionally narrow. It must not be used as a general-purpose
    # mechanism for users to downgrade arbitrary private documents.
    if lower_name.startswith("public-") or lower_name.startswith("demo-"):
        return ClassificationLevel.PUBLIC

    return ClassificationLevel.RAW_SECRET
