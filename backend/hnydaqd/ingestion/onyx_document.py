"""Trusted HNYDAQD ingestion boundary for structured Onyx documents.

This module handles documents submitted through the Onyx ingestion API,
where the caller provides a structured Document rather than raw file bytes.

Security rules:
- HNYDAQD reserved metadata supplied by the caller is never trusted.
- Classification defaults to RAW_SECRET.
- The canonical document representation receives a SHA-256 content hash.
- Only HNYDAQD-generated metadata is returned as trusted metadata.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from hnydaqd.config import ClassificationLevel
from hnydaqd.ingestion.validation import ingest_default_classification
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_CONTENT_HASH_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)
from onyx.connectors.models import Document


@dataclass(frozen=True)
class TrustedOnyxDocumentMetadata:
    """Trusted HNYDAQD metadata for a structured Onyx Document."""

    classification: ClassificationLevel
    content_hash: str

    @property
    def document_metadata(self) -> dict[str, str]:
        """Return metadata safe to merge into the Onyx Document."""
        return {
            HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
            HNYDAQD_CLASSIFICATION_METADATA_KEY: self.classification.value,
            HNYDAQD_CONTENT_HASH_METADATA_KEY: self.content_hash,
        }


_RESERVED_HNYDAQD_KEYS = frozenset(
    {
        HNYDAQD_MANAGED_METADATA_KEY,
        HNYDAQD_CLASSIFICATION_METADATA_KEY,
        HNYDAQD_CONTENT_HASH_METADATA_KEY,
    }
)


def _canonical_document_payload(document: Document) -> dict[str, Any]:
    """Build a stable representation for hashing.

    HNYDAQD trust markers are removed before hashing so a caller cannot
    influence the trusted content hash through forged security metadata.
    """
    metadata = {
        key: value
        for key, value in document.metadata.items()
        if key not in _RESERVED_HNYDAQD_KEYS
    }

    return {
        "id": document.id,
        "semantic_identifier": document.semantic_identifier,
        "title": document.title,
        "source": document.source.value,
        "metadata": metadata,
        "sections": [
            section.model_dump(mode="json")
            for section in document.sections
        ],
        "doc_updated_at": (
            document.doc_updated_at.isoformat()
            if document.doc_updated_at
            else None
        ),
        "doc_created_at": (
            document.doc_created_at.isoformat()
            if document.doc_created_at
            else None
        ),
    }


def classify_onyx_document(
    *,
    document: Document,
    cc_pair_id: int | None = None,
) -> TrustedOnyxDocumentMetadata:
    """Classify a structured Onyx document through HNYDAQD.

    Structured ingestion does not provide a raw uploaded filename/byte stream,
    so it uses the same fail-closed classification rule as HNYDAQD's normal
    ingestion path: RAW_SECRET unless the OPERATOR configured a different level
    (HNYDAQD_INGEST_CLASSIFICATION, or per connector-credential pair with
    HNYDAQD_INGEST_CLASSIFICATION_BY_CC_PAIR).

    The current implementation deliberately does not trust caller metadata.
    """
    payload = _canonical_document_payload(document)

    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    content_hash = hashlib.sha256(canonical_bytes).hexdigest()

    return TrustedOnyxDocumentMetadata(
        classification=ingest_default_classification(cc_pair_id),
        content_hash=content_hash,
    )


def attach_trusted_metadata(
    *,
    document: Document,
    trusted_metadata: TrustedOnyxDocumentMetadata,
) -> Document:
    """Attach HNYDAQD-generated metadata after removing forged markers."""

    sanitized_metadata = {
        key: value
        for key, value in document.metadata.items()
        if key not in _RESERVED_HNYDAQD_KEYS
    }

    sanitized_metadata.update(trusted_metadata.document_metadata)
    document.metadata = sanitized_metadata

    return document
