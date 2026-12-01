
"""Tests for the HNYDAQD ingestion boundary."""

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.ingestion.pipeline import process_upload
from hnydaqd.ingestion.validation import IngestionError, validate_file
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_CONTENT_HASH_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)


def test_valid_pdf_is_accepted() -> None:
    result = process_upload(
        "resep.pdf",
        b"%PDF-1.4 synthetic confidential document",
    )

    assert result.accepted is True
    assert result.classification == ClassificationLevel.RAW_SECRET
    assert len(result.content_hash) == 64


def test_valid_docx_is_accepted() -> None:
    result = process_upload(
        "laporan.docx",
        b"PK synthetic docx content",
    )

    assert result.accepted is True
    assert result.classification == ClassificationLevel.RAW_SECRET


def test_executable_is_rejected() -> None:
    with pytest.raises(IngestionError):
        process_upload(
            "malware.exe",
            b"MZ synthetic executable",
        )


def test_shell_script_is_rejected() -> None:
    with pytest.raises(IngestionError):
        validate_file("run.sh", 100)


def test_empty_file_is_rejected() -> None:
    with pytest.raises(IngestionError):
        validate_file("empty.pdf", 0)


def test_oversized_file_is_rejected() -> None:
    with pytest.raises(IngestionError):
        validate_file(
            "big.pdf",
            51 * 1024 * 1024,
        )


def test_public_filename_does_not_downgrade_classification() -> None:
    result = process_upload(
        "public-brochure.pdf",
        b"%PDF-1.4 synthetic public document",
    )

    # User-controlled filenames cannot establish trusted PUBLIC classification.
    assert result.classification == ClassificationLevel.RAW_SECRET


def test_demo_filename_does_not_downgrade_classification() -> None:
    result = process_upload(
        "demo-brochure.pdf",
        b"%PDF-1.4 synthetic demo document",
    )

    # Demo-like filenames are not a trusted classification authority.
    assert result.classification == ClassificationLevel.RAW_SECRET


def test_normal_filename_defaults_to_raw_secret() -> None:
    result = process_upload(
        "recipe.pdf",
        b"%PDF-1.4 confidential document",
    )

    assert result.classification == ClassificationLevel.RAW_SECRET


def test_public_word_inside_filename_does_not_downgrade_document() -> None:
    result = process_upload(
        "private-public-research.pdf",
        b"%PDF-1.4 confidential document",
    )

    assert result.classification == ClassificationLevel.RAW_SECRET


def test_build_document_metadata_contains_trusted_hnydaqd_markers() -> None:
    result = process_upload(
        "private-research.pdf",
        b"synthetic confidential document",
    )

    metadata = result.build_document_metadata()

    assert metadata[HNYDAQD_MANAGED_METADATA_KEY] == HNYDAQD_MANAGED_VALUE
    assert (
        metadata[HNYDAQD_CLASSIFICATION_METADATA_KEY]
        == ClassificationLevel.RAW_SECRET.value
    )
    assert (
        metadata[HNYDAQD_CONTENT_HASH_METADATA_KEY]
        == result.content_hash
    )


def test_document_metadata_hash_matches_uploaded_content() -> None:
    content = b"synthetic confidential document"

    result = process_upload(
        "private-research.pdf",
        content,
    )

    metadata = result.build_document_metadata()

    assert metadata[HNYDAQD_CONTENT_HASH_METADATA_KEY] == result.content_hash
