"""Tests for trusted HNYDAQD classification behavior."""

from hnydaqd.config import ClassificationLevel
from hnydaqd.ingestion.pipeline import process_upload


def test_default_ingestion_fails_closed_to_raw_secret() -> None:
    result = process_upload(
        "public-looking-file.pdf",
        b"%PDF synthetic confidential content",
    )

    assert result.classification == ClassificationLevel.RAW_SECRET


def test_filename_cannot_downgrade_classification() -> None:
    result = process_upload(
        "public-secret-research.pdf",
        b"synthetic secret content",
    )

    assert result.classification == ClassificationLevel.RAW_SECRET


def test_trusted_public_classification_requires_trusted_input() -> None:
    result = process_upload(
        "synthetic-demo.pdf",
        b"%PDF synthetic public demo",
        trusted_classification=ClassificationLevel.PUBLIC,
    )

    assert result.classification == ClassificationLevel.PUBLIC


def test_trusted_classification_is_written_to_document_metadata() -> None:
    result = process_upload(
        "synthetic-private.pdf",
        b"synthetic private research",
        trusted_classification=ClassificationLevel.CONFIDENTIAL,
    )

    metadata = result.build_document_metadata()

    assert metadata["hnydaqd.managed"] == "true"
    assert metadata["hnydaqd.classification"] == (
        ClassificationLevel.CONFIDENTIAL.value
    )
    assert len(metadata["hnydaqd.content_hash"]) == 64
