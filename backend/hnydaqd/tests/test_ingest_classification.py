"""Tests for operator-controlled ingestion classification (synthetic data only)."""

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.ingestion.pipeline import process_upload
from hnydaqd.ingestion.validation import (
    INGEST_BY_CC_PAIR_ENV,
    INGEST_DEFAULT_ENV,
    classify_document,
    ingest_default_classification,
)


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    monkeypatch.delenv(INGEST_DEFAULT_ENV, raising=False)
    monkeypatch.delenv(INGEST_BY_CC_PAIR_ENV, raising=False)


def test_default_is_raw_secret() -> None:
    assert ingest_default_classification() == ClassificationLevel.RAW_SECRET
    assert ingest_default_classification(7) == ClassificationLevel.RAW_SECRET


def test_operator_default_applies(monkeypatch) -> None:
    monkeypatch.setenv(INGEST_DEFAULT_ENV, "internal")
    assert ingest_default_classification() == ClassificationLevel.INTERNAL


def test_invalid_default_fails_closed(monkeypatch) -> None:
    monkeypatch.setenv(INGEST_DEFAULT_ENV, "banana")
    assert ingest_default_classification() == ClassificationLevel.RAW_SECRET


def test_cc_pair_mapping_overrides_default(monkeypatch) -> None:
    monkeypatch.setenv(INGEST_DEFAULT_ENV, "CONFIDENTIAL")
    monkeypatch.setenv(INGEST_BY_CC_PAIR_ENV, "3=INTERNAL, 5 = public")
    assert ingest_default_classification(3) == ClassificationLevel.INTERNAL
    assert ingest_default_classification(5) == ClassificationLevel.PUBLIC
    assert ingest_default_classification(9) == ClassificationLevel.CONFIDENTIAL
    assert ingest_default_classification(None) == ClassificationLevel.CONFIDENTIAL


def test_invalid_mapping_level_is_raw_secret_even_if_default_is_low(monkeypatch) -> None:
    monkeypatch.setenv(INGEST_DEFAULT_ENV, "INTERNAL")
    monkeypatch.setenv(INGEST_BY_CC_PAIR_ENV, "3=oops")
    assert ingest_default_classification(3) == ClassificationLevel.RAW_SECRET


def test_malformed_mapping_entries_are_ignored(monkeypatch) -> None:
    monkeypatch.setenv(INGEST_BY_CC_PAIR_ENV, "garbage,,=,3,=INTERNAL,x=PUBLIC")
    assert ingest_default_classification(3) == ClassificationLevel.RAW_SECRET


def test_filename_and_preview_are_still_not_trusted(monkeypatch) -> None:
    result = classify_document("public_report.pdf", "this is PUBLIC")
    assert result == ClassificationLevel.RAW_SECRET


def test_explicit_trusted_classification_still_wins(monkeypatch) -> None:
    monkeypatch.setenv(INGEST_DEFAULT_ENV, "INTERNAL")
    assert (
        classify_document("a.txt", trusted_classification=ClassificationLevel.PUBLIC)
        == ClassificationLevel.PUBLIC
    )


def test_file_ingestion_uses_operator_default(monkeypatch) -> None:
    assert process_upload("note.txt", b"synthetic").classification == (
        ClassificationLevel.RAW_SECRET
    )
    monkeypatch.setenv(INGEST_DEFAULT_ENV, "CONFIDENTIAL")
    assert process_upload("note.txt", b"synthetic").classification == (
        ClassificationLevel.CONFIDENTIAL
    )
