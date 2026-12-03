"""Tests for reserved-metadata stripping and unified classification trust."""

from types import SimpleNamespace

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.indexing import highest_document_classification
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
    strip_reserved_metadata,
)
from hnydaqd.policy.retrieval import classification_from_metadata

INDEX_SEPARATOR = "==="  # mirrors onyx.configs.constants.INDEX_SEPARATOR


def _encode(metadata: dict) -> list[str]:
    out: list[str] = []
    for key, value in metadata.items():
        for item in value if isinstance(value, list) else [value]:
            out.append(f"{key}{INDEX_SEPARATOR}{item}")
    return out


def _decode(items: list[str]) -> dict:
    # Same algorithm as convert_metadata_list_of_strings_to_dict.
    out: dict = {}
    for item in items:
        key, value = item.split(INDEX_SEPARATOR, 1)
        if key in out:
            if isinstance(out[key], list):
                out[key].append(value)
            else:
                out[key] = [out[key], value]
        else:
            out[key] = value
    return out


def test_strip_removes_all_reserved_keys() -> None:
    meta = {
        MANAGED: "true",
        CLS: "PUBLIC",
        "hnydaqd.content_hash": "abc",
        "HNYDAQD.Other": "x",
        " hnydaqd.padded": "x",
        "author": "someone",
    }
    removed = strip_reserved_metadata(meta)
    assert removed == 5
    assert meta == {"author": "someone"}


def test_strip_handles_non_dict_and_empty() -> None:
    assert strip_reserved_metadata(None) == 0
    assert strip_reserved_metadata({}) == 0


def test_spoofed_public_becomes_raw_secret_after_strip() -> None:
    meta = {MANAGED: "true", CLS: "PUBLIC"}
    strip_reserved_metadata(meta)
    assert classification_from_metadata(meta) == ClassificationLevel.RAW_SECRET


def test_indexing_policy_requires_managed_marker() -> None:
    unmanaged = SimpleNamespace(metadata={CLS: "PUBLIC"})
    assert highest_document_classification([unmanaged]) == ClassificationLevel.RAW_SECRET


def test_indexing_policy_uses_strictest_and_handles_lists() -> None:
    docs = [
        SimpleNamespace(metadata={MANAGED: "true", CLS: "INTERNAL"}),
        SimpleNamespace(metadata={MANAGED: ["true"], CLS: ["PUBLIC", "CONFIDENTIAL"]}),
    ]
    assert highest_document_classification(docs) == ClassificationLevel.CONFIDENTIAL


def test_indexing_policy_malformed_value_fails_closed_without_raising() -> None:
    doc = SimpleNamespace(metadata={MANAGED: "true", CLS: "NOT_A_LEVEL"})
    assert highest_document_classification([doc]) == ClassificationLevel.RAW_SECRET


def test_metadata_survives_index_roundtrip_encoding() -> None:
    # Simulates Onyx's "key===value" storage. Real index roundtrip against
    # OpenSearch/Vespa is still UNPROVEN and needs an integration test.
    original = {MANAGED: "true", CLS: "CONFIDENTIAL", "hnydaqd.content_hash": "h"}
    restored = _decode(_encode(original))
    assert classification_from_metadata(restored) == ClassificationLevel.CONFIDENTIAL


def test_roundtrip_of_list_values_stays_strictest() -> None:
    original = {MANAGED: "true", CLS: ["PUBLIC", "RAW_SECRET"]}
    restored = _decode(_encode(original))
    assert classification_from_metadata(restored) == ClassificationLevel.RAW_SECRET
