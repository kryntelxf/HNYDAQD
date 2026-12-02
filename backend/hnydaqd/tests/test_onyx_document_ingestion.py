from hnydaqd.config import ClassificationLevel
from hnydaqd.ingestion.onyx_document import (
    attach_trusted_metadata,
    classify_onyx_document,
)
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_CONTENT_HASH_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)
from onyx.connectors.models import Document, TextSection


def _make_document(
    *,
    metadata: dict[str, str | list[str]],
) -> Document:
    return Document(
        id="synthetic-doc-001",
        source="ingestion_api",
        semantic_identifier="Synthetic research document",
        title="Synthetic research document",
        metadata=metadata,
        sections=[
            TextSection(
                text="HNYDAQD-SYNTHETIC-SECRET-ALPHA-73921",
                link=None,
            )
        ],
    )


def test_structured_document_defaults_to_raw_secret() -> None:
    document = _make_document(metadata={})

    trusted = classify_onyx_document(document=document)

    assert trusted.classification == ClassificationLevel.RAW_SECRET
    assert len(trusted.content_hash) == 64


def test_forged_hnydaqd_metadata_is_not_trusted() -> None:
    document = _make_document(
        metadata={
            HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
            HNYDAQD_CLASSIFICATION_METADATA_KEY: "PUBLIC",
            HNYDAQD_CONTENT_HASH_METADATA_KEY: "forged",
        }
    )

    trusted = classify_onyx_document(document=document)

    assert trusted.classification == ClassificationLevel.RAW_SECRET
    assert trusted.content_hash != "forged"


def test_trusted_metadata_replaces_forged_security_markers() -> None:
    document = _make_document(
        metadata={
            "project": "synthetic",
            HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
            HNYDAQD_CLASSIFICATION_METADATA_KEY: "PUBLIC",
            HNYDAQD_CONTENT_HASH_METADATA_KEY: "forged",
        }
    )

    trusted = classify_onyx_document(document=document)
    result = attach_trusted_metadata(
        document=document,
        trusted_metadata=trusted,
    )

    assert result.metadata["project"] == "synthetic"
    assert result.metadata[HNYDAQD_MANAGED_METADATA_KEY] == HNYDAQD_MANAGED_VALUE
    assert (
        result.metadata[HNYDAQD_CLASSIFICATION_METADATA_KEY]
        == ClassificationLevel.RAW_SECRET.value
    )
    assert (
        result.metadata[HNYDAQD_CONTENT_HASH_METADATA_KEY]
        == trusted.content_hash
          )
