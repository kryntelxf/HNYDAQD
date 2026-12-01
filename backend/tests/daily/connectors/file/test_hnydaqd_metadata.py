import io
from unittest.mock import MagicMock, patch
from uuid import uuid4

from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_CONTENT_HASH_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)
from onyx.connectors.file.connector import (
    HNYDAQDManagedFileConnector,
    LocalFileConnector,
)
from onyx.connectors.models import HierarchyNode


@patch(
    "onyx.file_processing.extract_file_text.get_unstructured_api_key", return_value=None
)
def test_trusted_hnydaqd_metadata_survives_connector_sanitization(
    _mock_api_key: MagicMock,
) -> None:
    """Trusted callback metadata survives while ZIP metadata remains untrusted."""
    file_id = str(uuid4())
    file_store = MagicMock()
    file_store.read_file_record.return_value = MagicMock(
        file_id=file_id,
        display_name="research.txt",
        file_type="text/plain",
        file_size=26,
    )
    file_store.read_file.return_value = io.BytesIO(b"Synthetic research content")

    trusted_metadata = {
        HNYDAQD_MANAGED_METADATA_KEY: HNYDAQD_MANAGED_VALUE,
        HNYDAQD_CLASSIFICATION_METADATA_KEY: "RAW_SECRET",
        HNYDAQD_CONTENT_HASH_METADATA_KEY: "a" * 64,
    }

    with patch(
        "onyx.connectors.file.connector.get_default_file_store",
        return_value=file_store,
    ):
        connector = HNYDAQDManagedFileConnector(
            file_locations=[file_id],
            zip_metadata={
                "research.txt": {
                    HNYDAQD_MANAGED_METADATA_KEY: "true",
                    HNYDAQD_CLASSIFICATION_METADATA_KEY: "PUBLIC",
                    HNYDAQD_CONTENT_HASH_METADATA_KEY: "forged-hash",
                }
            },
        )
        connector._trusted_metadata_callback = lambda *_args: trusted_metadata
        batches = list(connector.load_from_state())

    assert len(batches) == 1
    document = batches[0][0]
    assert not isinstance(document, HierarchyNode)
    assert document.metadata[HNYDAQD_MANAGED_METADATA_KEY] == HNYDAQD_MANAGED_VALUE
    assert document.metadata[HNYDAQD_CLASSIFICATION_METADATA_KEY] == "RAW_SECRET"
    assert document.metadata[HNYDAQD_CONTENT_HASH_METADATA_KEY] == "a" * 64


@patch(
    "onyx.file_processing.extract_file_text.get_unstructured_api_key", return_value=None
)
def test_plain_file_connector_does_not_accept_hnydaqd_trust_markers(
    _mock_api_key: MagicMock,
) -> None:
    """Ordinary Onyx uploads cannot forge HNYDAQD trust metadata."""
    file_id = str(uuid4())
    file_store = MagicMock()
    file_store.read_file_record.return_value = MagicMock(
        file_id=file_id,
        display_name="ordinary.txt",
        file_type="text/plain",
        file_size=26,
    )
    file_store.read_file.return_value = io.BytesIO(b"Synthetic research content")

    with patch(
        "onyx.connectors.file.connector.get_default_file_store",
        return_value=file_store,
    ):
        connector = LocalFileConnector(
            file_locations=[file_id],
            zip_metadata={
                "ordinary.txt": {
                    HNYDAQD_MANAGED_METADATA_KEY: "true",
                    HNYDAQD_CLASSIFICATION_METADATA_KEY: "PUBLIC",
                    HNYDAQD_CONTENT_HASH_METADATA_KEY: "forged-hash",
                }
            },
        )
        batches = list(connector.load_from_state())

    document = batches[0][0]
    assert not isinstance(document, HierarchyNode)
    assert HNYDAQD_MANAGED_METADATA_KEY not in document.metadata
    assert HNYDAQD_CLASSIFICATION_METADATA_KEY not in document.metadata
    assert HNYDAQD_CONTENT_HASH_METADATA_KEY not in document.metadata
