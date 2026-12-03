"""Trusted metadata keys used by the HNYDAQD ingestion boundary.

These keys identify documents that were classified by the HNYDAQD-controlled
ingestion path. They must not be treated as trusted when supplied directly
by an ordinary user upload or connector.
"""

HNYDAQD_MANAGED_METADATA_KEY = "hnydaqd.managed"
HNYDAQD_CLASSIFICATION_METADATA_KEY = "hnydaqd.classification"
HNYDAQD_CONTENT_HASH_METADATA_KEY = "hnydaqd.content_hash"

HNYDAQD_MANAGED_VALUE = "true"

HNYDAQD_RESERVED_METADATA_PREFIX = "hnydaqd."


def strip_reserved_metadata(metadata: dict | None) -> int:
    """Remove every reserved HNYDAQD key from untrusted metadata, in place.

    Returns the number of removed keys. Only the controlled HNYDAQD ingestion
    path may write these keys; everything else must be stripped before indexing.
    """
    if not isinstance(metadata, dict):
        return 0
    reserved = [
        key
        for key in metadata
        if isinstance(key, str)
        and key.strip().lower().startswith(HNYDAQD_RESERVED_METADATA_PREFIX)
    ]
    for key in reserved:
        del metadata[key]
    return len(reserved)
