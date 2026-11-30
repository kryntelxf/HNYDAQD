"""Trusted metadata keys used by the HNYDAQD ingestion boundary.

These keys identify documents that were classified by the HNYDAQD-controlled
ingestion path. They must not be treated as trusted when supplied directly
by an ordinary user upload or connector.
"""

HNYDAQD_MANAGED_METADATA_KEY = "hnydaqd.managed"
HNYDAQD_CLASSIFICATION_METADATA_KEY = "hnydaqd.classification"
HNYDAQD_CONTENT_HASH_METADATA_KEY = "hnydaqd.content_hash"

HNYDAQD_MANAGED_VALUE = "true"
