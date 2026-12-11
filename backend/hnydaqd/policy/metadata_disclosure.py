"""Classification-aware disclosure of document metadata (pure, no Onyx imports).

A document's trust is read from its hnydaqd.* control metadata:
- TRUSTED(level): exactly one managed marker set to "true" and a valid
  classification. If several classifications exist, the strictest applies.
- UNCLASSIFIED: no managed marker and no classification. Neither INTERNAL nor
  RAW_SECRET is assumed. Identifying fields are disclosed only to roles the
  operator lists in HNYDAQD_UNCLASSIFIED_METADATA_ROLES (default: nobody).
- MALFORMED: any other shape. Never disclosed, not even to OWNER.

Content hashes are never disclosed. Key matching is case-insensitive and ignores
surrounding whitespace.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.identity.roles import ROLE_MAX_CLEARANCE, UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
    HNYDAQD_RESERVED_METADATA_PREFIX,
)

UNCLASSIFIED_ROLES_ENV = "HNYDAQD_UNCLASSIFIED_METADATA_ROLES"


class Trust(str, Enum):
    TRUSTED = "TRUSTED"
    UNCLASSIFIED = "UNCLASSIFIED"
    MALFORMED = "MALFORMED"


class Field(str, Enum):
    TITLE = "title"
    SEMANTIC_ID = "semantic_id"
    LINK = "link"
    TAGS = "tags"
    PARENT = "parent"
    DATES = "dates"
    DOCUMENT_ID = "document_id"
    CLASSIFICATION_LABEL = "classification_label"
    CONTENT_HASH = "content_hash"


@dataclass(frozen=True)
class DocumentTrust:
    trust: Trust
    level: ClassificationLevel | None = None


def _normalized_key(key: Any) -> str | None:
    if not isinstance(key, str):
        return None
    return key.strip().lower()


def _expand(pairs: Iterable[tuple[Any, Any]]) -> list[tuple[Any, Any]]:
    expanded: list[tuple[Any, Any]] = []
    for key, value in pairs:
        if isinstance(value, (list, tuple)):
            expanded.extend((key, item) for item in value)
        else:
            expanded.append((key, value))
    return expanded


def assess_document_trust(pairs: Iterable[tuple[Any, Any]]) -> DocumentTrust:
    """Classify a document from its (key, value) metadata pairs. Fails closed."""
    managed: list[Any] = []
    levels: list[Any] = []
    for raw_key, value in _expand(pairs):
        key = _normalized_key(raw_key)
        if key is None or not key.startswith(HNYDAQD_RESERVED_METADATA_PREFIX):
            continue
        if key == HNYDAQD_MANAGED_METADATA_KEY:
            managed.append(value)
        elif key == HNYDAQD_CLASSIFICATION_METADATA_KEY:
            levels.append(value)

    if not managed and not levels:
        return DocumentTrust(Trust.UNCLASSIFIED)

    if len(managed) != 1 or not isinstance(managed[0], str):
        return DocumentTrust(Trust.MALFORMED)
    if managed[0].strip().lower() != HNYDAQD_MANAGED_VALUE:
        return DocumentTrust(Trust.MALFORMED)
    if not levels:
        return DocumentTrust(Trust.MALFORMED)

    strictest = ClassificationLevel.PUBLIC
    for value in levels:
        if not isinstance(value, str):
            return DocumentTrust(Trust.MALFORMED)
        try:
            level = ClassificationLevel(value.strip().upper())
        except ValueError:
            return DocumentTrust(Trust.MALFORMED)
        if CLASSIFICATION_RANK[level] > CLASSIFICATION_RANK[strictest]:
            strictest = level
    return DocumentTrust(Trust.TRUSTED, strictest)


def assess_metadata_mapping(metadata: object) -> DocumentTrust:
    """Trust of an index chunk, whose metadata is a dict of str or list values."""
    if not isinstance(metadata, Mapping):
        return DocumentTrust(Trust.MALFORMED)
    return assess_document_trust(metadata.items())


def unclassified_disclosure_roles(raw: str | None = None) -> frozenset[UserRole]:
    """Roles the operator allows to see identifying metadata of unclassified items.

    Unknown names grant nothing. Empty or missing configuration grants nothing.
    """
    if raw is None:
        raw = os.environ.get(UNCLASSIFIED_ROLES_ENV, "")
    roles: set[UserRole] = set()
    for item in raw.split(","):
        name = item.strip().upper()
        if not name:
            continue
        try:
            roles.add(UserRole(name))
        except ValueError:
            continue
    return frozenset(roles)


def _role_ceiling(role: object) -> ClassificationLevel:
    if isinstance(role, UserRole):
        return ROLE_MAX_CLEARANCE.get(role, ClassificationLevel.PUBLIC)
    return ClassificationLevel.PUBLIC


def can_disclose(
    trust: DocumentTrust,
    role: object,
    field: Field,
    unclassified_roles: frozenset[UserRole] = frozenset(),
) -> bool:
    """Whether a field of an item with this trust may be shown to this role."""
    if field is Field.CONTENT_HASH:
        return False
    if trust.trust is Trust.MALFORMED:
        return False
    if trust.trust is Trust.UNCLASSIFIED:
        if field is Field.CLASSIFICATION_LABEL:
            return False
        return isinstance(role, UserRole) and role in unclassified_roles
    if trust.level is None:
        return False
    return CLASSIFICATION_RANK[_role_ceiling(role)] >= CLASSIFICATION_RANK[trust.level]


def visible_document_ids(
    trust_by_id: Mapping[str, DocumentTrust],
    role: object,
    unclassified_roles: frozenset[UserRole] = frozenset(),
) -> set[str]:
    """Documents whose title may be shown. A missing entry is UNCLASSIFIED (fail closed)."""
    unclassified = DocumentTrust(Trust.UNCLASSIFIED)
    return {
        doc_id
        for doc_id, trust in trust_by_id.items()
        if can_disclose(trust or unclassified, role, Field.TITLE, unclassified_roles)
    }


def levels_visible_to(role: object) -> list[str]:
    """Classification values a role may see, as stored in the tag table."""
    ceiling = _role_ceiling(role)
    return [
        level.value
        for level, rank in CLASSIFICATION_RANK.items()
        if rank <= CLASSIFICATION_RANK[ceiling]
    ]


def visible_tag_ids(
    tag_to_document_ids: Mapping[int, Iterable[str]],
    trust_by_id: Mapping[str, DocumentTrust],
    role: object,
    unclassified_roles: frozenset[UserRole] = frozenset(),
) -> set[int]:
    """Conservative shared-tag rule: a tag is shown only if EVERY document carrying it
    may be disclosed. A tag shared with a restricted document is hidden from everyone
    who cannot see that document. Documents the ACL hides are excluded before this rule.
    """
    unclassified = DocumentTrust(Trust.UNCLASSIFIED)
    visible: set[int] = set()
    for tag_id, doc_ids in tag_to_document_ids.items():
        doc_list = list(doc_ids)
        if not doc_list:
            continue
        if all(
            can_disclose(trust_by_id.get(doc_id, unclassified), role, Field.TAGS, unclassified_roles)
            for doc_id in doc_list
        ):
            visible.add(tag_id)
    return visible
