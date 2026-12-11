"""Onyx-facing metadata gates that do not need the database.

Document and tag disclosure is applied in SQL, before LIMIT, in:
- hnydaqd/policy/sql_disclosure.py (predicates),
- onyx/db/document.py (get_accessible_documents_for_hierarchy_node_paginated),
- onyx/db/tag.py (find_tags).
"""

from __future__ import annotations

from typing import Any

from hnydaqd.identity.onyx_user import resolve_hnydaqd_role
from hnydaqd.policy.metadata_disclosure import (
    DocumentTrust,
    Field,
    Trust,
    can_disclose,
    unclassified_disclosure_roles,
)


def hierarchy_nodes_disclosable(user: Any) -> bool:
    """Hierarchy nodes carry no classification, so they use the UNCLASSIFIED rule."""
    role = resolve_hnydaqd_role(user)
    return can_disclose(
        DocumentTrust(Trust.UNCLASSIFIED),
        role,
        Field.TITLE,
        unclassified_disclosure_roles(),
    )
