"""Onyx-facing hierarchy gates.

Node titles, links, and parent ids are shown only when:
1. the role is listed in HNYDAQD_UNCLASSIFIED_METADATA_ROLES (nodes carry no classification), and
2. the node is clean for this user (see hierarchy_disclosure.clean_node_ids).

Documents and tags are filtered in SQL, in document.py, tag.py, and sql_disclosure.py.
"""

from __future__ import annotations

from typing import Any

from hnydaqd.identity.onyx_user import resolve_hnydaqd_role
from hnydaqd.policy.hierarchy_disclosure import clean_node_ids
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


def filter_nodes_for_user(
    db_session: Any,
    nodes: list[Any],
    user: Any,
    user_email: str,
    external_group_ids: list[str],
    user_id: Any,
) -> tuple[list[Any], set[int]]:
    """Return (nodes to show, ids to show). Fails closed to nothing."""
    if not hierarchy_nodes_disclosable(user):
        return [], set()

    from sqlalchemy import select

    from hnydaqd.policy.sql_disclosure import disclosable_clause_for_user
    from onyx.db.document_access import apply_document_access_filter
    from onyx.db.models import Document, HierarchyNode

    parent_of = {
        row.id: row.parent_id
        for row in db_session.execute(
            select(HierarchyNode.id, HierarchyNode.parent_id)
        ).all()
    }
    stmt = select(
        Document.parent_hierarchy_node_id,
        disclosable_clause_for_user(user).label("ok"),
    ).where(Document.parent_hierarchy_node_id.isnot(None))
    stmt = apply_document_access_filter(
        db_session, stmt, user_email, external_group_ids, user_id=user_id
    )
    docs = [(node_id, bool(ok)) for node_id, ok in db_session.execute(stmt).all()]
    visible = clean_node_ids(parent_of, docs)
    return [node for node in nodes if node.id in visible], visible
