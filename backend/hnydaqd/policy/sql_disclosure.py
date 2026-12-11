"""Database-side disclosure predicates.

These are the SQL translation of hnydaqd.policy.metadata_disclosure. They run in the
same query as the ACL filter and before LIMIT, so pages, cursors, and totals are
computed only over disclosable rows.

Values are compared exactly, because control tags are only written from the exact
constants. A value the SQL rules do not match is hidden, which is the stricter direction.
"""

from __future__ import annotations

from typing import Any

from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS_KEY
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED_KEY
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_VALUE
from hnydaqd.policy.metadata_disclosure import levels_visible_to, unclassified_disclosure_roles


def document_disclosable_clause(document_model: Any, role: object, unclassified_roles: frozenset) -> Any:
    """Boolean SQL clause over document_model: true exactly when the title is disclosable."""
    from sqlalchemy import and_, func, or_, select

    from hnydaqd.identity.roles import UserRole
    from onyx.db.models import Document__Tag, Tag

    def count_where(*conditions: Any) -> Any:
        return (
            select(func.count(Tag.id))
            .select_from(Document__Tag)
            .join(Tag, Tag.id == Document__Tag.tag_id)
            .where(Document__Tag.document_id == document_model.id, *conditions)
            .correlate(document_model)
            .scalar_subquery()
        )

    managed_count = count_where(Tag.tag_key == MANAGED_KEY)
    managed_bad = count_where(Tag.tag_key == MANAGED_KEY, Tag.tag_value != HNYDAQD_MANAGED_VALUE)
    cls_count = count_where(Tag.tag_key == CLS_KEY)
    cls_visible = count_where(Tag.tag_key == CLS_KEY, Tag.tag_value.in_(levels_visible_to(role)))

    # TRUSTED: exactly one good marker, at least one classification, and no
    # classification above the role's clearance (or unknown / malformed).
    trusted = and_(
        managed_count == 1,
        managed_bad == 0,
        cls_count >= 1,
        cls_count == cls_visible,
    )
    clauses = [trusted]
    if isinstance(role, UserRole) and role in unclassified_roles:
        # UNCLASSIFIED: no control keys of either trust kind.
        clauses.append(and_(managed_count == 0, cls_count == 0))
    return or_(*clauses)


def disclosable_clause_for_user(user: Any) -> Any:
    """Document predicate for the caller's HNYDAQD role (role resolved from Onyx)."""
    from hnydaqd.identity.onyx_user import resolve_hnydaqd_role
    from onyx.db.models import Document

    role = resolve_hnydaqd_role(user)
    return document_disclosable_clause(Document, role, unclassified_disclosure_roles())


def disclosable_clause_fn_for(user: Any) -> Any:
    """Function form used by find_tags, which applies the predicate to any Document alias."""
    from hnydaqd.identity.onyx_user import resolve_hnydaqd_role

    role = resolve_hnydaqd_role(user)
    roles = unclassified_disclosure_roles()
    return lambda document_model: document_disclosable_clause(document_model, role, roles)
