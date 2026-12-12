"""Subtree-aware hierarchy node disclosure (pure, no Onyx imports).

A node may be shown to a role only if it is "clean" for that user:
- at least one ACL-accessible document sits under it (directly or through descendants), and
- every ACL-accessible document under it is disclosable to the role.

Documents the ACL hides are ignored, so a node never reveals documents the user cannot access.
A shown node's parent_id is blanked when that parent is not shown, so hidden ids do not leak.
Any structural doubt fails closed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping


def clean_node_ids(
    parent_of: Mapping[int, int | None],
    docs: Iterable[tuple[int, bool]],
) -> set[int]:
    """parent_of: node id -> parent node id (None for a root).
    docs: (node id, disclosable) for each document the user can access by ACL.
    Returns the node ids that may be shown.
    """
    has_accessible: set[int] = set()
    has_blocked: set[int] = set()
    for node_id, disclosable in docs:
        if node_id not in parent_of:
            # Unknown node: fail closed for the whole tree.
            return set()
        seen: set[int] = set()
        current: int | None = node_id
        while current is not None and current not in seen:
            seen.add(current)
            has_accessible.add(current)
            if not disclosable:
                has_blocked.add(current)
            current = parent_of.get(current)
    return {node for node in has_accessible if node not in has_blocked}


def disclosed_parent_id(parent_id: int | None, visible: set[int]) -> int | None:
    """The parent id to show, or None when that parent is not shown."""
    if parent_id is None or parent_id not in visible:
        return None
    return parent_id
