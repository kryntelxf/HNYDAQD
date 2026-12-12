"""Behavioural tests for the subtree rule and parent-id blanking (pure, synthetic)."""

from hnydaqd.policy.hierarchy_disclosure import clean_node_ids, disclosed_parent_id

#        1 (root)
#       /        \
#     2 (A)       3 (B)
#                 |
#                 4 (B-child)
TREE = {1: None, 2: 1, 3: 1, 4: 3}


def test_node_with_only_disclosable_accessible_documents_is_clean() -> None:
    assert clean_node_ids(TREE, [(2, True)]) == {1, 2}


def test_restricted_grandchild_makes_every_ancestor_unclean() -> None:
    # B-child (4) holds a restricted accessible document: B (3) and the root (1) are not clean.
    assert clean_node_ids(TREE, [(4, False), (2, True)]) == {2}


def test_root_is_not_clean_when_any_branch_has_a_restricted_document() -> None:
    assert 1 not in clean_node_ids(TREE, [(2, True), (3, True), (4, False)])


def test_node_with_no_accessible_documents_is_not_shown() -> None:
    # Node 2 holds only ACL-hidden documents, which the caller does not pass in.
    assert clean_node_ids(TREE, []) == set()
    assert 2 not in clean_node_ids(TREE, [(3, True)])


def test_empty_sibling_does_not_affect_a_clean_branch() -> None:
    assert clean_node_ids(TREE, [(2, True)]) == {1, 2}


def test_unknown_node_fails_closed_for_the_whole_tree() -> None:
    assert clean_node_ids(TREE, [(2, True), (999, True)]) == set()


def test_cycle_in_parent_links_terminates() -> None:
    assert clean_node_ids({1: 2, 2: 1}, [(1, True)]) == {1, 2}


def test_parent_id_is_blanked_when_parent_is_not_shown() -> None:
    visible = {2}
    assert disclosed_parent_id(1, visible) is None  # root hidden, so its id does not leak
    assert disclosed_parent_id(None, visible) is None


def test_parent_id_is_kept_when_parent_is_shown() -> None:
    assert disclosed_parent_id(1, {1, 2}) == 1
