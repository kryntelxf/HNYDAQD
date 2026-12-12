"""Hierarchy node disclosure on PostgreSQL, through the real list endpoint.

Tree:  Root
         |- A   holds a public, disclosable document        -> clean for the investor
         |- B   holds a RAW_SECRET document + a disclosable  -> blocked, and so is Root
         |- C   holds only an ACL-hidden document           -> no accessible content
       D (standalone, empty)                                 -> never shown
"""

import pytest

from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED
from hnydaqd.policy.metadata_disclosure import UNCLASSIFIED_ROLES_ENV
from hnydaqd.tests_onyx.pg_support import add_document, add_node, add_tag, make_user, open_session, reset, seed_base

INVESTOR_EMAIL = "inv@x.io"
OTHER_EMAIL = "other@x.io"


@pytest.fixture(scope="module")
def db():
    from onyx.db.models import HierarchyNode

    session = open_session()
    try:
        reset(session)
        base = seed_base(session)
        root = add_node(session, "root", "Root")
        node_a = add_node(session, "a", "A")
        node_b = add_node(session, "b", "B")
        node_c = add_node(session, "c", "C")
        add_node(session, "d", "D")
        for child in (node_a, node_b, node_c):
            session.query(HierarchyNode).filter(HierarchyNode.id == child).update({"parent_id": root})
        session.flush()

        add_document(session, base, "a1", "a1-public", node_a)
        add_tag(session, "a1", MANAGED, "true")
        add_tag(session, "a1", CLS, "INTERNAL")

        add_document(session, base, "b1", "b1-raw", node_b)
        add_tag(session, "b1", MANAGED, "true")
        add_tag(session, "b1", CLS, "RAW_SECRET")

        add_document(session, base, "b2", "b2-internal", node_b)
        add_tag(session, "b2", MANAGED, "true")
        add_tag(session, "b2", CLS, "INTERNAL")

        add_document(session, base, "c1", "c1-acl", node_c, is_public=False, external_emails=[OTHER_EMAIL])
        add_tag(session, "c1", MANAGED, "true")
        add_tag(session, "c1", CLS, "INTERNAL")

        session.commit()
        yield {"session": session, "root": root, "a": node_a, "b": node_b, "c": node_c}
    finally:
        session.rollback()
        session.close()


def _list(db_state, admin=False):
    from onyx.configs.constants import DocumentSource
    from onyx.server.features.hierarchy.api import list_accessible_hierarchy_nodes

    response = list_accessible_hierarchy_nodes(
        source=DocumentSource.FILE,
        user=make_user(INVESTOR_EMAIL, admin=admin),
        db_session=db_state["session"],
    )
    return {node.title: node for node in response.nodes}


def test_plain_user_sees_no_nodes_without_configuration(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    assert _list(db) == {}


def test_investor_sees_only_the_clean_branch_and_no_hidden_parent(db, monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "INVESTOR")
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    shown = _list(db)
    assert set(shown) == {"A"}, f"unexpected nodes: {sorted(shown)}"
    # Root is hidden (B holds a restricted document), so A's parent_id must be blank.
    assert shown["A"].parent_id is None


def test_owner_sees_the_root_and_its_clean_children(db, monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    shown = _list(db, admin=True)
    assert set(shown) == {"Root", "A", "B"}, f"unexpected nodes: {sorted(shown)}"
    assert shown["A"].parent_id == db["root"]
    assert shown["Root"].parent_id is None


def test_acl_hidden_only_node_never_appears_even_when_configured(db, monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    assert "C" not in _list(db, admin=True)
