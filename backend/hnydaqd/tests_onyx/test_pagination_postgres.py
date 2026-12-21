"""Pagination tests for hierarchy nodes using PostgreSQL."""

import pytest

from hnydaqd.policy.metadata_disclosure import UNCLASSIFIED_ROLES_ENV
from hnydaqd.tests_onyx.pg_support import add_document, add_node, open_session, reset, seed_base, make_user
from onyx.server.features.hierarchy.models import HierarchyNodeDocumentsRequest
from onyx.server.features.hierarchy.api import list_accessible_hierarchy_node_documents


def _page(db, node_id: int):
    user = make_user("test@example.com")
    request = HierarchyNodeDocumentsRequest(
        parent_hierarchy_node_id=node_id,
        cursor=None,
        sort_field="name",
        sort_direction="ASC",
        folder_position=None,
    )
    return list_accessible_hierarchy_node_documents(
        documents_request=request,
        user=user,
        db_session=db,
    )


@pytest.fixture(scope="module")
def db():
    session = open_session()
    try:
        reset(session)
        base = seed_base(session)
        node_id = add_node(session, "root", "Root")
        for i in range(10):
            add_document(session, base, f"doc-{i}", f"Doc {i}", node_id)
        session.commit()
        yield {"session": session, "busy": node_id}
    finally:
        session.rollback()
        session.close()


def test_response_exposes_no_total_count(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    response = _page(db["session"], db["busy"])
    assert set(response.model_dump().keys()) == {
        "documents", "next_cursor", "page_size", "sort_field", "sort_direction", "folder_position",
    }
