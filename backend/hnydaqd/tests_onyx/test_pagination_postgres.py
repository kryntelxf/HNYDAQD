"""Hierarchy document pagination on PostgreSQL, through the real endpoint function.

Filtering happens in SQL before ORDER BY and LIMIT, so a page is full of disclosable rows
and cursors come only from rows the user may see. The response has no total count.
"""

import pytest

from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED
from hnydaqd.policy.metadata_disclosure import UNCLASSIFIED_ROLES_ENV
from hnydaqd.tests_onyx.pg_support import add_document, add_node, add_tag, make_user, open_session, reset, seed_base

TOTAL = 130
INVESTOR_EMAIL = "inv@x.io"
NAMES = [f"doc-{i:03d}" for i in range(TOTAL)]


def _is_hidden(i: int) -> bool:
    return i % 5 == 0  # every fifth document is RAW_SECRET, hidden from the investor


@pytest.fixture(scope="module")
def db():
    session = open_session()
    try:
        reset(session)
        base = seed_base(session)
        busy = add_node(session, "busy", "Busy folder")
        for i, name in enumerate(NAMES):
            doc_id = f"d{i:03d}"
            add_document(session, base, doc_id, name, busy)
            if _is_hidden(i):
                add_tag(session, doc_id, MANAGED, "true")
                add_tag(session, doc_id, CLS, "RAW_SECRET")
            else:
                level = "INTERNAL" if i % 2 else "PUBLIC"
                add_tag(session, doc_id, MANAGED, "true")
                add_tag(session, doc_id, CLS, level)
        # ACL-hidden document sorts last. Visible to nobody in this test.
        add_document(session, base, "dacl", "doc-900-acl", busy, is_public=False, external_emails=["other@x.io"])
        add_tag(session, "dacl", MANAGED, "true")
        add_tag(session, "dacl", CLS, "INTERNAL")

        hidden_only = add_node(session, "hidden-only", "Only restricted")
        for j in range(3):
            doc_id = f"h{j}"
            add_document(session, base, doc_id, f"hidden-{j}", hidden_only)
            add_tag(session, doc_id, MANAGED, "true")
            add_tag(session, doc_id, CLS, "RAW_SECRET")

        empty = add_node(session, "empty", "Empty folder")
        session.commit()
        yield {"session": session, "busy": busy, "hidden_only": hidden_only, "empty": empty}
    finally:
        session.rollback()
        session.close()


def _page(db_state, node_id, cursor=None, user_email=INVESTOR_EMAIL, admin=False):
    from onyx.server.features.hierarchy.api import list_accessible_hierarchy_node_documents
    from onyx.server.features.hierarchy.models import (
        DocumentSortDirection,
        DocumentSortField,
        FolderPosition,
        HierarchyNodeDocumentsRequest,
    )

    request = HierarchyNodeDocumentsRequest(
        parent_hierarchy_node_id=node_id,
        cursor=cursor,
        sort_field=DocumentSortField.NAME,
        sort_direction=DocumentSortDirection.ASC,
        folder_position=FolderPosition.ON_TOP,
    )
    return list_accessible_hierarchy_node_documents(
        documents_request=request,
        user=make_user(user_email, admin=admin),
        db_session=db_state["session"],
    )


def test_each_page_is_full_of_disclosable_rows_and_walks_to_the_end(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    expected = [NAMES[i] for i in range(TOTAL) if not _is_hidden(i)]

    collected, cursor, pages = [], None, []
    while True:
        response = _page(db, db["busy"], cursor=cursor)
        titles = [d.title for d in response.documents]
        pages.append(titles)
        collected.extend(titles)
        if response.next_cursor is None:
            break
        cursor = response.next_cursor
        assert len(pages) < 10, "pagination did not terminate"

    assert collected == expected, "pages skipped or repeated a disclosable document"
    assert len(pages[0]) == 50, "first page is short: filtering ran after LIMIT"
    assert all(len(p) <= 50 for p in pages)
    assert not any(title.startswith("hidden") or title == "doc-900-acl" for title in collected)


def test_response_exposes_no_total_count(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    response = _page(db, db["busy"])
    assert set(response.model_dump().keys()) == {
        "documents", "next_cursor", "page_size", "sort_field", "sort_direction", "folder_position",
    }


def test_folder_with_only_restricted_documents_looks_like_an_empty_folder(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    restricted = _page(db, db["hidden_only"]).model_dump()
    empty = _page(db, db["empty"]).model_dump()
    assert restricted == empty
    assert restricted["documents"] == [] and restricted["next_cursor"] is None


def test_owner_sees_restricted_documents_in_the_same_walk(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    response = _page(db, db["hidden_only"], admin=True)
    assert [d.title for d in response.documents] == ["hidden-0", "hidden-1", "hidden-2"]
