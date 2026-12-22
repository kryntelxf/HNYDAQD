"""Document disclosure predicate matches the Python policy, executed on PostgreSQL."""

import pytest

from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED
from hnydaqd.tests_onyx.pg_support import add_document, add_tag, open_session, reset, seed_base

FIXTURE = {
    "pub": [(MANAGED, "true"), (CLS, "PUBLIC")],
    "int": [(MANAGED, "true"), (CLS, "INTERNAL")],
    "raw": [(MANAGED, "true"), (CLS, "RAW_SECRET")],
    "multi": [(MANAGED, "true"), (CLS, "PUBLIC"), (CLS, "RAW_SECRET")],
    "marker_and_class": [(MANAGED, "true"), (CLS, "PUBLIC")],
    "bad_value": [(MANAGED, "yes"), (CLS, "PUBLIC")],
    "unknown_level": [(MANAGED, "true"), (CLS, "NOT_A_LEVEL")],
    "class_only": [(CLS, "PUBLIC")],
    "unmanaged": [],
}

EXPECTED = {
    (UserRole.INVESTOR, frozenset()): {"pub", "int", "marker_and_class"},
    (UserRole.SCIENTIST, frozenset()): {"pub", "int", "marker_and_class"},
    (UserRole.OWNER, frozenset()): {"pub", "int", "raw", "multi", "marker_and_class"},
    (UserRole.OWNER, frozenset({UserRole.OWNER})): {"pub", "int", "raw", "multi", "unmanaged", "marker_and_class"},
    (UserRole.INVESTOR, frozenset({UserRole.INVESTOR})): {"pub", "int", "unmanaged", "marker_and_class"},
}


@pytest.fixture(scope="module")
def db():
    session = open_session()
    try:
        reset(session)
        base = seed_base(session)
        for doc_id, pairs in FIXTURE.items():
            add_document(session, base, doc_id, doc_id, node_id=None)
            for key, value in pairs:
                add_tag(session, doc_id, key, value)
        session.commit()
        yield session
    finally:
        session.rollback()
        session.close()


@pytest.mark.parametrize("key", list(EXPECTED), ids=lambda k: f"{k[0].value}-unc={sorted(r.value for r in k[1])}")
def test_database_disclosure_matches_the_policy(db, key) -> None:
    from sqlalchemy import select

    from hnydaqd.policy.sql_disclosure import document_disclosable_clause
    from onyx.db.models import Document

    role, unclassified = key
    clause = document_disclosable_clause(Document, role, unclassified)
    visible = set(db.execute(select(Document.id).where(clause)).scalars().all())
    assert visible == EXPECTED[key], f"database returned {sorted(visible)}"
