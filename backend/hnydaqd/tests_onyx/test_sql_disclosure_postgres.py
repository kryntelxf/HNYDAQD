"""Executes the disclosure SQL predicate against a real Postgres database.

Runs only when HNYDAQD_PG_URL is set (the dedicated SQL workflow sets it). Elsewhere
the tests are skipped, so the normal Onyx job is unaffected.

What it proves: for each control-metadata shape, the database returns the same
disclosable document set as the Python policy. It does not prove the pagination
query or the find_tags clause; those are separate checks.
"""

import os

import pytest

from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED

PG_URL = os.environ.get("HNYDAQD_PG_URL", "")

pytestmark = pytest.mark.skipif(not PG_URL, reason="HNYDAQD_PG_URL not set (SQL job only)")

# Document id -> control tags it carries. Each shape is one case in the matrix.
FIXTURE = {
    "pub": [(MANAGED, "true"), (CLS, "PUBLIC")],
    "int": [(MANAGED, "true"), (CLS, "INTERNAL")],
    "raw": [(MANAGED, "true"), (CLS, "RAW_SECRET")],
    "multi": [(MANAGED, "true"), (CLS, "PUBLIC"), (CLS, "RAW_SECRET")],
    "dup_marker": [(MANAGED, "true"), (MANAGED, "true"), (CLS, "PUBLIC")],
    "bad_value": [(MANAGED, "yes"), (CLS, "PUBLIC")],
    "unknown_level": [(MANAGED, "true"), (CLS, "NOT_A_LEVEL")],
    "class_only": [(CLS, "PUBLIC")],
    "unmanaged": [],
}

# Expected visible set per (role, unclassified roles). Written out by hand.
EXPECTED = {
    (UserRole.INVESTOR, frozenset()): {"pub", "int"},
    # "multi" carries PUBLIC and RAW_SECRET, so the strictest (RAW_SECRET) applies.
    (UserRole.SCIENTIST, frozenset()): {"pub", "int"},
    (UserRole.OWNER, frozenset()): {"pub", "int", "raw", "multi"},
    (UserRole.OWNER, frozenset({UserRole.OWNER})): {"pub", "int", "raw", "multi", "unmanaged"},
    (UserRole.INVESTOR, frozenset({UserRole.INVESTOR})): {"pub", "int", "unmanaged"},
}


@pytest.fixture(scope="module")
def session():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from onyx.configs.constants import DocumentSource
    from onyx.db.models import Base, Document, Document__Tag, Tag

    engine = create_engine(PG_URL)
    Base.metadata.create_all(
        engine, tables=[Document.__table__, Tag.__table__, Document__Tag.__table__]
    )
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        db.query(Document__Tag).delete()
        db.query(Tag).delete()
        db.query(Document).delete()
        for doc_id, pairs in FIXTURE.items():
            db.add(Document(id=doc_id, semantic_id=doc_id, from_ingestion_api=False,
                            boost=0, hidden=False, is_public=False,
                            secondary_only_sync_pending=False))
            db.flush()
            for key, value in pairs:
                tag = Tag(tag_key=key, tag_value=value, source=DocumentSource.FILE, is_list=False)
                db.add(tag)
                db.flush()
                db.add(Document__Tag(document_id=doc_id, tag_id=tag.id))
        db.commit()
        yield db
    finally:
        db.rollback()
        db.close()


@pytest.mark.parametrize("key", list(EXPECTED.keys()), ids=lambda k: f"{k[0].value}-unclassified={sorted(r.value for r in k[1])}")
def test_database_disclosure_matches_the_policy(session, key) -> None:
    from sqlalchemy import select

    from onyx.db.models import Document
    from hnydaqd.policy.sql_disclosure import document_disclosable_clause

    role, unclassified = key
    clause = document_disclosable_clause(Document, role, unclassified)
    visible = set(session.execute(select(Document.id).where(clause)).scalars().all())
    assert visible == EXPECTED[key], f"database returned {sorted(visible)}"
