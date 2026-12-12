"""find_tags on PostgreSQL: shared-tag disclosure, ACL preserved, control tags never returned.

Calls the real find_tags with the real disclosable_clause_fn_for(user), which resolves the
role from an in-memory Onyx User. Only the rows come from the database fixture.
"""

import pytest

from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED
from hnydaqd.policy.metadata_disclosure import UNCLASSIFIED_ROLES_ENV
from hnydaqd.tests_onyx.pg_support import add_document, add_tag, make_user, open_session, reset, seed_base

INVESTOR_EMAIL = "inv@x.io"
OTHER_EMAIL = "other@x.io"


@pytest.fixture(scope="module")
def db():
    session = open_session()
    try:
        reset(session)
        base = seed_base(session)
        add_document(session, base, "int_doc", "int", None)
        add_tag(session, "int_doc", MANAGED, "true")
        add_tag(session, "int_doc", CLS, "INTERNAL")
        add_tag(session, "int_doc", "author", "alice")
        add_tag(session, "int_doc", "shared_with_acl", "beta")

        add_document(session, base, "conf_doc", "conf", None)
        add_tag(session, "conf_doc", MANAGED, "true")
        add_tag(session, "conf_doc", CLS, "CONFIDENTIAL")
        add_tag(session, "conf_doc", "team", "blue")

        add_document(session, base, "raw_doc", "raw", None)
        add_tag(session, "raw_doc", MANAGED, "true")
        add_tag(session, "raw_doc", CLS, "RAW_SECRET")
        add_tag(session, "raw_doc", "shared_project", "alpha")
        add_tag(session, "raw_doc", "project_code", "codename-secret")

        # Shared with a visible document, so the shared-tag rule must hide it.
        add_document(session, base, "int_doc2", "int2", None)
        add_tag(session, "int_doc2", MANAGED, "true")
        add_tag(session, "int_doc2", CLS, "INTERNAL")
        add_tag(session, "int_doc2", "shared_project", "alpha")

        add_document(session, base, "unmanaged_doc", "unmanaged", None)
        add_tag(session, "unmanaged_doc", "source_label", "legacy")

        add_document(session, base, "malformed_doc", "malformed", None)
        add_tag(session, "malformed_doc", MANAGED, "true")
        add_tag(session, "malformed_doc", CLS, "NOT_A_LEVEL")
        add_tag(session, "malformed_doc", "malformed_only", "m")

        # ACL-hidden from the investor and owner, but readable by OTHER_EMAIL.
        add_document(session, base, "acl_doc", "acl", None, is_public=False, external_emails=[OTHER_EMAIL])
        add_tag(session, "acl_doc", MANAGED, "true")
        add_tag(session, "acl_doc", CLS, "RAW_SECRET")
        add_tag(session, "acl_doc", "acl_only", "h")
        add_tag(session, "acl_doc", "shared_with_acl", "beta")

        session.commit()
        yield session
    finally:
        session.rollback()
        session.close()


def _visible(db, email, admin=False):
    from hnydaqd.policy.sql_disclosure import disclosable_clause_fn_for
    from onyx.db.tag import find_tags

    user = make_user(email, admin=admin)
    tags = find_tags(
        tag_key_prefix=None, tag_value_prefix=None, sources=None, limit=None,
        db_session=db, user_email=email, external_group_ids=[], user_id=None,
        disclosable_clause_fn=disclosable_clause_fn_for(user),
    )
    return {(t.tag_key, t.tag_value) for t in tags}


def test_investor_sees_only_tags_whose_accessible_carriers_are_disclosable(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    assert _visible(db, INVESTOR_EMAIL) == {("author", "alice"), ("shared_with_acl", "beta")}


def test_owner_sees_clearance_tags_but_not_malformed_or_unmanaged(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    assert _visible(db, INVESTOR_EMAIL, admin=True) == {
        ("author", "alice"),
        ("shared_project", "alpha"),
        ("team", "blue"),
        ("project_code", "codename-secret"),
        ("shared_with_acl", "beta"),
    }


def test_control_keys_are_never_returned(db, monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    keys = {key for key, _ in _visible(db, INVESTOR_EMAIL, admin=True)}
    assert not any(key.startswith("hnydaqd.") for key in keys)


def test_acl_allowed_but_policy_blocked_user_gets_only_the_public_tag(db, monkeypatch) -> None:
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    assert _visible(db, OTHER_EMAIL) == {("author", "alice")}


def test_acl_hidden_tag_does_not_appear_for_anyone_outside_acl(db, monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    assert ("acl_only", "h") not in _visible(db, INVESTOR_EMAIL, admin=True)


def test_unmanaged_tag_visible_only_when_operator_lists_the_role(db, monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    monkeypatch.delenv("HNYDAQD_OWNER_EMAILS", raising=False)
    assert ("source_label", "legacy") in _visible(db, INVESTOR_EMAIL, admin=True)
