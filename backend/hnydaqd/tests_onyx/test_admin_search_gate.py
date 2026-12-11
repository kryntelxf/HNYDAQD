"""Behavioural regression tests for B1: /admin/search and RAW_SECRET.

Real: the endpoint function, the HNYDAQD gate, the Onyx permission dependency,
and the Onyx User model. Stand-ins (boundaries, not the logic under test): the
database session, the document index, and the Onyx ACL filter builder. Every
stand-in is recorded so a bypass shows up as a failed assertion.
"""

import asyncio
from types import SimpleNamespace

import pytest

from hnydaqd.disclosure.window import default_windowed_ledger
from hnydaqd.dlp.fingerprint import default_registry
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)


class FakeChunk:
    def __init__(self, document_id, metadata):
        self.document_id = document_id
        self.chunk_id = 0
        self.content = "synthetic text"
        self.metadata = metadata


class FakeIndex:
    """Index boundary. Records which retrieval path was used."""

    def __init__(self, chunks):
        self.chunks = chunks
        self.paths = []

    def keyword_retrieval(self, query, filters, num_to_retrieve, include_hidden):
        self.paths.append("keyword")
        return list(self.chunks)

    def random_retrieval(self, filters):
        self.paths.append("random")
        return list(self.chunks)


def _chunks():
    return [
        FakeChunk("raw-doc", {MANAGED: "true", CLS: "RAW_SECRET"}),
        FakeChunk("int-doc", {MANAGED: "true", CLS: "INTERNAL"}),
        FakeChunk("unmanaged-doc", {}),  # no trusted metadata = RAW_SECRET
    ]


@pytest.fixture()
def harness(monkeypatch):
    default_windowed_ledger.clear()
    default_registry.clear()
    for name in (
        "HNYDAQD_OWNER_EMAILS",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_LEDGER_MAX_DOCS",
    ):
        monkeypatch.delenv(name, raising=False)

    import onyx.server.query_and_chat.query_backend as qb
    from onyx.context.search.models import SearchDoc

    index = FakeIndex(_chunks())
    seen = {"serialized_ids": None, "acl_calls": []}

    def acl(user, db_session):
        seen["acl_calls"].append(user)
        return SimpleNamespace(access_control_list=[], cc_pair_access=None)

    def serialize(chunks):
        seen["serialized_ids"] = {c.document_id for c in chunks}
        return []

    monkeypatch.setattr(qb, "build_access_filters_for_user", acl)
    monkeypatch.setattr(qb, "get_current_search_settings", lambda db: None)
    monkeypatch.setattr(qb, "get_default_document_index", lambda settings, _: index)
    monkeypatch.setattr(qb, "get_current_tenant_id", lambda: "public")
    monkeypatch.setattr(SearchDoc, "from_chunks_or_sections", staticmethod(serialize))
    return qb, index, seen


def _user(email, permissions):
    from onyx.db.models import User

    return User(
        email=email,
        hashed_password="x",
        is_active=True,
        is_verified=True,
        effective_permissions=permissions,
    )


def _admin(email):
    from onyx.db.enums import Permission

    return _user(email, [Permission.FULL_ADMIN_PANEL_ACCESS.value])


def _question(query):
    filters = SimpleNamespace(
        source_type=None,
        document_set=None,
        created_at_range=None,
        updated_at_range=None,
        tags=None,
    )
    return SimpleNamespace(query=query, filters=filters)


def _run(qb, query, user):
    return qb.admin_search(question=_question(query), user=user, db_session=None)


# OWNER: no owner allow-list is set, so an Onyx admin is HNYDAQD OWNER.
@pytest.mark.parametrize("query", ["", "alpha"], ids=["random", "keyword"])
def test_owner_is_served_by_policy_on_both_paths(harness, query) -> None:
    qb, index, seen = harness
    _run(qb, query, _admin("owner@example.com"))
    assert index.paths == (["random"] if query == "" else ["keyword"])
    assert seen["serialized_ids"] == {"raw-doc", "int-doc", "unmanaged-doc"}


# An Onyx admin who is NOT on the owner allow-list is demoted to INVESTOR.
@pytest.mark.parametrize("query", ["", "alpha"], ids=["random", "keyword"])
def test_non_owner_admin_cannot_read_raw_secret(harness, monkeypatch, query) -> None:
    qb, _index, seen = harness
    monkeypatch.setenv("HNYDAQD_OWNER_EMAILS", "someone-else@example.com")
    _run(qb, query, _admin("admin@example.com"))
    assert "raw-doc" not in seen["serialized_ids"]
    assert "unmanaged-doc" not in seen["serialized_ids"]
    assert seen["serialized_ids"] == {"int-doc"}


def test_user_without_admin_permission_is_rejected(harness) -> None:
    from onyx.auth.permissions import require_permission
    from onyx.db.enums import Permission
    from onyx.error_handling.exceptions import OnyxError

    dependency = require_permission(Permission.FULL_ADMIN_PANEL_ACCESS)
    plain = _user("plain@example.com", [])
    request = SimpleNamespace(state=SimpleNamespace())
    with pytest.raises(OnyxError):
        asyncio.run(dependency(request, plain))


def test_onyx_acl_is_still_applied_to_the_caller(harness) -> None:
    qb, _index, seen = harness
    admin = _admin("owner@example.com")
    _run(qb, "", admin)
    assert seen["acl_calls"] == [admin], "Onyx ACL filter was not built for the caller"
