"""Integration-level checks with real Onyx User objects. Runs only in the Onyx job.

Real: Onyx User, the Onyx permission model, HNYDAQD role resolution, and the node gate.
Not covered here: the SQL predicates. They need Postgres and are verified only by an
integration run against a real database.
"""

from types import SimpleNamespace

import pytest

from hnydaqd.policy.metadata_disclosure import UNCLASSIFIED_ROLES_ENV


def _user(email, admin=False):
    from onyx.db.enums import Permission
    from onyx.db.models import User

    perms = [Permission.FULL_ADMIN_PANEL_ACCESS.value] if admin else []
    return User(
        email=email,
        hashed_password="x",
        is_active=True,
        is_verified=True,
        effective_permissions=perms,
    )


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("HNYDAQD_OWNER_EMAILS", "HNYDAQD_SCIENTIST_EMAILS", UNCLASSIFIED_ROLES_ENV):
        monkeypatch.delenv(name, raising=False)


def test_plain_user_cannot_see_hierarchy_nodes_by_default() -> None:
    from hnydaqd.policy.onyx_metadata import hierarchy_nodes_disclosable

    assert hierarchy_nodes_disclosable(_user("plain@example.com")) is False


def test_admin_without_owner_clearance_gets_no_more_than_a_plain_user(monkeypatch) -> None:
    from hnydaqd.policy.onyx_metadata import hierarchy_nodes_disclosable

    monkeypatch.setenv("HNYDAQD_OWNER_EMAILS", "founder@example.com")
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    admin = _user("admin@example.com", admin=True)
    assert hierarchy_nodes_disclosable(admin) is False
    assert hierarchy_nodes_disclosable(admin) == hierarchy_nodes_disclosable(_user("plain@example.com"))


def test_owner_admin_sees_nodes_only_when_operator_lists_owner(monkeypatch) -> None:
    from hnydaqd.policy.onyx_metadata import hierarchy_nodes_disclosable

    owner = _user("owner@example.com", admin=True)
    assert hierarchy_nodes_disclosable(owner) is False
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "OWNER")
    assert hierarchy_nodes_disclosable(owner) is True


def test_anonymous_account_gets_nothing_unless_listed(monkeypatch) -> None:
    from hnydaqd.policy.onyx_metadata import hierarchy_nodes_disclosable

    anon = SimpleNamespace(id=None, email="anonymous@onyx.app", account_type="ANONYMOUS")
    assert hierarchy_nodes_disclosable(anon) is False
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "ANONYMOUS")
    assert hierarchy_nodes_disclosable(anon) is True


def test_nodes_endpoint_returns_no_nodes_to_a_plain_user(monkeypatch) -> None:
    """Calls the real list endpoint. Only the node query boundary is stubbed."""
    import onyx.server.features.hierarchy.api as hapi
    from onyx.configs.constants import DocumentSource

    node = SimpleNamespace(id=7, display_name="Synthetic folder", link="https://example.invalid/x",
                           parent_id=None, source=DocumentSource.FILE)
    monkeypatch.setattr(hapi, "get_accessible_hierarchy_nodes_for_source", lambda **kwargs: [node])
    monkeypatch.setattr(hapi, "get_user_external_group_ids", lambda session, user: [])
    listed = hapi.list_accessible_hierarchy_nodes(
        source=DocumentSource.FILE, user=_user("plain@example.com"), db_session=None
    )
    assert listed.nodes == []
