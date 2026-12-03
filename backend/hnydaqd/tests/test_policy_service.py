import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.identity.roles import UserRole
from hnydaqd.identity.session import determine_role
from hnydaqd.policy.service import policy_service


@pytest.fixture(autouse=True)
def _clean_role_env(monkeypatch) -> None:
    for name in (
        "HNYDAQD_OWNER_EMAILS",
        "HNYDAQD_SCIENTIST_EMAILS",
        "HNYDAQD_AUDITOR_EMAILS",
    ):
        monkeypatch.delenv(name, raising=False)


def test_determine_role_admin_is_owner() -> None:
    assert determine_role(is_admin=True, email="x@y.z") == UserRole.OWNER


def test_email_substring_never_grants_scientist() -> None:
    # Regression: self-registered "lab"/"scientist" emails used to escalate.
    assert (
        determine_role(is_admin=False, email="scientist@lab.co", is_verified=True)
        == UserRole.INVESTOR
    )


def test_scientist_requires_exact_verified_allowlist(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_SCIENTIST_EMAILS", "Dr.Real@lab.co")
    assert (
        determine_role(is_admin=False, email="dr.real@lab.co", is_verified=True)
        == UserRole.SCIENTIST
    )
    assert (
        determine_role(is_admin=False, email="dr.real@lab.co", is_verified=False)
        == UserRole.INVESTOR
    )
    assert (
        determine_role(is_admin=False, email="evil+dr.real@lab.co", is_verified=True)
        == UserRole.INVESTOR
    )


def test_owner_allowlist_restricts_admin(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_OWNER_EMAILS", "founder@x.io")
    assert (
        determine_role(is_admin=True, email="other@x.io", is_verified=True)
        == UserRole.INVESTOR
    )
    assert (
        determine_role(is_admin=True, email="founder@x.io", is_verified=True)
        == UserRole.OWNER
    )


def test_determine_role_unknown_is_investor() -> None:
    assert determine_role(is_admin=False, email="foo@bar.com") == UserRole.INVESTOR
    assert determine_role(is_admin=False, email=None) == UserRole.INVESTOR


def test_policy_service_filters_chunks_by_role() -> None:
    chunks = [
        {"id": "1", "classification": ClassificationLevel.PUBLIC},
        {"id": "2", "classification": ClassificationLevel.RAW_SECRET},
    ]
    allowed = policy_service.authorize_and_record(
        user_id="test_user",
        user_role=UserRole.SCIENTIST,
        chunks=chunks,
    )
    assert len(allowed) == 1
    assert allowed[0]["id"] == "1"
