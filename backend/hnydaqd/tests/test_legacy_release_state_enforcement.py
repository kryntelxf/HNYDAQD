"""No session protection flag may override a message's HELD or DISCARDED status.

The session flag is False for legacy rows and for ordinary sessions alike, so
these tests do not separate the two. Both must deny HELD and DISCARDED.
"""

from __future__ import annotations

import pytest

from hnydaqd.policy.checkpoint_resume_rules import checkpoint_resume_allowed
from hnydaqd.policy.release_state import (
    ReleaseStatus,
    display_readable,
    external_destination_readable,
    history_readable,
)

BLOCKING_STATUSES = [ReleaseStatus.HELD.value, ReleaseStatus.DISCARDED.value]


# History read: continuation and summary paths (chat.py load_message_branch).


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_history_denies_blocking_status_in_unprotected_session(status: str) -> None:
    assert not history_readable("RAW_SECRET", status, session_protected=False)


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_history_denies_blocking_status_in_protected_session(status: str) -> None:
    assert not history_readable("RAW_SECRET", status, session_protected=True)


def test_history_denies_unknown_status_in_unprotected_session() -> None:
    assert not history_readable("RAW_SECRET", "PENDING", session_protected=False)


def test_history_denies_unprotected_unclassified_row() -> None:
    # Pre-release-state rows hold NULL in both columns. Owner policy: NULL never
    # enters provider context without a provable authorization path (SD-019).
    assert not history_readable(None, None, session_protected=False)


def test_history_keeps_released_content_readable_in_unprotected_session() -> None:
    assert history_readable("RAW_SECRET", "RELEASED", session_protected=False)


def test_history_protected_released_content_stays_readable() -> None:
    assert history_readable("RAW_SECRET", "RELEASED", session_protected=True)


def test_history_protected_missing_status_is_not_promoted() -> None:
    assert not history_readable("RAW_SECRET", None, session_protected=True)


# Checkpoint resume (run_store.py via checkpoint_resume_allowed).


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_resume_refuses_blocking_status_in_unprotected_session(status: str) -> None:
    assert not checkpoint_resume_allowed(
        session_protected=False, release_statuses=[ReleaseStatus.RELEASED.value, status]
    )


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_resume_refuses_blocking_status_in_protected_session(status: str) -> None:
    assert not checkpoint_resume_allowed(
        session_protected=True, release_statuses=[status]
    )


@pytest.mark.parametrize("protected", [False, True])
def test_resume_denies_legacy_null_statuses(protected: bool) -> None:
    assert not checkpoint_resume_allowed(
        session_protected=protected, release_statuses=[None]
    )


def test_resume_allows_released_statuses_when_unprotected() -> None:
    assert checkpoint_resume_allowed(
        session_protected=False,
        release_statuses=[ReleaseStatus.RELEASED.value],
    )


# External destination (Slack and other egress, B4).


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_external_denies_blocking_status_in_unprotected_session(status: str) -> None:
    assert not external_destination_readable(
        "RAW_SECRET", status, session_protected=False
    )


def test_external_denies_legacy_unclassified_row() -> None:
    assert not external_destination_readable(None, None, session_protected=False)


# One invariant across every path.


@pytest.mark.parametrize("session_protected", [False, True])
@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_invariant_blocking_status_denied_on_every_path(
    session_protected: bool, status: str
) -> None:
    assert not history_readable(
        "RAW_SECRET", status, session_protected=session_protected
    )
    assert not external_destination_readable(
        "RAW_SECRET", status, session_protected=session_protected
    )
    assert not checkpoint_resume_allowed(
        session_protected=session_protected, release_statuses=[status]
    )


# Display (replay and search): NULL stays visible to its owner, never as RELEASED.


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
@pytest.mark.parametrize("protected", [False, True])
def test_display_hides_blocking_status(status: str, protected: bool) -> None:
    assert not display_readable("RAW_SECRET", status, session_protected=protected)


def test_display_keeps_legacy_null_visible_when_unprotected() -> None:
    assert display_readable(None, None, session_protected=False)


def test_display_hides_legacy_null_in_protected_session() -> None:
    assert not display_readable(None, None, session_protected=True)


def test_display_hides_unknown_status() -> None:
    assert not display_readable("RAW_SECRET", "PENDING", session_protected=False)
