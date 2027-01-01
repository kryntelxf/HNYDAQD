"""Tests for release state predicates (Stage B1).

These tests check the decisions recorded for B1: fail-closed defaults,
strictest-input classification, and read denial for HELD, DISCARDED, and
unknown content in protected context.
"""

from __future__ import annotations

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.release_state import (
    ReleaseStatus,
    effective_class,
    effective_release,
    most_restrictive,
    read_allowed,
)


def test_missing_classification_is_raw_secret() -> None:
    assert effective_class(None) is ClassificationLevel.RAW_SECRET


def test_missing_release_status_is_held() -> None:
    assert effective_release(None) is ReleaseStatus.HELD


def test_output_takes_the_strictest_input_class() -> None:
    result = most_restrictive(
        [ClassificationLevel.PUBLIC, ClassificationLevel.CONFIDENTIAL]
    )
    assert result is ClassificationLevel.CONFIDENTIAL


def test_unknown_input_never_downgrades_output() -> None:
    result = most_restrictive([ClassificationLevel.PUBLIC, None])
    assert result is ClassificationLevel.RAW_SECRET


def test_empty_input_is_rejected() -> None:
    with pytest.raises(ValueError):
        most_restrictive([])


@pytest.mark.parametrize("status", [ReleaseStatus.HELD, ReleaseStatus.DISCARDED, None])
def test_held_discarded_and_unknown_content_is_denied_in_protected_context(
    status: ReleaseStatus | None,
) -> None:
    assert not read_allowed(
        protected_context=True,
        protection_class=ClassificationLevel.CONFIDENTIAL,
        release_status=status,
        has_clearance=True,
    )


def test_released_content_needs_known_class_and_clearance() -> None:
    assert read_allowed(
        protected_context=True,
        protection_class=ClassificationLevel.CONFIDENTIAL,
        release_status=ReleaseStatus.RELEASED,
        has_clearance=True,
    )
    assert not read_allowed(
        protected_context=True,
        protection_class=ClassificationLevel.CONFIDENTIAL,
        release_status=ReleaseStatus.RELEASED,
        has_clearance=False,
    )
    assert not read_allowed(
        protected_context=True,
        protection_class=None,
        release_status=ReleaseStatus.RELEASED,
        has_clearance=True,
    )


def test_outside_protected_context_predicate_does_not_restrict() -> None:
    assert read_allowed(
        protected_context=False,
        protection_class=None,
        release_status=None,
        has_clearance=False,
    )


def test_stamp_is_most_restrictive_class_and_same_session_release() -> None:
    from hnydaqd.policy.release_state import STAMP_PROTECTION, STAMP_STATUS

    assert STAMP_PROTECTION is ClassificationLevel.RAW_SECRET
    assert STAMP_STATUS is ReleaseStatus.RELEASED


def test_history_readable_allows_stamped_message_in_protected_session() -> None:
    from hnydaqd.policy.release_state import history_readable

    assert history_readable("RAW_SECRET", "RELEASED", session_protected=True)


def test_history_readable_denies_unstamped_or_held_message_in_protected_session() -> (
    None
):
    from hnydaqd.policy.release_state import history_readable

    assert not history_readable(None, None, session_protected=True)
    assert not history_readable("RAW_SECRET", "HELD", session_protected=True)
    assert not history_readable("RAW_SECRET", "DISCARDED", session_protected=True)
    assert not history_readable("NOT_A_CLASS", "RELEASED", session_protected=True)


def test_history_denies_legacy_null_session_for_provider_context() -> None:
    from hnydaqd.policy.release_state import history_readable

    # NULL never enters provider context without a provable authorization (SD-019).
    assert not history_readable(None, None, session_protected=False)


def test_external_destination_denies_protected_content_even_when_released() -> None:
    from hnydaqd.policy.release_state import external_destination_readable

    assert not external_destination_readable(
        "RAW_SECRET", "RELEASED", session_protected=True
    )
    assert not external_destination_readable(None, None, session_protected=True)


def test_external_destination_denies_legacy_null_content() -> None:
    from hnydaqd.policy.release_state import external_destination_readable

    assert not external_destination_readable(None, None, session_protected=False)
