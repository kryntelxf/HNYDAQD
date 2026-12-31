"""Slack and copy boundary checks (SD-020).

Pure predicates plus source-text wiring. Nothing here runs SQL. The Slack copy
and the button path still need database integration tests before acceptance.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.release_state import (
    ReleaseStatus,
    copy_provenance,
    external_destination_readable,
)

BACKEND = Path(__file__).resolve().parents[2]

BLOCKING_STATUSES = [
    ReleaseStatus.HELD.value,
    ReleaseStatus.DISCARDED.value,
    None,
    "PENDING",
]


# Copy: a copy keeps the source's values and never gains permission.


@pytest.mark.parametrize("klass", [c.value for c in ClassificationLevel])
def test_copy_keeps_source_class_and_released_status(klass: str) -> None:
    assert copy_provenance(klass, ReleaseStatus.RELEASED.value) == (
        klass,
        ReleaseStatus.RELEASED.value,
    )


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_copy_refuses_blocking_status(status: str | None) -> None:
    with pytest.raises(ValueError):
        copy_provenance(ClassificationLevel.RAW_SECRET.value, status)


def test_copy_refuses_released_status_without_class() -> None:
    with pytest.raises(ValueError):
        copy_provenance(None, ReleaseStatus.RELEASED.value)


def test_copy_refuses_unknown_class() -> None:
    with pytest.raises(ValueError):
        copy_provenance("SECRET_PLUS", ReleaseStatus.RELEASED.value)


def test_copy_never_returns_a_status_other_than_the_source() -> None:
    _, status = copy_provenance(
        ClassificationLevel.INTERNAL.value, ReleaseStatus.RELEASED.value
    )
    assert status == ReleaseStatus.RELEASED.value


# Slack: no verified Slack clearance exists, so protected content never goes out.


@pytest.mark.parametrize(
    "klass",
    [
        ClassificationLevel.PUBLIC.value,
        ClassificationLevel.INTERNAL.value,
        ClassificationLevel.RAW_SECRET.value,
    ],
)
def test_slack_denies_protected_content_of_every_class(klass: str) -> None:
    assert not external_destination_readable(
        klass, ReleaseStatus.RELEASED.value, session_protected=True
    )


@pytest.mark.parametrize("status", BLOCKING_STATUSES)
def test_slack_denies_blocking_status_in_unprotected_session(
    status: str | None,
) -> None:
    assert not external_destination_readable(
        ClassificationLevel.RAW_SECRET.value, status, session_protected=False
    )


def test_slack_denies_legacy_null_row() -> None:
    assert not external_destination_readable(None, None, session_protected=False)


# Wiring: the copy path must use the provenance function, not the stamp.


def _source(relative: str) -> str:
    return (BACKEND / relative).read_text(encoding="utf-8")


def test_slack_copy_passes_source_message_to_creator() -> None:
    source = _source("onyx/db/chat.py")
    assert "copied_from=chat_message" in source


def test_message_creator_uses_copy_provenance_for_copies() -> None:
    source = _source("onyx/db/chat.py")
    assert "copy_provenance(" in source


def test_copy_cannot_reuse_an_existing_row() -> None:
    source = _source("onyx/db/chat.py")
    assert "A copy cannot reuse an existing message row" in source
