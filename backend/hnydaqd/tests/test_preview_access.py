"""Fail-closed PREVIEW authorization for derived Build outputs."""

from datetime import datetime, timedelta, timezone

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.preview_access import (
    PreviewGrant,
    PreviewPurpose,
    PreviewRequest,
    decide_preview,
    preview_cache_key,
)
from hnydaqd.policy.release_state import ReleaseStatus

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
HASH_A = "a" * 64
HASH_B = "b" * 64


def _request(**overrides: object) -> PreviewRequest:
    base: dict[str, object] = {
        "tenant_id": "tenant_a",
        "session_id": "sess-1",
        "artifact_path": "outputs/deck.pptx",
        "content_sha256": HASH_A,
        "purpose": PreviewPurpose.SLIDE,
        "user_id": "user-1",
        "now": NOW,
    }
    base.update(overrides)
    return PreviewRequest(**base)  # type: ignore[arg-type]


def _grant(**overrides: object) -> PreviewGrant:
    base: dict[str, object] = {
        "tenant_id": "tenant_a",
        "session_id": "sess-1",
        "artifact_path": "outputs/deck.pptx",
        "content_sha256": HASH_A,
        "purpose": PreviewPurpose.SLIDE,
        "owner_user_id": "user-1",
        "max_classification": ClassificationLevel.INTERNAL,
        "release_status": ReleaseStatus.RELEASED,
        "expires_at": NOW + timedelta(hours=1),
        "revoked_at": None,
    }
    base.update(overrides)
    return PreviewGrant(**base)  # type: ignore[arg-type]


def test_valid_grant_allows_preview() -> None:
    decision = decide_preview(_request(), _grant(), ClassificationLevel.INTERNAL)
    assert decision.allowed is True


def test_lower_classification_than_ceiling_is_allowed() -> None:
    decision = decide_preview(_request(), _grant(), ClassificationLevel.PUBLIC)
    assert decision.allowed is True


@pytest.mark.parametrize(
    ("request_overrides", "grant_overrides", "artifact_class", "reason"),
    [
        ({}, None, ClassificationLevel.INTERNAL, "no_grant"),
        (
            {"tenant_id": "tenant_b"},
            {},
            ClassificationLevel.INTERNAL,
            "tenant_mismatch",
        ),
        (
            {"session_id": "sess-2"},
            {},
            ClassificationLevel.INTERNAL,
            "session_mismatch",
        ),
        (
            {"artifact_path": "outputs/other.pptx"},
            {},
            ClassificationLevel.INTERNAL,
            "path_mismatch",
        ),
        (
            {"content_sha256": HASH_B},
            {},
            ClassificationLevel.INTERNAL,
            "content_mismatch",
        ),
        (
            {"purpose": PreviewPurpose.THUMBNAIL},
            {},
            ClassificationLevel.INTERNAL,
            "purpose_mismatch",
        ),
        ({"user_id": "user-2"}, {}, ClassificationLevel.INTERNAL, "not_owner"),
        ({}, {"revoked_at": NOW}, ClassificationLevel.INTERNAL, "revoked"),
        ({}, {"expires_at": NOW}, ClassificationLevel.INTERNAL, "expired"),
        (
            {},
            {"release_status": ReleaseStatus.HELD},
            ClassificationLevel.INTERNAL,
            "not_released",
        ),
        (
            {},
            {"release_status": ReleaseStatus.DISCARDED},
            ClassificationLevel.INTERNAL,
            "not_released",
        ),
        ({}, {"release_status": None}, ClassificationLevel.INTERNAL, "not_released"),
        ({}, {"max_classification": None}, ClassificationLevel.INTERNAL, "no_ceiling"),
        ({}, {}, None, "unclassified"),
        ({}, {}, ClassificationLevel.CONFIDENTIAL, "above_ceiling"),
    ],
)
def test_each_unmet_binding_or_state_denies(
    request_overrides: dict[str, object],
    grant_overrides: dict[str, object] | None,
    artifact_class: ClassificationLevel | None,
    reason: str,
) -> None:
    grant = None if grant_overrides is None else _grant(**grant_overrides)
    decision = decide_preview(_request(**request_overrides), grant, artifact_class)
    assert decision.allowed is False
    assert decision.reason == reason


def test_source_mutation_invalidates_existing_grant() -> None:
    # The grant binds the hash seen at release. After a mutation the request
    # carries the new hash, so the old grant must not apply.
    decision = decide_preview(
        _request(content_sha256=HASH_B), _grant(), ClassificationLevel.INTERNAL
    )
    assert decision.allowed is False
    assert decision.reason == "content_mismatch"


def test_cache_key_changes_with_content_hash() -> None:
    base = {
        "tenant_id": "tenant_a",
        "session_id": "sess-1",
        "artifact_path": "outputs/deck.pptx",
        "purpose": PreviewPurpose.SLIDE,
    }
    key_a = preview_cache_key(content_sha256=HASH_A, **base)  # type: ignore[arg-type]
    key_b = preview_cache_key(content_sha256=HASH_B, **base)  # type: ignore[arg-type]
    assert key_a != key_b


def test_cache_key_separates_purposes_and_tenants() -> None:
    common = {
        "session_id": "sess-1",
        "artifact_path": "outputs/deck.pptx",
        "content_sha256": HASH_A,
    }
    slide = preview_cache_key(
        tenant_id="tenant_a", purpose=PreviewPurpose.SLIDE, **common
    )  # type: ignore[arg-type]
    thumb = preview_cache_key(
        tenant_id="tenant_a", purpose=PreviewPurpose.THUMBNAIL, **common
    )  # type: ignore[arg-type]
    other = preview_cache_key(
        tenant_id="tenant_b", purpose=PreviewPurpose.SLIDE, **common
    )  # type: ignore[arg-type]
    assert len({slide, thumb, other}) == 3
