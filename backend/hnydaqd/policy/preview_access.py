"""PREVIEW authorization for derived Build outputs (slides and thumbnails).

Pure decision logic, no database or Onyx imports. The serving layer loads a
grant and calls ``decide_preview`` before it generates a preview or reads a
cache entry. Any missing input denies. A cache hit is never an authorization.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy.release_state import ReleaseStatus


class PreviewPurpose(str, Enum):
    SLIDE = "SLIDE"
    THUMBNAIL = "THUMBNAIL"


@dataclass(frozen=True)
class PreviewGrant:
    """A release-authority decision for one source artifact and one purpose."""

    tenant_id: str
    session_id: str
    artifact_path: str
    content_sha256: str
    purpose: PreviewPurpose
    owner_user_id: str
    max_classification: ClassificationLevel | None
    release_status: ReleaseStatus | None
    expires_at: datetime
    revoked_at: datetime | None


@dataclass(frozen=True)
class PreviewRequest:
    tenant_id: str
    session_id: str
    artifact_path: str
    content_sha256: str
    purpose: PreviewPurpose
    user_id: str
    now: datetime


@dataclass(frozen=True)
class PreviewDecision:
    allowed: bool
    reason: str


def _deny(reason: str) -> PreviewDecision:
    return PreviewDecision(allowed=False, reason=reason)


def decide_preview(
    request: PreviewRequest,
    grant: PreviewGrant | None,
    artifact_classification: ClassificationLevel | None,
) -> PreviewDecision:
    """Allow a preview only when every binding and state check passes."""
    if grant is None:
        return _deny("no_grant")
    if grant.tenant_id != request.tenant_id:
        return _deny("tenant_mismatch")
    if grant.session_id != request.session_id:
        return _deny("session_mismatch")
    if grant.artifact_path != request.artifact_path:
        return _deny("path_mismatch")
    if grant.content_sha256 != request.content_sha256:
        return _deny("content_mismatch")
    if grant.purpose is not request.purpose:
        return _deny("purpose_mismatch")
    if grant.owner_user_id != request.user_id:
        return _deny("not_owner")
    if grant.revoked_at is not None:
        return _deny("revoked")
    if request.now >= grant.expires_at:
        return _deny("expired")
    if grant.release_status is not ReleaseStatus.RELEASED:
        return _deny("not_released")
    if grant.max_classification not in CLASSIFICATION_RANK:
        return _deny("no_ceiling")
    if artifact_classification not in CLASSIFICATION_RANK:
        return _deny("unclassified")
    if (
        CLASSIFICATION_RANK[artifact_classification]
        > CLASSIFICATION_RANK[grant.max_classification]
    ):
        return _deny("above_ceiling")
    return PreviewDecision(allowed=True, reason="allowed")


def preview_cache_key(
    *,
    tenant_id: str,
    session_id: str,
    artifact_path: str,
    content_sha256: str,
    purpose: PreviewPurpose,
) -> str:
    """Cache identity: a content change gives a new key, so stale bytes are unreachable."""
    material = "\x1f".join(
        [tenant_id, session_id, artifact_path, content_sha256, purpose.value]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
