"""Effective provider trust status, fail-closed (Stage 1B).

Isolated component. Nothing in production imports this module yet.
Rules: docs/hnydaqd/PROVIDER_TRUST_SPEC_PART1.md, sections 5.1, 5.2, 6.6 and 6.8.

Only one outcome grants PRIVATE: every check in evaluate_effective_status passes.
Any missing, stale, mistyped, inconsistent, or unverifiable input gives EXTERNAL.
Input types are checked at runtime. A plain string never equals an enum member
here, and a truthy non-bool never counts as a flag.

Limit: this module checks the structure of approval evidence. It does not verify
signatures (Stage C), two-approver closure (Stage D), or the external COMMIT
receipt (Stage E). Until those stages exist, nothing in production may depend
on this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from hnydaqd.providers.fingerprint import FINGERPRINT_VERSION
from hnydaqd.providers.router import ProviderType

# Maximum validity of a verification status, measured from issued_at (spec 5.2).
# Approved as a design direction. Not yet implemented in production.
MAX_VERIFICATION_VALIDITY = timedelta(days=30)


class VerificationStatus(Enum):
    UNVERIFIED = "UNVERIFIED"
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    REVERIFY_REQUIRED = "REVERIFY_REQUIRED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class CommitState(Enum):
    NONE = "NONE"
    ABORTED = "ABORTED"
    COMMIT_PENDING_EXTERNAL = "COMMIT_PENDING_EXTERNAL"
    COMMITTED_EXTERNAL = "COMMITTED_EXTERNAL"


@dataclass(frozen=True)
class ApproverEvidence:
    approver_id: str
    key_id: str
    register_entry_active: bool
    key_revoked: bool


@dataclass(frozen=True)
class ApprovalEvidence:
    challenge_closed: bool
    fingerprint: str
    config_version: int
    requester_id: str
    config_changer_id: str
    approvers: tuple[ApproverEvidence, ...]


@dataclass(frozen=True)
class VerificationSnapshot:
    status: VerificationStatus
    fingerprint: str
    fingerprint_version: str
    config_version: int
    issued_at: datetime
    expires_at: datetime
    commit_state: CommitState
    approval: ApprovalEvidence | None


@dataclass(frozen=True)
class EffectiveStatus:
    """Trust class of a provider. ProviderType is used here only for trust."""

    trust_class: ProviderType
    reasons: tuple[str, ...]


def _is_bool(value: object) -> bool:
    return type(value) is bool


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_text(value: object) -> bool:
    return type(value) is str


def _check_approver(
    entry: ApproverEvidence,
    requester_id: str,
    config_changer_id: str,
    reasons: list[str],
) -> None:
    if not (_is_text(entry.approver_id) and _is_text(entry.key_id)):
        reasons.append("approval_type_invalid")
        return
    if not entry.approver_id or not entry.key_id:
        reasons.append("identity_missing")
    if not (_is_bool(entry.register_entry_active) and _is_bool(entry.key_revoked)):
        reasons.append("bool_field_invalid")
        return
    if not entry.register_entry_active:
        reasons.append("register_entry_inactive")
    if entry.key_revoked:
        reasons.append("key_revoked")
    if entry.approver_id in (requester_id, config_changer_id):
        reasons.append("approver_is_requester_or_changer")


def _check_approval(
    approval: ApprovalEvidence,
    current_fingerprint: str,
    current_config_version: int,
    reasons: list[str],
) -> None:
    if not _is_bool(approval.challenge_closed):
        reasons.append("bool_field_invalid")
    elif not approval.challenge_closed:
        reasons.append("challenge_not_closed")

    if not _is_text(approval.fingerprint):
        reasons.append("approval_type_invalid")
    elif approval.fingerprint != current_fingerprint:
        reasons.append("approval_fingerprint_mismatch")

    if not _is_int(approval.config_version):
        reasons.append("approval_type_invalid")
    elif approval.config_version != current_config_version:
        reasons.append("approval_config_version_mismatch")

    if not (_is_text(approval.requester_id) and _is_text(approval.config_changer_id)):
        reasons.append("approval_type_invalid")
        return
    if not approval.requester_id or not approval.config_changer_id:
        reasons.append("identity_missing")

    if type(approval.approvers) is not tuple:
        reasons.append("approval_type_invalid")
        return
    if len(approval.approvers) != 2:
        reasons.append("approver_count_not_two")
        return
    if not all(type(entry) is ApproverEvidence for entry in approval.approvers):
        reasons.append("approval_type_invalid")
        return

    for entry in approval.approvers:
        _check_approver(
            entry, approval.requester_id, approval.config_changer_id, reasons
        )

    first, second = approval.approvers
    if not (_is_text(first.approver_id) and _is_text(second.approver_id)):
        return
    if first.approver_id == second.approver_id:
        reasons.append("approvers_not_distinct")
    if first.key_id == second.key_id:
        reasons.append("keys_not_distinct")


def _offset_status(value: datetime) -> str:
    """Return "ok", "naive", or "error" for the UTC offset of a datetime.

    tzinfo is caller-supplied code. Any exception from utcoffset() means the
    input is invalid, so the broad catch covers only this one call.
    """
    try:
        offset = value.utcoffset()
    except Exception:
        return "error"
    return "naive" if offset is None else "ok"


def _check_validity_window(
    snapshot: VerificationSnapshot,
    now: datetime,
    clock_ok: bool,
    reasons: list[str],
) -> None:
    issued = snapshot.issued_at
    if not isinstance(issued, datetime):
        reasons.append("issued_at_type_invalid")
        return
    issued_offset = _offset_status(issued)
    if issued_offset == "error":
        reasons.append("issued_at_timezone_error")
        return
    if issued_offset == "naive":
        reasons.append("issued_at_not_timezone_aware")
        return
    if not clock_ok:
        return
    if issued > now:
        reasons.append("issued_at_in_future")

    expires = snapshot.expires_at
    if not isinstance(expires, datetime) or _offset_status(expires) != "ok":
        return  # Already reported by the expiry checks.
    if expires <= issued:
        reasons.append("validity_window_empty")
    elif expires - issued > MAX_VERIFICATION_VALIDITY:
        reasons.append("validity_exceeds_limit")


def _check_snapshot(
    snapshot: VerificationSnapshot,
    current_fingerprint: str | None,
    current_config_version: int | None,
    now: datetime,
    clock_ok: bool,
    reasons: list[str],
) -> None:
    if type(snapshot.status) is not VerificationStatus:
        reasons.append("status_type_invalid")
    elif snapshot.status is not VerificationStatus.VERIFIED:
        reasons.append("status_not_verified")

    if not _is_text(snapshot.fingerprint_version):
        reasons.append("unknown_fingerprint_version")
    elif snapshot.fingerprint_version != FINGERPRINT_VERSION:
        reasons.append("unknown_fingerprint_version")

    if not _is_text(snapshot.fingerprint):
        reasons.append("fingerprint_type_invalid")
    elif (
        current_fingerprint is not None and snapshot.fingerprint != current_fingerprint
    ):
        reasons.append("fingerprint_mismatch")

    if not _is_int(snapshot.config_version):
        reasons.append("config_version_type_invalid")
    elif (
        current_config_version is not None
        and snapshot.config_version != current_config_version
    ):
        reasons.append("config_version_mismatch")

    expiry_offset = (
        _offset_status(snapshot.expires_at)
        if isinstance(snapshot.expires_at, datetime)
        else None
    )
    if expiry_offset is None:
        reasons.append("expiry_type_invalid")
    elif expiry_offset == "error":
        reasons.append("expiry_timezone_error")
    elif expiry_offset == "naive":
        reasons.append("expiry_not_timezone_aware")
    elif clock_ok and not now < snapshot.expires_at:
        reasons.append("expired")

    _check_validity_window(snapshot, now, clock_ok, reasons)

    if type(snapshot.commit_state) is not CommitState:
        reasons.append("commit_type_invalid")
    elif snapshot.commit_state is not CommitState.COMMITTED_EXTERNAL:
        reasons.append("commit_not_committed_external")

    if snapshot.approval is None:
        reasons.append("approval_missing")
    elif type(snapshot.approval) is not ApprovalEvidence:
        reasons.append("approval_type_invalid")
    elif current_fingerprint is not None and current_config_version is not None:
        _check_approval(
            snapshot.approval, current_fingerprint, current_config_version, reasons
        )


def evaluate_effective_status(
    snapshot: VerificationSnapshot | None,
    *,
    current_fingerprint: str | None,
    current_config_version: int | None,
    now: datetime,
) -> EffectiveStatus:
    """Return PRIVATE only when every check passes. Otherwise return EXTERNAL.

    current_fingerprint and current_config_version are None when the current
    configuration is invalid. now must be timezone-aware server time. Any value
    of the wrong type is treated as invalid and never raises.
    """
    reasons: list[str] = []

    clock_ok = False
    clock_offset = _offset_status(now) if isinstance(now, datetime) else None
    if clock_offset is None:
        reasons.append("clock_type_invalid")
    elif clock_offset == "error":
        reasons.append("clock_timezone_error")
    elif clock_offset == "naive":
        reasons.append("clock_not_timezone_aware")
    else:
        clock_ok = True

    fingerprint: str | None = None
    config_version: int | None = None
    if (
        type(current_fingerprint) is str
        and type(current_config_version) is int
        and current_config_version >= 1
    ):
        fingerprint = current_fingerprint
        config_version = current_config_version
    else:
        reasons.append("current_config_invalid")

    if snapshot is None:
        reasons.append("status_missing")
    elif type(snapshot) is not VerificationSnapshot:
        reasons.append("snapshot_type_invalid")
    else:
        _check_snapshot(snapshot, fingerprint, config_version, now, clock_ok, reasons)

    if reasons:
        return EffectiveStatus(
            trust_class=ProviderType.EXTERNAL, reasons=tuple(reasons)
        )
    return EffectiveStatus(trust_class=ProviderType.PRIVATE, reasons=())
