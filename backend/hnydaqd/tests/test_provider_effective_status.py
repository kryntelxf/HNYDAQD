from dataclasses import fields, replace
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

import pytest

from hnydaqd.providers.effective_status import (
    ApprovalEvidence,
    ApproverEvidence,
    CommitState,
    EffectiveStatus,
    VerificationSnapshot,
    VerificationStatus,
    evaluate_effective_status,
)
from hnydaqd.providers.fingerprint import FINGERPRINT_VERSION
from hnydaqd.providers.router import ProviderType

NOW = datetime(2026, 12, 28, 1, 0, tzinfo=UTC)
FP = "a" * 64
CV = 3


def _approver(approver_id: str, key_id: str) -> ApproverEvidence:
    return ApproverEvidence(
        approver_id=approver_id,
        key_id=key_id,
        register_entry_active=True,
        key_revoked=False,
    )


def _approval(**overrides: object) -> ApprovalEvidence:
    base = ApprovalEvidence(
        challenge_closed=True,
        fingerprint=FP,
        config_version=CV,
        requester_id="requester-1",
        config_changer_id="changer-1",
        approvers=(_approver("approver-a", "key-a"), _approver("approver-b", "key-b")),
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


def _with_first_approver(**changes: object) -> ApprovalEvidence:
    first = replace(_approver("approver-a", "key-a"), **changes)  # type: ignore[arg-type]
    return _approval(approvers=(first, _approver("approver-b", "key-b")))


def _snapshot(**overrides: object) -> VerificationSnapshot:
    base = VerificationSnapshot(
        status=VerificationStatus.VERIFIED,
        fingerprint=FP,
        fingerprint_version=FINGERPRINT_VERSION,
        config_version=CV,
        issued_at=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
        commit_state=CommitState.COMMITTED_EXTERNAL,
        approval=_approval(),
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


def _evaluate(
    snapshot: VerificationSnapshot | None,
    *,
    fingerprint: str | None = FP,
    config_version: int | None = CV,
    now: datetime = NOW,
) -> tuple[ProviderType, tuple[str, ...]]:
    result = evaluate_effective_status(
        snapshot,
        current_fingerprint=fingerprint,
        current_config_version=config_version,
        now=now,
    )
    return result.trust_class, result.reasons


def _evaluate_raw(
    snapshot: Any,
    *,
    fingerprint: Any = FP,
    config_version: Any = CV,
    now: Any = NOW,
) -> tuple[ProviderType, tuple[str, ...]]:
    # Deliberately untyped input: simulates a caller that passes the wrong type.
    result = evaluate_effective_status(
        snapshot,
        current_fingerprint=fingerprint,
        current_config_version=config_version,
        now=now,
    )
    return result.trust_class, result.reasons


# --- Positive -------------------------------------------------------------


def test_fully_valid_evidence_gives_private() -> None:
    trust_class, reasons = _evaluate(_snapshot())
    assert trust_class == ProviderType.PRIVATE
    assert reasons == ()


# --- Negative: each rule of section 5.1 and 6.8 --------------------------


@pytest.mark.parametrize(
    ("snapshot", "fingerprint", "config_version", "now", "expected_reason"),
    [
        (None, FP, CV, NOW, "status_missing"),
        (
            _snapshot(status=VerificationStatus.PENDING),
            FP,
            CV,
            NOW,
            "status_not_verified",
        ),
        (
            _snapshot(status=VerificationStatus.UNVERIFIED),
            FP,
            CV,
            NOW,
            "status_not_verified",
        ),
        (
            _snapshot(status=VerificationStatus.REVERIFY_REQUIRED),
            FP,
            CV,
            NOW,
            "status_not_verified",
        ),
        (
            _snapshot(status=VerificationStatus.EXPIRED),
            FP,
            CV,
            NOW,
            "status_not_verified",
        ),
        (
            _snapshot(status=VerificationStatus.REVOKED),
            FP,
            CV,
            NOW,
            "status_not_verified",
        ),
        (
            _snapshot(fingerprint_version="fp-v1"),
            FP,
            CV,
            NOW,
            "unknown_fingerprint_version",
        ),
        (
            _snapshot(fingerprint_version="fp-v3"),
            FP,
            CV,
            NOW,
            "unknown_fingerprint_version",
        ),
        (_snapshot(), "b" * 64, CV, NOW, "fingerprint_mismatch"),
        (_snapshot(), None, CV, NOW, "current_config_invalid"),
        (_snapshot(), FP, None, NOW, "current_config_invalid"),
        (_snapshot(config_version=CV - 1), FP, CV, NOW, "config_version_mismatch"),
        (_snapshot(expires_at=NOW), FP, CV, NOW, "expired"),
        (_snapshot(expires_at=NOW - timedelta(seconds=1)), FP, CV, NOW, "expired"),
        (
            _snapshot(commit_state=CommitState.COMMIT_PENDING_EXTERNAL),
            FP,
            CV,
            NOW,
            "commit_not_committed_external",
        ),
        (
            _snapshot(commit_state=CommitState.ABORTED),
            FP,
            CV,
            NOW,
            "commit_not_committed_external",
        ),
        (
            _snapshot(commit_state=CommitState.NONE),
            FP,
            CV,
            NOW,
            "commit_not_committed_external",
        ),
        (_snapshot(approval=None), FP, CV, NOW, "approval_missing"),
    ],
)
def test_each_failed_rule_gives_external(
    snapshot: VerificationSnapshot | None,
    fingerprint: str | None,
    config_version: int | None,
    now: datetime,
    expected_reason: str,
) -> None:
    trust_class, reasons = _evaluate(
        snapshot, fingerprint=fingerprint, config_version=config_version, now=now
    )
    assert trust_class == ProviderType.EXTERNAL
    assert expected_reason in reasons


def test_commit_pending_external_gives_external_even_with_everything_else_valid() -> (
    None
):
    snapshot = _snapshot(commit_state=CommitState.COMMIT_PENDING_EXTERNAL)
    trust_class, _ = _evaluate(snapshot)
    assert trust_class == ProviderType.EXTERNAL


def test_changed_config_version_invalidates_previously_valid_status() -> None:
    # The stored status was valid for version 3. The current config is version 4.
    trust_class, reasons = _evaluate(_snapshot(), config_version=CV + 1)
    assert trust_class == ProviderType.EXTERNAL
    assert "config_version_mismatch" in reasons


def test_changed_fingerprint_invalidates_previously_valid_status() -> None:
    trust_class, reasons = _evaluate(_snapshot(), fingerprint="c" * 64)
    assert trust_class == ProviderType.EXTERNAL
    assert "fingerprint_mismatch" in reasons


# --- Negative: approval evidence structure (rule 6.5 and 6.8) -----------


@pytest.mark.parametrize(
    ("approval", "expected_reason"),
    [
        (_approval(challenge_closed=False), "challenge_not_closed"),
        (_approval(fingerprint="d" * 64), "approval_fingerprint_mismatch"),
        (_approval(config_version=CV + 1), "approval_config_version_mismatch"),
        (
            _approval(approvers=(_approver("approver-a", "key-a"),)),
            "approver_count_not_two",
        ),
        (
            _approval(
                approvers=(
                    _approver("approver-a", "key-a"),
                    _approver("approver-b", "key-b"),
                    _approver("approver-c", "key-c"),
                )
            ),
            "approver_count_not_two",
        ),
        (
            _approval(
                approvers=(
                    _approver("approver-a", "key-a"),
                    _approver("approver-a", "key-b"),
                )
            ),
            "approvers_not_distinct",
        ),
        (
            _approval(
                approvers=(
                    _approver("approver-a", "key-a"),
                    _approver("approver-b", "key-a"),
                )
            ),
            "keys_not_distinct",
        ),
        (
            _approval(
                approvers=(
                    ApproverEvidence(
                        "approver-a",
                        "key-a",
                        register_entry_active=False,
                        key_revoked=False,
                    ),
                    _approver("approver-b", "key-b"),
                )
            ),
            "register_entry_inactive",
        ),
        (
            _approval(
                approvers=(
                    ApproverEvidence(
                        "approver-a",
                        "key-a",
                        register_entry_active=True,
                        key_revoked=True,
                    ),
                    _approver("approver-b", "key-b"),
                )
            ),
            "key_revoked",
        ),
        (
            _approval(
                approvers=(
                    _approver("requester-1", "key-a"),
                    _approver("approver-b", "key-b"),
                )
            ),
            "approver_is_requester_or_changer",
        ),
        (
            _approval(
                approvers=(
                    _approver("changer-1", "key-a"),
                    _approver("approver-b", "key-b"),
                )
            ),
            "approver_is_requester_or_changer",
        ),
        (_approval(requester_id=""), "identity_missing"),
        (
            _approval(
                approvers=(_approver("", "key-a"), _approver("approver-b", "key-b"))
            ),
            "identity_missing",
        ),
    ],
)
def test_invalid_approval_evidence_gives_external(
    approval: ApprovalEvidence, expected_reason: str
) -> None:
    trust_class, reasons = _evaluate(_snapshot(approval=approval))
    assert trust_class == ProviderType.EXTERNAL
    assert expected_reason in reasons


# --- Negative: plain strings never equal enum members (review finding 1) --


def test_plain_string_status_is_rejected_not_accepted_as_verified() -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(status="VERIFIED"))
    assert trust_class == ProviderType.EXTERNAL
    assert "status_type_invalid" in reasons


def test_plain_string_commit_state_is_rejected_not_accepted_as_committed() -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(commit_state="COMMITTED_EXTERNAL"))
    assert trust_class == ProviderType.EXTERNAL
    assert "commit_type_invalid" in reasons


@pytest.mark.parametrize("value", ["PENDING", None, 1])
def test_other_non_enum_status_values_are_rejected(value: object) -> None:
    trust_class, _ = _evaluate_raw(_snapshot(status=value))
    assert trust_class == ProviderType.EXTERNAL


# --- Negative: boolean fields must be real bool (review finding 2) ------


@pytest.mark.parametrize("value", ["yes", "True", "None", "", 1, 0, None])
def test_non_bool_challenge_closed_is_rejected(value: Any) -> None:
    approval = replace(_approval(), challenge_closed=value)
    trust_class, reasons = _evaluate_raw(_snapshot(approval=approval))
    assert trust_class == ProviderType.EXTERNAL
    assert "bool_field_invalid" in reasons


@pytest.mark.parametrize("value", ["yes", 1, 0, None, ""])
def test_non_bool_register_entry_active_is_rejected(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(
        _snapshot(approval=_with_first_approver(register_entry_active=value))
    )
    assert trust_class == ProviderType.EXTERNAL
    assert "bool_field_invalid" in reasons


@pytest.mark.parametrize("value", ["", "no", 0, None])
def test_non_bool_key_revoked_is_rejected_not_treated_as_not_revoked(
    value: Any,
) -> None:
    # A falsy non-bool such as "" must not count as "not revoked".
    trust_class, reasons = _evaluate_raw(
        _snapshot(approval=_with_first_approver(key_revoked=value))
    )
    assert trust_class == ProviderType.EXTERNAL
    assert "bool_field_invalid" in reasons


def test_config_version_bool_is_rejected_even_though_true_equals_one() -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(config_version=True))
    assert trust_class == ProviderType.EXTERNAL
    assert "config_version_type_invalid" in reasons


def test_bool_current_config_version_is_treated_as_invalid() -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(), config_version=True)
    assert trust_class == ProviderType.EXTERNAL
    assert "current_config_invalid" in reasons


# --- Negative: structural types of the evidence -------------------------


def test_approvers_as_list_instead_of_tuple_is_rejected() -> None:
    approval = replace(
        _approval(),
        approvers=[_approver("approver-a", "key-a"), _approver("approver-b", "key-b")],  # type: ignore[arg-type]
    )
    trust_class, reasons = _evaluate_raw(_snapshot(approval=approval))
    assert trust_class == ProviderType.EXTERNAL
    assert "approval_type_invalid" in reasons


def test_approver_entry_of_wrong_type_is_rejected() -> None:
    fake = {"approver_id": "approver-a", "key_id": "key-a"}
    approval = _approval(approvers=(fake, _approver("approver-b", "key-b")))
    trust_class, reasons = _evaluate_raw(_snapshot(approval=approval))
    assert trust_class == ProviderType.EXTERNAL
    assert "approval_type_invalid" in reasons


@pytest.mark.parametrize("value", [{"challenge_closed": True}, "approval", True])
def test_approval_of_wrong_type_is_rejected(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(approval=value))
    assert trust_class == ProviderType.EXTERNAL
    assert "approval_type_invalid" in reasons


@pytest.mark.parametrize("value", [123, None, b"a" * 64])
def test_snapshot_fingerprint_of_wrong_type_is_rejected(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(fingerprint=value))
    assert trust_class == ProviderType.EXTERNAL
    assert "fingerprint_type_invalid" in reasons


@pytest.mark.parametrize("value", [123, None, ("fp-v1",)])
def test_current_fingerprint_of_wrong_type_is_treated_as_invalid(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(), fingerprint=value)
    assert trust_class == ProviderType.EXTERNAL
    assert "current_config_invalid" in reasons


@pytest.mark.parametrize("value", [{"status": "VERIFIED"}, "snapshot", 1])
def test_snapshot_of_wrong_type_is_rejected(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(value)
    assert trust_class == ProviderType.EXTERNAL
    assert "snapshot_type_invalid" in reasons


# --- Negative: time values of the wrong type (review finding 3) ----------


@pytest.mark.parametrize(
    "value", ["2099-01-01T00:00:00+00:00", 0, None, NOW.timestamp()]
)
def test_wrong_type_expiry_gives_external_without_raising(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(expires_at=value))
    assert trust_class == ProviderType.EXTERNAL
    assert "expiry_type_invalid" in reasons


@pytest.mark.parametrize(
    "value", ["2026-12-28T01:00:00+00:00", 0, None, NOW.timestamp()]
)
def test_wrong_type_clock_gives_external_without_raising(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(), now=value)
    assert trust_class == ProviderType.EXTERNAL
    assert "clock_type_invalid" in reasons


def test_wrong_type_clock_with_wrong_type_expiry_still_gives_external() -> None:
    trust_class, _ = _evaluate_raw(_snapshot(expires_at="2099-01-01"), now="2026-12-28")
    assert trust_class == ProviderType.EXTERNAL


# --- Negative: time boundaries and naive datetimes ----------------------


def test_expiry_exactly_at_now_is_expired() -> None:
    trust_class, reasons = _evaluate(_snapshot(expires_at=NOW))
    assert trust_class == ProviderType.EXTERNAL
    assert "expired" in reasons


def test_naive_server_time_gives_external() -> None:
    trust_class, reasons = _evaluate(_snapshot(), now=datetime(2026, 12, 28, 1, 0))
    assert trust_class == ProviderType.EXTERNAL
    assert "clock_not_timezone_aware" in reasons


def test_naive_expiry_gives_external_without_raising() -> None:
    naive_expiry = datetime(2026, 12, 29, 1, 0)
    trust_class, reasons = _evaluate(_snapshot(expires_at=naive_expiry))
    assert trust_class == ProviderType.EXTERNAL
    assert "expiry_not_timezone_aware" in reasons


def test_missing_snapshot_and_invalid_config_together_report_every_reason() -> None:
    trust_class, reasons = _evaluate(None, fingerprint=None, config_version=None)
    assert trust_class == ProviderType.EXTERNAL
    assert "status_missing" in reasons
    assert "current_config_invalid" in reasons


# --- Negative: no name or environment path to PRIVATE --------------------


def test_private_environment_list_does_not_grant_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama,lm_studio")
    trust_class, reasons = _evaluate(None)
    assert trust_class == ProviderType.EXTERNAL
    assert reasons


def test_private_environment_list_does_not_override_failed_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    trust_class, _ = _evaluate(_snapshot(commit_state=CommitState.NONE))
    assert trust_class == ProviderType.EXTERNAL


def test_only_two_outcomes_are_possible() -> None:
    results = {
        _evaluate(_snapshot())[0],
        _evaluate(None)[0],
    }
    assert results == {ProviderType.PRIVATE, ProviderType.EXTERNAL}


def test_effective_status_names_its_field_trust_class() -> None:
    # The field holds a trust class, not a provider identity (review decision).
    assert {field.name for field in fields(EffectiveStatus)} == {
        "trust_class",
        "reasons",
    }


def test_provider_identity_name_cannot_be_used_as_a_trust_class_outcome() -> None:
    # A provider kind such as "ollama" carries no trust. Only verified evidence does.
    trust_class, reasons = _evaluate_raw(_snapshot(commit_state="ollama"))
    assert trust_class == ProviderType.EXTERNAL
    assert reasons


# --- Validity window: issued_at (server time) and the 30-day maximum (5.2) --


def test_issued_at_equal_to_now_is_accepted() -> None:
    # Boundary: issued_at > now is rejected; issued_at == now is not.
    trust_class, reasons = _evaluate(_snapshot(issued_at=NOW))
    assert trust_class == ProviderType.PRIVATE
    assert reasons == ()


def test_issued_at_in_the_future_gives_external() -> None:
    trust_class, reasons = _evaluate(_snapshot(issued_at=NOW + timedelta(seconds=1)))
    assert trust_class == ProviderType.EXTERNAL
    assert "issued_at_in_future" in reasons


def test_validity_of_exactly_thirty_days_is_accepted() -> None:
    issued = NOW - timedelta(days=1)
    trust_class, reasons = _evaluate(
        _snapshot(issued_at=issued, expires_at=issued + timedelta(days=30))
    )
    assert trust_class == ProviderType.PRIVATE
    assert reasons == ()


def test_validity_beyond_thirty_days_by_one_second_gives_external() -> None:
    issued = NOW - timedelta(days=1)
    trust_class, reasons = _evaluate(
        _snapshot(
            issued_at=issued,
            expires_at=issued + timedelta(days=30, seconds=1),
        )
    )
    assert trust_class == ProviderType.EXTERNAL
    assert "validity_exceeds_limit" in reasons


def test_expires_at_not_after_issued_at_gives_external() -> None:
    trust_class, reasons = _evaluate(
        _snapshot(issued_at=NOW - timedelta(days=1), expires_at=NOW - timedelta(days=1))
    )
    assert trust_class == ProviderType.EXTERNAL
    assert "validity_window_empty" in reasons


@pytest.mark.parametrize(
    "value", ["2026-12-27T01:00:00+00:00", 0, None, NOW.timestamp()]
)
def test_wrong_type_issued_at_gives_external_without_raising(value: Any) -> None:
    trust_class, reasons = _evaluate_raw(_snapshot(issued_at=value))
    assert trust_class == ProviderType.EXTERNAL
    assert "issued_at_type_invalid" in reasons


def test_naive_issued_at_gives_external_without_raising() -> None:
    trust_class, reasons = _evaluate(_snapshot(issued_at=datetime(2026, 12, 27, 1, 0)))
    assert trust_class == ProviderType.EXTERNAL
    assert "issued_at_not_timezone_aware" in reasons


# --- Broken tzinfo: caller-supplied code must never escape as an exception ---


class _RaisingTzinfo(tzinfo):
    def __init__(self, error: Exception) -> None:
        self._error = error

    def utcoffset(self, _dt: datetime | None) -> timedelta | None:
        raise self._error

    def dst(self, _dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, _dt: datetime | None) -> str | None:
        return "broken"


class _OutOfRangeTzinfo(tzinfo):
    def utcoffset(self, _dt: datetime | None) -> timedelta | None:
        return timedelta(hours=25)  # datetime rejects offsets outside (-24h, 24h)

    def dst(self, _dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, _dt: datetime | None) -> str | None:
        return "out-of-range"


_BROKEN_TZ = [
    _RaisingTzinfo(RuntimeError("boom")),
    _OutOfRangeTzinfo(),
]


@pytest.mark.parametrize("broken", _BROKEN_TZ)
def test_broken_tzinfo_on_issued_at_gives_external_without_raising(
    broken: tzinfo,
) -> None:
    issued = datetime(2026, 12, 27, 1, 0, tzinfo=broken)
    trust_class, reasons = _evaluate(_snapshot(issued_at=issued))
    assert trust_class == ProviderType.EXTERNAL
    assert "issued_at_timezone_error" in reasons


@pytest.mark.parametrize("broken", _BROKEN_TZ)
def test_broken_tzinfo_on_expires_at_gives_external_without_raising(
    broken: tzinfo,
) -> None:
    expires = datetime(2026, 12, 29, 1, 0, tzinfo=broken)
    trust_class, reasons = _evaluate(_snapshot(expires_at=expires))
    assert trust_class == ProviderType.EXTERNAL
    assert "expiry_timezone_error" in reasons


@pytest.mark.parametrize("broken", _BROKEN_TZ)
def test_broken_tzinfo_on_now_gives_external_without_raising(broken: tzinfo) -> None:
    now = datetime(2026, 12, 28, 1, 0, tzinfo=broken)
    trust_class, reasons = _evaluate(_snapshot(), now=now)
    assert trust_class == ProviderType.EXTERNAL
    assert "clock_timezone_error" in reasons


def test_broken_tzinfo_still_reports_other_reasons_and_is_not_private() -> None:
    # Fail-closed: a broken clock never leads to PRIVATE, even with valid evidence.
    broken = _RaisingTzinfo(RuntimeError("boom"))
    trust_class, _ = _evaluate(
        _snapshot(), now=datetime(2026, 12, 28, 1, 0, tzinfo=broken)
    )
    assert trust_class == ProviderType.EXTERNAL
