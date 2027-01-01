"""Stage C tests: Ed25519 approval signatures (spec Part 1, section 6).

Keys are generated at test time and never stored in the repository.
"""

from dataclasses import fields, replace
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hnydaqd.providers.approval_signature import (
    DOMAIN_TAG,
    ApprovalPayload,
    Challenge,
    ChallengeState,
    KeyEntry,
    SignedApproval,
    VerifyContext,
    canonical_payload,
    new_challenge_nonce,
    validate_challenge_window,
    validate_nonce,
    verify_approval,
)


def sign_payload(private_key: Ed25519PrivateKey, payload: ApprovalPayload) -> bytes:
    """Test-only signer. Stands in for the external signing tool (spec section 6.11)."""
    return private_key.sign(canonical_payload(payload))


NOW = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
FINGERPRINT = "ab" * 32
NONCE = bytes(range(32))


class Fixture:
    def __init__(self) -> None:
        self.private_key = Ed25519PrivateKey.generate()
        self.challenge = Challenge(
            challenge_id="chg-1",
            provider_id="prov-1",
            config_version=3,
            fingerprint_hash=FINGERPRINT,
            requester_id="requester-1",
            issued_at=NOW - timedelta(minutes=1),
            expires_at=NOW + timedelta(minutes=10),
            challenge_nonce=NONCE,
            state=ChallengeState.OPEN,
        )
        self.payload = ApprovalPayload(
            challenge_id="chg-1",
            challenge_nonce=NONCE,
            fingerprint_hash=FINGERPRINT,
            provider_id="prov-1",
            config_version=3,
            approver_id="approver-1",
            key_id="key-1",
        )
        self.key = KeyEntry(
            approver_id="approver-1",
            key_id="key-1",
            public_key=self.private_key.public_key().public_bytes_raw(),
            valid_from=NOW - timedelta(days=1),
            valid_to=NOW + timedelta(days=1),
            revoked_at=None,
        )
        self.ctx = VerifyContext(
            now=NOW,
            current_fingerprint_hash=FINGERPRINT,
            current_config_version=3,
            config_changer_id="changer-1",
            approver_independent_entry_active=True,
        )

    def signed(self) -> SignedApproval:
        return SignedApproval(
            domain_tag=DOMAIN_TAG,
            payload=self.payload,
            signature=sign_payload(self.private_key, self.payload),
        )


def _verify(
    fx: Fixture,
    signed: object | None = None,
    challenge: object | None = None,
    key: object | None = None,
    ctx: object | None = None,
) -> tuple[str, ...]:
    result = verify_approval(
        signed if signed is not None else fx.signed(),
        challenge if challenge is not None else fx.challenge,
        key if key is not None else fx.key,
        ctx if ctx is not None else fx.ctx,
    )
    return result.reasons


def test_valid_signature_is_accepted() -> None:
    fx = Fixture()
    result = verify_approval(fx.signed(), fx.challenge, fx.key, fx.ctx)
    assert result.valid is True
    assert result.reasons == ()


def test_sign_and_verify_round_trip_uses_generated_key_only() -> None:
    fx = Fixture()
    signed = fx.signed()
    assert len(signed.signature) == 64
    assert verify_approval(signed, fx.challenge, fx.key, fx.ctx).valid


def test_payload_has_no_device_time_field() -> None:
    names = {field.name for field in fields(ApprovalPayload)}
    assert names == {
        "challenge_id",
        "challenge_nonce",
        "fingerprint_hash",
        "provider_id",
        "config_version",
        "approver_id",
        "key_id",
    }


def test_canonical_payload_starts_with_domain_tag() -> None:
    fx = Fixture()
    message = canonical_payload(fx.payload)
    assert message.startswith(DOMAIN_TAG.encode("ascii") + b"\n")


def test_wrong_domain_tag_in_signed_message_is_rejected() -> None:
    fx = Fixture()
    other = canonical_payload(fx.payload).replace(
        DOMAIN_TAG.encode("ascii"), b"HNYDAQD-OTHER-V1", 1
    )
    signed = SignedApproval(
        domain_tag="HNYDAQD-OTHER-V1",
        payload=fx.payload,
        signature=fx.private_key.sign(other),
    )
    reasons = _verify(fx, signed=signed)
    assert "domain_tag_invalid" in reasons
    assert "signature_invalid" in reasons


def test_signature_over_other_tag_is_rejected_with_correct_tag_field() -> None:
    # Isolates the signed bytes: the field says the right tag, the signature covers another tag.
    fx = Fixture()
    other = canonical_payload(fx.payload).replace(
        DOMAIN_TAG.encode("ascii"), b"HNYDAQD-OTHER-V1", 1
    )
    signed = SignedApproval(
        domain_tag=DOMAIN_TAG,
        payload=fx.payload,
        signature=fx.private_key.sign(other),
    )
    reasons = _verify(fx, signed=signed)
    assert "signature_invalid" in reasons
    assert "domain_tag_invalid" not in reasons


def test_wrong_domain_tag_field_alone_is_rejected() -> None:
    fx = Fixture()
    signed = replace(fx.signed(), domain_tag="HNYDAQD-OTHER-V1")
    assert "domain_tag_invalid" in _verify(fx, signed=signed)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("challenge_id", "chg-other"),
        ("challenge_nonce", bytes(32)),
        ("fingerprint_hash", "cd" * 32),
        ("provider_id", "prov-other"),
        ("config_version", 4),
        ("approver_id", "approver-other"),
        ("key_id", "key-other"),
    ],
)
def test_modified_payload_field_breaks_signature(field: str, value: object) -> None:
    fx = Fixture()
    signed = fx.signed()
    tampered = replace(
        signed,
        payload=replace(signed.payload, **{field: value}),  # type: ignore[arg-type]
    )
    assert "signature_invalid" in _verify(fx, signed=tampered)


def test_altered_signature_bytes_are_rejected() -> None:
    fx = Fixture()
    signed = fx.signed()
    flipped = bytes([signed.signature[0] ^ 0x01]) + signed.signature[1:]
    assert "signature_invalid" in _verify(fx, signed=replace(signed, signature=flipped))


def test_signature_from_other_key_is_rejected() -> None:
    fx = Fixture()
    other = Ed25519PrivateKey.generate()
    signed = replace(fx.signed(), signature=sign_payload(other, fx.payload))
    assert "signature_invalid" in _verify(fx, signed=signed)


def test_non_bytes_signature_is_rejected() -> None:
    fx = Fixture()
    signed = replace(fx.signed(), signature="not-bytes")  # type: ignore[arg-type]
    assert "signature_format_invalid" in _verify(fx, signed=signed)


def test_short_signature_is_rejected() -> None:
    fx = Fixture()
    signed = replace(fx.signed(), signature=b"\x00" * 10)
    assert "signature_format_invalid" in _verify(fx, signed=signed)


def test_challenge_expires_exactly_at_server_expiry_time() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, now=fx.challenge.expires_at)
    assert "challenge_expired" in _verify(fx, ctx=ctx)


def test_challenge_not_yet_valid_before_issue_time() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, now=fx.challenge.issued_at - timedelta(seconds=1))
    assert "challenge_not_yet_valid" in _verify(fx, ctx=ctx)


def test_device_clock_value_is_not_an_input() -> None:
    # Verification takes only server time in VerifyContext; no device time parameter exists.
    assert {field.name for field in fields(VerifyContext)} == {
        "now",
        "current_fingerprint_hash",
        "current_config_version",
        "config_changer_id",
        "approver_independent_entry_active",
    }


def test_key_not_yet_valid_is_rejected() -> None:
    fx = Fixture()
    key = replace(fx.key, valid_from=NOW + timedelta(seconds=1))
    assert "key_not_active" in _verify(fx, key=key)


def test_expired_key_is_rejected() -> None:
    fx = Fixture()
    key = replace(fx.key, valid_to=NOW)
    assert "key_not_active" in _verify(fx, key=key)


def test_revoked_key_is_rejected() -> None:
    fx = Fixture()
    key = replace(fx.key, revoked_at=NOW - timedelta(hours=1))
    assert "key_revoked" in _verify(fx, key=key)


def test_key_id_mismatch_is_rejected() -> None:
    fx = Fixture()
    key = replace(fx.key, key_id="key-other")
    assert "key_id_mismatch" in _verify(fx, key=key)


def test_approver_not_bound_to_key_is_rejected() -> None:
    fx = Fixture()
    key = replace(fx.key, approver_id="approver-other")
    assert "approver_binding_mismatch" in _verify(fx, key=key)


def test_malformed_public_key_length_is_rejected() -> None:
    fx = Fixture()
    key = replace(fx.key, public_key=b"\x01" * 31)
    assert "public_key_invalid" in _verify(fx, key=key)


def test_approver_who_is_requester_is_rejected() -> None:
    fx = Fixture()
    challenge = replace(fx.challenge, requester_id="approver-1")
    assert "approver_is_requester" in _verify(fx, challenge=challenge)


def test_approver_who_changed_config_is_rejected() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, config_changer_id="approver-1")
    assert "approver_is_config_changer" in _verify(fx, ctx=ctx)


def test_inactive_independence_entry_is_rejected() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, approver_independent_entry_active=False)
    assert "independence_entry_inactive" in _verify(fx, ctx=ctx)


def test_fingerprint_change_since_challenge_is_rejected() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, current_fingerprint_hash="cd" * 32)
    assert "fingerprint_mismatch" in _verify(fx, ctx=ctx)


def test_config_version_change_since_challenge_is_rejected() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, current_config_version=4)
    assert "config_version_mismatch" in _verify(fx, ctx=ctx)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("challenge_id", "chg-other", "challenge_id_mismatch"),
        ("fingerprint_hash", "cd" * 32, "fingerprint_mismatch"),
        ("config_version", 4, "config_version_mismatch"),
    ],
)
def test_challenge_side_binding_is_checked_on_its_own(
    field: str, value: object, reason: str
) -> None:
    # Only the challenge changes; the payload and current context still match each other.
    fx = Fixture()
    challenge = replace(fx.challenge, **{field: value})  # type: ignore[arg-type]
    assert reason in _verify(fx, challenge=challenge)


@pytest.mark.parametrize(
    "state",
    [ChallengeState.CLOSED_VERIFIED, ChallengeState.EXPIRED, ChallengeState.SUPERSEDED],
)
def test_challenge_not_open_rejects_signature(state: ChallengeState) -> None:
    fx = Fixture()
    challenge = replace(fx.challenge, state=state)
    assert "challenge_state_not_open" in _verify(fx, challenge=challenge)


def test_one_signed_challenge_still_accepts_second_signature() -> None:
    fx = Fixture()
    challenge = replace(fx.challenge, state=ChallengeState.ONE_SIGNED)
    assert verify_approval(fx.signed(), challenge, fx.key, fx.ctx).valid


def test_nonce_mismatch_is_rejected() -> None:
    fx = Fixture()
    payload = replace(fx.payload, challenge_nonce=bytes(range(1, 33)))
    signed = SignedApproval(DOMAIN_TAG, payload, sign_payload(fx.private_key, payload))
    assert "nonce_mismatch" in _verify(fx, signed=signed)


def test_wrong_length_nonce_on_challenge_is_rejected() -> None:
    fx = Fixture()
    short = b"\x07" * 31
    challenge = replace(fx.challenge, challenge_nonce=short)
    payload = replace(fx.payload, challenge_nonce=short)
    signed = SignedApproval(DOMAIN_TAG, payload, sign_payload(fx.private_key, payload))
    assert "nonce_length_invalid" in _verify(fx, signed=signed, challenge=challenge)


def test_provider_id_mismatch_is_rejected() -> None:
    fx = Fixture()
    challenge = replace(fx.challenge, provider_id="prov-other")
    assert "provider_id_mismatch" in _verify(fx, challenge=challenge)


def test_malformed_fingerprint_hash_is_rejected() -> None:
    fx = Fixture()
    payload = replace(fx.payload, fingerprint_hash="NOT-HEX")
    signed = SignedApproval(DOMAIN_TAG, payload, sign_payload(fx.private_key, payload))
    challenge = replace(fx.challenge, fingerprint_hash="NOT-HEX")
    ctx = replace(fx.ctx, current_fingerprint_hash="NOT-HEX")
    assert "fingerprint_format_invalid" in _verify(
        fx, signed=signed, challenge=challenge, ctx=ctx
    )


def test_naive_challenge_time_is_rejected_without_exception() -> None:
    fx = Fixture()
    challenge = replace(fx.challenge, expires_at=datetime(2026, 12, 28, 10, 0))
    assert "time_invalid" in _verify(fx, challenge=challenge)


def test_naive_server_time_is_rejected_without_exception() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, now=datetime(2026, 12, 28, 10, 0))
    assert "time_invalid" in _verify(fx, ctx=ctx)


def test_wrong_type_time_is_rejected_without_exception() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, now="2026-12-28T10:00:00+00:00")  # type: ignore[arg-type]
    assert "time_invalid" in _verify(fx, ctx=ctx)


def test_wrong_type_key_time_is_rejected_without_exception() -> None:
    fx = Fixture()
    key = replace(fx.key, valid_to=1_800_000_000)  # type: ignore[arg-type]
    assert "time_invalid" in _verify(fx, key=key)


def test_truthy_non_bool_independence_flag_is_rejected() -> None:
    fx = Fixture()
    ctx = replace(fx.ctx, approver_independent_entry_active="yes")  # type: ignore[arg-type]
    assert "context_type_invalid" in _verify(fx, ctx=ctx)


def test_wrong_input_object_types_are_rejected_without_exception() -> None:
    fx = Fixture()
    assert verify_approval("signed", fx.challenge, fx.key, fx.ctx).reasons == (
        "payload_type_invalid",
    )
    assert verify_approval(fx.signed(), None, fx.key, fx.ctx).reasons == (
        "challenge_type_invalid",
    )
    assert verify_approval(fx.signed(), fx.challenge, None, fx.ctx).reasons == (
        "key_type_invalid",
    )
    assert verify_approval(fx.signed(), fx.challenge, fx.key, None).reasons == (
        "context_type_invalid",
    )


def test_wrong_type_payload_config_version_is_rejected() -> None:
    fx = Fixture()
    payload = replace(fx.payload, config_version=True)
    signed = SignedApproval(DOMAIN_TAG, payload, b"\x00" * 64)
    assert "payload_type_invalid" in _verify(fx, signed=signed)


def test_new_challenge_nonce_is_32_random_bytes() -> None:
    first = new_challenge_nonce()
    second = new_challenge_nonce()
    assert len(first) == 32
    assert first != second
    assert validate_nonce(first) == ()


def test_validate_nonce_rejects_wrong_length_and_type() -> None:
    assert validate_nonce(b"\x00" * 31) == ("nonce_length_invalid",)
    assert validate_nonce("x" * 32) == ("nonce_type_invalid",)


def test_challenge_window_accepts_exactly_15_minutes() -> None:
    assert validate_challenge_window(NOW, NOW + timedelta(minutes=15)) == ()


def test_challenge_window_rejects_ttl_over_15_minutes() -> None:
    assert validate_challenge_window(NOW, NOW + timedelta(minutes=15, seconds=1)) == (
        "ttl_exceeds_limit",
    )


def test_challenge_window_rejects_empty_or_naive_windows() -> None:
    assert validate_challenge_window(NOW, NOW) == ("challenge_window_empty",)
    assert validate_challenge_window(datetime(2026, 1, 1), NOW) == ("time_invalid",)


def test_replay_is_accepted_statelessly_in_stage_c() -> None:
    # Stage C checks are stateless. Replay and two-approver uniqueness are enforced in Stage D.
    fx = Fixture()
    signed = fx.signed()
    assert verify_approval(signed, fx.challenge, fx.key, fx.ctx).valid
    assert verify_approval(signed, fx.challenge, fx.key, fx.ctx).valid


def test_v1_canonical_payload_is_not_v2_and_has_no_requester_id() -> None:
    # Stage C signs the V1 payload. It must not be mistaken for the V2 payload (spec 6.3).
    payload = ApprovalPayload(
        challenge_id="challenge-1",
        challenge_nonce=bytes(32),
        fingerprint_hash="a" * 64,
        provider_id="provider-1",
        config_version=1,
        approver_id="approver-a",
        key_id="key-a",
    )
    message = canonical_payload(payload)
    assert DOMAIN_TAG == "HNYDAQD-PROVIDER-APPROVAL-V1"
    assert message.startswith(b"HNYDAQD-PROVIDER-APPROVAL-V1\n")
    assert b"requester_id" not in message
    assert b"HNYDAQD-PROVIDER-APPROVAL-V2" not in message


def test_v1_canonical_payload_golden_vector() -> None:
    # Exact V1 bytes, written out by hand. Any change to the tag, field set, or encoding fails here.
    payload = ApprovalPayload(
        challenge_id="challenge-1",
        challenge_nonce=bytes(range(32)),
        fingerprint_hash="ab" * 32,
        provider_id="provider-1",
        config_version=1,
        approver_id="approver-a",
        key_id="key-a",
    )
    expected = (
        b"HNYDAQD-PROVIDER-APPROVAL-V1\n"
        b'{"approver_id":"approver-a","challenge_id":"challenge-1",'
        b'"challenge_nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",'
        b'"config_version":1,'
        b'"fingerprint_hash":"abababababababababababababababababababababababababababababababab",'
        b'"key_id":"key-a","provider_id":"provider-1"}'
    )
    assert canonical_payload(payload) == expected
    assert b"requester_id" not in expected
