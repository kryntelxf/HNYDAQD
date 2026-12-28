"""Ed25519 approval signatures for provider trust (Stage C).

Spec: docs/hnydaqd/PROVIDER_TRUST_SPEC_PART1.md, section 6.

Isolated component. Production code does not import this module.
The application verifies signatures with public keys only. Signing happens outside the
application (spec section 6.11); approver private keys never enter this module.

Checks here are stateless. Challenge state transitions, two-approver closure,
unique constraints, and independence entries belong to Stage D.
Times are server time, passed in as timezone-aware datetimes.
Verification returns reason codes and never raises on wrong input types.
"""

import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN_TAG = "HNYDAQD-PROVIDER-APPROVAL-V1"
NONCE_BYTES = 32
ED25519_PUBLIC_KEY_BYTES = 32
ED25519_SIGNATURE_BYTES = 64
# Proposed challenge TTL (section 6.2). The final value is not set.
MAX_CHALLENGE_TTL = timedelta(minutes=15)
_FINGERPRINT_HASH = re.compile(r"[0-9a-f]{64}")


class ChallengeState(Enum):
    OPEN = "OPEN"
    ONE_SIGNED = "ONE_SIGNED"
    CLOSED_VERIFIED = "CLOSED_VERIFIED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"


_ACCEPTING_STATES: tuple[ChallengeState, ...] = (
    ChallengeState.OPEN,
    ChallengeState.ONE_SIGNED,
)


@dataclass(frozen=True)
class Challenge:
    challenge_id: str
    provider_id: str
    config_version: int
    fingerprint_hash: str
    requester_id: str
    issued_at: datetime
    expires_at: datetime
    challenge_nonce: bytes
    state: ChallengeState


@dataclass(frozen=True)
class KeyEntry:
    """One row of the public key register. The application reads it and never writes it."""

    approver_id: str
    key_id: str
    public_key: bytes
    valid_from: datetime
    valid_to: datetime
    revoked_at: datetime | None


@dataclass(frozen=True)
class ApprovalPayload:
    """Signed fields (section 6.3). No device time is part of the payload."""

    challenge_id: str
    challenge_nonce: bytes
    fingerprint_hash: str
    provider_id: str
    config_version: int
    approver_id: str
    key_id: str


@dataclass(frozen=True)
class SignedApproval:
    domain_tag: str
    payload: ApprovalPayload
    signature: bytes


@dataclass(frozen=True)
class VerifyContext:
    now: datetime
    current_fingerprint_hash: str
    current_config_version: int
    config_changer_id: str
    approver_independent_entry_active: bool


@dataclass(frozen=True)
class Verdict:
    reasons: tuple[str, ...]

    @property
    def valid(self) -> bool:
        return not self.reasons


def canonical_payload(payload: ApprovalPayload) -> bytes:
    """Return the V1 bytes that are signed: V1 tag, newline, sorted-key compact JSON.

    V1 has no requester_id. The V2 payload (spec 6.3) is not implemented.
    """
    body = json.dumps(
        {
            "challenge_id": payload.challenge_id,
            "challenge_nonce": payload.challenge_nonce.hex(),
            "fingerprint_hash": payload.fingerprint_hash,
            "provider_id": payload.provider_id,
            "config_version": payload.config_version,
            "approver_id": payload.approver_id,
            "key_id": payload.key_id,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return DOMAIN_TAG.encode("ascii") + b"\n" + body.encode("utf-8")


def new_challenge_nonce() -> bytes:
    return secrets.token_bytes(NONCE_BYTES)


def _is_aware(value: object) -> bool:
    return isinstance(value, datetime) and value.utcoffset() is not None


def validate_nonce(nonce: object) -> tuple[str, ...]:
    if not isinstance(nonce, bytes):
        return ("nonce_type_invalid",)
    if len(nonce) != NONCE_BYTES:
        return ("nonce_length_invalid",)
    return ()


def validate_challenge_window(issued_at: object, expires_at: object) -> tuple[str, ...]:
    if not (isinstance(issued_at, datetime) and isinstance(expires_at, datetime)):
        return ("time_invalid",)
    if not (_is_aware(issued_at) and _is_aware(expires_at)):
        return ("time_invalid",)
    if expires_at <= issued_at:
        return ("challenge_window_empty",)
    if expires_at - issued_at > MAX_CHALLENGE_TTL:
        return ("ttl_exceeds_limit",)
    return ()


def _is_text(value: object) -> bool:
    return isinstance(value, str)


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_bool(value: object) -> bool:
    return type(value) is bool


def _type_failures(
    signed: SignedApproval, challenge: Challenge, key: KeyEntry, ctx: VerifyContext
) -> list[str]:
    failures: list[str] = []
    payload = signed.payload
    if not (
        _is_text(signed.domain_tag)
        and _is_text(payload.challenge_id)
        and isinstance(payload.challenge_nonce, bytes)
        and _is_text(payload.fingerprint_hash)
        and _is_text(payload.provider_id)
        and _is_int(payload.config_version)
        and _is_text(payload.approver_id)
        and _is_text(payload.key_id)
    ):
        failures.append("payload_type_invalid")
    if not isinstance(signed.signature, bytes):
        failures.append("signature_format_invalid")

    if not (
        _is_text(challenge.challenge_id)
        and _is_text(challenge.provider_id)
        and _is_int(challenge.config_version)
        and _is_text(challenge.fingerprint_hash)
        and _is_text(challenge.requester_id)
        and isinstance(challenge.challenge_nonce, bytes)
        and isinstance(challenge.state, ChallengeState)
    ):
        failures.append("challenge_type_invalid")

    if not (
        _is_text(key.approver_id)
        and _is_text(key.key_id)
        and isinstance(key.public_key, bytes)
    ):
        failures.append("key_type_invalid")

    if not (
        _is_text(ctx.current_fingerprint_hash)
        and _is_int(ctx.current_config_version)
        and _is_text(ctx.config_changer_id)
        and _is_bool(ctx.approver_independent_entry_active)
    ):
        failures.append("context_type_invalid")

    times = [
        challenge.issued_at,
        challenge.expires_at,
        key.valid_from,
        key.valid_to,
        ctx.now,
    ]
    if key.revoked_at is not None:
        times.append(key.revoked_at)
    if not all(_is_aware(value) for value in times):
        failures.append("time_invalid")
    return failures


def _verify_signature(
    public_key: bytes, signature: bytes, message: bytes
) -> tuple[str, ...]:
    if len(public_key) != ED25519_PUBLIC_KEY_BYTES:
        return ("public_key_invalid",)
    if len(signature) != ED25519_SIGNATURE_BYTES:
        return ("signature_format_invalid",)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (ValueError, InvalidSignature):
        return ("signature_invalid",)
    return ()


def _challenge_reasons(
    payload: ApprovalPayload, challenge: Challenge, ctx: VerifyContext
) -> list[str]:
    reasons: list[str] = []
    if challenge.state not in _ACCEPTING_STATES:
        reasons.append("challenge_state_not_open")
    if payload.challenge_id != challenge.challenge_id:
        reasons.append("challenge_id_mismatch")
    reasons.extend(validate_nonce(challenge.challenge_nonce))
    if payload.challenge_nonce != challenge.challenge_nonce:
        reasons.append("nonce_mismatch")
    if payload.provider_id != challenge.provider_id:
        reasons.append("provider_id_mismatch")
    if not _FINGERPRINT_HASH.fullmatch(payload.fingerprint_hash):
        reasons.append("fingerprint_format_invalid")
    if (
        payload.fingerprint_hash != challenge.fingerprint_hash
        or payload.fingerprint_hash != ctx.current_fingerprint_hash
    ):
        reasons.append("fingerprint_mismatch")
    if (
        payload.config_version != challenge.config_version
        or payload.config_version != ctx.current_config_version
    ):
        reasons.append("config_version_mismatch")
    if ctx.now >= challenge.expires_at:
        reasons.append("challenge_expired")
    elif ctx.now < challenge.issued_at:
        reasons.append("challenge_not_yet_valid")
    return reasons


def _key_reasons(
    payload: ApprovalPayload, challenge: Challenge, key: KeyEntry, ctx: VerifyContext
) -> list[str]:
    reasons: list[str] = []
    if key.key_id != payload.key_id:
        reasons.append("key_id_mismatch")
    if key.approver_id != payload.approver_id:
        reasons.append("approver_binding_mismatch")
    if not (key.valid_from <= ctx.now < key.valid_to):
        reasons.append("key_not_active")
    if key.revoked_at is not None:
        reasons.append("key_revoked")
    if payload.approver_id == challenge.requester_id:
        reasons.append("approver_is_requester")
    if payload.approver_id == ctx.config_changer_id:
        reasons.append("approver_is_config_changer")
    if not ctx.approver_independent_entry_active:
        reasons.append("independence_entry_inactive")
    return reasons


def verify_approval(
    signed: object, challenge: object, key: object, ctx: object
) -> Verdict:
    """Check one approval signature against section 6.6. Fail-closed: any reason rejects."""
    if not (
        isinstance(signed, SignedApproval)
        and isinstance(signed.payload, ApprovalPayload)
    ):
        return Verdict(("payload_type_invalid",))
    if not isinstance(challenge, Challenge):
        return Verdict(("challenge_type_invalid",))
    if not isinstance(key, KeyEntry):
        return Verdict(("key_type_invalid",))
    if not isinstance(ctx, VerifyContext):
        return Verdict(("context_type_invalid",))

    failures = _type_failures(signed, challenge, key, ctx)
    if failures:
        return Verdict(tuple(failures))

    payload = signed.payload
    reasons: list[str] = []
    if signed.domain_tag != DOMAIN_TAG:
        reasons.append("domain_tag_invalid")
    reasons.extend(_challenge_reasons(payload, challenge, ctx))
    reasons.extend(_key_reasons(payload, challenge, key, ctx))
    reasons.extend(
        _verify_signature(key.public_key, signed.signature, canonical_payload(payload))
    )
    return Verdict(tuple(reasons))
