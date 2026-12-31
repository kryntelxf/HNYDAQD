"""Unit tests for connector trust and destination authorization rules (pure)."""

from datetime import datetime, timedelta, timezone

import pytest

from hnydaqd.config import ClassificationLevel as L
from hnydaqd.policy.connector_trust import (
    CLASSIFICATION_ORDER,
    DestinationGrant,
    DestinationPurpose,
    DestinationRequest,
    effective_document_level,
    is_within,
    parse_level,
    resolve_document_level,
    resolve_trust,
    strictest,
    trusted_source_max,
)
from hnydaqd.policy.connector_trust import destination_permits as _destination_permits

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


def destination_permits(level: object, **kwargs: object) -> bool:
    """Call the pure check at a fixed clock so expiry tests are deterministic."""
    return _destination_permits(level, now=NOW, **kwargs)  # type: ignore[arg-type]


REQUEST = DestinationRequest(
    tenant_id="tenant_a",
    provider="openai",
    endpoint="https://api.openai.com/v1",
    purpose=DestinationPurpose.EMBEDDING,
)


def _grant(**overrides: object) -> DestinationGrant:
    values: dict[str, object] = {
        "tenant_id": "tenant_a",
        "provider": "openai",
        "endpoint": "https://api.openai.com/v1",
        "purpose": DestinationPurpose.EMBEDDING,
        "max_level": L.INTERNAL.value,
        "active": True,
        "expires_at": NOW + timedelta(days=30),
    }
    values.update(overrides)
    return DestinationGrant(**values)  # type: ignore[arg-type]


def test_order_is_explicit_and_total() -> None:
    assert CLASSIFICATION_ORDER == (
        L.PUBLIC,
        L.INTERNAL,
        L.CONFIDENTIAL,
        L.HIGHLY_CONFIDENTIAL,
        L.RAW_SECRET,
    )


def test_parse_level_is_exact() -> None:
    assert parse_level("INTERNAL") is L.INTERNAL
    assert parse_level(L.PUBLIC) is L.PUBLIC
    assert parse_level("internal") is None
    assert parse_level(" INTERNAL") is None
    assert parse_level("BOGUS") is None
    assert parse_level(None) is None
    assert parse_level(3) is None


def test_strictest_picks_most_restrictive() -> None:
    assert strictest("PUBLIC", "CONFIDENTIAL", "INTERNAL") is L.CONFIDENTIAL


def test_strictest_treats_missing_or_invalid_as_raw_secret() -> None:
    assert strictest("PUBLIC", None) is L.RAW_SECRET
    assert strictest("PUBLIC", "bogus") is L.RAW_SECRET
    assert strictest() is L.RAW_SECRET


def test_is_within_fails_closed_on_invalid_input() -> None:
    assert is_within("INTERNAL", "CONFIDENTIAL")
    assert not is_within("RAW_SECRET", "CONFIDENTIAL")
    assert not is_within("bogus", "RAW_SECRET")
    assert not is_within("INTERNAL", None)


def _doc(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "document_level": "PUBLIC",
        "trust_level": "INTERNAL",
        "ceiling_level": "CONFIDENTIAL",
        "trust_active": True,
        "source_type_matches": True,
    }
    values.update(overrides)
    return values


def test_no_trust_record_resolves_to_raw_secret() -> None:
    result = effective_document_level(**_doc(trust_active=False))  # type: ignore[arg-type]
    assert result is L.RAW_SECRET


def test_source_type_mismatch_resolves_to_raw_secret() -> None:
    result = effective_document_level(
        **_doc(source_type_matches=False)  # type: ignore[arg-type]
    )
    assert result is L.RAW_SECRET


def test_missing_document_level_never_becomes_public_from_trust() -> None:
    result = effective_document_level(**_doc(document_level=None))  # type: ignore[arg-type]
    assert result is L.RAW_SECRET


def test_trust_never_promotes_a_lower_document() -> None:
    result = effective_document_level(
        **_doc(document_level="PUBLIC", trust_level="INTERNAL")  # type: ignore[arg-type]
    )
    assert result is L.PUBLIC


def test_document_above_trusted_maximum_resolves_to_raw_secret() -> None:
    result = effective_document_level(
        **_doc(document_level="CONFIDENTIAL", trust_level="INTERNAL")  # type: ignore[arg-type]
    )
    assert result is L.RAW_SECRET


def test_server_ceiling_limits_trust() -> None:
    result = effective_document_level(
        **_doc(trust_level="CONFIDENTIAL", ceiling_level="INTERNAL")  # type: ignore[arg-type]
    )
    assert result is L.RAW_SECRET


def test_invalid_ceiling_or_trust_resolves_to_raw_secret() -> None:
    assert (
        effective_document_level(**_doc(ceiling_level="bogus")) is L.RAW_SECRET  # type: ignore[arg-type]
    )
    assert (
        effective_document_level(**_doc(trust_level=None)) is L.RAW_SECRET  # type: ignore[arg-type]
    )


def test_destination_permits_when_all_checks_pass() -> None:
    assert destination_permits(
        "INTERNAL",
        request=REQUEST,
        grant=_grant(),
        provider_clearance="INTERNAL",
    )


def test_missing_destination_authorization_denies() -> None:
    assert not destination_permits(
        "PUBLIC", request=REQUEST, grant=None, provider_clearance="INTERNAL"
    )


def test_revoked_destination_authorization_denies() -> None:
    assert not destination_permits(
        "PUBLIC",
        request=REQUEST,
        grant=_grant(active=False),
        provider_clearance="INTERNAL",
    )


@pytest.mark.parametrize(
    "override",
    [
        {"tenant_id": "tenant_b"},
        {"provider": "anthropic"},
        {"endpoint": "https://other.example/v1"},
        {"purpose": DestinationPurpose.GENERATION},
    ],
)
def test_wrong_tenant_provider_endpoint_or_purpose_denies(
    override: dict[str, object],
) -> None:
    assert not destination_permits(
        "PUBLIC",
        request=REQUEST,
        grant=_grant(**override),
        provider_clearance="INTERNAL",
    )


def test_level_above_grant_maximum_denies() -> None:
    assert not destination_permits(
        "CONFIDENTIAL",
        request=REQUEST,
        grant=_grant(max_level="INTERNAL"),
        provider_clearance="CONFIDENTIAL",
    )


def test_level_above_provider_clearance_denies_even_with_grant() -> None:
    assert not destination_permits(
        "CONFIDENTIAL",
        request=REQUEST,
        grant=_grant(max_level="CONFIDENTIAL"),
        provider_clearance="INTERNAL",
    )


def test_invalid_level_or_clearance_denies() -> None:
    assert not destination_permits(
        "bogus", request=REQUEST, grant=_grant(), provider_clearance="INTERNAL"
    )
    assert not destination_permits(
        "PUBLIC", request=REQUEST, grant=_grant(), provider_clearance=None
    )


def test_restricted_permission_values_are_the_three_sensitive_names() -> None:
    from hnydaqd.policy.connector_trust import RESTRICTED_PERMISSION_VALUES

    assert RESTRICTED_PERMISSION_VALUES == frozenset(
        {
            "hnydaqd.connector_trust.read",
            "hnydaqd.connector_trust.manage",
            "hnydaqd.destination_authorization.manage",
        }
    )


def test_restricted_values_in_reports_only_sensitive_names_sorted() -> None:
    from hnydaqd.policy.connector_trust import restricted_values_in

    assert restricted_values_in(
        [
            "basic",
            "hnydaqd.connector_trust.manage",
            "manage:connectors",
            "hnydaqd.connector_trust.read",
        ]
    ) == ["hnydaqd.connector_trust.manage", "hnydaqd.connector_trust.read"]
    assert restricted_values_in(["basic", "admin"]) == []


# --- Trust resolution and document resolution, boundary cases ----------------


def test_trusted_max_is_min_of_trust_and_ceiling_when_trust_fits() -> None:
    assert (
        trusted_source_max(trust_level="INTERNAL", ceiling_level="CONFIDENTIAL")
        is L.INTERNAL
    )
    assert (
        trusted_source_max(trust_level="INTERNAL", ceiling_level="INTERNAL")
        is L.INTERNAL
    )


def test_trust_above_ceiling_denies() -> None:
    assert (
        trusted_source_max(trust_level="CONFIDENTIAL", ceiling_level="INTERNAL") is None
    )


@pytest.mark.parametrize(
    ("trust", "ceiling"),
    [
        (None, "INTERNAL"),
        ("INTERNAL", None),
        ("bogus", "INTERNAL"),
        ("INTERNAL", "internal"),
    ],
)
def test_missing_or_invalid_trust_or_ceiling_denies(
    trust: object, ceiling: object
) -> None:
    assert trusted_source_max(trust_level=trust, ceiling_level=ceiling) is None


def test_resolve_trust_denies_without_active_or_matching_record() -> None:
    assert (
        resolve_trust(
            trust_level="INTERNAL",
            ceiling_level="INTERNAL",
            trust_active=False,
            source_type_matches=True,
        )
        is None
    )
    assert (
        resolve_trust(
            trust_level="INTERNAL",
            ceiling_level="INTERNAL",
            trust_active=True,
            source_type_matches=False,
        )
        is None
    )


@pytest.mark.parametrize(
    ("document", "trusted", "expected"),
    [
        ("PUBLIC", L.INTERNAL, L.PUBLIC),  # below the maximum: kept, not promoted
        ("INTERNAL", L.INTERNAL, L.INTERNAL),  # equal: kept
        ("CONFIDENTIAL", L.INTERNAL, L.RAW_SECRET),  # above: RAW_SECRET
        ("RAW_SECRET", L.RAW_SECRET, L.RAW_SECRET),
        (None, L.INTERNAL, L.RAW_SECRET),  # missing document level
        ("bogus", L.INTERNAL, L.RAW_SECRET),  # invalid document level
        ("PUBLIC", None, L.RAW_SECRET),  # trust denied
    ],
)
def test_document_resolution_boundaries(
    document: object, trusted: L | None, expected: L
) -> None:
    assert (
        resolve_document_level(document_level=document, trusted_max=trusted) is expected
    )


def test_trust_never_raises_document_classification_without_document_level() -> None:
    """A trusted source with no document classification must not default to INTERNAL."""
    result = effective_document_level(
        document_level=None,
        trust_level="PUBLIC",
        ceiling_level="PUBLIC",
        trust_active=True,
        source_type_matches=True,
    )
    assert result is L.RAW_SECRET


def test_grant_without_expiry_is_refused() -> None:
    assert not destination_permits(
        "PUBLIC",
        request=REQUEST,
        grant=_grant(expires_at=None),
        provider_clearance="INTERNAL",
    )


def test_grant_before_expiry_is_permitted() -> None:
    grant = _grant(expires_at=NOW + timedelta(seconds=1))
    assert destination_permits(
        "PUBLIC", request=REQUEST, grant=grant, provider_clearance="INTERNAL"
    )


@pytest.mark.parametrize("expires_at", [NOW, NOW - timedelta(days=1)])
def test_expired_grant_denies(expires_at: datetime) -> None:
    assert not destination_permits(
        "PUBLIC",
        request=REQUEST,
        grant=_grant(expires_at=expires_at),
        provider_clearance="INTERNAL",
    )


def test_naive_expiry_or_naive_clock_denies() -> None:
    naive = datetime(2030, 1, 1)
    assert not destination_permits(
        "PUBLIC",
        request=REQUEST,
        grant=_grant(expires_at=naive),
        provider_clearance="INTERNAL",
    )
    assert not _destination_permits(
        "PUBLIC",
        request=REQUEST,
        grant=_grant(expires_at=NOW + timedelta(days=1)),
        provider_clearance="INTERNAL",
        now=naive,
    )
