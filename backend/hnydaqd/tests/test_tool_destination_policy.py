"""Destination grants for external tools (pure tests, synthetic data only).

The checks use destination_permits, the same function as connector destinations,
with purpose TOOL. Each test names one way a grant can fail. A grant that passes
must match tenant, provider, endpoint, purpose, level, and clearance together.
"""

from datetime import datetime, timedelta, timezone

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import (
    DestinationGrant,
    DestinationPurpose,
    DestinationRequest,
)
from hnydaqd.policy.connector_trust import destination_permits as _destination_permits
from hnydaqd.policy.egress import tool_egress_ceiling
from hnydaqd.policy.tool_destination import (
    TOOL_PROVIDER_CLEARANCE,
    make_tool_destination,
)

TENANT = "tenant-a"
PROVIDER = "mcp"
ENDPOINT = "https://mcp.example.test/sse"


def _request(**overrides: object) -> DestinationRequest:
    values: dict[str, object] = {
        "tenant_id": TENANT,
        "provider": PROVIDER,
        "endpoint": ENDPOINT,
        "purpose": DestinationPurpose.TOOL,
    }
    values.update(overrides)
    return DestinationRequest(**values)  # type: ignore[arg-type]


def _grant(**overrides: object) -> DestinationGrant:
    values: dict[str, object] = {
        "tenant_id": TENANT,
        "provider": PROVIDER,
        "endpoint": ENDPOINT,
        "purpose": DestinationPurpose.TOOL,
        "max_level": ClassificationLevel.INTERNAL.value,
        "active": True,
        "expires_at": NOW + timedelta(days=30),
    }
    values.update(overrides)
    return DestinationGrant(**values)  # type: ignore[arg-type]


NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


def destination_permits(level: object, **kwargs: object) -> bool:
    """Call the pure check at a fixed clock so expiry is deterministic."""
    return _destination_permits(level, now=NOW, **kwargs)  # type: ignore[arg-type]


def _permits(
    grant: DestinationGrant | None,
    *,
    level: ClassificationLevel = ClassificationLevel.INTERNAL,
    request: DestinationRequest | None = None,
) -> bool:
    return destination_permits(
        level.value,
        request=request or _request(),
        grant=grant,
        provider_clearance=TOOL_PROVIDER_CLEARANCE.value,
    )


@pytest.mark.parametrize("expires_at", [NOW, NOW - timedelta(seconds=1)])
def test_expired_tool_grant_denies(expires_at: datetime) -> None:
    assert _permits(_grant(expires_at=expires_at)) is False


def test_tool_grant_without_expiry_is_refused() -> None:
    assert _permits(_grant(expires_at=None)) is False


def test_unexpired_tool_grant_permits() -> None:
    assert _permits(_grant(expires_at=NOW + timedelta(seconds=1))) is True


# Approved, denied, missing, revoked, and cross-tenant decisions.


def test_approved_grant_for_matching_destination_permits() -> None:
    assert _permits(_grant()) is True


def test_missing_grant_denies() -> None:
    assert _permits(None) is False


def test_revoked_grant_denies() -> None:
    assert _permits(_grant(active=False)) is False


def test_grant_from_another_tenant_denies() -> None:
    assert _permits(_grant(tenant_id="tenant-b")) is False


def test_request_from_another_tenant_denies_even_with_same_endpoint() -> None:
    assert _permits(_grant(), request=_request(tenant_id="tenant-b")) is False


def test_different_endpoint_denies() -> None:
    assert _permits(_grant(endpoint="https://other.example.test/sse")) is False


def test_different_provider_name_denies() -> None:
    assert _permits(_grant(provider="openapi")) is False


def test_generation_grant_never_covers_a_tool() -> None:
    assert _permits(_grant(purpose=DestinationPurpose.GENERATION)) is False


def test_embedding_grant_never_covers_a_tool() -> None:
    assert _permits(_grant(purpose=DestinationPurpose.EMBEDDING)) is False


def test_level_above_grant_maximum_denies() -> None:
    grant = _grant(max_level=ClassificationLevel.PUBLIC.value)
    assert _permits(grant, level=ClassificationLevel.INTERNAL) is False


def test_protected_level_denies_even_with_a_raw_grant() -> None:
    # A grant cannot lift the tool clearance. Protected context never leaves.
    grant = _grant(max_level=ClassificationLevel.RAW_SECRET.value)
    assert _permits(grant, level=ClassificationLevel.CONFIDENTIAL) is False
    assert _permits(grant, level=ClassificationLevel.RAW_SECRET) is False


def test_unknown_level_denies() -> None:
    assert (
        destination_permits(
            "NOT_A_LEVEL",
            request=_request(),
            grant=_grant(),
            provider_clearance=TOOL_PROVIDER_CLEARANCE.value,
        )
        is False
    )


# Names and labels grant nothing.


@pytest.mark.parametrize("provider", ["ollama", "ollama_chat", "lm_studio", "openai"])
def test_provider_name_alone_never_authorizes(provider: str) -> None:
    request = _request(provider=provider)
    assert _permits(None, request=request) is False


def test_restricted_llm_ceiling_is_refused_even_with_a_grant() -> None:
    # Ollama keeps a RAW ceiling for tool egress. The grant cannot lift it.
    level = tool_egress_ceiling("ollama")
    assert level == ClassificationLevel.RAW_SECRET
    assert _permits(_grant(max_level="RAW_SECRET"), level=level) is False


# Destination identity.


@pytest.mark.parametrize("provider", [None, "", "   "])
def test_missing_provider_gives_no_destination(provider: str | None) -> None:
    assert make_tool_destination(provider, ENDPOINT) is None


@pytest.mark.parametrize(
    "endpoint", [None, "", "  ", "https://a b.test", "https://x\n"]
)
def test_missing_or_malformed_endpoint_gives_no_destination(
    endpoint: str | None,
) -> None:
    assert make_tool_destination("mcp", endpoint) is None


def test_overlong_endpoint_gives_no_destination() -> None:
    assert make_tool_destination("mcp", "https://x.test/" + "a" * 512) is None


def test_overlong_provider_gives_no_destination() -> None:
    assert make_tool_destination("p" * 65, ENDPOINT) is None


def test_canonical_identity_is_kept() -> None:
    destination = make_tool_destination("mcp", ENDPOINT)
    assert destination is not None
    assert destination.provider == "mcp"
    assert destination.endpoint == ENDPOINT


@pytest.mark.parametrize("endpoint", [f" {ENDPOINT}", f"{ENDPOINT} "])
def test_padded_identity_is_refused_not_trimmed(endpoint: str) -> None:
    assert make_tool_destination("mcp", endpoint) is None
