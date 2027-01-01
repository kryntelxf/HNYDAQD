"""Trusted connector classification and destination authorization rules.

Pure functions only. No database or HTTP access. The lifecycle and the
permission checks live in onyx/db/hnydaqd_connector_trust.py.

Four concepts stay separate:
- Source trust: a server-assigned, revocable record that bounds the level a
  connector pair may hold.
- Document classification: a server-assigned level for one document.
- Provider clearance: the highest level a provider ceiling allows.
- Destination authorization: an explicit, active record that binds tenant,
  provider, endpoint, purpose, and maximum level.

Egress needs both provider clearance and destination authorization.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from hnydaqd.config import ClassificationLevel

# Total order, least to most restrictive. Compare levels only through rank().
CLASSIFICATION_ORDER: tuple[ClassificationLevel, ...] = (
    ClassificationLevel.PUBLIC,
    ClassificationLevel.INTERNAL,
    ClassificationLevel.CONFIDENTIAL,
    ClassificationLevel.HIGHLY_CONFIDENTIAL,
    ClassificationLevel.RAW_SECRET,
)

_RANK: dict[ClassificationLevel, int] = {
    level: index for index, level in enumerate(CLASSIFICATION_ORDER)
}


class DestinationPurpose(str, Enum):
    EMBEDDING = "embedding"
    GENERATION = "generation"
    # External tool transmission. A grant for another purpose never covers it.
    TOOL = "tool"
    # OAuth provider communication: token, refresh, registration, and metadata.
    # Credentials go to these endpoints, so a grant must cover RAW_SECRET. A TOOL
    # grant never covers them.
    OAUTH = "oauth"
    # Credentials sent to an MCP server (API keys, bearer tokens). Needs RAW_SECRET.
    # TOOL and OAUTH grants never cover it.
    CREDENTIAL = "credential"


# Sensitive permissions. They are never copied from group grants into the user
# column, never accepted by the group permission guard, and never honored by
# the HNYDAQD checks unless a row exists in hnydaqd_permission_assignment.
RESTRICTED_PERMISSION_VALUES: frozenset[str] = frozenset(
    {
        "hnydaqd.connector_trust.read",
        "hnydaqd.connector_trust.manage",
        "hnydaqd.destination_authorization.manage",
    }
)


def restricted_values_in(values: "list[str]") -> list[str]:
    """Return the restricted permission values found in values, sorted."""
    return sorted(value for value in values if value in RESTRICTED_PERMISSION_VALUES)


# Server-side ceiling per connector source type. A source with no entry cannot
# receive any trust record, so trust assignment fails closed. Operators set
# these values in code review, never through request data.
SOURCE_TRUST_CEILINGS: dict[str, ClassificationLevel] = {}


def ceiling_for(source_type: str) -> ClassificationLevel | None:
    return SOURCE_TRUST_CEILINGS.get(source_type)


def parse_level(raw: object) -> ClassificationLevel | None:
    """Return the level for an exact enum value, or None when missing or invalid.

    No case folding and no trimming: an unexpected spelling is invalid.
    """
    if isinstance(raw, ClassificationLevel):
        return raw
    if not isinstance(raw, str):
        return None
    try:
        return ClassificationLevel(raw)
    except ValueError:
        return None


def strictest(*levels: object) -> ClassificationLevel:
    """Return the most restrictive level.

    A missing or invalid level counts as RAW_SECRET. No levels also gives
    RAW_SECRET, so an empty input fails closed.
    """
    if not levels:
        return ClassificationLevel.RAW_SECRET
    resolved: list[ClassificationLevel] = []
    for raw in levels:
        level = parse_level(raw)
        resolved.append(level if level is not None else ClassificationLevel.RAW_SECRET)
    return max(resolved, key=_RANK.__getitem__)


def is_within(level: object, bound: object) -> bool:
    """True when both values parse and level is not stricter than bound."""
    parsed_level = parse_level(level)
    parsed_bound = parse_level(bound)
    if parsed_level is None or parsed_bound is None:
        return False
    return _RANK[parsed_level] <= _RANK[parsed_bound]


def trusted_source_max(
    *, trust_level: object, ceiling_level: object
) -> ClassificationLevel | None:
    """Return min(trust_record.max_level, server ceiling), or None (deny).

    Trust above the server ceiling is a conflict, so it denies. Missing or
    invalid inputs deny. This is trust resolution only. It does not read any
    document.
    """
    trust = parse_level(trust_level)
    ceiling = parse_level(ceiling_level)
    if trust is None or ceiling is None:
        return None
    if _RANK[trust] > _RANK[ceiling]:
        return None
    return min(trust, ceiling, key=_RANK.__getitem__)


def resolve_trust(
    *,
    trust_level: object,
    ceiling_level: object,
    trust_active: bool,
    source_type_matches: bool,
) -> ClassificationLevel | None:
    """Trust resolution. Returns the trusted source maximum, or None to deny.

    None covers: no active trust record, a source type mismatch, a missing or
    invalid trust level, a missing or invalid ceiling, and trust above ceiling.
    """
    if not trust_active or not source_type_matches:
        return None
    return trusted_source_max(trust_level=trust_level, ceiling_level=ceiling_level)


def resolve_document_level(
    *, document_level: object, trusted_max: ClassificationLevel | None
) -> ClassificationLevel:
    """Document classification resolution. Never promotes a document.

    - Missing or invalid document level: RAW_SECRET.
    - No trusted maximum (trust denied): RAW_SECRET.
    - Document above the trusted maximum: RAW_SECRET.
    - Otherwise the actual document level is kept, even when it is lower than
      the trusted maximum.
    """
    document = parse_level(document_level)
    if document is None or trusted_max is None:
        return ClassificationLevel.RAW_SECRET
    if _RANK[document] > _RANK[trusted_max]:
        return ClassificationLevel.RAW_SECRET
    return document


def effective_document_level(
    *,
    document_level: object,
    trust_level: object,
    ceiling_level: object,
    trust_active: bool,
    source_type_matches: bool,
) -> ClassificationLevel:
    """Compose trust resolution and document resolution.

    The two steps stay separate functions. A source trust record never raises
    or lowers a document's own classification.
    """
    trusted_max = resolve_trust(
        trust_level=trust_level,
        ceiling_level=ceiling_level,
        trust_active=trust_active,
        source_type_matches=source_type_matches,
    )
    return resolve_document_level(
        document_level=document_level, trusted_max=trusted_max
    )


@dataclass(frozen=True)
class DestinationRequest:
    tenant_id: str
    provider: str
    endpoint: str
    purpose: DestinationPurpose


@dataclass(frozen=True)
class DestinationGrant:
    tenant_id: str
    provider: str
    endpoint: str
    purpose: DestinationPurpose
    max_level: object
    active: bool
    expires_at: datetime | None = None


def destination_permits(
    level: object,
    *,
    request: DestinationRequest,
    grant: DestinationGrant | None,
    provider_clearance: object,
    now: datetime,
) -> bool:
    """Return True only when every check passes. Any doubt denies.

    Checks: the grant exists, is active and not expired at ``now``; tenant,
    provider, endpoint, and purpose all match; the level fits the grant maximum;
    the level fits the provider clearance. ``now`` must be timezone-aware.
    """
    if grant is None or not grant.active:
        return False
    # A grant without expiry is refused. Expiry is part of the grant contract.
    if grant.expires_at is None:
        return False
    if now.tzinfo is None or grant.expires_at.tzinfo is None:
        return False
    if now >= grant.expires_at:
        return False
    if (
        grant.tenant_id != request.tenant_id
        or grant.provider != request.provider
        or grant.endpoint != request.endpoint
        or grant.purpose != request.purpose
    ):
        return False
    if parse_level(level) is None:
        return False
    if not is_within(level, grant.max_level):
        return False
    return is_within(level, provider_clearance)
