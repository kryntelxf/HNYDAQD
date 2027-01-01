"""LLM provider egress gate (SD-022). Pure decision plus request-scoped context.

Every call to an LLM provider must pass one decision before any payload is built or
sent. A call with no egress context is denied. Context lives in a ContextVar, so it
is per thread and per task, never shared on an LLM instance.

Decision inputs, all server-side:
- destination: provider and endpoint from the LLM configuration in use;
- tenant, purpose, and policy version from the egress context;
- the highest classification in the payload (`protection_class`);
- whether every message in the payload is RELEASED;
- whether provenance of the payload is trusted;
- a verified destination authorization, or None.

Configuration is not authorization. An environment variable that names a provider
is not a verified authorization record. No verified store exists yet, so
`find_destination_authorization` returns None.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
from typing import TypeVar

from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy.release_state import ReleaseStatus

POLICY_VERSION = "llm-egress-v1"

T = TypeVar("T")


class EgressPurpose(str, Enum):
    CHAT_COMPLETION = "CHAT_COMPLETION"
    STREAMING_COMPLETION = "STREAMING_COMPLETION"
    AGENT_EXECUTION = "AGENT_EXECUTION"
    AGENT_TOOL_CALL = "AGENT_TOOL_CALL"
    QUERY_EXPANSION = "QUERY_EXPANSION"
    QUERY_FILTER = "QUERY_FILTER"
    TIME_FILTER = "TIME_FILTER"
    NAMING = "NAMING"
    SUMMARIZATION = "SUMMARIZATION"
    COMPACTION = "COMPACTION"
    MEMORY = "MEMORY"
    UTILITY = "UTILITY"


@dataclass(frozen=True)
class LlmDestination:
    """Provider identity and endpoint of one LLM configuration."""

    provider: str
    endpoint: str | None


@dataclass(frozen=True)
class EgressContext:
    """Facts about one payload, set by trusted server code before the call."""

    tenant_id: str | None
    purpose: EgressPurpose
    destination: LlmDestination
    # Highest classification in the payload. None means unknown.
    protection_class: ClassificationLevel | None
    all_released: bool
    provenance_trusted: bool


@dataclass(frozen=True)
class DestinationAuthorization:
    """A verified record that lets one destination receive up to max_class.

    No production code creates these yet. The shape exists so that tests can prove
    the positive path, and so that a future verified store has one target.
    """

    provider: str
    endpoint: str
    tenant_id: str
    max_class: ClassificationLevel
    purposes: frozenset[EgressPurpose]
    policy_version: str


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reason: str


class LlmEgressDenied(Exception):
    """Raised before any payload is built or sent."""


_EGRESS_CONTEXT: ContextVar[EgressContext | None] = ContextVar(
    "hnydaqd_llm_egress_context", default=None
)


@contextmanager
def llm_egress_scope(context: EgressContext | None) -> Iterator[None]:
    """Attach a context, or explicitly none, to the current thread or task for a block.

    Passing None clears any outer context for the block, so nested scopes cannot widen it.
    """
    token = _EGRESS_CONTEXT.set(context)
    try:
        yield
    finally:
        _EGRESS_CONTEXT.reset(token)


def current_egress_context() -> EgressContext | None:
    return _EGRESS_CONTEXT.get()


def find_destination_authorization(
    destination: LlmDestination, tenant_id: str | None
) -> DestinationAuthorization | None:
    """Return a verified authorization for this destination and tenant, or None.

    No verified store exists. Do not read a provider name or an endpoint from the
    environment here: that is configuration, not authorization.
    """
    del destination, tenant_id
    return None


def decide_llm_egress(
    *,
    context: EgressContext | None,
    destination: LlmDestination,
    authorization: DestinationAuthorization | None,
) -> EgressDecision:
    """Decide one call. Every unknown or inconsistent input denies."""
    if context is None:
        return EgressDecision(False, "no egress context")
    if context.destination != destination:
        return EgressDecision(False, "context destination does not match transport")
    if not destination.endpoint:
        return EgressDecision(False, "destination endpoint is unknown")
    klass = context.protection_class
    if klass is None:
        return EgressDecision(False, "classification is unknown")
    if not context.all_released:
        return EgressDecision(False, "payload contains content that is not RELEASED")
    if not context.provenance_trusted:
        return EgressDecision(False, "provenance is not trusted")

    if klass is ClassificationLevel.PUBLIC and authorization is None:
        # Ordinary content needs trusted provenance, which the schema cannot prove yet
        # (SD-021). The check above already denied untrusted provenance.
        return EgressDecision(True, "PUBLIC content with trusted provenance")

    if authorization is None:
        return EgressDecision(
            False, f"{klass.value} needs a verified destination authorization"
        )
    if authorization.policy_version != POLICY_VERSION:
        return EgressDecision(False, "authorization policy version mismatch")
    if (authorization.provider, authorization.endpoint) != (
        destination.provider,
        destination.endpoint,
    ):
        return EgressDecision(False, "authorization does not match destination")
    if authorization.tenant_id != context.tenant_id:
        return EgressDecision(False, "authorization does not match tenant")
    if context.purpose not in authorization.purposes:
        return EgressDecision(False, "purpose is not authorized")
    if CLASSIFICATION_RANK[klass] > CLASSIFICATION_RANK[authorization.max_class]:
        return EgressDecision(False, f"destination is not cleared for {klass.value}")
    return EgressDecision(True, "verified destination authorization")


def guard_llm_transport(destination: LlmDestination, transport: Callable[[], T]) -> T:
    """Run transport only when the current context allows this destination.

    A denied call raises LlmEgressDenied and never invokes transport.
    """
    enforce_llm_egress(destination)
    return transport()


def enforce_llm_egress(destination: LlmDestination) -> None:
    """Raise LlmEgressDenied unless the current context allows this destination."""
    context = current_egress_context()
    authorization = (
        None
        if context is None
        else find_destination_authorization(destination, context.tenant_id)
    )
    decision = decide_llm_egress(
        context=context, destination=destination, authorization=authorization
    )
    if not decision.allowed:
        raise LlmEgressDenied(decision.reason)


def payload_all_released(statuses: list[str | None]) -> bool:
    """True only when every message status is RELEASED. Empty or unknown denies."""
    if not statuses:
        return False
    return all(status == ReleaseStatus.RELEASED.value for status in statuses)
