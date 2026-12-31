"""Retrieval boundary for declared client identities (agent plugin, MCP, unknown).

A declared identity is a caller's claim, not authenticated identity. These tests
pin what the server does with that claim: the agent plugin is fixed at PUBLIC,
no operator variable raises it, an unknown value never inherits the MCP ceiling,
and MCP keeps its existing behavior. Chunks are synthetic.
"""

from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy import onyx_gate
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
)
from hnydaqd.policy.metadata import (
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.onyx_gate import client_providers
from hnydaqd.policy.retrieval import effective_ceiling, gate_retrieved_chunks

AGENT_PLUGIN_PROVIDER = "agent_plugin_client"
MCP_CLIENT_PROVIDER = "mcp_client"
UNKNOWN_CLIENT_PROVIDER = "unknown_client"

# Operator values that try to raise a provider's ceiling through the safe-provider list.
ELEVATING_ENV_VALUES = [
    MCP_CLIENT_PROVIDER,
    AGENT_PLUGIN_PROVIDER,
    UNKNOWN_CLIENT_PROVIDER,
    "agent_plugin",
    "unknown",
]

LEVELS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RAW_SECRET")


@dataclass
class FakeChunk:
    document_id: str
    metadata: dict = field(default_factory=dict)


def _chunks() -> list[FakeChunk]:
    return [
        FakeChunk(f"doc-{level}", {MANAGED: "true", CLS: level}) for level in LEVELS
    ]


def _allowed_levels(role: UserRole, providers: list[str]) -> set[str]:
    decision = gate_retrieved_chunks(
        _chunks(),
        user_id="u-1",
        user_role=role,
        llm_providers=providers,
        purpose="agent_plugin_test",
    )
    return {str(c.metadata[CLS]) for c in decision.allowed}


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    # Operator overrides would change the ceilings. The defaults are under test.
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
        "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE",
        "HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


# ---- identity mapping -------------------------------------------------------


def test_agent_plugin_identity_maps_to_its_own_provider() -> None:
    assert client_providers("agent_plugin") == [AGENT_PLUGIN_PROVIDER]


def test_agent_plugin_identity_ignores_surrounding_whitespace() -> None:
    assert client_providers(" agent_plugin ") == [AGENT_PLUGIN_PROVIDER]


def test_mcp_identity_is_unchanged() -> None:
    assert client_providers("mcp") == [MCP_CLIENT_PROVIDER]


@pytest.mark.parametrize(
    "value", ["agent-plugin", "not-a-real-client", "MCP", "Agent_Plugin"]
)
def test_unknown_identity_maps_to_unknown_client_not_mcp(value: str) -> None:
    assert client_providers(value) == [UNKNOWN_CLIENT_PROVIDER]


def test_blank_or_missing_identity_adds_no_provider() -> None:
    assert client_providers(None) == []
    assert client_providers("   ") == []


# ---- ceilings ----------------------------------------------------------------


def test_agent_plugin_ceiling_is_public() -> None:
    assert (
        effective_ceiling(UserRole.OWNER, client_providers("agent_plugin"))
        == ClassificationLevel.PUBLIC
    )


@pytest.mark.parametrize("env_value", ELEVATING_ENV_VALUES)
def test_safe_provider_env_cannot_raise_agent_plugin_ceiling(
    monkeypatch, env_value: str
) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", env_value)
    assert (
        effective_ceiling(UserRole.OWNER, client_providers("agent_plugin"))
        == ClassificationLevel.PUBLIC
    )


@pytest.mark.parametrize("env_value", ELEVATING_ENV_VALUES)
def test_safe_provider_env_cannot_raise_unknown_identity(
    monkeypatch, env_value: str
) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", env_value)
    assert (
        effective_ceiling(UserRole.OWNER, client_providers("agent-plugin"))
        == ClassificationLevel.PUBLIC
    )


def test_mcp_ceiling_still_follows_operator_configuration(monkeypatch) -> None:
    # Existing MCP behavior: an operator may declare the MCP client enterprise-safe.
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", MCP_CLIENT_PROVIDER)
    assert (
        effective_ceiling(UserRole.OWNER, client_providers("mcp"))
        == ClassificationLevel.CONFIDENTIAL
    )


# ---- retrieval per role ------------------------------------------------------


@pytest.mark.parametrize("role", [UserRole.OWNER, UserRole.SCIENTIST])
@pytest.mark.parametrize("env_value", [None, *ELEVATING_ENV_VALUES])
def test_agent_plugin_never_retrieves_confidential_or_raw_secret(
    monkeypatch, role: UserRole, env_value: str | None
) -> None:
    if env_value is not None:
        monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", env_value)
    allowed = _allowed_levels(role, client_providers("agent_plugin"))
    assert allowed == {"PUBLIC"}


def test_missing_identity_keeps_documented_role_clearance() -> None:
    # Direct API callers without the header keep role clearance. This pins that
    # unchanged behavior. Their results do not enter a client model by default.
    assert _allowed_levels(UserRole.SCIENTIST, client_providers(None)) == {
        "PUBLIC",
        "INTERNAL",
        "CONFIDENTIAL",
    }


# ---- server route path (the gate /api/search/raw runs) -----------------------


@pytest.mark.parametrize(
    ("header", "env_value"),
    [
        ("agent_plugin", None),
        ("agent_plugin", MCP_CLIENT_PROVIDER),
        ("agent-plugin", None),
        ("agent-plugin", MCP_CLIENT_PROVIDER),
    ],
)
def test_raw_route_gate_returns_only_public_chunks_to_agent_plugin(
    monkeypatch, header: str, env_value: str | None
) -> None:
    # Mirrors the retrieval_only branch of SearchTool._apply_hnydaqd_gate
    # (search_tool.py:983-996). SearchTool itself needs sqlalchemy, which this
    # environment lacks, so its wiring is not executed here.
    if env_value is not None:
        monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", env_value)
    monkeypatch.setattr(onyx_gate, "resolve_hnydaqd_role", lambda _user: UserRole.OWNER)
    returned = onyx_gate.gate_chunks_for_user(
        _chunks(),
        user=SimpleNamespace(id="u-1"),
        llm_providers=client_providers(header),
        purpose="search_tool_retrieval_only",
    )
    assert {str(c.metadata[CLS]) for c in returned} == {"PUBLIC"}


# ---- MCP unchanged -----------------------------------------------------------


def test_mcp_ceiling_is_not_fixed_by_this_change() -> None:
    # MCP keeps the ceiling from the provider classification table, as before.
    from hnydaqd.policy.client_identity import FIXED_CLIENT_CEILINGS

    assert "mcp_client" not in FIXED_CLIENT_CEILINGS


def test_mcp_with_operator_elevation_keeps_existing_behavior(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", MCP_CLIENT_PROVIDER)
    assert _allowed_levels(UserRole.OWNER, client_providers("mcp")) == {
        "PUBLIC",
        "INTERNAL",
        "CONFIDENTIAL",
    }
