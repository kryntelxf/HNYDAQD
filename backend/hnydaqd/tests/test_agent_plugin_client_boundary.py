"""Retrieval boundary for the agent plugin's external client identity.

The agent plugin sends X-HNYDAQD-Client, and its results enter an external model's
context. A declared client caps the retrieval ceiling at PUBLIC. These tests pin
that behavior with the real gate functions. They use synthetic chunks only.
"""

from dataclasses import dataclass, field

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
)
from hnydaqd.policy.metadata import (
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.policy.onyx_gate import MCP_CLIENT_PROVIDER, client_providers
from hnydaqd.policy.retrieval import effective_ceiling, gate_retrieved_chunks


@dataclass
class FakeChunk:
    document_id: str
    metadata: dict = field(default_factory=dict)


LEVELS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RAW_SECRET")


def _chunk(level: str) -> FakeChunk:
    return FakeChunk(f"doc-{level}", {MANAGED: "true", CLS: level})


def _allowed_levels(role: UserRole, providers: list[str]) -> set[str]:
    chunks = [_chunk(level) for level in LEVELS]
    decision = gate_retrieved_chunks(
        chunks,
        user_id="u-1",
        user_role=role,
        llm_providers=providers,
        purpose="agent_plugin_test",
    )
    return {str(c.metadata[CLS]) for c in decision.allowed}


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    # An operator override would change the ceiling. The defaults are under test.
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
        "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE",
        "HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


def test_declared_client_maps_to_external_mcp_provider() -> None:
    assert client_providers("mcp") == [MCP_CLIENT_PROVIDER]


def test_unknown_declared_client_gets_the_same_external_cap() -> None:
    # The server does not check the value. Any non-empty value is treated as external.
    assert client_providers("not-a-real-client") == [MCP_CLIENT_PROVIDER]


def test_blank_or_missing_client_adds_no_provider() -> None:
    assert client_providers(None) == []
    assert client_providers("   ") == []


def test_external_client_ceiling_is_public() -> None:
    assert (
        effective_ceiling(UserRole.OWNER, client_providers("mcp"))
        == ClassificationLevel.PUBLIC
    )


@pytest.mark.parametrize("role", [UserRole.OWNER, UserRole.SCIENTIST])
def test_external_agent_plugin_cannot_retrieve_confidential_or_raw_secret(
    role: UserRole,
) -> None:
    allowed = _allowed_levels(role, client_providers("mcp"))
    assert "CONFIDENTIAL" not in allowed
    assert "RAW_SECRET" not in allowed


def test_external_agent_plugin_keeps_public_chunks() -> None:
    assert _allowed_levels(UserRole.SCIENTIST, client_providers("mcp")) == {"PUBLIC"}


def test_unknown_client_identity_retrieves_no_more_than_declared_client() -> None:
    declared = _allowed_levels(UserRole.OWNER, client_providers("mcp"))
    unknown = _allowed_levels(UserRole.OWNER, client_providers("unrecognized"))
    assert unknown == declared == {"PUBLIC"}


def test_missing_identity_keeps_documented_role_clearance() -> None:
    # Direct API callers without the header keep their role clearance. The header
    # can only tighten a caller's ceiling. This test pins that unchanged behavior.
    assert _allowed_levels(UserRole.SCIENTIST, client_providers(None)) == {
        "PUBLIC",
        "INTERNAL",
        "CONFIDENTIAL",
    }


def test_missing_identity_is_not_more_permissive_than_role() -> None:
    assert ClassificationLevel.RAW_SECRET not in {
        ClassificationLevel(level)
        for level in _allowed_levels(UserRole.SCIENTIST, client_providers(None))
    }
