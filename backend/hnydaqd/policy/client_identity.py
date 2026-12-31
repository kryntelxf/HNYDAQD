"""Declared client identities for search results that leave for a client's model.

The X-HNYDAQD-Client header is a caller's claim, not authenticated identity. This
module decides only what a claim may do: a known identity maps to its provider
token, and an unknown value maps to a token with the most restrictive ceiling.

Fixed ceilings are checked before the operator-driven provider classification, so
no HNYDAQD_* environment variable can raise them.
"""

from collections.abc import Mapping
from types import MappingProxyType

from hnydaqd.config import ClassificationLevel

CLIENT_MCP = "mcp"
CLIENT_AGENT_PLUGIN = "agent_plugin"

# EXTERNAL unless the operator declares it enterprise-safe (existing MCP behavior).
MCP_CLIENT_PROVIDER = "mcp_client"
AGENT_PLUGIN_PROVIDER = "agent_plugin_client"
UNKNOWN_CLIENT_PROVIDER = "unknown_client"

_PROVIDER_BY_IDENTITY: Mapping[str, str] = MappingProxyType(
    {
        CLIENT_MCP: MCP_CLIENT_PROVIDER,
        CLIENT_AGENT_PLUGIN: AGENT_PLUGIN_PROVIDER,
    }
)

FIXED_CLIENT_CEILINGS: Mapping[str, ClassificationLevel] = MappingProxyType(
    {
        AGENT_PLUGIN_PROVIDER: ClassificationLevel.PUBLIC,
        UNKNOWN_CLIENT_PROVIDER: ClassificationLevel.PUBLIC,
    }
)


def client_provider(client: str | None) -> str | None:
    """Provider token for a declared client identity; None when no identity is declared.

    Known identities are matched exactly after trimming whitespace. Any other
    non-empty value maps to UNKNOWN_CLIENT_PROVIDER, never to a known identity's token.
    """
    if client is None:
        return None
    value = client.strip()
    if not value:
        return None
    return _PROVIDER_BY_IDENTITY.get(value, UNKNOWN_CLIENT_PROVIDER)
