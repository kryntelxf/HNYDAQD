"""Explicit destination grants for upstream MCP unit tests (see conftest.py)."""

from hnydaqd.policy.tool_destination import (
    MCP_PROVIDER,
    make_tool_destination,
    oauth_endpoint_identity,
)


class DestinationGrants:
    """Explicit grants a test makes for the destinations it exercises."""

    def __init__(self) -> None:
        self.oauth_identities: set[str] = set()
        self.mcp_servers: set[str] = set()

    def grant_oauth(self, *urls: str) -> None:
        for url in urls:
            identity = oauth_endpoint_identity(url)
            assert identity is not None, f"invalid OAuth test URL: {url}"
            self.oauth_identities.add(identity)

    def grant_mcp(self, *server_urls: str) -> None:
        """Grant TOOL and CREDENTIAL for each MCP server URL."""
        for url in server_urls:
            destination = make_tool_destination(MCP_PROVIDER, url)
            assert destination is not None, f"invalid MCP test URL: {url}"
            self.mcp_servers.add(destination.endpoint)
