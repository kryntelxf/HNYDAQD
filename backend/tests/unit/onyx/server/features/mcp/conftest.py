"""Destination grants for upstream MCP unit tests.

The HNYDAQD gates read grants from PostgreSQL. These unit tests have no database,
so the fixtures below replace only the grant lookup and the session that holds it.
The gate code still runs, and a destination the test does not grant is refused.
Grants stored in PostgreSQL are covered by the hnydaqd PostgreSQL suites.
"""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from hnydaqd.policy.tool_destination import (
    MCP_PROVIDER,
    make_tool_destination,
    oauth_endpoint_identity,
)

from onyx.server.features.mcp import hnydaqd_outbound
from onyx.tools import hnydaqd_egress_guard

logger = logging.getLogger(__name__)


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


def _mcp_key(server_url: str | None) -> str | None:
    destination = make_tool_destination(MCP_PROVIDER, server_url)
    return None if destination is None else destination.endpoint


@pytest.fixture(autouse=True)
def destination_grants(monkeypatch: pytest.MonkeyPatch) -> Iterator[DestinationGrants]:
    grants = DestinationGrants()

    @contextmanager
    def no_session() -> Iterator[None]:
        yield None

    def oauth_granted(_db_session: Any, *, endpoint_url: str) -> bool:
        identity = oauth_endpoint_identity(endpoint_url)
        granted = identity is not None and identity in grants.oauth_identities
        if not granted:
            logger.warning("test grant missing for OAuth endpoint %s", identity)
        return granted

    def mcp_granted(_db_session: Any, **kwargs: Any) -> bool:
        if "destination" in kwargs:
            endpoint = kwargs["destination"].endpoint if kwargs["destination"] else None
        else:
            endpoint = _mcp_key(kwargs.get("server_url"))
        granted = endpoint is not None and endpoint in grants.mcp_servers
        if not granted:
            logger.warning("test grant missing for MCP server %s", endpoint)
        return granted

    for module in (hnydaqd_outbound, hnydaqd_egress_guard):
        monkeypatch.setattr(module, "get_session_with_current_tenant", no_session)
    monkeypatch.setattr(hnydaqd_outbound, "check_oauth_destination", oauth_granted)
    monkeypatch.setattr(hnydaqd_outbound, "check_tool_destination", mcp_granted)
    monkeypatch.setattr(hnydaqd_outbound, "check_credential_destination", mcp_granted)
    monkeypatch.setattr(hnydaqd_egress_guard, "check_tool_destination", mcp_granted)
    monkeypatch.setattr(
        hnydaqd_egress_guard, "check_credential_destination", mcp_granted
    )
    yield grants
