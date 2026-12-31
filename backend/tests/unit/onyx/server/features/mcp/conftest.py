"""Destination grants for upstream MCP unit tests.

The HNYDAQD gates read grants from PostgreSQL. These unit tests have no database,
so the fixtures below replace only the grant lookup and the session that holds it.
The gate code still runs, and a destination the test does not grant is refused.
Grants stored in PostgreSQL are covered by the hnydaqd PostgreSQL suites.
"""

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from _grants import DestinationGrants
from hnydaqd.policy.tool_destination import (
    MCP_PROVIDER,
    make_tool_destination,
    oauth_endpoint_identity,
)
from mcp.client.auth.utils import (
    build_oauth_authorization_server_metadata_discovery_urls,
    build_protected_resource_metadata_discovery_urls,
)

from onyx.server.features.mcp import api as mcp_api
from onyx.server.features.mcp import hnydaqd_outbound
from onyx.tools import hnydaqd_egress_guard

logger = logging.getLogger(__name__)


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

    for module in (hnydaqd_outbound, hnydaqd_egress_guard, mcp_api):
        monkeypatch.setattr(module, "get_session_with_current_tenant", no_session)
    monkeypatch.setattr(hnydaqd_outbound, "check_oauth_destination", oauth_granted)
    monkeypatch.setattr(hnydaqd_outbound, "check_tool_destination", mcp_granted)
    monkeypatch.setattr(hnydaqd_outbound, "check_credential_destination", mcp_granted)
    monkeypatch.setattr(hnydaqd_egress_guard, "check_tool_destination", mcp_granted)
    monkeypatch.setattr(
        hnydaqd_egress_guard, "check_credential_destination", mcp_granted
    )
    yield grants


@pytest.fixture
def grant_discovery(
    destination_grants: DestinationGrants,
) -> Callable[..., None]:
    """Grant OAUTH for every metadata URL the SDK tries for one discovery run.

    The candidate URLs come from the same SDK builders the code calls, so a test
    grants exactly the endpoints discovery will reach, and no others.
    """

    def grant(
        server_url: str,
        *,
        challenge_url: str | None = None,
        issuer_url: str | None = None,
    ) -> None:
        destination_grants.grant_oauth(
            *build_protected_resource_metadata_discovery_urls(challenge_url, server_url)
        )
        destination_grants.grant_oauth(
            *build_oauth_authorization_server_metadata_discovery_urls(
                issuer_url, server_url
            )
        )

    return grant
