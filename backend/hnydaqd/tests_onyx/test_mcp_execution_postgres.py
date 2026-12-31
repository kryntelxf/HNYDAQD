"""PostgreSQL proof of MCP authorization order: recheck, then credentials, then request.

The tests run the real construct_tools, the real MCPTool._run, and the real sandbox
resolver. Grants are real rows. The credential resolver and the outbound MCP call are
spies, so a test can count them. A denied path must leave both counts at zero.
"""

import contextlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from mcp.types import CallToolResult, TextContent
from sqlalchemy.orm import Session

from hnydaqd.tests_onyx.pg_grant_fixtures import (
    expire,
    grant,
    in_tenant,
    new_endpoint,
    revoke,
    user_with,
)
from hnydaqd.tests_onyx.pg_support import make_user
from onyx.db.enums import (
    MCPAuthenticationPerformer,
    MCPAuthenticationType,
    MCPOAuthProviderMode,
    MCPTransport,
    Permission,
)
from onyx.db.models import MCPServer, User
from onyx.llm.interfaces import LLM
from onyx.sandbox_proxy.credential_injection import CredentialUnavailableError
from onyx.sandbox_proxy.resolvers.mcp_server import MCPServerResolver
from onyx.server.features.mcp.credentials import ResolvedMCPCredentials
from onyx.tools.models import PersonaToolConfiguration, ToolConfiguration, ToolContext
from onyx.tools.tool_constructor import construct_tools
from onyx.tools.tool_implementations.mcp.mcp_tool import MCPTool
from onyx.tools.tool_implementations.search.search_tool import PersonaSearchInfo

pytestmark = pytest.mark.usefixtures("same_session", "tenant")

MODULE = "onyx.tools.tool_constructor"
CALL = "onyx.tools.tool_implementations.mcp.mcp_tool.call_mcp_tool"
SANDBOX = "onyx.sandbox_proxy.resolvers.mcp_server"


def _server(url: str) -> MCPServer:
    return MCPServer(
        id=1,
        name="Example",
        server_url=url,
        transport=MCPTransport.STREAMABLE_HTTP,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_performer=MCPAuthenticationPerformer.PER_USER,
        oauth_provider_mode=MCPOAuthProviderMode.AUTO_DISCOVERY,
        oauth_cimd_enabled=True,
        available_in_craft=True,
    )


def _credentials() -> ResolvedMCPCredentials:
    return ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
        user_email="member@example.com",
    )


def _configuration(server: MCPServer) -> PersonaToolConfiguration:
    return PersonaToolConfiguration(
        persona_id=0,
        persona_name="Test agent",
        tools=[
            ToolConfiguration(
                id=tool_id,
                name=f"action_{tool_id}",
                display_name=f"action_{tool_id}",
                description="Example action",
                in_code_tool_id=None,
                enabled=True,
                openapi_schema=None,
                mcp_input_schema={},
                mcp_output_schema=None,
                mcp_read_only=None,
                custom_headers=None,
                passthrough_auth=False,
                mcp_server_id=server.id,
                oauth_config_id=None,
            )
            for tool_id in (1, 2)
        ],
        search=PersonaSearchInfo(
            document_set_names=[],
            search_start_date=None,
            attached_document_ids=[],
            hierarchy_node_ids=[],
        ),
    )


def _construct(
    db: Session, server: MCPServer, user: User
) -> tuple[dict[int, list[Any]], MagicMock]:
    """Build tools the way a chat turn does. Returns the tools and the resolver spy."""
    with (
        patch(f"{MODULE}.get_current_search_settings"),
        patch(f"{MODULE}.get_default_document_index"),
        patch(f"{MODULE}.get_mcp_server_by_id", return_value=server),
        patch(
            f"{MODULE}.resolve_mcp_credentials", return_value=_credentials()
        ) as resolve,
        patch(f"{MODULE}.get_mcp_server_user_preferences", return_value={}),
        patch(f"{MODULE}.get_tool_user_preferences", return_value={}),
        patch(f"{MODULE}.user_can_access_mcp_server", return_value=True),
    ):
        tools = construct_tools(
            configuration=_configuration(server),
            user=user,
            llm=MagicMock(spec=LLM),
            db_session=db,
            custom_tool_config=None,
        )
    return tools, resolve


def _run(tool: Any) -> Any:
    from onyx.agents.tools import ToolInvocation
    from onyx.llm.cancellation import CancellationSignal

    return tool.run(
        invocation=ToolInvocation(
            call_id="mcp",
            arguments={},
            cancellation=CancellationSignal(),
            update=lambda _progress: None,
        ),
        context=ToolContext(),
    )


def _mcp_tools(tools: dict[int, list[Any]]) -> list[Any]:
    """MCP tool instances only. Built-in tools such as search may still be present."""
    return [
        tool
        for entries in tools.values()
        for tool in entries
        if isinstance(tool, MCPTool)
    ]


def _member(db: Session) -> User:
    member = make_user(f"member-{uuid4().hex[:8]}@example.com")
    db.add(member)
    db.flush()
    db.commit()
    return member


# Denied before credentials: the resolver must never run.


@pytest.mark.parametrize("case", ["missing", "revoked", "expired", "cross_tenant"])
def test_refused_grant_never_reaches_credentials(db: Session, case: str) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    server = _server(url)
    if case in ("revoked", "expired"):
        grant(db, manager, "mcp", url)
    if case == "revoked":
        revoke(db, manager, "mcp", url)
    if case == "expired":
        expire(db, url)
    if case == "cross_tenant":
        with in_tenant(f"other-{uuid4().hex[:8]}"):
            grant(db, manager, "mcp", url)

    tools, resolve = _construct(db, server, member)

    assert _mcp_tools(tools) == []
    resolve.assert_not_called()


def test_audit_failure_prevents_credentials(db: Session) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)

    with patch(
        "onyx.db.hnydaqd_connector_trust.get_session_with_tenant",
        side_effect=RuntimeError("audit store down"),
    ):
        tools, resolve = _construct(db, _server(url), member)

    assert _mcp_tools(tools) == []
    resolve.assert_not_called()


# Authorized: credentials resolve once, then the request runs.


def test_authorized_server_resolves_then_executes(db: Session) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)

    tools, resolve = _construct(db, _server(url), member)
    resolve.assert_called_once()
    tool = tools[1][0]

    with patch(
        CALL,
        return_value=CallToolResult(content=[TextContent(type="text", text="ok")]),
    ) as call:
        result = _run(tool)

    assert result.is_error is False
    call.assert_called_once()


# Revoked after construction: the next execution is refused before the request.


def test_revocation_after_construction_stops_execution(db: Session) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    tools, resolve = _construct(db, _server(url), member)
    tool = tools[1][0]
    resolve.assert_called_once()

    revoke(db, manager, "mcp", url)

    with patch(CALL) as call:
        result = _run(tool)

    assert result.is_error is True
    call.assert_not_called()
    assert resolve.call_count == 1


# Sandbox resolver: the destination check runs before credentials are resolved.


@contextlib.contextmanager
def _sandbox(server: MCPServer, member: User) -> Iterator[MagicMock]:
    """Yield the credential spy while the real resolver runs against the test session."""
    with (
        patch(f"{SANDBOX}.get_mcp_server_by_id", return_value=server),
        patch(f"{SANDBOX}.fetch_user_by_id", return_value=member),
        patch(f"{SANDBOX}.get_mcp_server_user_preferences", return_value={}),
        patch(f"{SANDBOX}.user_can_access_mcp_server", return_value=True),
        patch(
            f"{SANDBOX}.resolve_mcp_credentials", return_value=_credentials()
        ) as resolve,
        patch(f"{SANDBOX}.emit_credential_access"),
    ):
        yield resolve


def _resolve_headers(server: MCPServer, member: User, tenant: str) -> dict[str, str]:
    ctx = SimpleNamespace(sandbox=SimpleNamespace(tenant_id=tenant, user_id=member.id))
    return MCPServerResolver()._resolve_for_server(server.id, ctx)  # noqa: SLF001


@pytest.mark.parametrize("case", ["missing", "revoked"])
def test_sandbox_refuses_without_grant_before_credentials(
    db: Session, tenant: str, case: str
) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    if case == "revoked":
        grant(db, manager, "mcp", url)
        revoke(db, manager, "mcp", url)
    server = _server(url)

    with _sandbox(server, member) as resolve:
        with pytest.raises(CredentialUnavailableError):
            _resolve_headers(server, member, tenant)
    resolve.assert_not_called()


def test_sandbox_resolves_with_active_grant(db: Session, tenant: str) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    server = _server(url)

    with _sandbox(server, member) as resolve:
        headers = _resolve_headers(server, member, tenant)

    resolve.assert_called_once()
    assert headers == {"Authorization": "Bearer key"}
