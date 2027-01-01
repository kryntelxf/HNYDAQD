"""PostgreSQL proof of MCP authorization order: recheck, then credentials, then request.

The tests run the real construct_tools, the real MCPTool._run, and the real sandbox
resolver. Grants are real rows. The credential resolver and the outbound MCP call are
spies, so a test can count them. A denied path must leave both counts at zero.
"""

import contextlib
import time
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from mcp.types import CallToolResult, TextContent
from sqlalchemy.orm import Session

from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.tests_onyx.pg_grant_fixtures import (
    expire,
    grant,
    grant_credential,
    grant_for,
    in_tenant,
    new_endpoint,
    revoke,
    revoke_credential,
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
from onyx.db.models import MCPServer, MCPServer__User, User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.llm.interfaces import LLM
from onyx.sandbox_proxy.credential_injection import CredentialUnavailableError
from onyx.sandbox_proxy.resolvers.mcp_server import MCPServerResolver
from onyx.server.features.mcp.credentials import ResolvedMCPCredentials
from onyx.server.features.mcp.models import MCPOAuthKeys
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


def _persisted_server(db: Session, url: str, *, public: bool) -> MCPServer:
    """A stored server, so the access recheck sees real rows."""
    server = _server(url)
    server.id = None
    server.owner = f"owner-{uuid4().hex[:8]}@example.com"
    server.name = f"Example-{uuid4().hex[:8]}"
    server.is_public = public
    db.add(server)
    db.commit()
    db.refresh(server)
    return server


def _credentials() -> ResolvedMCPCredentials:
    return ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
        user_email="member@example.com",
    )


def _configuration(server: MCPServer, persona_id: int = 0) -> PersonaToolConfiguration:
    return PersonaToolConfiguration(
        persona_id=persona_id,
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
    db: Session,
    server: MCPServer,
    user: User,
    credentials: ResolvedMCPCredentials | None = None,
    *,
    check_access: bool = True,
    persona_id: int = 0,
) -> tuple[dict[int, list[Any]], MagicMock]:
    """Build tools the way a chat turn does. Returns the tools and the resolver spy."""
    access = (
        patch(f"{MODULE}.user_can_execute_mcp_server", return_value=True, create=True)
        if check_access
        else contextlib.nullcontext()
    )
    with (
        patch(f"{MODULE}.get_current_search_settings"),
        patch(f"{MODULE}.get_default_document_index"),
        patch(f"{MODULE}.get_mcp_server_by_id", return_value=server),
        patch(
            f"{MODULE}.resolve_mcp_credentials",
            return_value=credentials or _credentials(),
        ) as resolve,
        patch(f"{MODULE}.get_mcp_server_user_preferences", return_value={}),
        patch(f"{MODULE}.get_tool_user_preferences", return_value={}),
        access,
    ):
        tools = construct_tools(
            configuration=_configuration(server, persona_id),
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


@pytest.mark.parametrize("case", ["tool_only", "public_tool_only"])
def test_tool_grant_alone_never_sends_credentials(db: Session, case: str) -> None:
    """A TOOL grant, even at PUBLIC, never authorizes credential transmission."""
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    if case == "tool_only":
        grant(db, manager, "mcp", url)
    else:
        grant_for(
            db,
            manager,
            provider="mcp",
            endpoint=url,
            purpose=DestinationPurpose.TOOL,
            max_level="PUBLIC",
        )

    tools, resolve = _construct(db, _server(url), member)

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
    grant_credential(db, manager, url)

    tools, resolve = _construct(db, _persisted_server(db, url, public=True), member)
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
    grant_credential(db, manager, url)
    tools, resolve = _construct(db, _persisted_server(db, url, public=True), member)
    tool = tools[1][0]
    resolve.assert_called_once()

    revoke(db, manager, "mcp", url)

    with patch(CALL) as call:
        result = _run(tool)

    assert result.is_error is True
    call.assert_not_called()
    assert resolve.call_count == 1


def test_credential_revocation_after_construction_stops_execution(db: Session) -> None:
    """Revoking only the CREDENTIAL grant stops the next call before the request."""
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    tools, resolve = _construct(db, _persisted_server(db, url, public=True), member)
    tool = tools[1][0]
    resolve.assert_called_once()

    revoke_credential(db, manager, url)

    with patch(CALL) as call:
        result = _run(tool)

    assert result.is_error is True
    call.assert_not_called()


# Access revoked after construction: the installed tool must not reach the server.


def _share(db: Session, server: MCPServer, user: User) -> None:
    db.add(MCPServer__User(mcp_server_id=server.id, user_id=user.id))
    db.commit()


def test_revoked_access_stops_an_installed_tool(db: Session) -> None:
    """MIT revocation regression on a public server, so no private-server denial
    can satisfy it. The destination grant is revoked and committed after install."""
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    server = _persisted_server(db, url, public=True)
    tools, resolve = _construct(db, server, member, check_access=False)
    tool = tools[1][0]
    resolve.assert_called_once()

    # Control: while the grant holds, the installed tool reaches the server.
    with patch(
        CALL,
        return_value=CallToolResult(content=[TextContent(type="text", text="ok")]),
    ) as call:
        assert _run(tool).is_error is False
    call.assert_called_once()

    revoke(db, manager, "mcp", url)

    with patch(CALL) as call:
        result = _run(tool)

    assert result.is_error is True
    call.assert_not_called()
    assert resolve.call_count == 1


def test_custom_agent_builds_no_tool_without_access(db: Session) -> None:
    """Custom agents face the same access check at build time as the default agent.

    Valid in MIT and EE: a private server without a share builds no tool. The
    positive control (a shared private server builds a tool) needs EE and lives
    in test_ee_custom_agent_builds_tool_with_access.
    """
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    server = _persisted_server(db, url, public=False)

    tools, resolve = _construct(db, server, member, check_access=False, persona_id=1)
    assert _mcp_tools(tools) == []
    resolve.assert_not_called()


@pytest.mark.ee_only
def test_ee_custom_agent_builds_tool_with_access(db: Session) -> None:
    """EE control: a shared private server builds a tool for a custom agent.

    MIT denies private execution to every principal, so this needs a real EE
    build. It is deselected in MIT and reported as not verified, not as passing.
    """
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    server = _persisted_server(db, url, public=False)
    _share(db, server, member)

    tools, _ = _construct(db, server, member, check_access=False, persona_id=1)
    assert _mcp_tools(tools) != []


# Sandbox resolver: the destination check runs before credentials are resolved.


@contextlib.contextmanager
def _sandbox(
    server: MCPServer, member: User, *, real_access: bool = False
) -> Iterator[MagicMock]:
    """Yield the credential spy while the real resolver runs against the test session.

    ``real_access`` leaves the access check unpatched, so it reads the stored row.
    """
    access = (
        contextlib.nullcontext()
        if real_access
        else patch(
            f"{SANDBOX}.user_can_execute_mcp_server", return_value=True, create=True
        )
    )
    with (
        patch(f"{SANDBOX}.get_mcp_server_by_id", return_value=server),
        patch(f"{SANDBOX}.fetch_user_by_id", return_value=member),
        patch(f"{SANDBOX}.get_mcp_server_user_preferences", return_value={}),
        access,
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


@pytest.mark.parametrize("case", ["tool_only", "public_tool_only"])
def test_sandbox_refuses_tool_grant_without_credential_grant(
    db: Session, tenant: str, case: str
) -> None:
    """Sandbox credential injection needs CREDENTIAL. PUBLIC is no shortcut."""
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    if case == "tool_only":
        grant(db, manager, "mcp", url)
    else:
        grant_for(
            db,
            manager,
            provider="mcp",
            endpoint=url,
            purpose=DestinationPurpose.TOOL,
            max_level="PUBLIC",
        )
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
    grant_credential(db, manager, url)
    server = _persisted_server(db, url, public=True)

    with _sandbox(server, member, real_access=True) as resolve:
        headers = _resolve_headers(server, member, tenant)

    resolve.assert_called_once()
    assert headers == {"Authorization": "Bearer key"}


# SSE with OAuth: the proactive refresh runs in the tool. A denied refresh ends the
# call. An expired token is never sent as a fallback.

REFRESH = (
    "onyx.tools.tool_implementations.mcp.mcp_tool.refresh_mcp_oauth_token_if_expired"
)


def _sse_oauth_server(db: Session, url: str) -> MCPServer:
    server = _persisted_server(db, url, public=True)
    server.transport = MCPTransport.SSE
    server.auth_type = MCPAuthenticationType.OAUTH
    return server


def _oauth_credentials(expires_at: float) -> ResolvedMCPCredentials:
    return ResolvedMCPCredentials(
        connection_config_id=7,
        connection_data={
            "tokens": {
                "token_type": "Bearer",
                "access_token": "synthetic-access",
                "refresh_token": "synthetic-refresh",
            },
            MCPOAuthKeys.TOKEN_EXPIRES_AT.value: expires_at,
        },
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.OAUTH,
        auth_template=None,
        user_email="member@example.com",
    )


@pytest.mark.parametrize(
    ("refresh_error", "token_valid", "expect_call"),
    [
        (OnyxError(OnyxErrorCode.UNAUTHORIZED, "denied"), False, False),
        (OnyxError(OnyxErrorCode.UNAUTHORIZED, "denied"), True, False),
        (RuntimeError("refresh failed"), False, False),
        (RuntimeError("refresh failed"), True, True),
    ],
    ids=["denied_expired", "denied_valid", "failed_expired", "failed_valid"],
)
def test_sse_refresh_outcome_never_falls_back_to_expired_token(
    db: Session, refresh_error: Exception, token_valid: bool, expect_call: bool
) -> None:
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    member = _member(db)
    url = new_endpoint()
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    expires_at = time.time() + 3600 if token_valid else time.time() - 60
    server = _sse_oauth_server(db, url)
    tools, _ = _construct(db, server, member, _oauth_credentials(expires_at))
    tool = tools[1][0]

    with (
        patch(REFRESH, side_effect=refresh_error),
        patch(
            CALL,
            return_value=CallToolResult(content=[TextContent(type="text", text="ok")]),
        ) as call,
    ):
        result = _run(tool)

    if expect_call:
        call.assert_called_once()
        headers = call.call_args.kwargs["connection_headers"]
        assert headers["Authorization"] == "Bearer synthetic-access"
        assert result.is_error is False
    else:
        call.assert_not_called()
        assert result.is_error is True
