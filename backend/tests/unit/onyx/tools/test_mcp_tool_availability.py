"""Chat must not reach an MCP server without a destination grant.

The egress gate runs before credential resolution. A server without a grant has
its credentials left unread and its URL never contacted. The gate itself is
patched here, so this test covers only the ordering inside construct_tools.
The genuine grant matrix runs against PostgreSQL in
tests/external_dependency_unit/mcp/test_hnydaqd_mcp_grants.py.
"""

from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from hnydaqd.policy.tool_destination import make_tool_destination
from sqlalchemy.orm import Session

from onyx.db.enums import (
    MCPAuthenticationPerformer,
    MCPAuthenticationType,
    MCPOAuthProviderMode,
)
from onyx.db.models import MCPServer, User
from onyx.llm.interfaces import LLM
from onyx.server.features.mcp.credentials import ResolvedMCPCredentials
from onyx.tools.models import PersonaToolConfiguration, ToolConfiguration
from onyx.tools.tool_constructor import CustomToolConfig, construct_tools
from onyx.tools.tool_implementations.search.search_tool import PersonaSearchInfo

MODULE = "onyx.tools.tool_constructor"


@pytest.mark.parametrize("persona_id", [0, 5])
def test_chat_mcp_tools_without_grant_are_refused_before_credentials(
    persona_id: int,
) -> None:
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )
    server = MCPServer(
        id=1,
        name="Example",
        server_url="https://mcp.example.com/mcp",
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_performer=MCPAuthenticationPerformer.PER_USER,
        oauth_provider_mode=MCPOAuthProviderMode.AUTO_DISCOVERY,
        oauth_cimd_enabled=True,
    )
    configuration = PersonaToolConfiguration(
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
    user = User(id=uuid4(), email="member@example.com", enable_memory_tool=False)
    with (
        patch(f"{MODULE}.get_current_search_settings"),
        patch(f"{MODULE}.get_default_document_index"),
        patch(f"{MODULE}.get_mcp_server_by_id", return_value=server) as get_server,
        patch(f"{MODULE}.resolve_mcp_credentials", return_value=credentials) as resolve,
        patch(f"{MODULE}.get_mcp_server_user_preferences", return_value={}),
        patch(f"{MODULE}.get_tool_user_preferences", return_value={}),
        patch(f"{MODULE}.user_can_execute_mcp_server", return_value=True),
        # The gate refuses: no grant exists for this server URL. construct_tools imports
        # the gate inside the function, so the patch targets the defining module.
        patch(
            "onyx.tools.hnydaqd_egress_guard.hnydaqd_external_tool_blocked",
            return_value=True,
        ) as gate,
    ):
        result = construct_tools(
            configuration=configuration,
            user=user,
            llm=MagicMock(spec=LLM),
            db_session=MagicMock(spec=Session),
            custom_tool_config=CustomToolConfig(mcp_headers=None),
        )

    assert set(result) == set()
    get_server.assert_called_once()
    resolve.assert_not_called()
    assert gate.call_args.kwargs["destinations"] == [
        make_tool_destination("mcp", server.server_url)
    ]
