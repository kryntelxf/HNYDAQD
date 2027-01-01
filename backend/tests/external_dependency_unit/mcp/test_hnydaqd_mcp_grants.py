"""PostgreSQL tests: MCP tools need a genuine tenant-scoped destination grant.

Each positive case creates a real HnydaqdDestinationAuthorization row for the
server URL (provider "mcp", purpose "tool") through the admin service. Negative
cases cover no grant, revoked, expired, and another tenant's grant. Refused
servers must not reach credential resolution or the MCP call.

Unverified until the external-dependency PostgreSQL run passes.
"""

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.policy.tool_destination import make_tool_destination
from sqlalchemy.orm import Session

from onyx.db.enums import (
    MCPAuthenticationPerformer,
    MCPAuthenticationType,
    MCPOAuthProviderMode,
    Permission,
)
from onyx.db.hnydaqd_connector_trust import (
    revoke_destination_authorization__no_commit,
    set_destination_authorization__no_commit,
)
from onyx.db.models import (
    HnydaqdDestinationAuthorization,
    HnydaqdPermissionAssignment,
    MCPServer,
    User,
)
from onyx.llm.interfaces import LLM
from onyx.server.features.mcp.credentials import ResolvedMCPCredentials
from onyx.tools.models import PersonaToolConfiguration, ToolConfiguration
from onyx.tools.tool_constructor import CustomToolConfig, construct_tools
from onyx.tools.tool_implementations.search.search_tool import PersonaSearchInfo
from tests.external_dependency_unit.conftest import create_test_user

MODULE = "onyx.tools.tool_constructor"
_CALL = "onyx.tools.tool_implementations.mcp.mcp_tool.call_mcp_tool"


@pytest.fixture(autouse=True)
def _enforce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "enforce")


def _holder(db_session: Session) -> User:
    user = create_test_user(
        db_session, f"mcp_grant_{uuid4().hex[:8]}", assign_default_group=False
    )
    db_session.add(
        HnydaqdPermissionAssignment(
            user_id=user.id,
            permission=Permission.HNYDAQD_DESTINATION_AUTH_MANAGE.value,
            reason="test setup",
            granted_by=user.id,
            granted_via="user",
        )
    )
    db_session.commit()
    return user


def _url() -> str:
    return f"https://mcp-{uuid4().hex[:10]}.example.test/mcp"


def _grant(db_session: Session, holder: User, url: str) -> None:
    set_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider="mcp",
        endpoint=url,
        purpose=DestinationPurpose.TOOL,
        max_level="INTERNAL",
        reason="mcp grant test",
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    )
    db_session.commit()


def _server(url: str, auth_type: MCPAuthenticationType) -> MCPServer:
    return MCPServer(
        id=1,
        name="Example",
        server_url=url,
        auth_type=auth_type,
        auth_performer=MCPAuthenticationPerformer.PER_USER,
        oauth_provider_mode=MCPOAuthProviderMode.AUTO_DISCOVERY,
        oauth_cimd_enabled=True,
    )


def _configuration(server: MCPServer, persona_id: int) -> PersonaToolConfiguration:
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
    db_session: Session,
    server: MCPServer,
    credentials: ResolvedMCPCredentials,
    persona_id: int,
    headers: dict[str, str] | None,
) -> tuple[dict[int, list[Any]], MagicMock]:
    user = User(id=uuid4(), email="member@example.com", enable_memory_tool=False)
    with (
        patch(f"{MODULE}.get_current_search_settings"),
        patch(f"{MODULE}.get_default_document_index"),
        patch(f"{MODULE}.get_mcp_server_by_id", return_value=server),
        patch(f"{MODULE}.resolve_mcp_credentials", return_value=credentials) as resolve,
        patch(f"{MODULE}.get_mcp_server_user_preferences", return_value={}),
        patch(f"{MODULE}.get_tool_user_preferences", return_value={}),
        patch(f"{MODULE}.user_can_execute_mcp_server", return_value=True),
    ):
        result = construct_tools(
            configuration=_configuration(server, persona_id),
            user=user,
            llm=MagicMock(spec=LLM),
            db_session=db_session,
            custom_tool_config=CustomToolConfig(mcp_headers=headers),
        )
    return result, resolve


# Availability with a genuine grant: the credential matrix from the upstream test.
_MATRIX = [
    pytest.param(MCPAuthenticationType.API_TOKEN, {}, None, None, None, False, id="missing-api-key"),
    pytest.param(MCPAuthenticationType.OAUTH, {}, None, None, None, False, id="missing-oauth"),
    pytest.param(MCPAuthenticationType.PT_OAUTH, {}, None, None, None, False, id="missing-login-token"),
    pytest.param(MCPAuthenticationType.API_TOKEN, {"headers": {"Authorization": "Bearer key"}}, None, None, None, True, id="connected-api-key"),
    pytest.param(MCPAuthenticationType.NONE, {}, None, None, None, True, id="no-auth-required"),
    pytest.param(MCPAuthenticationType.PT_OAUTH, {}, None, "login-token", None, True, id="connected-login-token"),
    pytest.param(MCPAuthenticationType.API_TOKEN, {}, None, None, {"Authorization": "Bearer request-key"}, True, id="request-credentials"),
    pytest.param(MCPAuthenticationType.API_TOKEN, {}, None, None, {"Host": "example.com"}, False, id="denylisted-request-headers"),
    pytest.param(MCPAuthenticationType.API_TOKEN, {"headers": {"Authorization": "Bearer rejected"}, "reauth_required": True}, None, None, {"Authorization": "Bearer request-key"}, False, id="rejected-credentials"),
    pytest.param(MCPAuthenticationType.OAUTH, {"tokens": {"access_token": "expired", "token_type": "Bearer"}, "token_expires_at": 1}, None, None, {"Authorization": "Bearer request-key"}, False, id="unrefreshable-oauth"),
    pytest.param(MCPAuthenticationType.OAUTH, {"tokens": {"access_token": "expired", "token_type": "Bearer", "refresh_token": "refresh"}, "token_expires_at": 1}, None, None, None, True, id="refreshable-oauth"),
]  # fmt: skip


@pytest.mark.usefixtures("tenant_context")
@pytest.mark.parametrize("persona_id", [0, 5])
@pytest.mark.parametrize(
    "auth_type,data,template,login_token,headers,available", _MATRIX
)
def test_granted_server_availability_follows_credentials(
    db_session: Session,
    persona_id: int,
    auth_type: MCPAuthenticationType,
    data: dict[str, Any],
    template: Any,
    login_token: str | None,
    headers: dict[str, str] | None,
    available: bool,
) -> None:
    holder = _holder(db_session)
    url = _url()
    _grant(db_session, holder, url)
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data=data,  # type: ignore[arg-type]
        user_oauth_token=login_token,
        auth_type=auth_type,
        auth_template=template,
    )

    result, resolve = _construct(
        db_session, _server(url, auth_type), credentials, persona_id, headers
    )

    assert set(result) == ({1, 2} if available else set())
    resolve.assert_called_once()


@pytest.mark.usefixtures("tenant_context")
def test_no_grant_refuses_before_credentials_and_network(db_session: Session) -> None:
    url = _url()
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},  # type: ignore[arg-type]
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )

    with patch(_CALL) as call:
        result, resolve = _construct(
            db_session,
            _server(url, MCPAuthenticationType.API_TOKEN),
            credentials,
            persona_id=0,
            headers=None,
        )

    assert set(result) == set()
    resolve.assert_not_called()
    call.assert_not_called()


@pytest.mark.usefixtures("tenant_context")
def test_revoked_grant_refuses(db_session: Session) -> None:
    holder = _holder(db_session)
    url = _url()
    _grant(db_session, holder, url)
    revoke_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider="mcp",
        endpoint=url,
        purpose=DestinationPurpose.TOOL,
        reason="revoked in test",
    )
    db_session.commit()
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},  # type: ignore[arg-type]
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )

    result, resolve = _construct(
        db_session,
        _server(url, MCPAuthenticationType.API_TOKEN),
        credentials,
        persona_id=0,
        headers=None,
    )

    assert set(result) == set()
    resolve.assert_not_called()


@pytest.mark.usefixtures("tenant_context")
def test_expired_grant_refuses(db_session: Session) -> None:
    holder = _holder(db_session)
    url = _url()
    db_session.add(
        HnydaqdDestinationAuthorization(
            tenant_id=_current_tenant(),
            provider="mcp",
            endpoint=url,
            purpose=DestinationPurpose.TOOL.value,
            max_level="INTERNAL",
            reason="expired in test",
            created_by=holder.id,
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
    )
    db_session.commit()
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},  # type: ignore[arg-type]
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )

    result, resolve = _construct(
        db_session,
        _server(url, MCPAuthenticationType.API_TOKEN),
        credentials,
        persona_id=0,
        headers=None,
    )

    assert set(result) == set()
    resolve.assert_not_called()


@pytest.mark.usefixtures("tenant_context")
def test_grant_from_another_tenant_refuses(db_session: Session) -> None:
    holder = _holder(db_session)
    url = _url()
    db_session.add(
        HnydaqdDestinationAuthorization(
            tenant_id="some_other_tenant",
            provider="mcp",
            endpoint=url,
            purpose=DestinationPurpose.TOOL.value,
            max_level="INTERNAL",
            reason="other tenant",
            created_by=holder.id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
    )
    db_session.commit()
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},  # type: ignore[arg-type]
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )

    result, resolve = _construct(
        db_session,
        _server(url, MCPAuthenticationType.API_TOKEN),
        credentials,
        persona_id=0,
        headers=None,
    )

    assert set(result) == set()
    resolve.assert_not_called()


@pytest.mark.usefixtures("tenant_context")
def test_revocation_after_construction_blocks_execution(db_session: Session) -> None:
    """A tool built while granted must refuse once the grant is revoked.

    The recheck runs in _run, before credentials or arguments leave, so the MCP
    call is never made.
    """
    holder = _holder(db_session)
    url = _url()
    _grant(db_session, holder, url)
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},  # type: ignore[arg-type]
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )
    result, _ = _construct(
        db_session,
        _server(url, MCPAuthenticationType.API_TOKEN),
        credentials,
        persona_id=0,
        headers=None,
    )
    tool = result[1][0]

    revoke_destination_authorization__no_commit(
        db_session,
        actor=holder,
        provider="mcp",
        endpoint=url,
        purpose=DestinationPurpose.TOOL,
        reason="revoked after build",
    )
    db_session.commit()

    with patch(_CALL) as call:
        tool._run(MagicMock(), MagicMock())  # noqa: SLF001

    call.assert_not_called()


@pytest.mark.usefixtures("tenant_context")
def test_revocation_racing_execution_bounds_external_calls(db_session: Session) -> None:
    """Revocation races a tool that is executing in another thread.

    One worker thread can have at most one call in flight when the revocation
    commits: it passed the recheck just before the commit. Every later call must
    be refused. The window between recheck and send is a known residual risk,
    documented in docs/hnydaqd/KNOWN_LIMITATIONS.md.
    """
    holder = _holder(db_session)
    url = _url()
    _grant(db_session, holder, url)
    credentials = ResolvedMCPCredentials(
        connection_config_id=None,
        connection_data={"headers": {"Authorization": "Bearer key"}},  # type: ignore[arg-type]
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
    )
    result, _ = _construct(
        db_session,
        _server(url, MCPAuthenticationType.API_TOKEN),
        credentials,
        persona_id=0,
        headers=None,
    )
    tool = result[1][0]
    stop = threading.Event()

    def run_until_stopped() -> None:
        while not stop.is_set():
            try:
                tool._run(MagicMock(), MagicMock())  # noqa: SLF001
            except Exception:  # noqa: BLE001 - the worker only reports via the count
                return

    with patch(_CALL) as call:
        worker = threading.Thread(target=run_until_stopped)
        worker.start()
        time.sleep(0.05)
        revoke_destination_authorization__no_commit(
            db_session,
            actor=holder,
            provider="mcp",
            endpoint=url,
            purpose=DestinationPurpose.TOOL,
            reason="revoked during execution",
        )
        db_session.commit()
        calls_at_revoke = call.call_count
        time.sleep(0.05)
        stop.set()
        worker.join(timeout=10)
        assert not worker.is_alive()

        calls_after_stop = call.call_count
        tool._run(MagicMock(), MagicMock())  # noqa: SLF001
        assert call.call_count == calls_after_stop

    assert calls_after_stop <= calls_at_revoke + 1


def _current_tenant() -> str:
    from shared_configs.contextvars import get_current_tenant_id

    tenant = get_current_tenant_id()
    assert tenant is not None
    return tenant


def test_destination_identity_is_the_server_url() -> None:
    """The gate keys on the exact server URL, so a different URL is a different grant."""
    assert make_tool_destination(
        "mcp", "https://a.example/mcp"
    ) != make_tool_destination("mcp", "https://b.example/mcp")
