"""HTTP route tests on PostgreSQL for the MIT execution policy.

The routes run for real: the permission dependency, the execution gate, and the
database are live. Outbound steps are spies. A denial must leave every spy
uncalled and must write no connection config row. Policy changes only what
execution may do. Stored credentials stay as they are.
"""

from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from hnydaqd.tests_onyx.pg_grant_fixtures import new_endpoint
from hnydaqd.tests_onyx.pg_support import make_user
from hnydaqd.tests_onyx.test_mcp_api_outbound_postgres import _client
from hnydaqd.tests_onyx.test_mcp_downgrade_execution_postgres import (
    PRINCIPALS,
    _admin,
    _grants,
    _group_grant,
)
from hnydaqd.tests_onyx.test_mcp_execution_postgres import _persisted_server, _share
from onyx.db.enums import (
    MCPAuthenticationPerformer,
    MCPAuthenticationType,
    Permission,
    PersonaSharePermission,
)
from onyx.db.mcp import upsert_user_connection_config
from onyx.db.models import (
    MCPConnectionConfig,
    MCPServer,
    Persona,
    Persona__Tool,
    Tool,
    User,
)
from onyx.server.features.mcp import api
from onyx.server.features.mcp.models import (
    MCPAuthTemplate,
    MCPConnectionData,
    MCPConnectionStatus,
    MCPOAuthKeys,
    MCPSetupRequest,
    MCPUserCredentialsRequest,
    MCPUserOAuthConnectRequest,
)
from onyx.utils.variable_functionality import global_version

pytestmark = pytest.mark.usefixtures("same_session", "tenant")

EXECUTION_DENIED = "You do not have execution access to this MCP server."
AUTH_HEADER = {"Authorization": "Bearer synthetic"}


@pytest.fixture(autouse=True)
def _mit_build() -> Iterator[None]:
    """Run every test as the MIT build, where EE code and license are absent."""
    with patch.object(global_version, "is_ee_version", return_value=False):
        yield


def _caller(db: Session, label: str, permissions: list[Permission]) -> User:
    """A user with global permissions, set in memory as make_user does. HNYDAQD
    assignment rows accept only HNYDAQD permissions, so they cannot carry these."""
    user = make_user(f"{label}-{uuid4().hex[:8]}@example.com")
    user.effective_permissions = [permission.value for permission in permissions]
    db.add(user)
    db.flush()
    db.commit()
    return user


def _actor(db: Session, server: MCPServer, case: str, permission: Permission) -> User:
    """A caller who holds one legacy access path, with one permission."""
    if case == "admin":
        return _admin(db)
    user = _caller(db, f"mcp-{case}", [permission, Permission.BASIC_ACCESS])
    if case == "direct":
        _share(db, server, user)
    elif case == "group":
        _group_grant(db, server, user)
    elif case == "owner":
        server.owner = user.email
        db.commit()
    else:
        raise AssertionError(f"unknown principal {case}")
    return user


def _config_rows(db: Session, server_id: int) -> int:
    stmt = (
        select(func.count())
        .select_from(MCPConnectionConfig)
        .where(MCPConnectionConfig.mcp_server_id == server_id)
    )
    return db.scalar(stmt) or 0


def _server_rows(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(MCPServer)) or 0


def _setup_body(
    url: str, server_id: int, *, name: str, public: bool
) -> dict[str, object]:
    """Per-user API-token setup for an existing server. The request validator
    requires an auth template for per-user API tokens, so one is supplied."""
    request = MCPSetupRequest.model_construct(
        name=name,
        server_url=url,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_performer=MCPAuthenticationPerformer.PER_USER,
        # No placeholder, so no admin credential is required.
        auth_template=MCPAuthTemplate(
            headers={"Authorization": "Bearer static-token"}, required_fields=[]
        ),
        existing_server_id=server_id,
        is_public=public,
    )
    return request.model_dump(mode="json")


def _assert_denied(response_json: dict) -> None:
    assert response_json["error_code"] == "UNAUTHORIZED"
    assert response_json["detail"] == EXECUTION_DENIED


# Setup: the existing private server is denied before any outbound step.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_http_setup_existing_private_denied_before_outbound(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    actor = _actor(db, server, case, Permission.MANAGE_ACTIONS)
    body = _setup_body(url, server.id, name="Restricted", public=False)
    servers_before = _server_rows(db)

    with (
        patch.object(api, "require_mcp_outbound") as outbound,
        patch.object(api, "start_setup_oauth", new=AsyncMock()) as oauth_start,
        patch.object(api, "test_mcp_server_credentials") as probe,
        patch.object(api, "upsert_user_connection_config") as upsert,
    ):
        response = _client(db, actor).post(
            "/admin/mcp/setup", json=body, headers={"X-Test-Tenant": tenant}
        )

    _assert_denied(response.json())
    outbound.assert_not_called()
    oauth_start.assert_not_awaited()
    probe.assert_not_called()
    upsert.assert_not_called()
    assert _config_rows(db, server.id) == 0
    assert _server_rows(db) == servers_before


def test_http_setup_existing_public_reaches_outbound_for_member(
    db: Session, tenant: str
) -> None:
    """Positive control: a public server reaches the outbound gate. The gate is
    stopped with an exception, so nothing past it runs."""
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=True)
    member = _caller(
        db, "mcp-member", [Permission.MANAGE_ACTIONS, Permission.BASIC_ACCESS]
    )
    body = _setup_body(url, server.id, name="Public", public=True)

    with patch.object(
        api,
        "require_mcp_outbound",
        side_effect=RuntimeError("stop after the outbound gate"),
    ) as outbound:
        response = _client(db, member).post(
            "/admin/mcp/setup", json=body, headers={"X-Test-Tenant": tenant}
        )

    outbound.assert_called_once()
    # The sentinel raises after the gate, so the response is the 500 from that error.
    assert response.status_code == 500


# OAuth connect: denied before the outbound step.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_http_oauth_connect_private_denied_before_outbound(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    server.auth_type = MCPAuthenticationType.OAUTH
    db.commit()
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)
    body = MCPUserOAuthConnectRequest.model_construct(
        server_id=server.id,
        return_path="/app",
        include_resource_param=False,
        force_reauthentication=False,
    ).model_dump(mode="json")

    with patch.object(
        api, "require_mcp_outbound", side_effect=RuntimeError("outbound reached")
    ) as outbound:
        response = _client(db, actor).post(
            "/mcp/oauth/connect", json=body, headers={"X-Test-Tenant": tenant}
        )

    outbound.assert_not_called()
    _assert_denied(response.json())
    assert _config_rows(db, server.id) == 0


@pytest.mark.parametrize("case", PRINCIPALS)
def test_http_oauth_discover_private_denied_before_outbound(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    server.auth_type = MCPAuthenticationType.OAUTH
    db.commit()
    actor = _actor(db, server, case, Permission.MANAGE_ACTIONS)

    with (
        patch.object(api, "require_mcp_outbound") as outbound,
        patch.object(api, "discover_oauth_capabilities", new=AsyncMock()) as discover,
    ):
        response = _client(db, actor).post(
            "/admin/mcp/oauth/discover",
            json={"server_id": server.id},
            headers={"X-Test-Tenant": tenant},
        )

    discover.assert_not_awaited()
    outbound.assert_not_called()
    _assert_denied(response.json())


# OAuth callback: denied before the code exchange, and no token is persisted.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_http_oauth_callback_private_denied_before_exchange(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)
    attempts = MagicMock()
    # The flow matches a stored connection, so a build without the gate reaches
    # the token exchange. Only stored-integrity checks are stubbed.
    attempts.consume.return_value = SimpleNamespace(
        payload=SimpleNamespace(
            server_id=server.id,
            connection_config_id=7,
            client_information_fingerprint="fp",
            return_path="/return",
        )
    )

    with (
        patch.object(api, "MCP_OAUTH_ATTEMPTS", attempts),
        patch.object(
            api, "get_user_connection_config", return_value=SimpleNamespace(id=7)
        ),
        patch.object(
            api,
            "extract_connection_data",
            return_value={
                "headers": {},
                MCPOAuthKeys.CLIENT_INFO.value: {
                    "client_id": "synthetic-client",
                    "redirect_uris": ["https://example.test/callback"],
                },
            },
        ),
        patch.object(
            api, "mcp_oauth_client_information_fingerprint", return_value="fp"
        ),
        patch.object(api, "validate_mcp_oauth_flow_configuration"),
        patch.object(api, "_hot_reload_craft_sessions"),
        patch.object(
            api, "complete_mcp_oauth_authorization", new=AsyncMock()
        ) as exchange,
    ):
        response = _client(db, actor).post(
            "/mcp/oauth/callback",
            params={"state": "state-1", "code": "code-1"},
            headers={"X-Test-Tenant": tenant},
        )

    _assert_denied(response.json())
    exchange.assert_not_awaited()
    assert _config_rows(db, server.id) == 0


# Save credentials: denied before persistence and before the outbound probe.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_http_save_credentials_private_denied_before_persist_or_probe(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)
    body = MCPUserCredentialsRequest.model_construct(
        server_id=server.id,
        credentials={"api_key": "synthetic-key"},
        transport="STREAMABLE_HTTP",
    ).model_dump(mode="json")

    with (
        patch.object(api, "upsert_user_connection_config") as upsert,
        patch.object(api, "test_mcp_server_credentials") as probe,
    ):
        response = _client(db, actor).post(
            "/mcp/user-credentials", json=body, headers={"X-Test-Tenant": tenant}
        )

    _assert_denied(response.json())
    upsert.assert_not_called()
    probe.assert_not_called()
    assert _config_rows(db, server.id) == 0


# Disconnect: stays available, and removes only the caller's own config row.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_http_disconnect_private_removes_own_config(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)
    upsert_user_connection_config(
        server_id=server.id,
        user_email=actor.email,
        config_data=MCPConnectionData(headers=AUTH_HEADER),
        db_session=db,
    )
    db.commit()
    assert _config_rows(db, server.id) == 1

    response = _client(db, actor).delete(
        f"/mcp/user-credentials/{server.id}", headers={"X-Test-Tenant": tenant}
    )

    assert response.status_code == 200
    assert _config_rows(db, server.id) == 0


# Craft listing: policy is reported, execution config is hidden, and stored
# credential state is kept.


def _craft_entry(client: TestClient, tenant: str, server_id: int) -> dict[str, object]:
    response = client.get("/mcp/servers/craft", headers={"X-Test-Tenant": tenant})
    assert response.status_code == 200
    entries = response.json()["mcp_servers"]
    return next(entry for entry in entries if entry["id"] == server_id)


@pytest.mark.parametrize("case", PRINCIPALS)
def test_craft_listing_blocks_private_execution_config_and_keeps_status(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    server.oauth_authorization_endpoint = "https://auth.example.com/authorize"
    server.oauth_token_endpoint = "https://auth.example.com/token"
    db.commit()
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)
    upsert_user_connection_config(
        server_id=server.id,
        user_email=actor.email,
        config_data=MCPConnectionData(headers=AUTH_HEADER),
        db_session=db,
    )
    db.commit()

    entry = _craft_entry(_client(db, actor), tenant, server.id)

    assert entry["user_credentials"] is None
    assert entry["admin_credentials"] is None
    # Owner and admin keep server_url and OAuth details for administration.
    # Other visible users get neither, and never any header values.
    if case in ("owner", "admin"):
        assert entry["server_url"] == url
        assert entry["oauth_authorization_endpoint"] == (
            "https://auth.example.com/authorize"
        )
    else:
        assert entry["server_url"] == ""
        assert entry["oauth_authorization_endpoint"] is None
        assert entry["oauth_token_endpoint"] is None
        assert not (entry["auth_template"] or {}).get("headers")
    assert entry.get("policy_blocked") is True
    assert entry["connection_status"] == MCPConnectionStatus.CONNECTED.value
    assert entry["craft_connected"] is False
    # The stored row is not changed by the listing.
    assert _config_rows(db, server.id) == 1


def test_craft_listing_keeps_public_server_usable_for_member(
    db: Session, tenant: str
) -> None:
    """Positive control: a public server stays executable and keeps its config."""
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=True)
    server.oauth_authorization_endpoint = "https://auth.example.com/authorize"
    db.commit()
    member = _caller(db, "mcp-member", [Permission.BASIC_ACCESS])
    upsert_user_connection_config(
        server_id=server.id,
        user_email=member.email,
        config_data=MCPConnectionData(headers=AUTH_HEADER),
        db_session=db,
    )
    db.commit()

    entry = _craft_entry(_client(db, member), tenant, server.id)

    assert entry.get("policy_blocked") is False
    assert entry["connection_status"] == MCPConnectionStatus.CONNECTED.value
    assert entry["craft_connected"] is True
    assert entry["oauth_authorization_endpoint"] == "https://auth.example.com/authorize"


@pytest.mark.parametrize("case", PRINCIPALS)
def test_attach_listing_redacts_private_setup_details_for_non_owner(
    db: Session, tenant: str, case: str
) -> None:
    """GET /mcp/servers: owners and admins keep OAuth details. Other visible
    users get no OAuth endpoint and no server URL."""
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    server.oauth_authorization_endpoint = "https://auth.example.com/authorize"
    server.oauth_token_endpoint = "https://auth.example.com/token"
    db.commit()
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)

    response = _client(db, actor).get("/mcp/servers", headers={"X-Test-Tenant": tenant})

    assert response.status_code == 200
    entries = response.json()["mcp_servers"]
    entry = next(item for item in entries if item["id"] == server.id)
    if case in ("owner", "admin"):
        assert entry["server_url"] == url
        assert entry["oauth_token_endpoint"] == "https://auth.example.com/token"
    else:
        assert entry["server_url"] == ""
        assert entry["oauth_authorization_endpoint"] is None
        assert entry["oauth_token_endpoint"] is None


def _persona_with_server(db: Session, server: MCPServer, owner: User) -> int:
    """A public agent whose tool is the server, so the persona listing reads it."""
    persona = Persona(
        name=f"listing-{uuid4().hex[:8]}",
        description="listing",
        public_permission=PersonaSharePermission.EDITOR,
        user_id=owner.id,
        is_public=True,
    )
    db.add(persona)
    db.flush()
    tool = Tool(
        name=f"listing-tool-{uuid4().hex[:8]}",
        description="listing",
        user_id=owner.id,
        mcp_server_id=server.id,
    )
    db.add(tool)
    db.flush()
    db.add(Persona__Tool(persona_id=persona.id, tool_id=tool.id))
    db.commit()
    return persona.id


@pytest.mark.parametrize("case", PRINCIPALS)
def test_listings_never_expose_credentials_or_private_setup(
    db: Session, tenant: str, case: str
) -> None:
    """All three listings: the stored token never appears. Only owner and admin get
    OAuth endpoints for a private server."""
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    server.oauth_authorization_endpoint = "https://auth.example.com/authorize"
    server.oauth_token_endpoint = "https://auth.example.com/token"
    db.commit()
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)
    upsert_user_connection_config(
        server_id=server.id,
        user_email=actor.email,
        config_data=MCPConnectionData(headers=AUTH_HEADER),
        db_session=db,
    )
    owner = _caller(db, "listing-agent-owner", [Permission.BASIC_ACCESS])
    persona_id = _persona_with_server(db, server, owner)
    client = _client(db, actor)
    headers = {"X-Test-Tenant": tenant}

    responses = {
        "/mcp/servers": client.get("/mcp/servers", headers=headers),
        "/mcp/servers/craft": client.get("/mcp/servers/craft", headers=headers),
        f"/mcp/servers/persona/{persona_id}": client.get(
            f"/mcp/servers/persona/{persona_id}", headers=headers
        ),
    }
    for path, response in responses.items():
        assert response.status_code == 200, path
        assert "synthetic" not in response.text, path
        entry = next(
            item for item in response.json()["mcp_servers"] if item["id"] == server.id
        )
        if case in ("owner", "admin"):
            assert entry["oauth_token_endpoint"] == "https://auth.example.com/token", (
                path
            )
        else:
            assert entry["oauth_token_endpoint"] is None, path
            assert entry["oauth_authorization_endpoint"] is None, path
            assert entry["server_url"] == "", path
            assert not (entry["auth_template"] or {}).get("headers"), path


@pytest.mark.parametrize("case", ["direct", "group"])
def test_policy_status_ignores_client_input(
    db: Session, tenant: str, case: str
) -> None:
    """policy_blocked comes from the server and the user, never from the request."""
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    actor = _actor(db, server, case, Permission.BASIC_ACCESS)

    response = _client(db, actor).get(
        "/mcp/servers/craft?policy_blocked=false&craft_connected=true",
        headers={
            "X-Test-Tenant": tenant,
            "X-Policy-Blocked": "false",
            "X-Craft-Connected": "true",
        },
    )

    assert response.status_code == 200
    entry = next(
        item for item in response.json()["mcp_servers"] if item["id"] == server.id
    )
    assert entry.get("policy_blocked") is True
    assert entry["craft_connected"] is False
