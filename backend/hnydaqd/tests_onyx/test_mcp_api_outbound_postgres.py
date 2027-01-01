"""HTTP tests for MCP API paths that reach an MCP server, on PostgreSQL.

The routes run for real: the permission dependency and the destination gate read
PostgreSQL. Only the identity is supplied by the test, and the outbound client
(discovery, probe, credential validation) is a spy. A denial must leave the spies
uncalled. Credentials are resolved only after the grant is confirmed.
"""

import contextlib
from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.tests_onyx.pg_grant_fixtures import (
    expire,
    grant,
    grant_credential,
    grant_for,
    in_tenant,
    new_endpoint,
    plain_user,
    revoke,
    user_with,
)
from onyx.auth.users import current_user
from onyx.db.engine.sql_engine import get_session
from onyx.db.enums import (
    MCPAuthenticationPerformer,
    MCPAuthenticationType,
    MCPOAuthProviderMode,
    MCPTransport,
    Permission,
)
from onyx.db.models import MCPServer
from onyx.error_handling.exceptions import register_onyx_exception_handlers
from onyx.server.features.mcp import api as mcp_api
from onyx.server.features.mcp.credentials import ResolvedMCPCredentials
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR

pytestmark = pytest.mark.usefixtures("tenant", "same_session")

API = "onyx.server.features.mcp.api"
DENIAL_CASES = ["missing", "revoked", "expired", "cross_tenant", "audit_failure"]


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
        connection_data={"headers": {"Authorization": "Bearer synthetic-key"}},
        user_oauth_token=None,
        auth_type=MCPAuthenticationType.API_TOKEN,
        auth_template=None,
        user_email="member@example.com",
    )


async def _empty_stream(_url: str):  # type: ignore[no-untyped-def]
    if False:  # pragma: no cover
        yield ""


@contextlib.contextmanager
def _outbound(url: str) -> Iterator[SimpleNamespace]:
    spies = SimpleNamespace(
        resolve=MagicMock(return_value=_credentials()),
        discover=MagicMock(return_value=[]),
        validate=MagicMock(return_value=(True, "ok")),
        upsert=MagicMock(),
        probe=MagicMock(side_effect=_empty_stream),
    )
    with (
        patch(f"{API}.get_mcp_server_by_id", return_value=_server(url)),
        patch(f"{API}.user_can_access_mcp_server", return_value=True),
        patch(f"{API}.user_can_execute_mcp_server", return_value=True, create=True),
        patch(f"{API}.user_can_configure_mcp_credentials", return_value=True),
        patch(f"{API}.get_mcp_auth_template", return_value=None),
        patch(f"{API}.resolve_mcp_credentials", spies.resolve),
        patch(f"{API}.discover_mcp_tools", spies.discover),
        patch(f"{API}.test_mcp_server_credentials", spies.validate),
        patch(f"{API}.upsert_user_connection_config", spies.upsert),
        patch(f"{API}._hot_reload_craft_sessions"),
        patch(f"{API}.stream_mcp_probe", spies.probe),
    ):
        yield spies


def _client(db: Session, actor: object) -> TestClient:
    app = FastAPI()
    register_onyx_exception_handlers(app)
    app.include_router(mcp_api.router)
    app.include_router(mcp_api.admin_router)
    app.dependency_overrides[current_user] = lambda: actor
    app.dependency_overrides[get_session] = lambda: db

    @app.middleware("http")
    async def tenant_from_header(request: Request, call_next):  # type: ignore[no-untyped-def]
        tenant = request.headers.get("X-Test-Tenant")
        token = CURRENT_TENANT_ID_CONTEXTVAR.set(tenant) if tenant else None
        try:
            return await call_next(request)
        finally:
            if token is not None:
                CURRENT_TENANT_ID_CONTEXTVAR.reset(token)

    return TestClient(app, raise_server_exceptions=False)


def _arrange(db: Session, tenant: str, url: str, case: str) -> object:
    """Prepare the grant state for one denial case. Returns the manager user."""
    manager = user_with(
        db, "mcp-api-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    if case in ("revoked", "expired"):
        grant(db, manager, "mcp", url)
    if case == "revoked":
        revoke(db, manager, "mcp", url)
    if case == "expired":
        expire(db, url)
    if case == "cross_tenant":
        # The manager must hold its assignment in the tenant that writes the grant.
        with in_tenant(f"other-{tenant[-8:]}"):
            other = user_with(
                db, "mcp-api-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
            )
            grant(db, other, "mcp", url)
    return manager


# List tools (user path): discovery and credential resolution.


@pytest.mark.parametrize("case", DENIAL_CASES)
def test_list_tools_denied_before_credentials_or_discovery(
    db: Session, tenant: str, case: str
) -> None:
    url = f"{new_endpoint()}/mcp"
    _arrange(db, tenant, url, case)
    member = plain_user(db, "member", [Permission.BASIC_ACCESS])
    client = _client(db, member)

    with _outbound(url) as spies:
        if case == "audit_failure":
            grant(
                db,
                user_with(db, "mgr", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]),
                "mcp",
                url,
            )
            with patch(
                "onyx.db.hnydaqd_connector_trust.get_session_with_tenant",
                side_effect=RuntimeError("audit store down"),
            ):
                response = client.get(
                    "/mcp/server/1/tools", headers={"X-Test-Tenant": tenant}
                )
        else:
            response = client.get(
                "/mcp/server/1/tools", headers={"X-Test-Tenant": tenant}
            )

    assert response.status_code == 403
    spies.resolve.assert_not_called()
    spies.discover.assert_not_called()


def test_list_tools_authorized_resolves_then_discovers(
    db: Session, tenant: str
) -> None:
    url = f"{new_endpoint()}/mcp"
    manager = user_with(
        db, "mcp-api-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    member = plain_user(db, "member", [Permission.BASIC_ACCESS])
    client = _client(db, member)

    with _outbound(url) as spies:
        response = client.get("/mcp/server/1/tools", headers={"X-Test-Tenant": tenant})

    assert response.status_code == 200, response.text
    spies.resolve.assert_called_once()
    spies.discover.assert_called_once()


# Save user credentials: validation sends the credentials, so it must come after the grant.


def _save_body() -> dict[str, object]:
    return {
        "server_id": 1,
        "credentials": {"api_key": "synthetic-key"},
        "transport": "streamable-http",
    }


@pytest.mark.parametrize("case", ["missing", "revoked", "expired", "cross_tenant"])
def test_save_credentials_denied_before_validation_or_persist(
    db: Session, tenant: str, case: str
) -> None:
    url = f"{new_endpoint()}/mcp"
    _arrange(db, tenant, url, case)
    member = plain_user(db, "member", [Permission.BASIC_ACCESS])
    client = _client(db, member)

    with _outbound(url) as spies:
        response = client.post(
            "/mcp/user-credentials",
            json=_save_body(),
            headers={"X-Test-Tenant": tenant},
        )

    assert response.status_code == 403
    spies.validate.assert_not_called()
    spies.upsert.assert_not_called()
    spies.resolve.assert_not_called()


@pytest.mark.parametrize("case", ["tool_only", "public_tool_only"])
def test_save_credentials_tool_grant_alone_is_denied(
    db: Session, tenant: str, case: str
) -> None:
    """The TOOL grant covers data delivery only. The submitted secret needs CREDENTIAL."""
    url = f"{new_endpoint()}/mcp"
    manager = user_with(
        db, "mcp-api-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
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
    member = plain_user(db, "member", [Permission.BASIC_ACCESS])
    client = _client(db, member)

    with _outbound(url) as spies:
        response = client.post(
            "/mcp/user-credentials",
            json=_save_body(),
            headers={"X-Test-Tenant": tenant},
        )

    assert response.status_code == 403
    spies.validate.assert_not_called()
    spies.upsert.assert_not_called()
    spies.resolve.assert_not_called()


def test_save_credentials_authorized_validates_then_persists(
    db: Session, tenant: str
) -> None:
    url = f"{new_endpoint()}/mcp"
    manager = user_with(
        db, "mcp-api-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)
    member = plain_user(db, "member", [Permission.BASIC_ACCESS])
    client = _client(db, member)

    with _outbound(url) as spies:
        response = client.post(
            "/mcp/user-credentials",
            json=_save_body(),
            headers={"X-Test-Tenant": tenant},
        )

    assert response.status_code == 200, response.text
    spies.validate.assert_called_once()
    spies.upsert.assert_called_once()


# Probe: connects to a URL that the admin supplies.


@pytest.mark.parametrize("case", DENIAL_CASES)
def test_probe_denied_before_streaming(db: Session, tenant: str, case: str) -> None:
    url = f"{new_endpoint()}/mcp"
    _arrange(db, tenant, url, case)
    admin = plain_user(db, "probe-admin", [Permission.MANAGE_ACTIONS])
    client = _client(db, admin)

    with _outbound(url) as spies:
        if case == "audit_failure":
            grant(
                db,
                user_with(db, "mgr", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]),
                "mcp",
                url,
            )
            with patch(
                "onyx.db.hnydaqd_connector_trust.get_session_with_tenant",
                side_effect=RuntimeError("audit store down"),
            ):
                response = client.post(
                    "/admin/mcp/probe",
                    json={"server_url": url},
                    headers={"X-Test-Tenant": tenant},
                )
        else:
            response = client.post(
                "/admin/mcp/probe",
                json={"server_url": url},
                headers={"X-Test-Tenant": tenant},
            )

    assert response.status_code == 403
    spies.probe.assert_not_called()


def test_probe_authorized_streams(db: Session, tenant: str) -> None:
    url = f"{new_endpoint()}/mcp"
    manager = user_with(
        db, "mcp-api-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    grant(db, manager, "mcp", url)
    admin = plain_user(db, "probe-admin", [Permission.MANAGE_ACTIONS])
    client = _client(db, admin)

    with _outbound(url) as spies:
        response = client.post(
            "/admin/mcp/probe",
            json={"server_url": url},
            headers={"X-Test-Tenant": tenant},
        )

    assert response.status_code == 200, response.text
    spies.probe.assert_called_once_with(url)
