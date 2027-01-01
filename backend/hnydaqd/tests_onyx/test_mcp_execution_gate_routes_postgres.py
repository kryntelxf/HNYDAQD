"""PostgreSQL route tests: a restricted legacy MCP server in MIT is denied before any
credential is stored, any outbound probe runs, or any OAuth code is exchanged.

Each route runs for real against the test database. Grants are real rows. The
outbound steps are spies, and each test asserts that the spy was not reached.
"""

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import Request
from sqlalchemy.orm import Session

from hnydaqd.tests_onyx.pg_grant_fixtures import new_endpoint
from hnydaqd.tests_onyx.test_mcp_downgrade_execution_postgres import (
    PRINCIPALS,
    _grants,
    _member,
    _restricted_principal,
)
from hnydaqd.tests_onyx.test_mcp_execution_postgres import _persisted_server
from onyx.db import mcp as mcp_db
from onyx.db.enums import MCPAuthenticationType
from onyx.db.mcp import upsert_user_connection_config
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.server.features.mcp import api, credentials
from onyx.server.features.mcp.models import (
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


class _OutboundReached(Exception):
    """Raised by the outbound spy when a request reaches the outbound check."""


@pytest.fixture(autouse=True)
def _mit_build() -> Iterator[None]:
    """Run every test as the MIT build, where EE code and license are absent."""
    with patch.object(global_version, "is_ee_version", return_value=False):
        yield


@pytest.mark.parametrize("case", PRINCIPALS)
def test_save_credentials_denied_before_persist_or_probe(
    db: Session, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    request = MCPUserCredentialsRequest.model_construct(
        server_id=server.id,
        credentials={"api_key": "synthetic-key"},
        transport="STREAMABLE_HTTP",
    )

    with (
        patch.object(api, "upsert_user_connection_config") as upsert,
        patch.object(api, "test_mcp_server_credentials") as probe,
        pytest.raises(OnyxError) as error,
    ):
        api.save_user_credentials(request, db, user)

    assert error.value.error_code is OnyxErrorCode.UNAUTHORIZED
    # Visibility denials share the error code, so pin the gate's own message.
    assert error.value.detail == EXECUTION_DENIED
    upsert.assert_not_called()
    probe.assert_not_called()


@pytest.mark.parametrize("case", PRINCIPALS)
def test_oauth_connect_denied_before_outbound(db: Session, case: str) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    server.auth_type = MCPAuthenticationType.OAUTH
    db.commit()
    user = _restricted_principal(db, server, case)
    request = MCPUserOAuthConnectRequest.model_construct(server_id=server.id)

    # The spy stops the flow at the outbound check, so a baseline build cannot
    # continue into discovery or a provider call.
    with (
        patch.object(
            api, "require_mcp_outbound", side_effect=_OutboundReached()
        ) as outbound,
        pytest.raises((OnyxError, _OutboundReached)) as error,
    ):
        asyncio.run(
            api._connect_oauth(  # noqa: SLF001
                request, db, is_admin=case == "admin", user=user
            )
        )

    outbound.assert_not_called()
    assert isinstance(error.value, OnyxError)
    assert error.value.error_code is OnyxErrorCode.UNAUTHORIZED
    # Visibility denials share the error code, so pin the gate's own message.
    assert error.value.detail == EXECUTION_DENIED


@pytest.mark.parametrize("case", PRINCIPALS)
def test_oauth_callback_denied_before_code_exchange(db: Session, case: str) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    # The flow matches the stored connection, so a build without the gate reaches
    # the token exchange. Only stored-integrity checks are stubbed, not authorization.
    attempts = MagicMock()
    attempts.consume.return_value = SimpleNamespace(
        payload=SimpleNamespace(
            server_id=server.id,
            connection_config_id=7,
            client_information_fingerprint="fp",
            return_path="/return",
        )
    )
    request = cast(
        Request,
        SimpleNamespace(query_params={"state": "state-1", "code": "code-1"}),
    )
    stored = SimpleNamespace(id=7)

    with (
        patch.object(api, "MCP_OAUTH_ATTEMPTS", attempts),
        patch.object(api, "get_user_connection_config", return_value=stored),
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
        pytest.raises(OnyxError) as error,
    ):
        asyncio.run(api.process_oauth_callback(request, db, user))

    assert error.value.error_code is OnyxErrorCode.UNAUTHORIZED
    # Visibility denials share the error code, so pin the gate's own message.
    assert error.value.detail == EXECUTION_DENIED
    exchange.assert_not_awaited()


@pytest.mark.parametrize("case", PRINCIPALS)
def test_setup_for_existing_restricted_server_denied_before_outbound(
    db: Session, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    request = MCPSetupRequest.model_construct(
        existing_server_id=server.id,
        server_url=url,
        auth_type=MCPAuthenticationType.API_TOKEN,
        is_public=False,
    )

    with (
        patch.object(api, "require_mcp_outbound") as outbound,
        pytest.raises(OnyxError) as error,
    ):
        api._validate_mcp_setup(request, user, db)  # noqa: SLF001

    assert error.value.error_code is OnyxErrorCode.UNAUTHORIZED
    # Visibility denials share the error code, so pin the gate's own message.
    assert error.value.detail == EXECUTION_DENIED
    outbound.assert_not_called()


def test_execution_gate_allows_public_server_for_member(db: Session) -> None:
    """Public servers stay executable for a member with no grant."""
    url = new_endpoint()
    server = _persisted_server(db, url, public=True)
    member = _member(db)

    assert mcp_db.user_can_execute_mcp_server(member, server.id, db) is True


@pytest.mark.parametrize("case", PRINCIPALS)
def test_status_keeps_stored_credential_state_for_restricted_server(
    db: Session, case: str
) -> None:
    """Policy does not change the reported credential state. A stored credential
    still reads as connected, and the policy flag is reported separately."""
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    upsert_user_connection_config(
        server_id=server.id,
        user_email=user.email,
        config_data=MCPConnectionData(headers={"Authorization": "Bearer synthetic"}),
        db_session=db,
    )
    db.commit()

    status = credentials.user_connection_status(server, user, db)

    assert status is MCPConnectionStatus.CONNECTED
