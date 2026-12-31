"""PostgreSQL tests for OAuth provider destination grants.

Credentials travel to OAuth endpoints. Each endpoint needs its own OAUTH grant at
RAW_SECRET. A TOOL grant never covers that traffic, whatever its level or provider.
The SDK test drives the real OnyxOAuthClientProvider auth flow, so denial is seen
at the point where the request would leave.
"""

import asyncio
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from mcp.shared.auth import OAuthClientMetadata
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.tests_onyx.pg_grant_fixtures import (
    expire,
    grant,
    grant_for,
    in_tenant,
    new_endpoint,
    user_with,
)
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import revoke_destination_authorization__no_commit
from onyx.db.models import HnydaqdTrustAudit
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.server.features.mcp.hnydaqd_outbound import require_oauth_destination
from onyx.server.features.mcp.oauth import MCPRefreshLogContext, OnyxOAuthClientProvider

pytestmark = pytest.mark.usefixtures("tenant", "same_session")


def _audit_count(db: Session, operation: str) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(HnydaqdTrustAudit)
            .where(HnydaqdTrustAudit.operation == operation)
        )
        or 0
    )


def _manager(db: Session):
    return user_with(db, "oauth-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])


def _token_url() -> str:
    return f"{new_endpoint()}/token"


def _refused(url: str) -> None:
    with pytest.raises(OnyxError) as raised:
        require_oauth_destination(url)
    assert raised.value.error_code == OnyxErrorCode.UNAUTHORIZED


# A TOOL grant never authorizes OAuth credential transmission.


@pytest.mark.parametrize("provider", ["oauth", "mcp"])
def test_tool_grant_at_public_level_does_not_authorize_oauth(
    db: Session, provider: str
) -> None:
    manager = _manager(db)
    url = _token_url()
    grant_for(
        db,
        manager,
        provider=provider,
        endpoint=url,
        purpose=DestinationPurpose.TOOL,
        max_level="PUBLIC",
    )
    before = _audit_count(db, "oauth_destination.refused")

    _refused(url)

    assert _audit_count(db, "oauth_destination.refused") == before + 1


def test_tool_grant_at_raw_secret_does_not_authorize_oauth(db: Session) -> None:
    manager = _manager(db)
    url = _token_url()
    grant_for(
        db,
        manager,
        provider="oauth",
        endpoint=url,
        purpose=DestinationPurpose.TOOL,
        max_level="RAW_SECRET",
    )

    _refused(url)


def test_oauth_grant_below_raw_secret_is_refused(db: Session) -> None:
    manager = _manager(db)
    url = _token_url()
    grant_for(
        db,
        manager,
        provider="oauth",
        endpoint=url,
        purpose=DestinationPurpose.OAUTH,
        max_level="INTERNAL",
    )

    _refused(url)


def test_active_oauth_grant_at_raw_secret_is_accepted_and_audited(db: Session) -> None:
    manager = _manager(db)
    url = _token_url()
    grant_for(
        db,
        manager,
        provider="oauth",
        endpoint=url,
        purpose=DestinationPurpose.OAUTH,
        max_level="RAW_SECRET",
    )
    before = _audit_count(db, "oauth_destination.accepted")

    require_oauth_destination(url)

    assert _audit_count(db, "oauth_destination.accepted") == before + 1


@pytest.mark.parametrize("case", ["missing", "revoked", "expired", "cross_tenant"])
def test_refused_oauth_grant_states_deny(db: Session, case: str) -> None:
    manager = _manager(db)
    url = _token_url()
    if case in ("revoked", "expired"):
        grant_for(
            db,
            manager,
            provider="oauth",
            endpoint=url,
            purpose=DestinationPurpose.OAUTH,
            max_level="RAW_SECRET",
        )
    if case == "revoked":
        revoke_destination_authorization__no_commit(
            db,
            actor=manager,
            provider="oauth",
            endpoint=url,
            purpose=DestinationPurpose.OAUTH,
            reason="pg test revoke",
        )
        db.commit()
    if case == "expired":
        expire(db, url)
    if case == "cross_tenant":
        # Replace the grant with one from another tenant.
        with in_tenant(f"other-{url[-8:]}"):
            grant_for(
                db,
                _manager(db),
                provider="oauth",
                endpoint=url,
                purpose=DestinationPurpose.OAUTH,
                max_level="RAW_SECRET",
            )

    _refused(url)


def test_audit_failure_denies_oauth_request(db: Session) -> None:
    manager = _manager(db)
    url = _token_url()
    grant_for(
        db,
        manager,
        provider="oauth",
        endpoint=url,
        purpose=DestinationPurpose.OAUTH,
        max_level="RAW_SECRET",
    )

    with patch(
        "onyx.db.hnydaqd_connector_trust.get_session_with_tenant",
        side_effect=RuntimeError("audit store down"),
    ):
        _refused(url)


# The real SDK auth flow. A discovery request to the authorization server is refused
# before it is yielded, so it never leaves the process.


class _MemoryStorage:
    """In-memory token storage. The SDK reads it. Nothing here touches the network."""

    async def get_tokens(self) -> None:
        return None

    async def set_tokens(self, _tokens: Any) -> None:
        return None

    async def get_client_info(self) -> None:
        return None

    async def set_client_info(self, _client_info: Any) -> None:
        return None


def _provider(mcp_url: str) -> OnyxOAuthClientProvider:
    return OnyxOAuthClientProvider(
        server_url=mcp_url,
        client_metadata=OAuthClientMetadata(
            redirect_uris=["https://app.example.test/callback"],
            client_name="hnydaqd test",
        ),
        storage=_MemoryStorage(),  # type: ignore[arg-type]
        refresh_log_context=MCPRefreshLogContext(
            mcp_server_id=None,
            mcp_server_name="test",
            connection_config_id=None,
            transport="streamable-http",
            oauth_provider_mode="auto_discovery",
            oauth_cimd_enabled=False,
        ),
    )


def _challenge(request: httpx.Request, prm_url: str) -> httpx.Response:
    return httpx.Response(
        401,
        headers={"WWW-Authenticate": f'Bearer resource_metadata="{prm_url}"'},
        request=request,
    )


def test_sdk_discovery_request_is_refused_without_oauth_grant(db: Session) -> None:
    base = new_endpoint()
    mcp_url = f"{base}/mcp"
    prm_url = f"{base}/.well-known/oauth-protected-resource/mcp"
    manager = _manager(db)
    # A TOOL grant on the MCP server is real, and it still does not cover discovery.
    grant(db, manager, "mcp", mcp_url)

    async def run() -> None:
        flow = _provider(mcp_url).async_auth_flow(httpx.Request("POST", mcp_url))
        first = await flow.__anext__()
        assert str(first.url) == mcp_url
        with pytest.raises(OnyxError) as raised:
            await flow.asend(_challenge(first, prm_url))
        assert raised.value.error_code == OnyxErrorCode.UNAUTHORIZED
        await flow.aclose()

    asyncio.run(run())


def test_sdk_discovery_request_is_yielded_with_matching_oauth_grant(
    db: Session,
) -> None:
    base = new_endpoint()
    mcp_url = f"{base}/mcp"
    prm_url = f"{base}/.well-known/oauth-protected-resource/mcp"
    manager = _manager(db)
    grant_for(
        db,
        manager,
        provider="oauth",
        endpoint=prm_url,
        purpose=DestinationPurpose.OAUTH,
        max_level="RAW_SECRET",
    )

    async def run() -> str:
        flow = _provider(mcp_url).async_auth_flow(httpx.Request("POST", mcp_url))
        first = await flow.__anext__()
        discovery = await flow.asend(_challenge(first, prm_url))
        url = str(discovery.url)
        await flow.aclose()
        return url

    assert asyncio.run(run()) == prm_url
