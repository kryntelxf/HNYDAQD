"""OAuth discovery: each metadata host needs its own OAUTH grant before a request.

Grants and audit rows are real PostgreSQL rows. The HTTP layer is an httpx
MockTransport that records every request it receives. It stands in for the remote
servers only. A refused request must never reach that transport.
"""

from __future__ import annotations

import asyncio
from uuid import uuid4

import httpx
import pytest
from mcp.client.auth.utils import (
    build_oauth_authorization_server_metadata_discovery_urls,
    build_protected_resource_metadata_discovery_urls,
)
from mcp.shared.auth_utils import resource_url_from_server_url
from sqlalchemy.orm import Session

from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.tests_onyx.pg_grant_fixtures import (
    grant,
    grant_for,
    new_endpoint,
    user_with,
)
from onyx.db.enums import Permission
from onyx.db.models import User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.server.features.mcp import oauth_discovery

pytestmark = pytest.mark.usefixtures("tenant", "same_session")


def _prm_candidates(mcp_url: str, prm_url: str) -> list[str]:
    """Every protected resource metadata URL discovery may request, in SDK order."""
    return build_protected_resource_metadata_discovery_urls(prm_url, mcp_url)


def _as_candidates(auth_base: str, mcp_url: str) -> list[str]:
    return build_oauth_authorization_server_metadata_discovery_urls(auth_base, mcp_url)


def _grant_each(db: Session, manager: User, urls: list[str]) -> None:
    for endpoint in urls:
        grant_for(
            db,
            manager,
            provider="oauth",
            endpoint=endpoint,
            purpose=DestinationPurpose.OAUTH,
            max_level="RAW_SECRET",
        )


def _setup() -> tuple[str, str, str]:
    """Return the MCP URL, its protected resource metadata URL, and the auth host."""
    base = new_endpoint()
    mcp_url = f"{base}/mcp"
    prm_url = f"{base}/.well-known/oauth-protected-resource/mcp"
    auth_base = f"https://as-{uuid4().hex[:10]}.example.test"
    return mcp_url, prm_url, auth_base


def _run_discovery(
    monkeypatch: pytest.MonkeyPatch,
    mcp_url: str,
    prm_url: str,
    auth_base: str,
    seen: list[str],
) -> None:

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen.append(url)
        if url == mcp_url:
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": f'Bearer resource_metadata="{prm_url}"'},
                request=request,
            )
        if url == prm_url:
            body = {
                "resource": str(resource_url_from_server_url(mcp_url)),
                "authorization_servers": [auth_base],
            }
            return httpx.Response(200, json=body, request=request)
        return httpx.Response(404, request=request)

    def factory(*_args: object, **kwargs: object) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            timeout=kwargs.get("timeout"),  # type: ignore[arg-type]
        )

    monkeypatch.setattr(oauth_discovery, "mcp_ssrf_httpx_client_factory", factory)
    asyncio.run(oauth_discovery.discover_oauth_capabilities(mcp_url))


def test_metadata_on_other_host_is_refused_before_request(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every PRM candidate has a grant. The authorization server host has none, so
    its metadata request must never leave the process."""
    mcp_url, prm_url, auth_base = _setup()
    manager = user_with(
        db, "discovery-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    _grant_each(db, manager, _prm_candidates(mcp_url, prm_url))

    seen: list[str] = []
    with pytest.raises(OnyxError) as raised:
        _run_discovery(monkeypatch, mcp_url, prm_url, auth_base, seen)
    assert raised.value.error_code == OnyxErrorCode.UNAUTHORIZED
    # The PRM step ran, so the refusal happened at the authorization server host.
    assert prm_url in seen
    assert not any(url.startswith(auth_base) for url in seen)


def test_mcp_resource_grant_does_not_cover_metadata_host(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A TOOL grant on the MCP server does not authorize discovery requests."""
    mcp_url, prm_url, auth_base = _setup()
    manager = user_with(
        db, "discovery-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    grant(db, manager, "mcp", mcp_url)

    seen: list[str] = []
    with pytest.raises(OnyxError):
        _run_discovery(monkeypatch, mcp_url, prm_url, auth_base, seen)
    assert not any(url.startswith(auth_base) for url in seen)


def test_metadata_with_its_own_grant_is_requested(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With an OAUTH grant for each candidate URL, the request reaches the transport."""
    mcp_url, prm_url, auth_base = _setup()
    manager = user_with(
        db, "discovery-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
    )
    _grant_each(db, manager, _prm_candidates(mcp_url, prm_url))
    _grant_each(db, manager, _as_candidates(auth_base, mcp_url))

    seen: list[str] = []
    _run_discovery(monkeypatch, mcp_url, prm_url, auth_base, seen)

    assert any(url.startswith(auth_base) for url in seen)
