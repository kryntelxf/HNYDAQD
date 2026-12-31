"""The transport runner checks the CREDENTIAL grant before any connection opens.

Denial must stop the call before the transport runs. Each test grants or refuses
the server through the fixtures in conftest.py, which use the real gate code.
"""

import asyncio
from typing import Any

import pytest
from _grants import DestinationGrants
from mcp import ClientSession

from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.server.features.mcp import client as mcp_client

_SERVER = "https://mcp.example.com/mcp"


class _TransportOpened(Exception):
    """Raised by the fake transport so a test can see it was reached."""


async def _use_session(_session: ClientSession) -> None:
    raise AssertionError("the session must not be reached in these tests")


def _opened_transport(*_args: Any, **_kwargs: Any) -> None:
    raise _TransportOpened()


def test_authorized_headers_reach_the_transport(
    monkeypatch: pytest.MonkeyPatch, destination_grants: DestinationGrants
) -> None:
    destination_grants.grant_mcp(_SERVER)
    monkeypatch.setattr(mcp_client, "streamablehttp_client", _opened_transport)
    runner = mcp_client._create_mcp_client_function_runner(
        _use_session, _SERVER, connection_headers={"Authorization": "Bearer t"}
    )
    with pytest.raises(_TransportOpened):
        asyncio.run(runner())


def test_headers_without_credential_grant_never_open_the_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened: list[str] = []

    def record(*args: Any, **_kwargs: Any) -> None:
        opened.append(str(args[0]))

    monkeypatch.setattr(mcp_client, "streamablehttp_client", record)
    runner = mcp_client._create_mcp_client_function_runner(
        _use_session, _SERVER, connection_headers={"Authorization": "Bearer t"}
    )
    with pytest.raises(OnyxError) as error:
        asyncio.run(runner())
    assert error.value.error_code == OnyxErrorCode.UNAUTHORIZED
    assert opened == []


def test_unauthenticated_calls_need_no_credential_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp_client, "streamablehttp_client", _opened_transport)
    runner = mcp_client._create_mcp_client_function_runner(_use_session, _SERVER)
    with pytest.raises(_TransportOpened):
        asyncio.run(runner())
