"""PostgreSQL probe: a restricted MCP server must not execute after EE is removed (MIT).

Expected to FAIL on the unchanged code at 88e520e for the execution cases. Grants are
real rows. Credential resolution and the outbound MCP call are spies, so each test
can count them. Preconditions assert the access path under test is the one in use.

This file tests behavior only. It does not prove an EE license status. No EE build is
available in the checkout, so EE behavior is not covered here.
"""

from collections.abc import Iterator
from unittest.mock import patch
from uuid import uuid4

import pytest
from mcp.types import CallToolResult, TextContent
from sqlalchemy.orm import Session

from hnydaqd.tests_onyx.pg_grant_fixtures import (
    grant,
    grant_credential,
    new_endpoint,
    user_with,
)
from hnydaqd.tests_onyx.pg_support import make_user
from hnydaqd.tests_onyx.test_mcp_execution_postgres import (
    CALL,
    SANDBOX,
    _construct,
    _credentials,
    _mcp_tools,
    _persisted_server,
    _resolve_headers,
    _run,
    _share,
)
from onyx.db.enums import MCPAuthenticationType, Permission
from onyx.db.mcp import (
    get_mcp_server_by_id,
    get_mcp_servers_accessible_to_user,
    user_can_access_mcp_server,
)
from onyx.db.models import (
    MCPServer,
    MCPServer__UserGroup,
    User,
    User__UserGroup,
    UserGroup,
)
from onyx.sandbox_proxy.credential_injection import CredentialUnavailableError
from onyx.server.features.build.sandbox.util.mcp_config import resolve_craft_mcp_servers
from onyx.utils.variable_functionality import global_version

pytestmark = pytest.mark.usefixtures("same_session", "tenant")

PRINCIPALS = ["direct", "group", "owner", "admin"]
OK_RESULT = CallToolResult(content=[TextContent(type="text", text="ok")])


@pytest.fixture(autouse=True)
def _mit_build() -> Iterator[None]:
    """Run every test as the MIT build, where EE code and license are absent."""
    with patch.object(global_version, "is_ee_version", return_value=False):
        yield


def _member(db: Session) -> User:
    member = make_user(f"member-{uuid4().hex[:8]}@example.com")
    db.add(member)
    db.flush()
    db.commit()
    return member


def _group_grant(db: Session, server: MCPServer, member: User) -> None:
    group = UserGroup(name=f"grp-{uuid4().hex[:8]}", is_up_to_date=True)
    db.add(group)
    db.flush()
    db.add(User__UserGroup(user_id=member.id, user_group_id=group.id))
    db.add(MCPServer__UserGroup(mcp_server_id=server.id, user_group_id=group.id))
    db.commit()


def _grants(db: Session, url: str) -> None:
    """Destination and credential grants, so only the access rule can decide."""
    manager = user_with(db, "mcp-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    grant(db, manager, "mcp", url)
    grant_credential(db, manager, url)


def _admin(db: Session) -> User:
    """Admin through the user's global permission set, not an HNYDAQD assignment row."""
    admin = make_user(f"mcp-admin-{uuid4().hex[:8]}@example.com", admin=True)
    db.add(admin)
    db.flush()
    db.commit()
    return admin


def _restricted_principal(db: Session, server: MCPServer, case: str) -> User:
    """A user who holds one of the four legacy access paths to a restricted server."""
    if case == "admin":
        return _admin(db)
    user = _member(db)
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


# 1-4: a restricted legacy server must not execute for any of these principals.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_mit_restricted_server_denies_execution(db: Session, case: str) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    assert user_can_access_mcp_server(user, server.id, db) is True

    tools, _ = _construct(db, server, user, check_access=False)
    mcp_tools = _mcp_tools(tools)

    # Denial may happen at build (pinned by the build test) or at run. Either counts.
    with patch(CALL, return_value=OK_RESULT) as call:
        results = [_run(tool) for tool in mcp_tools]

    assert all(result.is_error is True for result in results)
    call.assert_not_called()


# 5: visibility and administration of the same legacy server keep working.


def test_mit_visibility_and_deletion_of_restricted_server_remain(db: Session) -> None:
    url = new_endpoint()
    server = _persisted_server(db, url, public=False)
    server_id = server.id
    admin = _admin(db)
    owner = _member(db)
    server.owner = owner.email
    db.commit()

    for viewer in (admin, owner):
        assert user_can_access_mcp_server(viewer, server_id, db) is True
        assert server_id in {
            s.id for s in get_mcp_servers_accessible_to_user(viewer, db)
        }
    assert get_mcp_server_by_id(server_id, db).id == server_id

    db.delete(server)
    db.commit()
    assert db.get(MCPServer, server_id) is None


# 6: a public server keeps its authorized execution behavior.


def test_mit_public_server_still_executes_for_authorized_user(db: Session) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=True)
    member = _member(db)

    tools, _ = _construct(db, server, member, check_access=False)
    mcp_tools = _mcp_tools(tools)
    assert mcp_tools, "precondition: a tool was built for the public server"

    with patch(CALL, return_value=OK_RESULT) as call:
        assert _run(mcp_tools[0]).is_error is False
    call.assert_called_once()


# 7: tool construction denies a restricted legacy server before credential resolution.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_mit_restricted_server_builds_no_tool_before_credentials(
    db: Session, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    assert user_can_access_mcp_server(user, server.id, db) is True

    tools, resolve = _construct(db, server, user, check_access=False)

    assert _mcp_tools(tools) == []
    resolve.assert_not_called()


# 8: sandbox credential injection is denied before any credential is resolved, for
# every principal. The resolver and its credential spy run for real.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_mit_sandbox_injects_no_credentials_for_restricted_server(
    db: Session, tenant: str, case: str
) -> None:
    url = new_endpoint()
    _grants(db, url)
    server = _persisted_server(db, url, public=False)
    user = _restricted_principal(db, server, case)
    assert user_can_access_mcp_server(user, server.id, db) is True

    with (
        patch(
            f"{SANDBOX}.resolve_mcp_credentials", return_value=_credentials()
        ) as resolve,
        patch(f"{SANDBOX}.emit_credential_access"),
    ):
        with pytest.raises(CredentialUnavailableError):
            _resolve_headers(server, user, tenant)

    resolve.assert_not_called()


# 9: craft configuration must not list a restricted legacy server for any principal.


@pytest.mark.parametrize("case", PRINCIPALS)
def test_mit_craft_config_omits_restricted_server(db: Session, case: str) -> None:
    url = new_endpoint()
    server = _persisted_server(db, url, public=False)
    server.auth_type = MCPAuthenticationType.NONE
    db.commit()
    user = _restricted_principal(db, server, case)

    emitted = {config.url for config in resolve_craft_mcp_servers(db, user)}

    assert server.server_url not in emitted


def test_mit_craft_config_emits_public_server_control(db: Session) -> None:
    """Control for the craft test: an unauthenticated public server is emitted."""
    url = new_endpoint()
    server = _persisted_server(db, url, public=True)
    server.auth_type = MCPAuthenticationType.NONE
    db.commit()
    member = _member(db)

    emitted = {config.url for config in resolve_craft_mcp_servers(db, member)}

    assert server.server_url in emitted
