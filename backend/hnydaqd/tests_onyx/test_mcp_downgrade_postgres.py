"""Probe: an EE-era restricted MCP server after a downgrade to the MIT build.

Must hold in MIT: with EE code absent, a restricted server grants nothing.
These tests are expected to FAIL on the current code. They pin the target behavior.
"""

from unittest.mock import patch
from uuid import uuid4

from sqlalchemy.orm import Session

from hnydaqd.tests_onyx.pg_support import make_user
from onyx.db.mcp import user_can_access_mcp_server
from onyx.db.models import (
    MCPServer,
    MCPServer__User,
    MCPServer__UserGroup,
    User,
    User__UserGroup,
    UserGroup,
)
from onyx.utils.variable_functionality import global_version


def _member(db: Session) -> User:
    member = make_user(f"member-{uuid4().hex[:8]}@example.com")
    db.add(member)
    db.commit()
    return member


def _restricted_server(db: Session) -> MCPServer:
    server = MCPServer(
        owner=f"owner-{uuid4().hex[:8]}@example.com",
        name=f"Restricted-{uuid4().hex[:8]}",
        server_url=f"https://{uuid4().hex[:8]}.example.com/mcp",
        is_public=False,
    )
    db.add(server)
    db.commit()
    db.refresh(server)
    return server


def test_mit_denies_direct_grant_on_restricted_server(db: Session) -> None:
    member = _member(db)
    server = _restricted_server(db)
    db.add(MCPServer__User(mcp_server_id=server.id, user_id=member.id))
    db.commit()

    with patch.object(global_version, "is_ee_version", return_value=False):
        assert user_can_access_mcp_server(member, server.id, db) is False


def test_mit_denies_group_grant_on_restricted_server(db: Session) -> None:
    member = _member(db)
    server = _restricted_server(db)
    group = UserGroup(name=f"grp-{uuid4().hex[:8]}", is_up_to_date=True)
    db.add(group)
    db.flush()
    db.add(User__UserGroup(user_id=member.id, user_group_id=group.id))
    db.add(MCPServer__UserGroup(mcp_server_id=server.id, user_group_id=group.id))
    db.commit()

    with patch.object(global_version, "is_ee_version", return_value=False):
        assert user_can_access_mcp_server(member, server.id, db) is False
