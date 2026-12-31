"""Real PostgreSQL destination grants for upstream external MCP tests.

These tests save MCP servers through the same gates as production. The grants
below go through the admin grant writer, with a manager who holds
HNYDAQD_DESTINATION_AUTH_MANAGE, and they are revoked after each test. Grants
are not inserted as raw rows. Denial behaviour is covered by the hnydaqd suites.
"""

from collections.abc import Iterator

import pytest
from hnydaqd.tests_onyx.pg_grant_fixtures import (
    grant,
    grant_credential,
    revoke,
    revoke_credential,
    user_with,
)
from sqlalchemy.orm import Session

from onyx.db.enums import Permission

_MCP_SERVERS = (
    "https://new.example.com/mcp",
    "https://old.example.com/mcp",
    "http://upstream.example.com/mcp",
    "https://example.com/mcp",
)


@pytest.fixture(autouse=True)
def mcp_destination_grants(db_session: Session) -> Iterator[None]:
    manager = user_with(
        db_session,
        "mcp-external-manager",
        [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE],
    )
    for url in _MCP_SERVERS:
        grant(db_session, manager, "mcp", url)
        grant_credential(db_session, manager, url)
    yield
    for url in _MCP_SERVERS:
        revoke_credential(db_session, manager, url)
        revoke(db_session, manager, "mcp", url)
