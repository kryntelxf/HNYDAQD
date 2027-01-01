"""Registers test-only doubles for tool tests. They decide no policy."""

from tests.unit.onyx.tools.egress_double import (  # noqa: F401
    mcp_access_allowed,
    tool_egress,
)
