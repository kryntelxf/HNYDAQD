"""Test-only egress guard double for tool behavior tests.

The double does not read grants and does not decide policy. It accepts only
DOUBLE_GUARD, refuses None as production does, and allows or denies by the
test's own setting. Grant policy is proven by PostgreSQL tests in
backend/hnydaqd/tests_onyx.
"""

from collections.abc import Iterator
from contextlib import ExitStack
from unittest.mock import patch

import pytest

from onyx.tools.hnydaqd_egress_guard import ToolEgressDenied, ToolEgressGuard

DOUBLE_GUARD = ToolEgressGuard(
    tenant_id="test-tenant",
    user_id="test-user",
    llm_provider="test-provider",
    tool_label="test-tool",
    destinations=(None,),
)

_CREDENTIAL_RECHECK_TARGET = (
    "onyx.tools.tool_implementations.mcp.mcp_tool.recheck_credential_egress"
)
_RECHECK_TARGETS = (
    "onyx.tools.tool_implementations.custom.custom_tool.recheck_tool_egress",
    "onyx.tools.tool_implementations.mcp.mcp_tool.recheck_tool_egress",
    "onyx.tools.tool_implementations.images.image_generation_tool.recheck_tool_egress",
    "onyx.tools.tool_implementations.web_search.web_search_tool.recheck_tool_egress",
    "onyx.tools.tool_implementations.open_url.open_url_tool.recheck_tool_egress",
)


class EgressDouble:
    def __init__(self) -> None:
        self.allowed = True
        self.credential_allowed = True
        self.checks = 0
        self.credential_checks = 0
        self.credential_targets: list[tuple[str | None, str]] = []

    def recheck_credential(self, *, server_url: str | None, tool_label: str) -> None:
        """Credential grant double. It records the check and never reads grants."""
        self.credential_checks += 1
        self.credential_targets.append((server_url, tool_label))
        if not self.credential_allowed:
            raise ToolEgressDenied("test double denies credentials")

    def recheck(self, guard: ToolEgressGuard | None) -> None:
        self.checks += 1
        if guard is None:
            raise ToolEgressDenied("external tool has no egress guard")
        if guard is not DOUBLE_GUARD:
            raise ToolEgressDenied("test double received a foreign guard")
        if not self.allowed:
            raise ToolEgressDenied("test double denies")


@pytest.fixture
def tool_egress() -> Iterator[EgressDouble]:
    double = EgressDouble()
    with ExitStack() as stack:
        for target in _RECHECK_TARGETS:
            stack.enter_context(patch(target, side_effect=double.recheck))
        stack.enter_context(
            patch(
                _CREDENTIAL_RECHECK_TARGET,
                side_effect=double.recheck_credential,
            )
        )
        yield double


@pytest.fixture(autouse=True)
def mcp_access_allowed() -> Iterator[None]:
    """Test-only: the MCP access lookup needs PostgreSQL. These unit tests check tool
    results and reauth marking, not access. PostgreSQL tests in backend/hnydaqd/tests_onyx
    prove revoked access is denied.
    """
    with patch(
        "onyx.tools.tool_implementations.mcp.mcp_tool.MCPTool._user_still_has_access",
        return_value=True,
    ):
        yield
