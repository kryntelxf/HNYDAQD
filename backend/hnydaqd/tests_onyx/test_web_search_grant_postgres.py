"""PostgreSQL proof for web search with a fixed endpoint and a real destination grant.

Only the search provider object is a stand-in. It is the network edge, so the test
counts its search calls. The guard, the grant rows, and the recheck are real.
"""

import uuid
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy.orm import Session

from hnydaqd.policy.tool_destination import WEB_SEARCH_PROVIDER_PREFIX
from hnydaqd.tests_onyx.pg_grant_fixtures import grant, revoke, user_with
from onyx.agents.tools import ToolInvocation
from onyx.db.enums import Permission
from onyx.llm.cancellation import CancellationSignal
from onyx.tools.hnydaqd_egress_guard import build_tool_egress_guard
from onyx.tools.hnydaqd_tool_gate import web_search_destinations
from onyx.tools.models import ToolContext
from onyx.tools.tool_implementations.web_search.models import WebSearchResult
from onyx.tools.tool_implementations.web_search.web_search_tool import WebSearchTool

pytestmark = pytest.mark.usefixtures("same_session", "tenant")

GATE = "onyx.tools.hnydaqd_tool_gate"
TOOL = "onyx.tools.tool_implementations.web_search.web_search_tool"
PROVIDER_TYPE = "brave"


def _search_model(endpoint: str) -> MagicMock:
    model = MagicMock()
    model.provider_type = PROVIDER_TYPE
    model.api_key = MagicMock()
    model.api_key.get_value.return_value = "fake-key"
    model.config = {"base_url": endpoint}
    return model


def _provider_name() -> str:
    return WEB_SEARCH_PROVIDER_PREFIX + PROVIDER_TYPE


def _build(db: Session, endpoint: str, user_id: str) -> tuple[WebSearchTool, MagicMock]:
    """Build the tool the way the constructor does: destinations, then guard, then tool."""
    model = _search_model(endpoint)
    provider = MagicMock()
    provider.search.return_value = [
        WebSearchResult(title="t", link="https://example.com", snippet="s")
    ]
    with patch(f"{GATE}.fetch_active_web_search_provider", return_value=model):
        destinations = web_search_destinations(db)
    guard = build_tool_egress_guard(
        user_id=user_id,
        llm_provider="openai",
        tool_label="WebSearchTool",
        destinations=destinations,
    )
    with (
        patch(f"{TOOL}.get_session_with_current_tenant") as session_ctx,
        patch(f"{TOOL}.fetch_active_web_search_provider", return_value=model),
        patch(f"{TOOL}.build_search_provider_from_config", return_value=provider),
    ):
        session_ctx.return_value.__enter__ = MagicMock(return_value=MagicMock())
        session_ctx.return_value.__exit__ = MagicMock(return_value=False)
        tool = WebSearchTool(tool_id=1, egress_guard=guard)
    return tool, provider


def _run(tool: WebSearchTool) -> Any:
    return tool.run(
        invocation=ToolInvocation(
            call_id="ws",
            arguments={"queries": ["python"]},
            cancellation=CancellationSignal(),
            update=lambda _progress: None,
        ),
        context=ToolContext(next_citation_num=1),
    )


def test_fixed_endpoint_with_active_grant_searches(db: Session) -> None:
    manager = user_with(db, "ws-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    endpoint = f"https://search-{uuid.uuid4().hex[:10]}.example.test"
    grant(db, manager, _provider_name(), endpoint)

    tool, provider = _build(db, endpoint, str(manager.id))
    result = _run(tool)

    assert result.is_error is False
    provider.search.assert_called_once()


def test_fixed_endpoint_revoked_grant_sends_nothing(db: Session) -> None:
    manager = user_with(db, "ws-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    endpoint = f"https://search-{uuid.uuid4().hex[:10]}.example.test"
    grant(db, manager, _provider_name(), endpoint)
    tool, provider = _build(db, endpoint, str(manager.id))
    revoke(db, manager, _provider_name(), endpoint)

    result = _run(tool)

    assert result.is_error is True
    assert "not authorized" in result.text
    provider.search.assert_not_called()
