"""Unit checks for recheck_tool_egress paths that need no database.

Each case must deny before any session is opened.
"""

from unittest.mock import MagicMock, patch

import pytest

from onyx.tools.hnydaqd_egress_guard import (
    ToolEgressDenied,
    ToolEgressGuard,
    recheck_tool_egress,
)
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR

_MODULE = "onyx.tools.hnydaqd_egress_guard"


def _guard(tenant_id: str = "tenant-a") -> ToolEgressGuard:
    return ToolEgressGuard(
        tenant_id=tenant_id,
        user_id="user-1",
        llm_provider="openai",
        tool_label="custom-tool",
        destinations=(None,),
    )


@pytest.fixture(autouse=True)
def _enforce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HNYDAQD_RETRIEVAL_GATE", raising=False)


def test_missing_guard_denies_before_any_session() -> None:
    session = MagicMock(side_effect=AssertionError("no session may open"))
    with patch(f"{_MODULE}.get_session_with_current_tenant", session):
        with pytest.raises(ToolEgressDenied):
            recheck_tool_egress(None)
    session.assert_not_called()


def test_tenant_mismatch_denies_before_any_session() -> None:
    session = MagicMock(side_effect=AssertionError("no session may open"))
    token = CURRENT_TENANT_ID_CONTEXTVAR.set("tenant-b")
    try:
        with patch(f"{_MODULE}.get_session_with_current_tenant", session):
            with pytest.raises(ToolEgressDenied):
                recheck_tool_egress(_guard("tenant-a"))
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(token)
    session.assert_not_called()


def test_session_failure_denies() -> None:
    token = CURRENT_TENANT_ID_CONTEXTVAR.set("tenant-a")
    try:
        with patch(
            f"{_MODULE}.get_session_with_current_tenant",
            side_effect=RuntimeError("db down"),
        ):
            with pytest.raises(ToolEgressDenied):
                recheck_tool_egress(_guard("tenant-a"))
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(token)
