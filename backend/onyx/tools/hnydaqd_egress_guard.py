"""HNYDAQD: execution-time destination check for external tools.

A tool is built once per turn, but a grant can be revoked later. Every external
request therefore calls recheck_tool_egress first. The check reads the grants
again, in a new session, before any credential or payload leaves the process.
Any doubt raises ToolEgressDenied, and the tool sends nothing.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.egress import external_tool_blocked, tool_egress_ceiling
from hnydaqd.policy.retrieval import MODE_OFF, gate_mode
from hnydaqd.policy.tool_destination import (
    MCP_PROVIDER,
    ToolDestination,
    make_tool_destination,
)
from sqlalchemy.orm import Session

from onyx.db.engine.sql_engine import get_session_with_current_tenant
from onyx.db.hnydaqd_connector_trust import (
    check_credential_destination,
    check_tool_destination,
)
from shared_configs.contextvars import get_current_tenant_id

logger = logging.getLogger(__name__)


class ToolEgressDenied(Exception):
    """Raised before an external tool sends anything. Carries no payload."""


@dataclass(frozen=True)
class ToolEgressGuard:
    tenant_id: str
    user_id: str
    llm_provider: str
    tool_label: str
    destinations: tuple[ToolDestination | None, ...]


def build_tool_egress_guard(
    *,
    user_id: str,
    llm_provider: str,
    tool_label: str,
    destinations: Sequence[ToolDestination | None],
) -> ToolEgressGuard:
    return ToolEgressGuard(
        tenant_id=get_current_tenant_id(),
        user_id=user_id,
        llm_provider=llm_provider,
        tool_label=tool_label,
        destinations=tuple(destinations) or (None,),
    )


def hnydaqd_external_tool_blocked(
    db_session: Session,
    *,
    user_id: str,
    llm_provider: str,
    tool_label: str,
    destinations: Sequence[ToolDestination | None],
) -> bool:
    """True when the tool must not run for these destinations. Each check is audited."""
    if gate_mode() == MODE_OFF:
        return False
    level = tool_egress_ceiling(llm_provider).value
    authorized: bool | None = True
    for destination in destinations or [None]:
        try:
            granted = check_tool_destination(
                db_session,
                level=level,
                destination=destination,
                tool_label=tool_label,
            )
        except Exception:
            # The message may hold sensitive detail, so only the tool name is logged.
            logger.error("HNYDAQD tool destination check raised for %s", tool_label)
            authorized = None
            break
        if not granted:
            authorized = False
    return external_tool_blocked(
        user_id=user_id,
        llm_provider=llm_provider,
        tool_label=tool_label,
        authorized=authorized,
    )


def hnydaqd_sandbox_mcp_blocked(
    db_session: Session,
    *,
    tool_label: str,
    server_url: str | None,
    carries_credentials: bool,
) -> bool:
    """True when the sandbox may not send MCP traffic to this server.

    Plumbing carries no model-chosen data, but it still uses the tool clearance.
    PUBLIC is never a shortcut. A TOOL grant at INTERNAL is required. When
    credentials are sent, a CREDENTIAL grant at RAW_SECRET is required too. Any
    doubt blocks, including an audit failure. Call this before credentials are
    resolved or refreshed.
    """
    if gate_mode() == MODE_OFF:
        return False
    destination = make_tool_destination(MCP_PROVIDER, server_url)
    if destination is None:
        return True
    try:
        granted = check_tool_destination(
            db_session,
            level=ClassificationLevel.INTERNAL.value,
            destination=destination,
            tool_label=tool_label,
        )
        if granted and carries_credentials:
            granted = check_credential_destination(
                db_session, server_url=server_url, tool_label=tool_label
            )
    except Exception:
        logger.error("HNYDAQD sandbox MCP destination check raised for %s", tool_label)
        return True
    return not granted


def recheck_credential_egress(*, server_url: str | None, tool_label: str) -> None:
    """Raise ToolEgressDenied unless a CREDENTIAL grant covers this server now.

    Call immediately before a tool sends credential headers or an OAuth token.
    """
    if gate_mode() == MODE_OFF:
        return
    try:
        with get_session_with_current_tenant() as db_session:
            granted = check_credential_destination(
                db_session, server_url=server_url, tool_label=tool_label
            )
    except Exception:
        logger.error("HNYDAQD credential recheck raised for %s", tool_label)
        raise ToolEgressDenied("credential destination check failed")
    if not granted:
        raise ToolEgressDenied("MCP credential destination is not authorized")


def recheck_tool_egress(guard: ToolEgressGuard | None) -> None:
    """Raise ToolEgressDenied unless the current grants allow the request now.

    Missing guard, tenant mismatch, DB failure, and audit failure all deny.
    """
    if gate_mode() == MODE_OFF:
        return
    if guard is None:
        raise ToolEgressDenied("external tool has no egress guard")
    if get_current_tenant_id() != guard.tenant_id:
        raise ToolEgressDenied("external tool used outside its tenant")
    try:
        with get_session_with_current_tenant() as db_session:
            blocked = hnydaqd_external_tool_blocked(
                db_session,
                user_id=guard.user_id,
                llm_provider=guard.llm_provider,
                tool_label=guard.tool_label,
                destinations=guard.destinations,
            )
    except Exception:
        raise ToolEgressDenied("destination check unavailable") from None
    if blocked:
        raise ToolEgressDenied(f"destination not authorized for {guard.tool_label}")
