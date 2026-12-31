"""HNYDAQD destination gates for MCP server and OAuth provider traffic.

Each outbound operation checks its own destination grant before credentials are
resolved or a request is sent. A check that raises, or cannot write its audit
row, denies the operation. Authentication and admin status never replace a grant.
"""

import logging

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.retrieval import MODE_OFF, gate_mode
from hnydaqd.policy.tool_destination import MCP_PROVIDER, make_tool_destination
from sqlalchemy.orm import Session

from onyx.db.engine.sql_engine import get_session_with_current_tenant
from onyx.db.enums import MCPAuthenticationType
from onyx.db.hnydaqd_connector_trust import (
    check_credential_destination,
    check_oauth_destination,
    check_tool_destination,
)
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError

logger = logging.getLogger(__name__)

# Level for MCP calls made from the admin and user API. Matches the tool clearance.
MCP_API_LEVEL = ClassificationLevel.INTERNAL

_MCP_DENIED = "MCP server destination is not authorized."
_OAUTH_DENIED = "OAuth endpoint destination is not authorized."
_CREDENTIAL_DENIED = "MCP credential destination is not authorized."


def require_mcp_outbound(
    db_session: Session, *, server_url: str | None, tool_label: str
) -> None:
    """Raise unless an active TOOL grant covers this MCP server. Call before resolving credentials."""
    if gate_mode() == MODE_OFF:
        return
    destination = make_tool_destination(MCP_PROVIDER, server_url)
    if destination is None:
        raise OnyxError(OnyxErrorCode.UNAUTHORIZED, _MCP_DENIED)
    try:
        granted = check_tool_destination(
            db_session,
            level=MCP_API_LEVEL.value,
            destination=destination,
            tool_label=tool_label,
        )
    except Exception:
        # The message may hold sensitive detail, so only the tool name is logged.
        logger.error("HNYDAQD MCP destination check raised for %s", tool_label)
        granted = False
    if not granted:
        raise OnyxError(OnyxErrorCode.UNAUTHORIZED, _MCP_DENIED)


def require_oauth_destination(endpoint_url: str) -> None:
    """Raise unless an active OAUTH grant covers this endpoint at RAW_SECRET.

    Call before any request that carries OAuth credentials or that talks to the
    authorization server, including token, refresh, registration, and metadata.
    """
    if gate_mode() == MODE_OFF:
        return
    try:
        with get_session_with_current_tenant() as db_session:
            granted = check_oauth_destination(db_session, endpoint_url=endpoint_url)
    except Exception:
        logger.error("HNYDAQD OAuth destination check raised")
        granted = False
    if not granted:
        raise OnyxError(OnyxErrorCode.UNAUTHORIZED, _OAUTH_DENIED)


def require_mcp_credentials(*, server_url: str | None, tool_label: str) -> None:
    """Raise unless an active CREDENTIAL grant at RAW_SECRET covers this MCP server.

    Call before credentials are resolved or sent, and again at send time for tools.
    """
    if gate_mode() == MODE_OFF:
        return
    try:
        with get_session_with_current_tenant() as db_session:
            granted = check_credential_destination(
                db_session, server_url=server_url, tool_label=tool_label
            )
    except Exception:
        logger.error("HNYDAQD MCP credential check raised for %s", tool_label)
        granted = False
    if not granted:
        raise OnyxError(OnyxErrorCode.UNAUTHORIZED, _CREDENTIAL_DENIED)


def carries_credentials(auth_type: MCPAuthenticationType | None) -> bool:
    """True when a server with this auth type receives stored or user credentials."""
    return auth_type not in (None, MCPAuthenticationType.NONE)
