"""HNYDAQD: per-destination gate for external tools in tool_constructor.

Each external tool lists its destinations. The tool stays only when every listed
destination has an active TOOL grant that covers the turn's level. A tool with no
fixed destination lists None, and None is always refused.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from hnydaqd.policy.egress import external_tool_blocked, tool_egress_ceiling
from hnydaqd.policy.retrieval import MODE_OFF, gate_mode
from hnydaqd.policy.tool_destination import (
    BUILTIN_ENDPOINT_PREFIX,
    IMAGE_GENERATION_PROVIDER_PREFIX,
    MCP_PROVIDER,
    OPENAPI_PROVIDER,
    WEB_CONTENT_PROVIDER_PREFIX,
    WEB_SEARCH_PROVIDER_PREFIX,
    ToolDestination,
    make_tool_destination,
)
from sqlalchemy.orm import Session

from onyx.db.hnydaqd_connector_trust import check_tool_destination
from onyx.db.web_search import (
    fetch_active_web_content_provider,
    fetch_active_web_search_provider,
)
from onyx.tools.tool_implementations.custom.openapi_parsing import openapi_to_url
from shared_configs.enums import WebContentProviderType

logger = logging.getLogger(__name__)


def mcp_destinations(server_url: str | None) -> list[ToolDestination | None]:
    return [make_tool_destination(MCP_PROVIDER, server_url)]


def openapi_destinations(
    openapi_schema: dict[str, dict | str],
) -> list[ToolDestination | None]:
    try:
        base_url: str | None = openapi_to_url(openapi_schema)
    except ValueError:
        base_url = None
    return [make_tool_destination(OPENAPI_PROVIDER, base_url)]


def image_generation_destinations(
    provider: str, api_base: str | None
) -> list[ToolDestination | None]:
    # With no api_base, the SDK uses its built-in host. The grant names that host.
    endpoint = api_base or f"{BUILTIN_ENDPOINT_PREFIX}{provider}"
    return [
        make_tool_destination(IMAGE_GENERATION_PROVIDER_PREFIX + provider, endpoint)
    ]


def web_search_destinations(db_session: Session) -> list[ToolDestination | None]:
    """Search endpoint and content endpoint. The crawler has no fixed endpoint."""
    destinations: list[ToolDestination | None] = []

    search_model = fetch_active_web_search_provider(db_session)
    if search_model is None:
        destinations.append(None)
    else:
        search_config = search_model.config or {}
        search_base = search_config.get("base_url") or search_config.get(
            "searxng_base_url"
        )
        destinations.append(
            make_tool_destination(
                WEB_SEARCH_PROVIDER_PREFIX + search_model.provider_type,
                search_base or f"{BUILTIN_ENDPOINT_PREFIX}{search_model.provider_type}",
            )
        )

    content_model = fetch_active_web_content_provider(db_session)
    if content_model is None or (
        content_model.provider_type == WebContentProviderType.ONYX_WEB_CRAWLER.value
    ):
        # The crawler fetches URLs that the model chooses. No fixed destination.
        destinations.append(None)
    else:
        content_config = content_model.config
        content_base = content_config.base_url if content_config else None
        destinations.append(
            make_tool_destination(
                WEB_CONTENT_PROVIDER_PREFIX + content_model.provider_type,
                content_base
                or f"{BUILTIN_ENDPOINT_PREFIX}{content_model.provider_type}",
            )
        )
    return destinations


def hnydaqd_external_tool_blocked(
    db_session: Session,
    *,
    user_id: str,
    llm_provider: str,
    tool_label: str,
    destinations: Sequence[ToolDestination | None],
) -> bool:
    """True when the tool must be removed from this turn. Every check is audited."""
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
