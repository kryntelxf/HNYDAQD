"""HNYDAQD: per-destination gate for external tools in tool_constructor.

Each external tool lists its destinations. The tool stays only when every listed
destination has an active TOOL grant that covers the turn's level. A tool with no
fixed destination lists None, and None is always refused.
"""

from __future__ import annotations

from hnydaqd.policy.tool_destination import (
    BUILTIN_ENDPOINT_PREFIX,
    IMAGE_GENERATION_PROVIDER_PREFIX,
    MCP_PROVIDER,
    OPENAPI_PROVIDER,
    WEB_SEARCH_PROVIDER_PREFIX,
    ToolDestination,
    make_tool_destination,
)
from sqlalchemy.orm import Session

from onyx.db.web_search import (
    fetch_active_web_search_provider,
)
from onyx.tools.tool_implementations.custom.openapi_parsing import openapi_to_url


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
    """Search endpoint only.

    Web search returns search snippets. It does not fetch page content. Page fetching
    is OpenURL's job, and it stays off because its destinations are model-chosen.
    """
    search_model = fetch_active_web_search_provider(db_session)
    if search_model is None:
        return [None]
    search_config = search_model.config or {}
    search_base = search_config.get("base_url") or search_config.get("searxng_base_url")
    return [
        make_tool_destination(
            WEB_SEARCH_PROVIDER_PREFIX + search_model.provider_type,
            search_base or f"{BUILTIN_ENDPOINT_PREFIX}{search_model.provider_type}",
        )
    ]
