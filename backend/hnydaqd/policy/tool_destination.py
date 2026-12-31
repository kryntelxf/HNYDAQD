"""Destination identity for external tool transmission.

Pure module with no Onyx imports. A tool is authorized per destination, using
the same grant table as connector destinations, under purpose TOOL. Provider
names and labels never grant anything. A missing or malformed identity gives
None, and callers treat None as a denial.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from hnydaqd.config import ClassificationLevel

# Third-party tools never receive more than INTERNAL. No label raises this.
TOOL_PROVIDER_CLEARANCE = ClassificationLevel.INTERNAL

MAX_PROVIDER_LENGTH = 64
MAX_ENDPOINT_LENGTH = 512

MCP_PROVIDER = "mcp"
OPENAPI_PROVIDER = "openapi"
IMAGE_GENERATION_PROVIDER_PREFIX = "image_generation:"
WEB_SEARCH_PROVIDER_PREFIX = "web_search:"
WEB_CONTENT_PROVIDER_PREFIX = "web_content:"
# Built-in providers with a fixed host and no configured base URL.
BUILTIN_ENDPOINT_PREFIX = "builtin:"
# OAuth token, refresh, registration, and metadata endpoints. Credentials are sent
# there, so the grant must cover RAW_SECRET. The grant itself is the clearance.
OAUTH_PROVIDER = "oauth"
OAUTH_CREDENTIAL_LEVEL = ClassificationLevel.RAW_SECRET
# API keys and bearer tokens sent to an MCP server. Same level as OAuth credentials.
# The MCP server destination needs a CREDENTIAL grant at this level.
CREDENTIAL_LEVEL = ClassificationLevel.RAW_SECRET


@dataclass(frozen=True)
class ToolDestination:
    provider: str
    endpoint: str


def make_tool_destination(
    provider: str | None, endpoint: str | None
) -> ToolDestination | None:
    """Return a destination, or None when the identity is incomplete or malformed."""
    if provider is None or endpoint is None:
        return None
    # The identity must equal the value the tool sends. Padding is refused, not trimmed.
    if not provider or not endpoint:
        return None
    if provider != provider.strip() or endpoint != endpoint.strip():
        return None
    if len(provider) > MAX_PROVIDER_LENGTH or len(endpoint) > MAX_ENDPOINT_LENGTH:
        return None
    # Whitespace and control characters make the identity ambiguous.
    if any(ord(char) <= 32 or ord(char) == 127 for char in endpoint):
        return None
    return ToolDestination(provider=provider, endpoint=endpoint)


def oauth_endpoint_identity(url: str) -> str | None:
    """Return the destination identity of an OAuth endpoint, or None when unusable.

    The identity is scheme, host, port, and path. Query and fragment are dropped,
    because they carry per-request values such as state and PKCE challenges. A URL
    with userinfo is refused, so credentials cannot hide inside the identity.
    """
    try:
        parts = urlsplit(url)
        port = parts.port  # raises ValueError for an invalid port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    default_port = {"http": 80, "https": 443}[parts.scheme]
    host = parts.hostname
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))
