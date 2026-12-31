"""Verification of the local embedding model server endpoint.

A local model server is PRIVATE only when both hold:
- HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true
- the endpoint in use is an IP literal in an allowed private range, and the
  declared endpoint equals it exactly

Fail-closed rules:
- Hostnames are refused, including localhost and Docker service names. A name is
  resolved by DNS or /etc/hosts, so it can change between check and connect.
- IPv6 is accepted only as ::1. Any other IPv6 form is refused.
- IPv4 is accepted only in 127/8, 10/8, 172.16/12, and 192.168/16.
- Link-local (169.254/16, fe80::/10), metadata addresses, multicast, unspecified,
  shared (100.64/10), and mapped IPv4-in-IPv6 are all refused.
- Zone identifiers, leading zeros, and decimal or hex IPv4 forms are refused.

A label cannot make a cloud provider PRIVATE. This module covers only the local
model server. It does not show that the network is isolated. The deployment must
ensure that.
"""

import ipaddress
from collections.abc import Mapping

LOCAL_PRIVATE_ENV = "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE"
LOCAL_ENDPOINT_ENV = "HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT"

_ALLOWED_IPV4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ALLOWED_IPV6 = (ipaddress.ip_network("::1/128"),)


def split_endpoint(endpoint: str) -> tuple[str, int] | None:
    """Split "host:port" or "[ipv6]:port". Return None for any other shape."""
    text = endpoint.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or not text[end + 1 :].startswith(":"):
            return None
        host, port_text = text[1:end], text[end + 2 :]
    else:
        if text.count(":") != 1:
            return None
        host, port_text = text.split(":", 1)
    if not (port_text.isascii() and port_text.isdigit()):
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return host, port


def is_allowed_private_literal(host: str) -> bool:
    """True only for an IP literal inside the allowed private ranges above."""
    if not host or "%" in host or host != host.strip():
        return False  # Zone identifiers and whitespace are refused.
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False  # Hostnames, malformed text, and non-canonical forms.
    if str(address) != host:
        return False  # Refuse any spelling that is not the canonical form.
    networks = (
        _ALLOWED_IPV4 if isinstance(address, ipaddress.IPv4Address) else _ALLOWED_IPV6
    )
    return any(address in network for network in networks)


def endpoint_is_allowed_local(endpoint: str) -> bool:
    parsed = split_endpoint(endpoint)
    if parsed is None:
        return False
    host, _port = parsed
    return is_allowed_private_literal(host)


def local_model_is_private(environ: Mapping[str, str], endpoint: str) -> bool:
    """True only for an explicit declaration that matches a verified local endpoint."""
    if environ.get(LOCAL_PRIVATE_ENV, "").strip().lower() != "true":
        return False
    declared = environ.get(LOCAL_ENDPOINT_ENV, "").strip().lower()
    actual = endpoint.strip().lower()
    if not declared or declared != actual:
        return False
    return endpoint_is_allowed_local(actual)
