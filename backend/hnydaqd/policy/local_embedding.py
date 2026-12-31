"""Declaration check for the local embedding model server.

A local model server is PRIVATE only when the deployment declares both:
- HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true
- HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT=<host>:<port>, equal to the endpoint in use

Missing, malformed, or non-matching values return False. A public IP literal
never counts as private. Code cannot verify network isolation, so the declaration
is a deployment statement that the endpoint check ties to the real endpoint.
"""

import ipaddress
from collections.abc import Mapping

LOCAL_PRIVATE_ENV = "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE"
LOCAL_ENDPOINT_ENV = "HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT"


def _split_endpoint(endpoint: str) -> tuple[str, int] | None:
    host, sep, port_text = endpoint.rpartition(":")
    if not sep or not host or not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return host, port


def _is_public_ip_literal(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False  # A hostname: the declaration match is the only check.
    return not (address.is_private or address.is_loopback)


def local_model_is_private(environ: Mapping[str, str], endpoint: str) -> bool:
    """True only for an explicit, well-formed declaration that matches ``endpoint``."""
    if environ.get(LOCAL_PRIVATE_ENV, "").strip().lower() != "true":
        return False
    declared = environ.get(LOCAL_ENDPOINT_ENV, "").strip().lower()
    actual = endpoint.strip().lower()
    if not declared or not actual or declared != actual:
        return False
    parsed = _split_endpoint(declared)
    if parsed is None:
        return False
    host, _port = parsed
    return not _is_public_ip_literal(host)
