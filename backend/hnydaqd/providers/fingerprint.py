"""Provider configuration fingerprint and endpoint validation (Stage 1A).

Isolated component. Nothing in production imports this module yet.
Rules: docs/hnydaqd/PROVIDER_TRUST_SPEC_PART1.md, sections 4.1 to 4.4.

Format fp-v2. Its payload uses provider_kind, a technical identity, which is not
a trust class. fp-v1 fingerprints are not compatible with fp-v2 and must never
be compared with them. No stored fingerprint exists yet, so no migration is
defined (Stage F).

Endpoint rules reject, never strip: userinfo, query string, and fragment make
api_base invalid. A silent strip could hide a change that matters. A path keeps
its exact form, so a trailing slash gives a different fingerprint.

Salt lifecycle: one random 16-byte salt per provider. It is created once, when
the provider is created, stored persistently (storage is Stage F), and reused
for every fingerprint of that provider. compute_fingerprint never creates a
salt. A missing or invalid salt raises ConfigRejected, and the caller must
treat the provider as EXTERNAL.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from hnydaqd.providers.router import ProviderType

FINGERPRINT_VERSION = "fp-v2"
ENDPOINT_SALT_BYTES = 16

# Technical provider identities. Aligned with LlmProviderNames in
# backend/onyx/llm/constants.py, which feeds LLMProvider.provider. A kind never
# grants trust. A test checks that this list matches the Onyx enum.
PROVIDER_KINDS = frozenset(
    {
        "openai",
        "typesafe",
        "zoom_ai",
        "anthropic",
        "google",
        "bedrock",
        "bedrock_converse",
        "vertex_ai",
        "openrouter",
        "azure",
        "ollama",
        "ollama_chat",
        "lm_studio",
        "mistral",
        "litellm_proxy",
        "bifrost",
        "openai_compatible",
        "nebius_tokenfactory",
        "portkey",
        "vercel_ai_gateway",
    }
)

# Trust class names. They are never valid provider kinds.
_TRUST_CLASS_NAMES = frozenset(member.value for member in ProviderType)

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_DEFAULT_PORTS = {"http": 80, "https": 443}


class EndpointRejected(ValueError):
    """api_base does not meet the endpoint rules."""


class ConfigRejected(ValueError):
    """A provider configuration field is missing or malformed."""


@dataclass(frozen=True)
class NormalizedEndpoint:
    scheme: str
    host: str
    port: int
    path: str

    def canonical(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}{self.path}"


def normalize_endpoint(api_base: object) -> NormalizedEndpoint:
    """Validate api_base and return its canonical form. Raises EndpointRejected."""
    if not isinstance(api_base, str) or not api_base:
        raise EndpointRejected("api_base must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in api_base):
        raise EndpointRejected("api_base contains whitespace or control characters")
    if "?" in api_base:
        raise EndpointRejected("api_base must not contain a query string")
    if "#" in api_base:
        raise EndpointRejected("api_base must not contain a fragment")

    try:
        parts = urlsplit(api_base)
        explicit_port = parts.port
    except ValueError as exc:
        raise EndpointRejected("api_base is not a valid URL") from exc

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise EndpointRejected("api_base scheme must be http or https")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise EndpointRejected("api_base must not contain userinfo")
    if parts.query or parts.fragment:
        raise EndpointRejected("api_base must not contain a query string or fragment")

    hostname = parts.hostname
    if not hostname:
        raise EndpointRejected("api_base must contain a host")
    host = f"[{hostname}]" if ":" in hostname else hostname

    if explicit_port is not None and explicit_port < 1:
        raise EndpointRejected("api_base port must be between 1 and 65535")
    port = explicit_port if explicit_port is not None else _DEFAULT_PORTS[scheme]

    return NormalizedEndpoint(scheme=scheme, host=host, port=port, path=parts.path)


def new_endpoint_salt() -> bytes:
    """Return a fresh random salt. Call once per provider, when it is created."""
    return secrets.token_bytes(ENDPOINT_SALT_BYTES)


def _require_salt(salt: object) -> bytes:
    if not isinstance(salt, bytes) or len(salt) != ENDPOINT_SALT_BYTES:
        raise ConfigRejected(f"endpoint_salt must be {ENDPOINT_SALT_BYTES} bytes")
    return salt


def endpoint_digest(endpoint: NormalizedEndpoint, salt: bytes) -> str:
    """SHA-256 over salt and canonical endpoint. The salt is not a secret."""
    salt_bytes = _require_salt(salt)
    return hashlib.sha256(salt_bytes + endpoint.canonical().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ProviderConfig:
    provider_id: str
    config_version: int
    provider_kind: str
    api_base: str
    endpoint_salt: bytes
    model_name: str
    network_profile_id: str
    declared_logging_policy: str
    declared_storage_policy: str
    declared_retention: str
    private_list_member: bool


def _require_text(name: str, value: object) -> None:
    if not isinstance(value, str) or not value:
        raise ConfigRejected(f"{name} must be a non-empty string")
    if value != value.strip():
        # Exact values only. Trimming here would hide a real difference.
        raise ConfigRejected(f"{name} must not have surrounding whitespace")


def _validate_fields(config: ProviderConfig) -> None:
    _require_text("provider_id", config.provider_id)
    _require_text("provider_kind", config.provider_kind)
    if config.provider_kind.upper() in _TRUST_CLASS_NAMES:
        raise ConfigRejected("provider_kind must not be a trust class name")
    if config.provider_kind not in PROVIDER_KINDS:
        raise ConfigRejected("provider_kind is not a known provider kind")
    _require_text("model_name", config.model_name)
    _require_text("network_profile_id", config.network_profile_id)
    _require_text("declared_logging_policy", config.declared_logging_policy)
    _require_text("declared_storage_policy", config.declared_storage_policy)
    _require_text("declared_retention", config.declared_retention)
    version = config.config_version
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ConfigRejected("config_version must be an integer >= 1")
    if not isinstance(config.private_list_member, bool):
        raise ConfigRejected("private_list_member must be a boolean")


def compute_fingerprint(config: ProviderConfig) -> str:
    """Return the fp-v2 fingerprint (hex SHA-256) of a provider configuration."""
    _validate_fields(config)
    endpoint = normalize_endpoint(config.api_base)
    payload = {
        "provider_id": config.provider_id,
        "config_version": config.config_version,
        "provider_kind": config.provider_kind,
        "endpoint_digest": endpoint_digest(endpoint, config.endpoint_salt),
        "endpoint_salt": _require_salt(config.endpoint_salt).hex(),
        "model_name": config.model_name,
        "network_profile_id": config.network_profile_id,
        "declared_logging_policy": config.declared_logging_policy,
        "declared_storage_policy": config.declared_storage_policy,
        "declared_retention": config.declared_retention,
        "private_list_member": config.private_list_member,
    }
    body = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(
        FINGERPRINT_VERSION.encode("ascii") + b"\n" + body
    ).hexdigest()
