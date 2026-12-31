import re
from dataclasses import replace
from pathlib import Path

import pytest

from hnydaqd.providers.fingerprint import (
    ENDPOINT_SALT_BYTES,
    FINGERPRINT_VERSION,
    PROVIDER_KINDS,
    ConfigRejected,
    EndpointRejected,
    ProviderConfig,
    compute_fingerprint,
    endpoint_digest,
    new_endpoint_salt,
    normalize_endpoint,
)
from hnydaqd.providers.router import ProviderType

SALT = bytes(range(ENDPOINT_SALT_BYTES))


def _config(**overrides: object) -> ProviderConfig:
    base = ProviderConfig(
        provider_id="prov-1",
        config_version=1,
        provider_kind="ollama",
        api_base="http://127.0.0.1:11434",
        endpoint_salt=SALT,
        model_name="llama-local",
        network_profile_id="net-lan-1",
        declared_logging_policy="no-content-logging",
        declared_storage_policy="no-storage",
        declared_retention="0-days",
        private_list_member=False,
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


# --- Endpoint validation: positive ---------------------------------------


def test_scheme_and_host_are_lowercased_and_default_port_is_explicit() -> None:
    endpoint = normalize_endpoint("HTTPS://Example.COM/v1")
    assert endpoint.canonical() == "https://example.com:443/v1"


def test_missing_port_and_explicit_default_port_normalize_the_same() -> None:
    assert (
        normalize_endpoint("https://h.example").canonical()
        == normalize_endpoint("https://h.example:443").canonical()
    )


def test_explicit_non_default_port_is_kept() -> None:
    assert normalize_endpoint("http://localhost:11434").port == 11434


def test_ipv6_host_is_bracketed_in_canonical_form() -> None:
    assert normalize_endpoint("http://[::1]:11434").canonical() == "http://[::1]:11434"


# --- Endpoint validation: negative ---------------------------------------


@pytest.mark.parametrize(
    "api_base",
    [
        "https://user:secret@host.example/",
        "https://user@host.example/",
        "https://:secret@host.example/",
    ],
)
def test_userinfo_is_rejected(api_base: str) -> None:
    with pytest.raises(EndpointRejected, match="userinfo"):
        normalize_endpoint(api_base)


@pytest.mark.parametrize(
    "api_base",
    ["https://host.example/?key=1", "https://host.example/?"],
)
def test_query_is_rejected_not_stripped(api_base: str) -> None:
    with pytest.raises(EndpointRejected, match="query"):
        normalize_endpoint(api_base)


@pytest.mark.parametrize(
    "api_base", ["https://host.example/#frag", "https://host.example/#"]
)
def test_fragment_is_rejected_not_stripped(api_base: str) -> None:
    with pytest.raises(EndpointRejected, match="fragment"):
        normalize_endpoint(api_base)


@pytest.mark.parametrize(
    "api_base",
    [
        "ftp://host.example/",
        "file:///etc/passwd",
        "gopher://host.example/",
    ],
)
def test_scheme_other_than_http_or_https_is_rejected(api_base: str) -> None:
    with pytest.raises(EndpointRejected, match="scheme"):
        normalize_endpoint(api_base)


@pytest.mark.parametrize(
    "api_base", ["https://", "https:///path-only", "https://:443/"]
)
def test_missing_host_is_rejected(api_base: str) -> None:
    with pytest.raises(EndpointRejected):
        normalize_endpoint(api_base)


@pytest.mark.parametrize(
    "api_base",
    [
        " https://host.example",
        "https://host.example ",
        "https://host .example",
        "https://host.example/\t",
    ],
)
def test_whitespace_is_rejected(api_base: str) -> None:
    with pytest.raises(EndpointRejected, match="whitespace"):
        normalize_endpoint(api_base)


def test_control_character_is_rejected() -> None:
    with pytest.raises(EndpointRejected, match="control"):
        normalize_endpoint("https://host.example/\x00")


@pytest.mark.parametrize(
    "api_base",
    [
        "https://host.example:0/",
        "https://host.example:99999/",
        "https://host.example:abc/",
    ],
)
def test_invalid_port_is_rejected(api_base: str) -> None:
    with pytest.raises(EndpointRejected):
        normalize_endpoint(api_base)


def test_unparseable_ipv6_is_rejected() -> None:
    with pytest.raises(EndpointRejected):
        normalize_endpoint("http://[::1")


@pytest.mark.parametrize("api_base", ["", None, 123, b"https://host.example/"])
def test_non_string_or_empty_endpoint_is_rejected(api_base: object) -> None:
    with pytest.raises(EndpointRejected):
        normalize_endpoint(api_base)


# --- Trailing slash: OPEN decision (Part 2 section 12, butir 14) ---
# These tests select no policy. They check only behavior that holds under any policy.
# Unresolved integration requirement (Stage G): Onyx strips trailing slashes on write
# (backend/onyx/server/manage/llm/api.py, .strip().rstrip("/")). Before production
# integration, the fingerprint input must match the stored api_base. Owner decision needed.


def test_same_api_base_gives_same_fingerprint() -> None:
    first = compute_fingerprint(_config(api_base="https://h.example/v1"))
    second = compute_fingerprint(_config(api_base="https://h.example/v1"))
    assert first == second


@pytest.mark.parametrize("api_base", ["https://h.example/v1", "https://h.example/v1/"])
def test_each_trailing_slash_form_gives_a_well_formed_fingerprint(
    api_base: str,
) -> None:
    digest = compute_fingerprint(_config(api_base=api_base))
    assert re.fullmatch(r"[0-9a-f]{64}", digest)


# --- Salt -----------------------------------------------------------------


def test_new_salt_has_fixed_length_and_differs_between_calls() -> None:
    first = new_endpoint_salt()
    second = new_endpoint_salt()
    assert len(first) == ENDPOINT_SALT_BYTES
    assert first != second


@pytest.mark.parametrize(
    "salt",
    [b"", b"short", bytes(ENDPOINT_SALT_BYTES - 1), bytes(ENDPOINT_SALT_BYTES + 1)],
)
def test_wrong_length_salt_is_rejected_by_digest(salt: bytes) -> None:
    endpoint = normalize_endpoint("https://host.example/")
    with pytest.raises(ConfigRejected):
        endpoint_digest(endpoint, salt)


@pytest.mark.parametrize("salt", [None, "not-bytes", bytearray(ENDPOINT_SALT_BYTES)])
def test_non_bytes_salt_is_rejected_by_fingerprint(salt: object) -> None:
    with pytest.raises(ConfigRejected):
        compute_fingerprint(_config(endpoint_salt=salt))


@pytest.mark.parametrize(
    "salt",
    [b"", bytes(ENDPOINT_SALT_BYTES - 1), bytes(ENDPOINT_SALT_BYTES + 1)],
)
def test_missing_or_wrong_length_salt_makes_fingerprint_fail(salt: bytes) -> None:
    with pytest.raises(ConfigRejected):
        compute_fingerprint(_config(endpoint_salt=salt))


def test_salt_is_required_and_has_no_default() -> None:
    with pytest.raises(TypeError):
        ProviderConfig(  # type: ignore[call-arg]
            provider_id="prov-1",
            config_version=1,
            provider_kind="ollama",
            api_base="https://h.example",
            model_name="m",
            network_profile_id="n",
            declared_logging_policy="l",
            declared_storage_policy="s",
            declared_retention="r",
            private_list_member=False,
        )


def test_same_endpoint_with_different_salt_gives_different_digest() -> None:
    endpoint = normalize_endpoint("https://host.example/")
    assert endpoint_digest(endpoint, SALT) != endpoint_digest(endpoint, bytes(16))


def test_reused_stored_salt_gives_stable_fingerprint() -> None:
    # Proves determinism only: the same salt bytes give the same fingerprint.
    # It does not prove the application keeps the same salt over time (Stage F).
    stored = bytes(SALT)
    first = compute_fingerprint(_config(endpoint_salt=stored))
    for _ in range(3):
        assert compute_fingerprint(_config(endpoint_salt=bytes(stored))) == first


def test_changed_salt_changes_fingerprint() -> None:
    assert compute_fingerprint(_config(endpoint_salt=bytes(16))) != (
        compute_fingerprint(_config())
    )


# --- Fingerprint: determinism and regression -----------------------------


def test_fingerprint_is_deterministic_hex_sha256() -> None:
    first = compute_fingerprint(_config())
    second = compute_fingerprint(_config())
    assert first == second
    assert len(first) == 64
    int(first, 16)


def test_fingerprint_regression_vector_fp_v2() -> None:
    # Regression vector for the frozen fp-v2 serialization. Computed by hand from
    # the documented payload, independent of the implementation. A change here
    # means the serialization changed, which needs a new version and a new decision.
    assert FINGERPRINT_VERSION == "fp-v2"
    assert compute_fingerprint(_config()) == REGRESSION_FP_V2


REGRESSION_FP_V2 = "1a04e80bc33636fd678a875272ecda591faa47275b949b7da4c1ae01e7564ca3"


def test_equivalent_endpoint_spellings_give_the_same_fingerprint() -> None:
    a = compute_fingerprint(_config(api_base="https://Host.Example"))
    b = compute_fingerprint(_config(api_base="https://host.example:443"))
    assert a == b


# --- Fingerprint: every relevant field changes the result ---------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"provider_id": "prov-2"},
        {"config_version": 2},
        {"provider_kind": "openai"},
        {"provider_kind": "lm_studio"},
        {"api_base": "http://127.0.0.2:11434"},
        {"api_base": "http://127.0.0.1:11435"},
        {"api_base": "https://127.0.0.1:11434"},
        {"api_base": "http://127.0.0.1:11434/v2"},
        {"endpoint_salt": bytes(range(1, ENDPOINT_SALT_BYTES + 1))},
        {"model_name": "other-model"},
        {"network_profile_id": "net-lan-2"},
        {"declared_logging_policy": "content-logging"},
        {"declared_storage_policy": "disk-storage"},
        {"declared_retention": "30-days"},
        {"private_list_member": True},
    ],
)
def test_each_relevant_field_change_changes_the_fingerprint(
    overrides: dict[str, object],
) -> None:
    assert compute_fingerprint(_config(**overrides)) != compute_fingerprint(_config())


# --- Fingerprint: provider_kind is identity, never trust ----------------


@pytest.mark.parametrize("kind", sorted(PROVIDER_KINDS))
def test_every_known_provider_kind_is_accepted(kind: str) -> None:
    assert len(compute_fingerprint(_config(provider_kind=kind))) == 64


@pytest.mark.parametrize(
    "kind",
    [
        "PRIVATE",
        "private",
        "EXTERNAL",
        "external",
        "ENTERPRISE_SAFE",
        "enterprise_safe",
        ProviderType.PRIVATE,
        ProviderType.EXTERNAL,
        ProviderType.ENTERPRISE_SAFE,
    ],
)
def test_trust_class_name_is_never_a_provider_kind(kind: object) -> None:
    # Trust is a verified outcome. A trust label is not an identity. The
    # ProviderType member is a str, so it is rejected by name, not by type.
    with pytest.raises(ConfigRejected, match="trust class"):
        compute_fingerprint(_config(provider_kind=kind))


@pytest.mark.parametrize(
    "kind",
    [
        "anything-goes",
        "Ollama",
        "ollama ",
        "vllm",
        "",
        None,
        1,
        b"ollama",
    ],
)
def test_unknown_or_malformed_provider_kind_is_rejected(kind: object) -> None:
    with pytest.raises(ConfigRejected):
        compute_fingerprint(_config(provider_kind=kind))


def test_provider_kinds_match_onyx_llm_provider_names() -> None:
    # Drift guard: the allowlist must equal LlmProviderNames in the Onyx source.
    # Reads the file as text only, so no Onyx import is needed.
    source = (
        Path(__file__).resolve().parents[2] / "onyx" / "llm" / "constants.py"
    ).read_text(encoding="utf-8")
    block = source.split("class LlmProviderNames(str, Enum):", 1)[1]
    block = block.split("def __str__", 1)[0]
    onyx_values = set(re.findall(r'^\s+[A-Z_]+ = "([a-z_]+)"', block, re.MULTILINE))
    assert onyx_values
    assert PROVIDER_KINDS == onyx_values


# --- Fingerprint: invalid input is rejected, not coerced -----------------


def test_endpoint_with_userinfo_makes_fingerprint_fail() -> None:
    with pytest.raises(EndpointRejected):
        compute_fingerprint(_config(api_base="https://u:p@host.example"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"provider_id": ""},
        {"model_name": "llama-local "},
        {"network_profile_id": ""},
        {"declared_logging_policy": ""},
        {"declared_storage_policy": ""},
        {"declared_retention": "\t"},
    ],
)
def test_empty_or_padded_text_field_is_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ConfigRejected):
        compute_fingerprint(_config(**overrides))


@pytest.mark.parametrize("version", [0, -1, True, "1", 1.0])
def test_invalid_config_version_is_rejected(version: object) -> None:
    with pytest.raises(ConfigRejected):
        compute_fingerprint(_config(config_version=version))


def test_non_boolean_private_list_member_is_rejected() -> None:
    with pytest.raises(ConfigRejected):
        compute_fingerprint(_config(private_list_member="yes"))
