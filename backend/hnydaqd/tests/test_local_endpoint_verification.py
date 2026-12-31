"""Adversarial tests for the local embedding endpoint check (pure, no network)."""

import ast
from pathlib import Path

import pytest

from hnydaqd.policy.local_embedding import (
    LOCAL_ENDPOINT_ENV,
    LOCAL_PRIVATE_ENV,
    endpoint_is_allowed_local,
    local_model_is_private,
)

_ALLOWED = [
    "127.0.0.1:9000",
    "10.0.0.5:9000",
    "172.16.0.1:9000",
    "172.31.255.254:9000",
    "192.168.1.10:9000",
    "[::1]:9000",
]

_REFUSED = [
    # Hostnames: DNS can change the answer between check and connect.
    "localhost:9000",
    "indexing-model-server:9000",
    "model.example.com:9000",
    "example.com:9000",
    # Public and mixed-answer style names.
    "8.8.8.8:9000",
    "1.1.1.1:9000",
    "172.32.0.1:9000",  # Just outside 172.16/12.
    # Link-local and cloud metadata.
    "169.254.169.254:80",
    "169.254.0.1:9000",
    "[fe80::1]:9000",
    "[fd00:ec2::254]:80",
    # Multicast, unspecified, shared, reserved.
    "224.0.0.1:9000",
    "0.0.0.0:9000",
    "[::]:9000",
    "100.64.0.1:9000",
    "240.0.0.1:9000",
    # IPv6 that is not ::1, and IPv4-mapped IPv6.
    "[::2]:9000",
    "[2001:db8::1]:9000",
    "[::ffff:127.0.0.1]:9000",
    "[::ffff:10.0.0.5]:9000",
    # Zone identifiers.
    "[fe80::1%eth0]:9000",
    "[::1%lo]:9000",
    # Non-canonical IPv4 spellings.
    "010.0.0.5:9000",
    "127.1:9000",
    "0x7f.0.0.1:9000",
    "2130706433:9000",
    # Malformed or out-of-range ports.
    "127.0.0.1:0",
    "127.0.0.1:65536",
    "127.0.0.1:",
    "127.0.0.1:abc",
    "127.0.0.1:-1",
    "127.0.0.1",
    "",
    "   ",
    "[::1]9000",
    "127.0.0.1:9000:9000",
]


@pytest.mark.parametrize("endpoint", _ALLOWED)
def test_allowed_private_literal(endpoint: str) -> None:
    assert endpoint_is_allowed_local(endpoint) is True


@pytest.mark.parametrize("endpoint", _REFUSED)
def test_refused_endpoint_is_never_local(endpoint: str) -> None:
    assert endpoint_is_allowed_local(endpoint) is False


@pytest.mark.parametrize("endpoint", _REFUSED)
def test_refused_endpoint_is_never_private_even_when_declared(
    endpoint: str,
) -> None:
    environ = {LOCAL_PRIVATE_ENV: "true", LOCAL_ENDPOINT_ENV: endpoint}
    assert local_model_is_private(environ, endpoint) is False


def test_declared_endpoint_must_match_actual() -> None:
    environ = {LOCAL_PRIVATE_ENV: "true", LOCAL_ENDPOINT_ENV: "10.0.0.5:9000"}
    assert local_model_is_private(environ, "10.0.0.6:9000") is False


def test_flag_must_be_exactly_true() -> None:
    for flag in ("1", "yes", "TRUEE", ""):
        environ = {LOCAL_PRIVATE_ENV: flag, LOCAL_ENDPOINT_ENV: "10.0.0.5:9000"}
        assert local_model_is_private(environ, "10.0.0.5:9000") is False


def test_valid_declaration_is_private() -> None:
    environ = {LOCAL_PRIVATE_ENV: "true", LOCAL_ENDPOINT_ENV: "10.0.0.5:9000"}
    assert local_model_is_private(environ, "10.0.0.5:9000") is True


def test_transport_sets_no_redirects_and_no_env_proxies() -> None:
    """The local model request must not follow redirects or read env proxies."""
    path = (
        Path(__file__).resolve().parents[2]
        / "onyx"
        / "natural_language_processing"
        / "search_nlp_models.py"
    )
    tree = ast.parse(path.read_text(encoding="utf-8"))
    values: list[object] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "post"
        ):
            for kw in node.keywords:
                if kw.arg == "allow_redirects" and isinstance(kw.value, ast.Constant):
                    values.append(kw.value.value)
    assert values, "no post() call sets allow_redirects"
    assert all(value is False for value in values)
    source = path.read_text(encoding="utf-8")
    assert "session.trust_env = False" in source
