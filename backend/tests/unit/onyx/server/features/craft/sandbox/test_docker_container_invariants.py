"""Container-creation invariants for Craft Docker sandboxes.

These tests inspect the output of the production ``build_container_create_kwargs``
and the manager's provisioning call. They pin the isolation properties the
sandbox depends on: no privilege, no host mounts, no Docker socket, the
documented execution identity, and proxy-mode credential redaction.

They do not start containers. Runtime isolation is not covered here.
"""

from __future__ import annotations

import threading
from pathlib import Path
from uuid import UUID

import pytest

import onyx.server.features.build.sandbox.docker.docker_sandbox_manager as dsm
from onyx.server.features.build.configs import SANDBOX_PROXY_INJECTED_PLACEHOLDER
from onyx.server.features.build.sandbox.docker.docker_sandbox_manager import (
    ContainerCreateKwargs,
    build_container_create_kwargs,
)

SANDBOX_ID = UUID("12345678-1234-1234-1234-1234567890ab")
USER_ID = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
TENANT_ID = "tenant-abc"
SESSION_VOLUME = "onyx-craft-sandbox-12345678"
CA_VOLUME = "sandbox_proxy_ca"
REAL_PAT = "pat-REAL-VALUE-must-never-reach-a-container"

# Pinned spec values. Not imported from the implementation.
EXPECTED_LEGACY_USER = "1000:1000"
EXPECTED_PROXY_INIT_USER = "0:0"
EXPECTED_PROXY_CAP_ADD = {"NET_ADMIN", "SETPCAP", "SETUID", "SETGID", "CHOWN"}
EXPECTED_BIND_TARGETS = {"/workspace/sessions", "/sandbox-ca"}
FIREWALL_INIT = Path(dsm.__file__).resolve().parents[1] / "image" / "firewall-init.sh"

PROXY_MODES = pytest.mark.parametrize("proxy", [False, True], ids=["legacy", "proxy"])


def _build(*, pat: str, proxy: bool) -> ContainerCreateKwargs:
    extra: dict[str, str] = (
        {"sandbox_proxy_host": "sandbox-proxy", "proxy_ca_volume_name": CA_VOLUME}
        if proxy
        else {}
    )
    return build_container_create_kwargs(
        sandbox_id=SANDBOX_ID,
        user_id=USER_ID,
        tenant_id=TENANT_ID,
        image="onyxdotapp/sandbox:test",
        onyx_pat=pat,
        api_server_url="https://onyx.example.com/api"
        if proxy
        else "http://api_server:8080",
        network="onyx_craft_sandbox",
        volume_name=SESSION_VOLUME,
        memory_limit="2g",
        cpu_limit=1.0,
        provisioning_attempt_number=1,
        opencode_password="opencode-test-password",
        opencode_config_json="{}",
        **extra,
    )


@PROXY_MODES
def test_sandbox_is_never_privileged(proxy: bool) -> None:
    assert _build(pat=REAL_PAT, proxy=proxy)["privileged"] is False


@PROXY_MODES
def test_all_capabilities_are_dropped(proxy: bool) -> None:
    assert _build(pat=REAL_PAT, proxy=proxy)["cap_drop"] == ["ALL"]


@PROXY_MODES
def test_no_new_privileges_is_set(proxy: bool) -> None:
    security_opt = _build(pat=REAL_PAT, proxy=proxy)["security_opt"]
    assert "no-new-privileges:true" in security_opt


def test_legacy_agent_runs_as_unprivileged_user_with_no_added_caps() -> None:
    kwargs = _build(pat=REAL_PAT, proxy=False)
    assert kwargs["user"] == EXPECTED_LEGACY_USER
    assert "cap_add" not in kwargs


def test_proxy_container_starts_as_root_only_for_firewall_init() -> None:
    kwargs = _build(pat=REAL_PAT, proxy=True)
    assert kwargs["user"] == EXPECTED_PROXY_INIT_USER
    assert kwargs["entrypoint"] == ["/workspace/firewall-init.sh"]
    assert kwargs["command"] == ["/workspace/entrypoint.sh"]
    assert set(kwargs["cap_add"]) == EXPECTED_PROXY_CAP_ADD


def test_firewall_init_drops_to_uid_1000_and_clears_bounding_set() -> None:
    script = FIREWALL_INIT.read_text()
    assert "setpriv --reuid=1000 --regid=1000" in script
    assert "--bounding-set=-all" in script


@PROXY_MODES
def test_only_expected_named_volumes_are_mounted(proxy: bool) -> None:
    kwargs = _build(pat=REAL_PAT, proxy=proxy)
    expected = {SESSION_VOLUME, CA_VOLUME} if proxy else {SESSION_VOLUME}
    assert set(kwargs["volumes"]) == expected


@PROXY_MODES
def test_no_host_path_bind_sources(proxy: bool) -> None:
    kwargs = _build(pat=REAL_PAT, proxy=proxy)
    for source, spec in kwargs["volumes"].items():
        assert "/" not in source, f"host path used as mount source: {source!r}"
        assert not source.startswith("."), f"relative host path: {source!r}"
        assert spec["bind"] in EXPECTED_BIND_TARGETS, f"unexpected mount: {spec}"


@PROXY_MODES
def test_no_host_namespace_or_device_or_legacy_bind_keys(proxy: bool) -> None:
    kwargs = _build(pat=REAL_PAT, proxy=proxy)
    for key in ("binds", "mounts", "devices"):
        assert key not in kwargs, f"container kwargs must not use {key!r}"
    for key in ("network_mode", "pid_mode", "ipc_mode", "userns_mode"):
        assert kwargs.get(key) != "host", f"{key}=host shares a host namespace"


@PROXY_MODES
def test_docker_socket_is_never_mounted(proxy: bool) -> None:
    kwargs = _build(pat=REAL_PAT, proxy=proxy)
    for source, spec in kwargs["volumes"].items():
        assert "docker.sock" not in source
        assert "docker.sock" not in spec["bind"]
        assert not spec["bind"].startswith("/var/run")
    assert "docker.sock" not in repr(kwargs)


def test_proxy_mode_container_env_carries_placeholder_not_pat() -> None:
    env = _build(pat=SANDBOX_PROXY_INJECTED_PLACEHOLDER, proxy=True)["environment"]
    assert env["ONYX_PAT"] == SANDBOX_PROXY_INJECTED_PLACEHOLDER
    assert REAL_PAT not in repr(env)


class _CapturedCreate(Exception):
    """Stops provisioning once the create call has its arguments."""


def _provision_and_capture(
    monkeypatch: pytest.MonkeyPatch, *, proxy_host: str
) -> dict[str, object]:
    """Run the real ``_provision`` up to container creation, without Docker."""
    captured: dict[str, object] = {}
    monkeypatch.setattr(dsm, "SANDBOX_PROXY_HOST", proxy_host)
    monkeypatch.setattr(dsm, "ONYX_SERVER_URL", "https://onyx.example.com/api")
    monkeypatch.setattr(dsm, "validate_sandbox_api_url", lambda _url: None)

    manager = object.__new__(dsm.DockerSandboxManager)
    manager._event_buses_lock = threading.Lock()
    manager._terminated_sandboxes = set()

    def _capture(**kwargs: object) -> None:
        captured.update(kwargs)
        raise _CapturedCreate

    monkeypatch.setattr(
        manager, "_invalidate_serve_connection_info", lambda _sandbox_id: None
    )
    monkeypatch.setattr(manager, "_reuse_existing_container", lambda _sandbox_id: None)
    monkeypatch.setattr(manager, "_ensure_sandbox_image", lambda: None)
    monkeypatch.setattr(manager, "_ensure_sandbox_network", lambda: None)
    monkeypatch.setattr(
        manager,
        "_ensure_sandbox_volume",
        lambda _sandbox_id, _tenant_id: SESSION_VOLUME,
    )
    monkeypatch.setattr(manager, "_create_sandbox_container", _capture)

    with pytest.raises(_CapturedCreate):
        manager._provision(SANDBOX_ID, USER_ID, TENANT_ID, REAL_PAT, 1)
    return captured


def test_proxy_mode_provisioning_never_hands_real_pat_to_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured = _provision_and_capture(monkeypatch, proxy_host="sandbox-proxy")
    assert captured["onyx_pat"] == SANDBOX_PROXY_INJECTED_PLACEHOLDER
    assert REAL_PAT not in repr(captured)


def test_legacy_provisioning_passes_pat_through_as_negative_control(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control: proves the redaction test can observe the real PAT. Production
    # refuses to construct this mode (see the proxy-host guard test below).
    captured = _provision_and_capture(monkeypatch, proxy_host="")
    assert captured["onyx_pat"] == REAL_PAT


def test_manager_refuses_to_start_without_proxy_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dsm, "SANDBOX_PROXY_HOST", "")
    with pytest.raises(RuntimeError, match="requires SANDBOX_PROXY_HOST"):
        dsm.DockerSandboxManager()
