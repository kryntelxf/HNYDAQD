"""Runtime tests for the HNYDAQD status API on the real Onyx application.

Every test builds a fresh app through the same resolver production uses
(backend/onyx/main.py, served app, fetch_versioned_implementation).

Identity: tests T4 and T5 replace only `current_user`. The real
`require_permission` dependency still runs. T3 replaces nothing.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import hnydaqd.api.mount as mount_module
import hnydaqd.api.security_status as status_module
from hnydaqd.audit.sink import AuditSink
from onyx.auth.users import current_user
from onyx.configs.app_configs import APP_API_PREFIX
from onyx.db.enums import Permission
from onyx.db.models import User
from onyx.utils.variable_functionality import (
    fetch_versioned_implementation,
    global_version,
)

STATUS_PATH = (
    f"/{APP_API_PREFIX.strip('/')}/hnydaqd/status"
    if APP_API_PREFIX
    else "/hnydaqd/status"
)
EXPECTED_TOP_KEYS = {"audit", "controls", "classifications", "providers"}
EXPECTED_AUDIT_KEYS = {
    "total_events",
    "integrity_ok",
    "persistent",
    "persist_failures",
    "events_by_type",
}
EXPECTED_CONTROL_KEYS = {
    "gate_mode",
    "ingest_default_classification",
    "user_file_classification",
    "disclosure_ledger_enabled",
    "sandbox_treated_as_external",
    "craft_enabled",
}


def _build_app() -> FastAPI:
    get_application = fetch_versioned_implementation(
        module="onyx.main", attribute="get_application"
    )
    app: FastAPI = get_application()
    return app


def _status_routes(app: FastAPI) -> list[APIRoute]:
    return [
        route
        for route in app.routes
        if isinstance(route, APIRoute)
        and route.path == STATUS_PATH
        and "GET" in route.methods
    ]


def _user(permissions: list[str]) -> User:
    return User(
        id=uuid.uuid4(),
        email="runtime-test@example.invalid",
        hashed_password="not-used",
        is_active=True,
        is_superuser=False,
        is_verified=True,
        is_group_manager=False,
        effective_permissions=permissions,
    )


def _replace_identity(app: FastAPI, user: User) -> None:
    app.dependency_overrides[current_user] = lambda: user


def test_app_resolution_matches_production() -> None:
    """Supporting check: the test resolver is the production resolver."""
    resolved = fetch_versioned_implementation(
        module="onyx.main", attribute="get_application"
    )
    expected = "ee.onyx.main" if global_version.is_ee_version() else "onyx.main"
    assert resolved.__module__ == expected


def test_t1_control_route_registered_with_admin_guard_on_normal_build() -> None:
    """Control for T1: on a normal build the route exists and is guarded."""
    routes = _status_routes(_build_app())
    assert len(routes) == 1
    assert any(
        dep.dependency._required_permission  # ty: ignore[unresolved-attribute]
        is Permission.FULL_ADMIN_PANEL_ACCESS
        for dep in routes[0].dependencies
    )


def test_t1_mount_time_failure_leaves_route_unregistered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T1: dependency construction fails during get_application()."""

    def _broken_dependency() -> Any:
        raise RuntimeError("forced dependency construction failure")

    error_log = MagicMock()
    monkeypatch.setattr(mount_module, "_admin_dependency", _broken_dependency)
    monkeypatch.setattr(mount_module, "logger", error_log)

    app = _build_app()

    # The error log proves the real mount path ran and failed closed.
    error_log.error.assert_called_once()
    assert _status_routes(app) == []
    response = TestClient(app).get(STATUS_PATH)
    assert response.status_code == 404


def test_t2_request_time_failure_fails_closed() -> None:
    """T2: the identity dependency raises while handling a request."""

    def _broken_identity() -> Any:
        raise RuntimeError("forced identity failure")

    app = _build_app()
    app.dependency_overrides[current_user] = _broken_identity

    response = TestClient(app, raise_server_exceptions=False).get(STATUS_PATH)

    assert response.status_code == 500
    assert "total_events" not in response.text
    assert "integrity_ok" not in response.text


def test_t2_request_time_failure_reraises_in_default_client() -> None:
    """T2 (documented behaviour): default TestClient re-raises the exception."""

    def _broken_identity() -> Any:
        raise RuntimeError("forced identity failure")

    app = _build_app()
    app.dependency_overrides[current_user] = _broken_identity

    with pytest.raises(RuntimeError, match="forced identity failure"):
        TestClient(app).get(STATUS_PATH)


def test_t3_anonymous_request_rejected_by_real_authentication() -> None:
    """T3: no override. The real authentication chain must reject the request."""
    response = TestClient(_build_app(), raise_server_exceptions=False).get(
        STATUS_PATH
    )

    assert response.status_code in (401, 403)
    assert "total_events" not in response.text


def test_t3_malformed_token_rejected_by_real_authentication() -> None:
    """T3: a bearer token that is not valid. No override."""
    response = TestClient(_build_app(), raise_server_exceptions=False).get(
        STATUS_PATH,
        headers={"Authorization": "Bearer not-a-valid-token"},
    )

    assert response.status_code in (401, 403)
    assert "total_events" not in response.text


def test_t4_non_admin_rejected_by_real_permission_check() -> None:
    """T4: identity replaced; the real require_permission check still runs."""
    app = _build_app()
    _replace_identity(app, _user([Permission.READ_SEARCH.value]))

    response = TestClient(app, raise_server_exceptions=False).get(STATUS_PATH)

    assert response.status_code == 403
    assert "total_events" not in response.text


def test_t5_admin_receives_exact_schema() -> None:
    """T5: admin identity; the response schema is checked strictly."""
    app = _build_app()
    _replace_identity(app, _user([Permission.FULL_ADMIN_PANEL_ACCESS.value]))

    response = TestClient(app).get(STATUS_PATH)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == EXPECTED_TOP_KEYS
    assert set(body["audit"]) == EXPECTED_AUDIT_KEYS
    assert body["controls"] is not None
    assert set(body["controls"]) == EXPECTED_CONTROL_KEYS
    for item in body["classifications"]:
        assert set(item) == {"level", "rank"}
    for item in body["providers"]:
        assert set(item) == {"provider", "max_classification"}


def test_t6_response_does_not_expose_audit_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """T6: a canary persistence path must not appear in the real response."""
    canary = "CANARY-audit-path-7f3a"
    sink = AuditSink(persist_path=str(tmp_path / f"{canary}.jsonl"))
    monkeypatch.setattr(status_module, "default_audit_sink", sink)

    app = _build_app()
    _replace_identity(app, _user([Permission.FULL_ADMIN_PANEL_ACCESS.value]))

    response = TestClient(app).get(STATUS_PATH)

    assert response.status_code == 200
    # Proves the canary sink was the one reported, so the check is meaningful.
    assert response.json()["audit"]["persistent"] is True
    assert canary not in response.text
