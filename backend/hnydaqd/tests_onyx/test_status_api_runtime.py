"""Runtime tests for the HNYDAQD status API on the real Onyx application.

Each scenario that builds the Onyx app runs in its own Python process. Onyx
registers Prometheus metrics in a global registry when get_application() runs,
so a second build in one process fails with a duplicated-timeseries error.
The pytest process itself never builds the app.

Identity: scenarios that replace `current_user` replace nothing else. The real
`require_permission` dependency still runs. Scenarios without an override use
the real authentication chain.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import traceback
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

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
CANARY_PATH_TEXT = "CANARY-audit-path-7f3a"
RESULT_MARKER = "HNYDAQD_RUNTIME_RESULT="
BACKEND_DIR = Path(__file__).resolve().parents[2]
SCENARIO_TIMEOUT_SECONDS = 300


# ---------------------------------------------------------------------------
# Child-process side: each scenario builds at most one app in its own process.
# ---------------------------------------------------------------------------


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


def _override_identity(app: FastAPI, user: User | None, calls: list[str]) -> None:
    """Replace only the identity source. `None` makes the identity raise."""

    def _identity() -> User:
        calls.append("identity")
        if user is None:
            raise RuntimeError("forced identity failure")
        return user

    app.dependency_overrides[current_user] = _identity


def _response_view(response: Any) -> dict[str, Any]:
    is_json = response.headers.get("content-type", "").startswith("application/json")
    return {
        "status_code": response.status_code,
        "text": response.text,
        "json": response.json() if is_json else None,
    }


def _scenario_control() -> dict[str, Any]:
    routes = _status_routes(_build_app())
    guards: list[str] = []
    if routes:
        for dep in routes[0].dependencies:
            guards.append(
                dep.dependency._required_permission.name  # ty: ignore[unresolved-attribute]
            )
    return {"route_count": len(routes), "guard_permissions": guards}


def _scenario_mount_failure() -> dict[str, Any]:
    def _broken_dependency() -> Any:
        raise RuntimeError("forced dependency construction failure")

    error_log = MagicMock()
    mount_module._admin_dependency = _broken_dependency
    mount_module.logger = error_log

    app = _build_app()
    response = TestClient(app).get(STATUS_PATH)
    return {
        "error_log_calls": error_log.error.call_count,
        "route_count": len(_status_routes(app)),
        "status_code": response.status_code,
    }


def _scenario_identity_failure(reraise: bool) -> dict[str, Any]:
    calls: list[str] = []
    app = _build_app()
    _override_identity(app, None, calls)

    if reraise:
        try:
            TestClient(app).get(STATUS_PATH)
        except RuntimeError as exc:
            return {
                "identity_calls": len(calls),
                "exception_type": type(exc).__name__,
                "exception_message": str(exc),
                "status_code": None,
                "text": "",
            }
        return {
            "identity_calls": len(calls),
            "exception_type": None,
            "exception_message": None,
            "status_code": None,
            "text": "",
        }

    response = TestClient(app, raise_server_exceptions=False).get(STATUS_PATH)
    return {
        "identity_calls": len(calls),
        "exception_type": None,
        "exception_message": None,
        **_response_view(response),
    }


def _request_capturing_errors(
    app: FastAPI, headers: dict[str, str]
) -> dict[str, Any]:
    """Send one request with server exceptions re-raised, and record them.

    A returned response gives a status code. A raised exception is recorded
    with its type, message and the last traceback lines. Nothing is swallowed.
    Request headers are never recorded.
    """
    try:
        response = TestClient(app).get(STATUS_PATH, headers=headers)
    except Exception as exc:  # noqa: BLE001 - diagnostic capture, recorded below
        frames = traceback.format_exception(type(exc), exc, exc.__traceback__)
        return {
            "status_code": None,
            "text": "",
            "exception_type": type(exc).__name__,
            "exception_message": str(exc)[:500],
            "traceback_tail": "".join(frames)[-6000:],
        }
    return {
        "status_code": response.status_code,
        "text": response.text,
        "exception_type": None,
        "exception_message": None,
        "traceback_tail": None,
    }


def _scenario_anonymous() -> dict[str, Any]:
    app = _build_app()
    no_token = _request_capturing_errors(app, headers={})
    malformed = _request_capturing_errors(
        app, headers={"Authorization": "Bearer not-a-valid-token"}
    )
    return {
        "override_count": len(app.dependency_overrides),
        "no_token": no_token,
        "malformed": malformed,
    }


def _scenario_non_admin() -> dict[str, Any]:
    calls: list[str] = []
    app = _build_app()
    _override_identity(app, _user([Permission.READ_SEARCH.value]), calls)
    response = TestClient(app, raise_server_exceptions=False).get(STATUS_PATH)
    return {"identity_calls": len(calls), **_response_view(response)}


def _scenario_admin(with_canary_sink: bool) -> dict[str, Any]:
    calls: list[str] = []
    if with_canary_sink:
        canary_file = Path(tempfile.mkdtemp()) / f"{CANARY_PATH_TEXT}.jsonl"
        status_module.default_audit_sink = AuditSink(persist_path=str(canary_file))

    app = _build_app()
    _override_identity(app, _user([Permission.FULL_ADMIN_PANEL_ACCESS.value]), calls)
    response = TestClient(app, raise_server_exceptions=False).get(STATUS_PATH)
    return {"identity_calls": len(calls), **_response_view(response)}


SCENARIOS: dict[str, Callable[[], dict[str, Any]]] = {
    "control": _scenario_control,
    "mount_failure": _scenario_mount_failure,
    "identity_failure": lambda: _scenario_identity_failure(reraise=False),
    "identity_failure_reraise": lambda: _scenario_identity_failure(reraise=True),
    "anonymous": _scenario_anonymous,
    "non_admin": _scenario_non_admin,
    "admin": lambda: _scenario_admin(with_canary_sink=False),
    "admin_canary": lambda: _scenario_admin(with_canary_sink=True),
}


# ---------------------------------------------------------------------------
# Parent (pytest) side: run one scenario per process and assert on its data.
# ---------------------------------------------------------------------------


def _run_scenario(name: str) -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in [str(BACKEND_DIR), env.get("PYTHONPATH", "")] if part
    )
    completed = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), name],
        capture_output=True,
        text=True,
        env=env,
        timeout=SCENARIO_TIMEOUT_SECONDS,
        check=False,
    )
    result_lines = [
        line
        for line in completed.stdout.splitlines()
        if line.startswith(RESULT_MARKER)
    ]
    assert completed.returncode == 0 and len(result_lines) == 1, (
        f"scenario {name} did not finish: rc={completed.returncode}\n"
        f"stdout tail:\n{completed.stdout[-2000:]}\n"
        f"stderr tail:\n{completed.stderr[-4000:]}"
    )
    data: dict[str, Any] = json.loads(result_lines[0][len(RESULT_MARKER) :])
    return data


def test_app_resolution_matches_production() -> None:
    """Supporting check: the test resolver is the production resolver."""
    resolved = fetch_versioned_implementation(
        module="onyx.main", attribute="get_application"
    )
    expected = "ee.onyx.main" if global_version.is_ee_version() else "onyx.main"
    assert resolved.__module__ == expected


def test_t1_control_route_registered_with_admin_guard_on_normal_build() -> None:
    """Control for T1: on a normal build the route exists and is guarded."""
    result = _run_scenario("control")
    assert result["route_count"] == 1
    assert result["guard_permissions"] == ["FULL_ADMIN_PANEL_ACCESS"]


def test_t1_mount_time_failure_leaves_route_unregistered() -> None:
    """T1: dependency construction fails during get_application()."""
    result = _run_scenario("mount_failure")
    # The error log proves the real mount path ran and failed closed.
    assert result["error_log_calls"] == 1
    assert result["route_count"] == 0
    assert result["status_code"] == 404


def test_t2_request_time_failure_fails_closed() -> None:
    """T2: the identity dependency raises; the request is refused, not served."""
    result = _run_scenario("identity_failure")
    # identity_calls == 1 proves the failing identity itself produced the 500.
    assert result["identity_calls"] == 1
    assert result["status_code"] == 500
    assert "total_events" not in result["text"]
    assert "integrity_ok" not in result["text"]


def test_t2_request_time_failure_reraises_in_default_client() -> None:
    """T2 (documented behaviour): default TestClient re-raises the exception."""
    result = _run_scenario("identity_failure_reraise")
    assert result["identity_calls"] == 1
    assert result["exception_type"] == "RuntimeError"
    assert result["exception_message"] == "forced identity failure"


def test_t3_anonymous_requests_rejected_by_real_authentication() -> None:
    """T3: no override. The real authentication chain must refuse both requests.

    This proves rejection of anonymous and malformed tokens only. It does not
    prove that a valid token is accepted.
    """
    result = _run_scenario("anonymous")
    assert result["override_count"] == 0
    for key in ("no_token", "malformed"):
        entry = result[key]
        assert entry["status_code"] in (401, 403), (
            f"{key}: status={entry['status_code']} "
            f"exception={entry['exception_type']}: {entry['exception_message']}\n"
            f"{entry['traceback_tail']}"
        )
        assert "total_events" not in entry["text"]


def test_t4_non_admin_rejected_by_real_permission_check() -> None:
    """T4: identity replaced; the real require_permission check still runs."""
    result = _run_scenario("non_admin")
    assert result["identity_calls"] == 1
    assert result["status_code"] == 403
    assert "total_events" not in result["text"]


def test_t5_admin_receives_exact_schema() -> None:
    """T5: admin identity; the response schema is checked strictly."""
    result = _run_scenario("admin")
    assert result["identity_calls"] == 1
    assert result["status_code"] == 200
    body = result["json"]
    assert set(body) == EXPECTED_TOP_KEYS
    assert set(body["audit"]) == EXPECTED_AUDIT_KEYS
    assert body["controls"] is not None
    assert set(body["controls"]) == EXPECTED_CONTROL_KEYS
    for item in body["classifications"]:
        assert set(item) == {"level", "rank"}
    for item in body["providers"]:
        assert set(item) == {"provider", "max_classification"}


def test_t6_response_does_not_expose_audit_path() -> None:
    """T6: a canary persistence path must not appear in the real response."""
    result = _run_scenario("admin_canary")
    assert result["identity_calls"] == 1
    assert result["status_code"] == 200
    # Proves the canary sink was the one reported, so the check is meaningful.
    assert result["json"]["audit"]["persistent"] is True
    assert CANARY_PATH_TEXT not in result["text"]


if __name__ == "__main__":
    print(RESULT_MARKER + json.dumps(SCENARIOS[sys.argv[1]]()), flush=True)
