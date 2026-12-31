"""Valid-session authentication tests for the HNYDAQD status API.

These tests use the real Onyx authentication stack: PostgreSQL (migrated with
Alembic), Redis, TenantAwareRedisStrategy, and the Bearer transport. No
dependency override replaces current_user or require_permission.

The scenario runs in its own process. Building the Onyx app twice in one process
fails on the Prometheus registry (see test_status_api_runtime.py). All async work
runs in one event loop, so the Redis connection stays on that loop.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import traceback
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi_users.password import PasswordHelper
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete
from sqlalchemy.orm import Session

from onyx.auth.permissions import get_effective_permissions
from onyx.auth.session_tokens import SessionRejection, classify_session_token_value
from onyx.auth.users import TenantAwareRedisStrategy
from onyx.configs.app_configs import APP_API_PREFIX
from onyx.db.engine.sql_engine import SqlEngine, get_session_with_current_tenant
from onyx.db.enums import AccountType, Permission
from onyx.db.models import User, User__UserGroup
from onyx.db.users import assign_user_to_default_groups__no_commit
from onyx.redis.redis_pool import get_async_redis_connection
from onyx.utils.variable_functionality import fetch_versioned_implementation
from shared_configs.configs import POSTGRES_DEFAULT_SCHEMA_STANDARD_VALUE
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR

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
RESULT_MARKER = "HNYDAQD_VALID_SESSION_RESULT="
BACKEND_DIR = Path(__file__).resolve().parents[2]
SCENARIO_TIMEOUT_SECONDS = 300


# ---------------------------------------------------------------------------
# Child-process side: one process, one app build, one event loop.
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    get_application = fetch_versioned_implementation(
        module="onyx.main", attribute="get_application"
    )
    app: FastAPI = get_application()
    return app


def _has_full_admin(user: User) -> bool:
    return Permission.FULL_ADMIN_PANEL_ACCESS in get_effective_permissions(user)


def _create_user(
    session: Session, email_prefix: str, is_admin: bool, created: list[User]
) -> User:
    """Create a user the same way create_test_user does, with real group grants."""
    password_helper = PasswordHelper()
    user = User(
        id=uuid.uuid4(),
        email=f"{email_prefix}_{uuid.uuid4().hex[:8]}@example.com",
        hashed_password=password_helper.hash(password_helper.generate()),
        is_active=True,
        is_superuser=False,
        is_verified=True,
        account_type=AccountType.STANDARD,
    )
    # Register before any write. If a later step fails, cleanup looks the row
    # up by id: a rolled-back row is absent, so the lookup finds nothing.
    created.append(user)
    session.add(user)
    session.flush()
    assign_user_to_default_groups__no_commit(session, user, is_admin=is_admin)
    session.commit()
    session.refresh(user)
    return user


def _new_user(created: list[User], email_prefix: str, is_admin: bool) -> User:
    with get_session_with_current_tenant() as session:
        return _create_user(session, email_prefix, is_admin, created)


async def _stored_state(
    redis: Any, strategy: TenantAwareRedisStrategy, token: str
) -> dict[str, Any]:
    raw = await redis.get(f"{strategy.key_prefix}{token}")
    classified = classify_session_token_value(raw)
    if isinstance(classified, SessionRejection):
        return {"stored": raw is not None, "state": classified.reason.name, "sub": None}
    return {"stored": True, "state": "SESSION", "sub": classified.sub}


async def _send(client: AsyncClient, token: str) -> dict[str, Any]:
    """Send one real Bearer request. Server exceptions are recorded, never swallowed."""
    try:
        response = await client.get(
            STATUS_PATH, headers={"Authorization": f"Bearer {token}"}
        )
    except Exception as exc:  # noqa: BLE001 - diagnostic capture, recorded below
        frames = traceback.format_exception(type(exc), exc, exc.__traceback__)
        return {
            "status_code": None,
            "text": "",
            "json": None,
            "exception_type": type(exc).__name__,
            "exception_message": str(exc)[:500],
            "traceback_tail": "".join(frames)[-6000:],
        }
    is_json = response.headers.get("content-type", "").startswith("application/json")
    return {
        "status_code": response.status_code,
        "text": response.text,
        "json": response.json() if is_json else None,
        "exception_type": None,
        "exception_message": None,
        "traceback_tail": None,
    }


async def _run_flow() -> dict[str, Any]:
    app = _build_app()
    strategy = TenantAwareRedisStrategy()
    redis = await get_async_redis_connection()
    result: dict[str, Any] = {
        "override_count": len(app.dependency_overrides),
        "cleanup_errors": [],
    }
    created: list[User] = []
    issued: list[tuple[User, str]] = []
    revoked_tokens: set[str] = set()

    try:
        admin = _new_user(created, "hnydaqd_admin", is_admin=True)
        basic = _new_user(created, "hnydaqd_basic", is_admin=False)
        result["admin_user_id"] = str(admin.id)
        result["admin_has_full_admin"] = _has_full_admin(admin)
        result["basic_has_full_admin"] = _has_full_admin(basic)

        admin_token = await strategy.write_token(admin)
        issued.append((admin, admin_token))
        basic_token = await strategy.write_token(basic)
        issued.append((basic, basic_token))

        # The token must exist in Redis and name the admin before any request.
        result["admin_token_pre"] = await _stored_state(redis, strategy, admin_token)

        client = AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        )
        async with client:
            result["admin_valid"] = await _send(client, admin_token)
            result["basic_valid"] = await _send(client, basic_token)

            result["admin_before_revoke"] = await _stored_state(
                redis, strategy, admin_token
            )
            await strategy.destroy_token(admin_token, admin)
            revoked_tokens.add(admin_token)
            result["admin_after_revoke"] = await _stored_state(
                redis, strategy, admin_token
            )
            result["admin_revoked"] = await _send(client, admin_token)
    finally:
        for user, token in issued:
            if token in revoked_tokens:
                continue
            try:
                await strategy.destroy_token(token, user)
            except Exception as exc:  # noqa: BLE001 - recorded, fails the test
                result["cleanup_errors"].append(
                    f"destroy_token {user.email}: {exc!r}"[:300]
                )
        for user in created:
            try:
                # Same order as delete_user_from_db__no_commit (onyx/db/users.py):
                # memberships first, then the user. The migrated schema has no
                # ON DELETE CASCADE on user__user_group.user_id. One commit, so a
                # failure leaves both rows in place.
                with get_session_with_current_tenant() as session:
                    db_user = session.get(User, user.id)
                    if db_user is not None:
                        session.execute(
                            delete(User__UserGroup).where(
                                User__UserGroup.user_id == user.id
                            )
                        )
                        session.delete(db_user)
                        session.commit()
            except Exception as exc:  # noqa: BLE001 - recorded, fails the test
                result["cleanup_errors"].append(
                    f"delete user {user.email}: {exc!r}"[:300]
                )

    return result


def _scenario_valid_session() -> dict[str, Any]:
    SqlEngine.init_engine(pool_size=5, max_overflow=2)
    tenant_token = CURRENT_TENANT_ID_CONTEXTVAR.set(
        POSTGRES_DEFAULT_SCHEMA_STANDARD_VALUE
    )
    try:
        return asyncio.run(_run_flow())
    finally:
        CURRENT_TENANT_ID_CONTEXTVAR.reset(tenant_token)


SCENARIOS: dict[str, Any] = {"valid_session": _scenario_valid_session}


# ---------------------------------------------------------------------------
# Parent (pytest) side: run the scenario once and assert on its data.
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
        line for line in completed.stdout.splitlines() if line.startswith(RESULT_MARKER)
    ]
    assert completed.returncode == 0 and len(result_lines) == 1, (
        f"scenario {name} did not finish: rc={completed.returncode}\n"
        f"stdout tail:\n{completed.stdout[-2000:]}\n"
        f"stderr tail:\n{completed.stderr[-4000:]}"
    )
    data: dict[str, Any] = json.loads(result_lines[0][len(RESULT_MARKER) :])
    return data


_SCENARIO_OUTCOME: list[dict[str, Any] | Exception] = []


def _valid_session_result() -> dict[str, Any]:
    """One scenario process serves V1, V2 and V3, even when that run fails.

    functools.cache does not store exceptions, so a failed run would be repeated
    by each test and create more users. The first outcome, result or exception,
    is stored and re-raised for every later test.
    """
    if not _SCENARIO_OUTCOME:
        try:
            _SCENARIO_OUTCOME.append(_run_scenario("valid_session"))
        except Exception as exc:  # noqa: BLE001 - stored, re-raised below
            _SCENARIO_OUTCOME.append(exc)
    outcome = _SCENARIO_OUTCOME[0]
    if isinstance(outcome, Exception):
        raise outcome
    return outcome


def _diag(response: dict[str, Any]) -> str:
    return (
        f"status={response['status_code']} "
        f"exception={response['exception_type']}: {response['exception_message']}\n"
        f"{response['traceback_tail']}"
    )


def test_v1_valid_admin_session_is_authenticated_and_authorized() -> None:
    """V1: a real admin session token authenticates through Bearer and is authorized."""
    result = _valid_session_result()
    assert result["cleanup_errors"] == []
    assert result["override_count"] == 0
    assert result["admin_has_full_admin"] is True
    # Proves the request uses the token minted just before it.
    assert result["admin_token_pre"]["stored"] is True
    assert result["admin_token_pre"]["state"] == "SESSION"
    assert result["admin_token_pre"]["sub"] == result["admin_user_id"]

    response = result["admin_valid"]
    assert response["exception_type"] is None, _diag(response)
    assert response["status_code"] == 200, _diag(response)
    body = response["json"]
    assert set(body) == EXPECTED_TOP_KEYS
    assert set(body["audit"]) == EXPECTED_AUDIT_KEYS
    assert body["controls"] is not None
    assert set(body["controls"]) == EXPECTED_CONTROL_KEYS
    for item in body["classifications"]:
        assert set(item) == {"level", "rank"}
    for item in body["providers"]:
        assert set(item) == {"provider", "max_classification"}


def test_v2_valid_non_admin_session_rejected_by_real_permission_check() -> None:
    """V2: a real non-admin session authenticates, then the real guard refuses it."""
    result = _valid_session_result()
    assert result["cleanup_errors"] == []
    assert result["override_count"] == 0
    assert result["basic_has_full_admin"] is False

    response = result["basic_valid"]
    assert response["exception_type"] is None, _diag(response)
    assert response["status_code"] == 403, _diag(response)
    # The exact code proves the real permission guard refused the request.
    # A 403 from another source would not carry this error_code.
    body = response["json"]
    assert isinstance(body, dict), _diag(response)
    assert body.get("error_code") == "INSUFFICIENT_PERMISSIONS", _diag(response)
    assert "total_events" not in response["text"]


def test_v3_revoked_session_rejected_by_real_authentication() -> None:
    """V3: the same token works before revoke, then is refused after destroy_token."""
    result = _valid_session_result()
    assert result["cleanup_errors"] == []
    assert result["admin_before_revoke"]["state"] == "SESSION"
    assert result["admin_after_revoke"]["state"] == "TERMINATED"

    # Source: double_check_user raises build_session_rejection_error(), which maps
    # SessionRejectionReason.TERMINATED to OnyxErrorCode.SESSION_TERMINATED
    # (backend/onyx/auth/session_tokens.py, _REASON_TO_ERROR_CODE). That code is
    # HTTP 403 (backend/onyx/error_handling/error_codes.py, line 33).
    response = result["admin_revoked"]
    assert response["exception_type"] is None, _diag(response)
    assert response["status_code"] == 403, _diag(response)
    body = response["json"]
    assert isinstance(body, dict), _diag(response)
    assert body.get("error_code") == "SESSION_TERMINATED", _diag(response)
    assert "total_events" not in response["text"]


if __name__ == "__main__":
    print(RESULT_MARKER + json.dumps(SCENARIOS[sys.argv[1]]()), flush=True)
