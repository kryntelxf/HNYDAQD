"""Real HTTP tests for the destination grant admin route, on PostgreSQL.

The FastAPI app mounts the real router. Its restricted-permission dependency runs
against the database. The only stand-in is the authentication identity: the test
returns the actor from current_user. Tenant comes from an X-Test-Tenant header, set in
a middleware, because tenant resolution is outside this route.

Covered: authorized holder, no permission, FULL_ADMIN_PANEL_ACCESS alone, cross-tenant
revoke, audit write failure, expiry validation, grant creation, expiry, and revocation.
"""

import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from hnydaqd.tests_onyx.pg_grant_fixtures import user_with
from onyx.auth.users import current_user
from onyx.db.enums import Permission
from onyx.db.models import HnydaqdDestinationAuthorization, HnydaqdTrustAudit
from onyx.error_handling.exceptions import register_onyx_exception_handlers
from onyx.server.features.hnydaqd import destination_auth
from shared_configs.contextvars import CURRENT_TENANT_ID_CONTEXTVAR

pytestmark = pytest.mark.usefixtures("same_session", "route_sessions")

_ROUTE_SESSIONS = (
    "onyx.server.features.hnydaqd.destination_auth.get_session_with_current_tenant",
    "onyx.auth.hnydaqd_restricted_permissions.get_session_with_current_tenant",
)


@pytest.fixture
def route_sessions(db: Session) -> Iterator[None]:
    """Route the admin route's own sessions to the test session."""
    import contextlib

    @contextlib.contextmanager
    def _yield_db(*_args: object, **_kwargs: object) -> Iterator[Session]:
        yield db

    with (
        patch(_ROUTE_SESSIONS[0], side_effect=_yield_db),
        patch(_ROUTE_SESSIONS[1], side_effect=_yield_db),
    ):
        yield


def _client(actor) -> TestClient:
    app = FastAPI()
    register_onyx_exception_handlers(app)
    app.include_router(destination_auth.router)
    app.dependency_overrides[current_user] = lambda: actor

    @app.middleware("http")
    async def tenant_from_header(request: Request, call_next):  # type: ignore[no-untyped-def]
        tenant = request.headers.get("X-Test-Tenant")
        token = CURRENT_TENANT_ID_CONTEXTVAR.set(tenant) if tenant else None
        try:
            return await call_next(request)
        finally:
            if token is not None:
                CURRENT_TENANT_ID_CONTEXTVAR.reset(token)

    return TestClient(app, raise_server_exceptions=False)


def _tenant() -> str:
    return f"tenant-{uuid.uuid4().hex[:12]}"


def _endpoint() -> str:
    return f"https://{uuid.uuid4().hex[:12]}.example.test"


def _body(endpoint: str, days: int = 30) -> dict[str, object]:
    return {
        "provider": "mcp",
        "endpoint": endpoint,
        "purpose": "tool",
        "max_level": "INTERNAL",
        "reason": "http test",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(),
    }


def _rows(
    db: Session, tenant: str, endpoint: str
) -> list[HnydaqdDestinationAuthorization]:
    return list(
        db.scalars(
            select(HnydaqdDestinationAuthorization).where(
                HnydaqdDestinationAuthorization.tenant_id == tenant,
                HnydaqdDestinationAuthorization.endpoint == endpoint,
            )
        ).all()
    )


def _denied_audit(db: Session) -> list[HnydaqdTrustAudit]:
    return list(
        db.scalars(
            select(HnydaqdTrustAudit).where(
                HnydaqdTrustAudit.operation == "permission_check.denied"
            )
        ).all()
    )


def test_holder_creates_grant_then_revokes_it(
    db: Session,
) -> None:
    holder = user_with(db, "api-holder", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    tenant, endpoint = _tenant(), _endpoint()
    client = _client(holder)

    created = client.post(
        "/hnydaqd/destination-authorizations",
        json=_body(endpoint),
        headers={"X-Test-Tenant": tenant},
    )
    assert created.status_code == 200, created.text
    rows = _rows(db, tenant, endpoint)
    assert len(rows) == 1 and rows[0].revoked_at is None
    assert rows[0].expires_at is not None

    revoked = client.post(
        "/hnydaqd/destination-authorizations/revoke",
        json={
            "provider": "mcp",
            "endpoint": endpoint,
            "purpose": "tool",
            "reason": "http test",
        },
        headers={"X-Test-Tenant": tenant},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json() == {"revoked": True}
    db.expire_all()
    assert _rows(db, tenant, endpoint)[0].revoked_at is not None


def test_user_without_permission_is_refused_and_audited(
    db: Session,
) -> None:
    member = user_with(db, "api-member", [])
    tenant, endpoint = _tenant(), _endpoint()

    response = _client(member).post(
        "/hnydaqd/destination-authorizations",
        json=_body(endpoint),
        headers={"X-Test-Tenant": tenant},
    )

    assert response.status_code == 403
    assert _rows(db, tenant, endpoint) == []
    assert any(
        row.detail.get("reason") == "no_active_assignment" for row in _denied_audit(db)
    )


def test_full_admin_panel_access_is_not_a_bypass(
    db: Session,
) -> None:
    admin = user_with(db, "api-admin", [])
    admin.effective_permissions = [Permission.FULL_ADMIN_PANEL_ACCESS.value]
    db.commit()
    tenant, endpoint = _tenant(), _endpoint()

    response = _client(admin).post(
        "/hnydaqd/destination-authorizations",
        json=_body(endpoint),
        headers={"X-Test-Tenant": tenant},
    )

    assert response.status_code == 403
    assert _rows(db, tenant, endpoint) == []


def test_expiry_in_the_past_is_refused(db: Session) -> None:
    holder = user_with(db, "api-holder", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    tenant, endpoint = _tenant(), _endpoint()

    response = _client(holder).post(
        "/hnydaqd/destination-authorizations",
        json=_body(endpoint, days=-1),
        headers={"X-Test-Tenant": tenant},
    )

    assert response.status_code == 400
    assert _rows(db, tenant, endpoint) == []


def test_cross_tenant_revoke_leaves_the_grant_active(
    db: Session,
) -> None:
    holder = user_with(db, "api-holder", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    tenant, endpoint = _tenant(), _endpoint()
    client = _client(holder)
    client.post(
        "/hnydaqd/destination-authorizations",
        json=_body(endpoint),
        headers={"X-Test-Tenant": tenant},
    )

    other = client.post(
        "/hnydaqd/destination-authorizations/revoke",
        json={
            "provider": "mcp",
            "endpoint": endpoint,
            "purpose": "tool",
            "reason": "other",
        },
        headers={"X-Test-Tenant": _tenant()},
    )

    assert other.status_code == 200
    assert other.json() == {"revoked": False}
    db.expire_all()
    assert _rows(db, tenant, endpoint)[0].revoked_at is None


def test_audit_write_failure_fails_the_call_and_writes_no_grant(
    db: Session,
) -> None:
    holder = user_with(db, "api-holder", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    tenant, endpoint = _tenant(), _endpoint()

    with (
        patch(
            "onyx.db.hnydaqd_connector_trust._append_audit__no_commit",
            side_effect=RuntimeError("audit store down"),
        ),
        patch(
            "onyx.db.hnydaqd_connector_trust.get_session_with_tenant",
            side_effect=RuntimeError("audit store down"),
        ),
    ):
        response = _client(holder).post(
            "/hnydaqd/destination-authorizations",
            json=_body(endpoint),
            headers={"X-Test-Tenant": tenant},
        )

    assert response.status_code >= 500
    assert _rows(db, tenant, endpoint) == []
