"""Tests for the privileged-action audit middleware (synthetic only)."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hnydaqd.audit.admin_actions import (
    AdminActionAuditMiddleware,
    is_privileged_path,
    pseudonymize,
)
from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import default_audit_sink


def _app() -> FastAPI:
    app = FastAPI()

    @app.post("/admin/llm/provider")
    def set_provider(body: dict) -> dict:
        return {"ok": True}

    @app.get("/admin/llm/provider")
    def read_provider() -> dict:
        return {"ok": True}

    @app.post("/api/manage/tool")
    def manage_tool() -> dict:
        return {"ok": True}

    @app.post("/chat/send")
    def chat() -> dict:
        return {"ok": True}

    @app.post("/admin/fail")
    def fail() -> None:
        raise RuntimeError("boom")

    app.add_middleware(AdminActionAuditMiddleware)
    return app


@pytest.fixture()
def client() -> TestClient:
    return TestClient(_app(), raise_server_exceptions=False)


def _last() -> dict:
    return default_audit_sink.get_records()[-1]


def test_privileged_path_detection() -> None:
    assert is_privileged_path("/admin/llm/provider")
    assert is_privileged_path("/api/manage/tool")
    assert not is_privileged_path("/chat/send")
    assert not is_privileged_path("/administrator/x")


def test_mutation_is_recorded_without_body(client) -> None:
    before = default_audit_sink.count()
    client.post(
        "/admin/llm/provider",
        json={"api_key": "synthetic-secret-value"},
        headers={"Authorization": "Bearer synthetic-token-abc"},
    )
    assert default_audit_sink.count() == before + 1
    record = _last()
    assert record["event_type"] == AuditEventType.CONFIG_CHANGED.value
    assert record["details"] == {
        "method": "POST",
        "path": "/admin/llm/provider",
        "status": 200,
    }
    assert "synthetic-secret-value" not in str(record)
    assert "synthetic-token-abc" not in str(record)
    assert record["actor_id"] == pseudonymize("Bearer synthetic-token-abc")


def test_reads_and_non_admin_writes_are_not_recorded(client) -> None:
    before = default_audit_sink.count()
    client.get("/admin/llm/provider")
    client.post("/chat/send", json={})
    assert default_audit_sink.count() == before


def test_failed_mutation_is_still_recorded(client) -> None:
    client.post("/admin/fail")
    assert _last()["details"]["status"] == 500


def test_anonymous_actor_is_labelled(client) -> None:
    client.post("/admin/llm/provider", json={})
    assert _last()["actor_id"] == "anonymous"


def test_actor_is_stable_and_not_the_token() -> None:
    a = pseudonymize("Bearer x")
    assert a == pseudonymize("Bearer x")
    assert a != pseudonymize("Bearer y")
    assert len(a) == 16 and a != "x"


def test_chain_stays_valid_after_admin_events(client) -> None:
    client.post("/admin/llm/provider", json={})
    assert default_audit_sink.verify_integrity() is True
