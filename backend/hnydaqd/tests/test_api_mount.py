"""Tests for mounting the status API behind authentication (synthetic only)."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hnydaqd.api import mount as mount_module
from hnydaqd.api.mount import mount_hnydaqd_api
from hnydaqd.api.security_status import router


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_INGEST_CLASSIFICATION",
        "HNYDAQD_USER_FILE_CLASSIFICATION",
        "HNYDAQD_LEDGER_MAX_DOCS",
        "HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL",
    ):
        monkeypatch.delenv(name, raising=False)


def test_not_mounted_when_the_auth_dependency_is_unavailable(monkeypatch) -> None:
    def broken() -> object:
        raise RuntimeError("auth not available")

    monkeypatch.setattr(mount_module, "_admin_dependency", broken)
    calls: list[tuple] = []
    mounted = mount_hnydaqd_api(object(), lambda *a, **k: calls.append((a, k)))
    assert mounted is False
    assert calls == []  # never mounted without authentication


def test_mounted_only_with_the_auth_dependency(monkeypatch) -> None:
    sentinel = object()
    monkeypatch.setattr(mount_module, "_admin_dependency", lambda: sentinel)
    calls: list[tuple] = []
    mounted = mount_hnydaqd_api("app", lambda *a, **k: calls.append((a, k)))
    assert mounted is True
    assert calls[0][1]["dependencies"] == [sentinel]


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_status_reports_effective_controls() -> None:
    controls = _client().get("/hnydaqd/status").json()["controls"]
    assert controls["gate_mode"] == "enforce"
    assert controls["ingest_default_classification"] == "RAW_SECRET"
    assert controls["user_file_classification"] == "CONFIDENTIAL"
    assert controls["disclosure_ledger_enabled"] is True
    assert controls["sandbox_treated_as_external"] is False


def test_status_reflects_configuration_changes(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_RETRIEVAL_GATE", "audit")
    monkeypatch.setenv("HNYDAQD_INGEST_CLASSIFICATION", "INTERNAL")
    monkeypatch.setenv("HNYDAQD_LEDGER_MAX_DOCS", "0")
    monkeypatch.setenv("HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL", "true")
    controls = _client().get("/hnydaqd/status").json()["controls"]
    assert controls["gate_mode"] == "audit"
    assert controls["ingest_default_classification"] == "INTERNAL"
    assert controls["disclosure_ledger_enabled"] is False
    assert controls["sandbox_treated_as_external"] is True


def test_status_audit_block_reports_persistence_fields() -> None:
    audit = _client().get("/hnydaqd/status").json()["audit"]
    assert "persistent" in audit and "persist_failures" in audit


def test_status_exposes_no_secrets_or_provider_lists(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "internal-llm-host")
    monkeypatch.setenv("HNYDAQD_OWNER_EMAILS", "founder@example.com")
    body = _client().get("/hnydaqd/status").text
    assert "internal-llm-host" not in body
    assert "founder@example.com" not in body


def test_status_counts_events_by_type() -> None:
    from hnydaqd.audit.events import AuditEventType
    from hnydaqd.audit.sink import default_audit_sink

    default_audit_sink.record(AuditEventType.CONTEXT_BLOCKED, "counter-test", {})
    counts = _client().get("/hnydaqd/status").json()["audit"]["events_by_type"]
    assert counts.get("CONTEXT_BLOCKED", 0) >= 1
