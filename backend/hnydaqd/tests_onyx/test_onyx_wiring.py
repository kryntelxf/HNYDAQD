"""Executes the HNYDAQD hooks inside real Onyx code (synthetic data only).

These tests require the Onyx backend dependencies and are run by the
`HNYDAQD Onyx Integration` workflow. They are NOT part of the lightweight
isolated suite in `backend/hnydaqd/tests/`.
"""

import importlib
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from hnydaqd.dlp.fingerprint import default_registry, register_protected_text
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)

PATCHED_MODULES = [
    "onyx.tools.tool_implementations.search.search_tool",
    "onyx.tools.tool_implementations.open_url.open_url_tool",
    "onyx.tools.tool_constructor",
    "onyx.chat.renderer",
    "onyx.chat.process_message",
    "onyx.connectors.connector_runner",
    "onyx.indexing.embedder",
    "onyx.server.documents.document",
    "onyx.server.query_and_chat.chat_backend",
]

SECRET = (
    "HNYDAQD synthetic alpha procedure step one mix seventy three units "
    "of sample zulu at room temperature"
)


@dataclass
class FakeChunk:
    document_id: str
    content: str = "x"
    metadata: dict = field(default_factory=dict)


def _meta(level: str) -> dict:
    return {MANAGED: "true", CLS: level}


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    default_registry.clear()
    for name in (
        "HNYDAQD_RETRIEVAL_GATE",
        "HNYDAQD_OWNER_EMAILS",
        "HNYDAQD_SCIENTIST_EMAILS",
        "HNYDAQD_PRIVATE_LLM_PROVIDERS",
        "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("module", PATCHED_MODULES)
def test_patched_onyx_module_imports(module: str) -> None:
    importlib.import_module(module)


def test_real_onyx_user_roles() -> None:
    from onyx.db.enums import Permission
    from onyx.db.models import User
    from hnydaqd.identity.onyx_user import resolve_hnydaqd_role

    admin = User(
        email="admin@example.com",
        hashed_password="x",
        is_active=True,
        is_verified=True,
        effective_permissions=[Permission.FULL_ADMIN_PANEL_ACCESS.value],
    )
    plain = User(
        email="plain@example.com",
        hashed_password="x",
        is_active=True,
        is_verified=True,
    )
    assert resolve_hnydaqd_role(admin) == UserRole.OWNER
    # A non-admin must never resolve to OWNER, even in the community edition.
    assert resolve_hnydaqd_role(plain) == UserRole.INVESTOR


def test_search_tool_gate_retrieval_only_uses_role_only() -> None:
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    fake = SimpleNamespace(
        retrieval_only=True,
        user=SimpleNamespace(id="u1", email="a@b.c", is_verified=True),
    )
    chunks = [FakeChunk("ok", metadata=_meta("INTERNAL")), FakeChunk("no", metadata=_meta("RAW_SECRET"))]
    out = SearchTool._apply_hnydaqd_gate(fake, chunks)
    assert [c.document_id for c in out] == ["ok"]


def test_search_tool_gate_caps_by_external_provider() -> None:
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    fake = SimpleNamespace(
        retrieval_only=False,
        user=SimpleNamespace(id="u1", email="a@b.c", is_verified=True),
        llm=SimpleNamespace(config=SimpleNamespace(model_provider="openai")),
        _selection_llm_factory=None,
        _resolve_decision_client=lambda: None,
    )
    chunks = [FakeChunk("int", metadata=_meta("INTERNAL")), FakeChunk("conf", metadata=_meta("CONFIDENTIAL"))]
    out = SearchTool._apply_hnydaqd_gate(fake, chunks)
    assert [c.document_id for c in out] == ["int"]


def test_search_tool_gate_counts_decision_model_as_external(monkeypatch) -> None:
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    base = dict(
        retrieval_only=False,
        user=SimpleNamespace(id="u1", email="a@b.c", is_verified=True),
        llm=SimpleNamespace(config=SimpleNamespace(model_provider="ollama")),
        _selection_llm_factory=None,
    )
    # Unlisted decision endpoint caps the ceiling at INTERNAL even on a private LLM.
    with_decision = SimpleNamespace(**base, _resolve_decision_client=lambda: object())
    without = SimpleNamespace(**base, _resolve_decision_client=lambda: None)
    chunks = [FakeChunk("int", metadata=_meta("INTERNAL"))]
    assert len(SearchTool._apply_hnydaqd_gate(with_decision, chunks)) == 1
    assert len(SearchTool._apply_hnydaqd_gate(without, chunks)) == 1


def test_connector_runner_strips_untrusted_reserved_metadata() -> None:
    from onyx.connectors.connector_runner import ConnectorRunner

    untrusted = SimpleNamespace(connector=SimpleNamespace())
    doc = SimpleNamespace(metadata={MANAGED: "true", CLS: "PUBLIC", "author": "a"})
    ConnectorRunner._strip_untrusted_hnydaqd_metadata(untrusted, doc)
    assert doc.metadata == {"author": "a"}


def test_connector_runner_keeps_trusted_connector_metadata() -> None:
    from onyx.connectors.connector_runner import ConnectorRunner

    trusted = SimpleNamespace(
        connector=SimpleNamespace(_trusted_metadata_callback=lambda *a, **k: {})
    )
    doc = SimpleNamespace(metadata={MANAGED: "true", CLS: "INTERNAL"})
    ConnectorRunner._strip_untrusted_hnydaqd_metadata(trusted, doc)
    assert doc.metadata == {MANAGED: "true", CLS: "INTERNAL"}


def test_embedder_classification_uses_trust_rules() -> None:
    from hnydaqd.config import ClassificationLevel
    from onyx.indexing.embedder import DefaultIndexingEmbedder

    def chunk(meta: dict) -> SimpleNamespace:
        return SimpleNamespace(source_document=SimpleNamespace(metadata=meta))

    highest = DefaultIndexingEmbedder._highest_hnydaqd_classification
    assert highest([chunk(_meta("INTERNAL"))]) == ClassificationLevel.INTERNAL
    # Unmanaged classification must be treated as RAW_SECRET.
    assert highest([chunk({CLS: "PUBLIC"})]) == ClassificationLevel.RAW_SECRET
    assert highest([chunk({})]) == ClassificationLevel.RAW_SECRET


def _render(fragments: list[str]) -> tuple[str, str]:
    from onyx.chat.models import CitationMode, MessageRendering
    from onyx.chat.renderer import MessageRenderer, ResponseLayout
    from onyx.llm.models import TextDeltaEvent
    from onyx.server.query_and_chat.streaming_models import AgentResponseDelta

    renderer = MessageRenderer(
        MessageRendering(citation_mode=CitationMode.REMOVE), {}, ResponseLayout()
    )
    packets = []
    for fragment in fragments:
        packets.extend(renderer.consume(TextDeltaEvent(content_index=0, text=fragment)))
    packets.extend(renderer.finish())
    visible = "".join(
        p.obj.content for p in packets if isinstance(p.obj, AgentResponseDelta)
    )
    return visible, renderer.answer


def test_renderer_is_passthrough_when_nothing_is_protected() -> None:
    text = "A perfectly normal answer with several words in it."
    parts = [text[i : i + 5] for i in range(0, len(text), 5)]
    visible, saved = _render(parts)
    assert visible == text
    assert saved == text


def test_renderer_redacts_protected_text_in_stream_and_saved_answer() -> None:
    register_protected_text(SECRET)
    text = f"Here it is: {SECRET} and that is all."
    parts = [text[i : i + 7] for i in range(0, len(text), 7)]
    visible, saved = _render(parts)
    for output in (visible, saved):
        assert "sample zulu" not in output
        assert "seventy three units" not in output
        assert "[REDACTED]" in output
        assert output.startswith("Here it is:")
        assert output.rstrip().endswith("all.")
