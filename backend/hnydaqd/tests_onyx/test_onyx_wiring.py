"""Executes the HNYDAQD hooks inside real Onyx code (synthetic data only).

These tests require the Onyx backend dependencies and are run by the
`HNYDAQD Onyx Integration` workflow. They are NOT part of the lightweight
isolated suite in `backend/hnydaqd/tests/`.
"""

import importlib
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from hnydaqd.disclosure.window import default_windowed_ledger
from hnydaqd.dlp.fingerprint import default_registry, register_protected_text
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)

PATCHED_MODULES = [
    "onyx.tools.tool_implementations.search.search_tool",
    "onyx.tools.tool_implementations.open_url.open_url_tool",
    "onyx.tools.tool_implementations.python.python_tool",
    "onyx.tools.tool_implementations.coding_agent.coding_agent_tool",
    "onyx.tools.tool_constructor",
    "onyx.chat.renderer",
    "onyx.chat.process_message",
    "onyx.connectors.connector_runner",
    "onyx.indexing.embedder",
    "onyx.server.documents.document",
    "onyx.server.features.search.api",
    "onyx.mcp_server.tools.search",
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
    chunk_id: int = 0  # Added to support open_url test indexing


def _meta(level: str) -> dict:
    return {MANAGED: "true", CLS: level}


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    default_registry.clear()
    default_windowed_ledger.clear()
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


def _admin_user():
    from onyx.db.enums import Permission
    from onyx.db.models import User

    return User(
        email="admin@example.com",
        hashed_password="x",
        is_active=True,
        is_verified=True,
        effective_permissions=[Permission.FULL_ADMIN_PANEL_ACCESS.value],
    )


def test_search_tool_gate_counts_decision_model_as_external(monkeypatch) -> None:
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    base = dict(
        retrieval_only=False,
        user=_admin_user(),  # OWNER: role clearance is not the limiting factor
        llm=SimpleNamespace(config=SimpleNamespace(model_provider="ollama")),
        _selection_llm_factory=None,
    )
    without = SimpleNamespace(**base, _resolve_decision_client=lambda: None)
    with_decision = SimpleNamespace(**base, _resolve_decision_client=lambda: object())
    chunks = [
        FakeChunk("int", metadata=_meta("INTERNAL")),
        FakeChunk("raw", metadata=_meta("RAW_SECRET")),
    ]
    # A private label does not lift the ceiling: RAW_SECRET stays blocked.
    out_without = SearchTool._apply_hnydaqd_gate(without, chunks)
    assert {c.document_id for c in out_without} == {"int"}
    # A hosted decision model also caps the ceiling at INTERNAL.
    out_with = SearchTool._apply_hnydaqd_gate(with_decision, chunks)
    assert {c.document_id for c in out_with} == {"int"}


def _open_url_result(monkeypatch, *, user, llm_provider):
    from onyx.tools.tool_implementations.open_url import open_url_tool as mod

    chunks = [
        FakeChunk("raw-doc", metadata=_meta("RAW_SECRET")),
        FakeChunk("int-doc", metadata=_meta("INTERNAL")),
    ]
    for index, chunk in enumerate(chunks):
        chunk.chunk_id = index

    # Isolate the gate: bypass Onyx ACL and section building (not under test).
    monkeypatch.setattr(mod, "censor_chunks_for_user", lambda found, _user: found)
    monkeypatch.setattr(
        mod,
        "inference_section_from_chunks",
        lambda center_chunk, chunks: SimpleNamespace(doc=center_chunk.document_id),
    )
    monkeypatch.setattr(
        mod,
        "IndexedRetrievalResult",
        lambda sections, missing_document_ids: SimpleNamespace(
            sections=sections, missing=missing_document_ids
        ),
    )
    fake = SimpleNamespace(
        _user=user,
        _llm_provider=llm_provider,
        _document_index=SimpleNamespace(id_based_retrieval=lambda **_: chunks),
    )
    requests = [
        mod.IndexedDocumentRequest(document_id="raw-doc"),
        mod.IndexedDocumentRequest(document_id="int-doc"),
    ]
    result = mod.OpenURLTool._retrieve_indexed_documents_with_filters(
        fake, requests, filters=object()
    )
    return {s.doc for s in result.sections}, set(result.missing)


def test_open_url_blocks_raw_secret_on_external_or_unknown_provider(monkeypatch) -> None:
    found, missing = _open_url_result(
        monkeypatch, user=_admin_user(), llm_provider=None
    )
    assert found == {"int-doc"}
    assert missing == {"raw-doc"}


def test_open_url_label_does_not_allow_owner_raw_secret(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    found, missing = _open_url_result(
        monkeypatch, user=_admin_user(), llm_provider="ollama"
    )
    assert found == {"int-doc"}
    assert missing == {"raw-doc"}


def test_open_url_blocks_raw_secret_for_non_admin_even_with_label(monkeypatch) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    plain = SimpleNamespace(id="u2", email="plain@example.com", is_verified=True)
    found, missing = _open_url_result(monkeypatch, user=plain, llm_provider="ollama")
    assert found == {"int-doc"}
    assert missing == {"raw-doc"}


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


def _real_document(metadata: dict):
    from onyx.configs.constants import DocumentSource
    from onyx.connectors.models import Document, TextSection

    return Document(
        id="doc-1",
        sections=[TextSection(text="synthetic body")],
        source=DocumentSource.FILE,
        semantic_identifier="synthetic",
        metadata=metadata,
    )


def _through_real_index_encoding(metadata: dict) -> dict:
    """Real Onyx encode (Document -> metadata_list) and decode (-> chunk.metadata)."""
    from onyx.connectors.models import convert_metadata_list_of_strings_to_dict
    from onyx.utils.text_processing import remove_invalid_unicode_chars

    stored = _real_document(metadata).get_metadata_str_attributes() or []
    stored = [remove_invalid_unicode_chars(item) for item in stored]
    return convert_metadata_list_of_strings_to_dict(stored)


@pytest.mark.parametrize("level", ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RAW_SECRET"])
def test_classification_survives_real_onyx_metadata_encoding(level: str) -> None:
    from hnydaqd.config import ClassificationLevel
    from hnydaqd.policy.retrieval import classification_from_metadata

    restored = _through_real_index_encoding(
        {MANAGED: "true", CLS: level, "hnydaqd.content_hash": "abc", "author": "a"}
    )
    assert classification_from_metadata(restored) == ClassificationLevel(level)


def test_multi_valued_classification_stays_strictest_after_real_encoding() -> None:
    from hnydaqd.config import ClassificationLevel
    from hnydaqd.policy.retrieval import classification_from_metadata

    restored = _through_real_index_encoding(
        {MANAGED: ["true"], CLS: ["PUBLIC", "CONFIDENTIAL"]}
    )
    assert classification_from_metadata(restored) == ClassificationLevel.CONFIDENTIAL


def test_stripped_spoof_is_raw_secret_after_real_encoding() -> None:
    from hnydaqd.config import ClassificationLevel
    from hnydaqd.policy.metadata import strip_reserved_metadata
    from hnydaqd.policy.retrieval import classification_from_metadata

    spoofed = {MANAGED: "true", CLS: "PUBLIC", "author": "attacker"}
    strip_reserved_metadata(spoofed)
    restored = _through_real_index_encoding(spoofed)
    assert classification_from_metadata(restored) == ClassificationLevel.RAW_SECRET
    assert restored == {"author": "attacker"}


def test_revocation_takes_effect_on_the_next_request(monkeypatch) -> None:
    """Role is resolved live from Onyx permissions; nothing is cached."""
    from onyx.db.enums import Permission
    from onyx.db.models import User
    from hnydaqd.identity.onyx_user import resolve_hnydaqd_role
    from hnydaqd.policy.onyx_gate import gate_chunks_for_user

    import hnydaqd.policy.retrieval as retrieval_module
    from hnydaqd.providers.router import ProviderType

    # Stub: a verified local model. Production never classifies an LLM as PRIVATE.
    monkeypatch.setattr(
        retrieval_module,
        "classify_onyx_llm_provider",
        lambda _provider: ProviderType.PRIVATE,
    )
    user = User(
        email="former-admin@example.com",
        hashed_password="x",
        is_active=True,
        is_verified=True,
        effective_permissions=[Permission.FULL_ADMIN_PANEL_ACCESS.value],
    )
    chunks = [FakeChunk("raw", metadata=_meta("RAW_SECRET"))]

    before = gate_chunks_for_user(
        chunks, user=user, llm_providers=["ollama"], purpose="revocation-test"
    )
    assert resolve_hnydaqd_role(user) == UserRole.OWNER
    assert len(before) == 1

    user.effective_permissions = []  # admin rights revoked
    after = gate_chunks_for_user(
        chunks, user=user, llm_providers=["ollama"], purpose="revocation-test"
    )
    assert resolve_hnydaqd_role(user) == UserRole.INVESTOR
    assert after == []


def test_search_tool_gate_treats_an_mcp_client_as_an_external_model(monkeypatch) -> None:
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    chunks = [
        FakeChunk("int", metadata=_meta("INTERNAL")),
        FakeChunk("raw", metadata=_meta("RAW_SECRET")),
    ]

    def run(client, retrieval_only=True):
        fake = SimpleNamespace(
            retrieval_only=retrieval_only,
            user=_admin_user(),
            _hnydaqd_client=client,
            llm=SimpleNamespace(config=SimpleNamespace(model_provider="ollama")),
            _selection_llm_factory=None,
            _resolve_decision_client=lambda: None,
        )
        return {c.document_id for c in SearchTool._apply_hnydaqd_gate(fake, chunks)}

    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    # Retrieval-only (no LLM) is governed by role, so the owner's screen is unchanged.
    assert run(None) == {"int", "raw"}
    assert run("mcp") == {"int"}  # result leaves for the client's model
    assert run("mcp", retrieval_only=False) == {"int"}  # non-raw /search too

    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama,mcp_client")
    assert run("mcp") == {"int"}  # a label cannot lift the fixed client ceiling
