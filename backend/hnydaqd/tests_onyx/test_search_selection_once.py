"""Regression tests for the per-invocation selection resolver and its fallback.

Calls the real SearchTool._once_selection_resolver and the real HNYDAQD gate. Only the
factory and the primary model are stand-ins, and every factory call is counted.
gate_chunks_for_user returns the allowed chunks as a list.
"""

import threading
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED
from hnydaqd.policy.onyx_gate import UNKNOWN_PROVIDER, gate_chunks_for_user, llm_provider_name


def _resolver(fake):
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    return SearchTool._once_selection_resolver(fake)


def _fake(llm, factory):
    return SimpleNamespace(llm=llm, _selection_llm_factory=factory)


# ---- one invocation: the factory runs once ------------------------------------

def test_factory_is_called_once_per_invocation() -> None:
    calls = {"n": 0}
    selection = SimpleNamespace(config=SimpleNamespace(model_provider="openai"))

    def factory():
        calls["n"] += 1
        return selection

    resolve = _resolver(_fake(SimpleNamespace(config=SimpleNamespace(model_provider="anthropic")), factory))
    assert resolve() is selection  # gate
    assert resolve() is selection  # selection step
    assert calls["n"] == 1


def test_failed_factory_falls_back_to_primary_once() -> None:
    calls = {"n": 0}
    primary = SimpleNamespace(config=SimpleNamespace(model_provider="anthropic"))

    def factory():
        calls["n"] += 1
        raise RuntimeError("selection model unavailable")

    resolve = _resolver(_fake(primary, factory))
    assert resolve() is primary
    assert resolve() is primary
    assert calls["n"] == 1


def test_no_factory_uses_primary() -> None:
    primary = SimpleNamespace(config=SimpleNamespace(model_provider="anthropic"))
    assert _resolver(_fake(primary, None))() is primary


# ---- no state leaks between invocations ---------------------------------------

def test_each_invocation_gets_its_own_resolution_and_sees_config_changes() -> None:
    """A later invocation must not reuse an earlier model, even on the same instance."""
    versions = iter([SimpleNamespace(v=1), SimpleNamespace(v=2)])
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        return next(versions)

    fake = _fake(SimpleNamespace(config=SimpleNamespace(model_provider="anthropic")), factory)
    first = _resolver(fake)()
    second = _resolver(fake)()
    assert first.v == 1 and second.v == 2
    assert calls["n"] == 2


def test_concurrent_invocations_do_not_share_a_model() -> None:
    """Each thread's resolver is independent: one factory call per invocation, no mixing."""
    counter = {"n": 0}
    lock = threading.Lock()

    def factory():
        with lock:
            counter["n"] += 1
            return SimpleNamespace(v=counter["n"])

    fake = _fake(SimpleNamespace(config=SimpleNamespace(model_provider="anthropic")), factory)
    results: dict[int, object] = {}

    def invoke(i: int) -> None:
        resolve = _resolver(fake)
        first = resolve()
        assert resolve() is first  # same invocation, same model
        results[i] = first

    threads = [threading.Thread(target=invoke, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert counter["n"] == 8
    assert len({id(v) for v in results.values()}) == 8


# ---- fail closed when the provider cannot be identified -----------------------

def test_unidentifiable_primary_provider_is_external_and_blocked_for_raw(monkeypatch) -> None:
    monkeypatch.delenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", raising=False)
    assert llm_provider_name(SimpleNamespace()) == UNKNOWN_PROVIDER
    assert llm_provider_name(SimpleNamespace(config=SimpleNamespace(model_provider=None))) == UNKNOWN_PROVIDER


@dataclass
class _Chunk:
    document_id: str
    content: str = "synthetic"
    metadata: dict = field(default_factory=dict)


def _owner():
    from onyx.db.enums import Permission
    from onyx.db.models import User

    return User(email="owner@x.io", hashed_password="x", is_active=True, is_verified=True,
                effective_permissions=[Permission.FULL_ADMIN_PANEL_ACCESS.value])


@pytest.mark.parametrize("level", ["RAW_SECRET", "CONFIDENTIAL"])
def test_secret_documents_are_refused_for_an_external_fallback_provider(monkeypatch, level) -> None:
    monkeypatch.delenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", raising=False)
    chunks = [_Chunk("secret", metadata={MANAGED: "true", CLS: level})]
    allowed = gate_chunks_for_user(chunks, user=_owner(), llm_providers=["openai"], purpose="selection-fallback")
    assert allowed == []


def test_unknown_provider_refuses_secret_documents_even_for_owner(monkeypatch) -> None:
    monkeypatch.delenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", raising=False)
    chunks = [_Chunk("secret", metadata={MANAGED: "true", CLS: "RAW_SECRET"})]
    allowed = gate_chunks_for_user(chunks, user=_owner(), llm_providers=[UNKNOWN_PROVIDER], purpose="selection-fallback")
    assert allowed == []


def test_secret_documents_refused_even_when_the_provider_is_labelled_private(monkeypatch) -> None:
    # A label alone grants nothing. The LLM ceiling stays at INTERNAL.
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    chunks = [_Chunk("secret", metadata={MANAGED: "true", CLS: "RAW_SECRET"})]
    allowed = gate_chunks_for_user(chunks, user=_owner(), llm_providers=["ollama"], purpose="selection-fallback")
    assert allowed == []
