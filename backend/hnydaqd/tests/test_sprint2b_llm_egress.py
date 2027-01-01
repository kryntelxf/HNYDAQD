"""LLM egress gate tests (SD-022).

Layers, kept separate:
- pure decision tests (no I/O);
- transport guard tests with a fake transport (the transport is never a real provider);
- context propagation tests across threads and copied contexts;
- source-wiring tests on onyx/llm/multi_llm.py.

Nothing here calls a real provider or a database. Provider integration tests and
PostgreSQL-backed tests were not executed.
"""

from __future__ import annotations

import ast
import contextvars
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import hnydaqd.policy.llm_egress as egress
from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.llm_egress import (
    POLICY_VERSION,
    DestinationAuthorization,
    EgressContext,
    EgressPurpose,
    LlmDestination,
    LlmEgressDenied,
    decide_llm_egress,
    guard_llm_transport,
    llm_egress_scope,
    payload_all_released,
)
from hnydaqd.policy.release_state import ReleaseStatus

BACKEND = Path(__file__).resolve().parents[2]
DEST = LlmDestination(provider="openai", endpoint="https://api.openai.com/v1")
OTHER = LlmDestination(provider="anthropic", endpoint="https://api.anthropic.com")


def _ctx(
    *,
    klass: ClassificationLevel | None = ClassificationLevel.PUBLIC,
    released: bool = True,
    trusted: bool = True,
    destination: LlmDestination = DEST,
    tenant: str | None = "t1",
    purpose: EgressPurpose = EgressPurpose.CHAT_COMPLETION,
) -> EgressContext:
    return EgressContext(
        tenant_id=tenant,
        purpose=purpose,
        destination=destination,
        protection_class=klass,
        all_released=released,
        provenance_trusted=trusted,
    )


def _auth(**overrides: object) -> DestinationAuthorization:
    values: dict[str, object] = {
        "provider": DEST.provider,
        "endpoint": DEST.endpoint or "",
        "tenant_id": "t1",
        "max_class": ClassificationLevel.RAW_SECRET,
        "purposes": frozenset({EgressPurpose.CHAT_COMPLETION}),
        "policy_version": POLICY_VERSION,
    }
    values.update(overrides)
    return DestinationAuthorization(**values)  # type: ignore[arg-type]


def _decide(
    context: EgressContext | None, authorization: DestinationAuthorization | None = None
) -> bool:
    return decide_llm_egress(
        context=context, destination=DEST, authorization=authorization
    ).allowed


# Pure decision: missing and inconsistent input.


def test_no_context_denied() -> None:
    assert not _decide(None)


def test_context_for_other_destination_denied() -> None:
    assert not _decide(_ctx(destination=OTHER), _auth())


def test_unknown_endpoint_denied() -> None:
    dest = LlmDestination(provider="openai", endpoint=None)
    decision = decide_llm_egress(
        context=_ctx(destination=dest), destination=dest, authorization=None
    )
    assert not decision.allowed


def test_unknown_classification_denied() -> None:
    assert not _decide(_ctx(klass=None))


def test_untrusted_provenance_denied() -> None:
    assert not _decide(_ctx(trusted=False))


def test_missing_provenance_flag_denied_even_for_public() -> None:
    assert not _decide(_ctx(klass=ClassificationLevel.PUBLIC, trusted=False))


# Classification without authorization.


@pytest.mark.parametrize(
    "klass",
    [
        ClassificationLevel.RAW_SECRET,
        ClassificationLevel.HIGHLY_CONFIDENTIAL,
        ClassificationLevel.CONFIDENTIAL,
        ClassificationLevel.INTERNAL,
    ],
)
def test_protected_classes_denied_without_authorization(
    klass: ClassificationLevel,
) -> None:
    assert not _decide(_ctx(klass=klass))


def test_public_with_trusted_provenance_allowed_without_authorization() -> None:
    assert _decide(_ctx(klass=ClassificationLevel.PUBLIC))


# Release status: the payload must be entirely RELEASED.


@pytest.mark.parametrize(
    "statuses",
    [
        [ReleaseStatus.HELD.value],
        [ReleaseStatus.DISCARDED.value],
        [None],
        ["PENDING"],
        [ReleaseStatus.RELEASED.value, None],
        [],
    ],
)
def test_payload_with_blocking_status_is_not_all_released(
    statuses: list[str | None],
) -> None:
    assert not payload_all_released(statuses)


def test_released_payload_is_all_released() -> None:
    assert payload_all_released(
        [ReleaseStatus.RELEASED.value, ReleaseStatus.RELEASED.value]
    )


def test_released_alone_does_not_authorize_protected_content() -> None:
    assert not _decide(_ctx(klass=ClassificationLevel.RAW_SECRET, released=True))


# Explicit verified authorization.


def test_explicit_verified_authorization_allows_raw_secret() -> None:
    assert _decide(_ctx(klass=ClassificationLevel.RAW_SECRET), _auth())


def test_authorization_below_classification_denied() -> None:
    weak = _auth(max_class=ClassificationLevel.INTERNAL)
    assert not _decide(_ctx(klass=ClassificationLevel.RAW_SECRET), weak)


@pytest.mark.parametrize(
    "override",
    [
        {"provider": "anthropic"},
        {"endpoint": "https://other.example"},
        {"tenant_id": "t2"},
        {"purposes": frozenset({EgressPurpose.NAMING})},
        {"policy_version": "llm-egress-v0"},
    ],
)
def test_authorization_mismatch_denied(override: dict[str, object]) -> None:
    assert not _decide(_ctx(klass=ClassificationLevel.RAW_SECRET), _auth(**override))


def test_unverified_destination_denied_when_store_is_empty() -> None:
    assert egress.find_destination_authorization(DEST, "t1") is None
    assert not _decide(_ctx(klass=ClassificationLevel.RAW_SECRET), None)


def test_environment_configuration_is_not_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "openai")
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS", "openai")
    assert egress.find_destination_authorization(DEST, "t1") is None


# Transport guard: denied calls never reach the transport.


def test_denied_call_never_invokes_transport() -> None:
    calls: list[str] = []

    def transport() -> str:
        calls.append("sent")
        return "response"

    with llm_egress_scope(_ctx(klass=ClassificationLevel.RAW_SECRET)):
        with pytest.raises(LlmEgressDenied):
            guard_llm_transport(DEST, transport)
    assert calls == []


def test_call_without_scope_never_invokes_transport() -> None:
    calls: list[str] = []
    with pytest.raises(LlmEgressDenied):
        guard_llm_transport(DEST, lambda: calls.append("sent"))
    assert calls == []


def test_streaming_style_transport_denied_before_first_payload() -> None:
    created: list[str] = []

    def stream_factory() -> object:
        created.append("stream")
        return iter(["chunk"])

    with llm_egress_scope(_ctx(klass=ClassificationLevel.RAW_SECRET)):
        with pytest.raises(LlmEgressDenied):
            guard_llm_transport(DEST, stream_factory)
    assert created == []


def test_fallback_provider_denied_even_inside_allowed_scope() -> None:
    calls: list[str] = []
    with llm_egress_scope(_ctx(klass=ClassificationLevel.PUBLIC)):
        with pytest.raises(LlmEgressDenied):
            guard_llm_transport(OTHER, lambda: calls.append("fallback"))
    assert calls == []


def test_allowed_public_call_invokes_transport_once() -> None:
    calls: list[str] = []
    with llm_egress_scope(_ctx(klass=ClassificationLevel.PUBLIC)):
        assert guard_llm_transport(DEST, lambda: calls.append("sent") or "ok") == "ok"
    assert calls == ["sent"]


def test_authorized_protected_call_invokes_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        egress, "find_destination_authorization", lambda *_args: _auth()
    )
    calls: list[str] = []
    with llm_egress_scope(_ctx(klass=ClassificationLevel.RAW_SECRET)):
        guard_llm_transport(DEST, lambda: calls.append("sent"))
    assert calls == ["sent"]


# Context propagation: per thread and per task, never on a shared object.


def test_context_does_not_cross_plain_thread_boundary() -> None:
    def check() -> bool:
        return egress.current_egress_context() is None

    with llm_egress_scope(_ctx(klass=ClassificationLevel.PUBLIC)):
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(check).result() is True


def test_copied_context_crosses_thread_boundary() -> None:
    with llm_egress_scope(_ctx(klass=ClassificationLevel.PUBLIC)):
        snapshot = contextvars.copy_context()
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(
            snapshot.run, lambda: egress.current_egress_context()
        ).result()
    assert result is not None and result.protection_class is ClassificationLevel.PUBLIC


def test_concurrent_requests_keep_their_own_protection_context() -> None:
    barrier = threading.Barrier(2)
    results: dict[str, bool] = {}

    def run(name: str, klass: ClassificationLevel, trusted: bool) -> None:
        with llm_egress_scope(_ctx(klass=klass, trusted=trusted)):
            barrier.wait()
            results[name] = _decide(egress.current_egress_context(), None)

    threads = [
        threading.Thread(target=run, args=("public", ClassificationLevel.PUBLIC, True)),
        threading.Thread(
            target=run, args=("secret", ClassificationLevel.RAW_SECRET, True)
        ),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == {"public": True, "secret": False}


def test_scope_is_reset_after_block() -> None:
    with llm_egress_scope(_ctx(klass=ClassificationLevel.PUBLIC)):
        pass
    assert egress.current_egress_context() is None


# Source wiring: the gate is the first statement of the one completion transport.


def _multi_llm_tree() -> ast.Module:
    return ast.parse((BACKEND / "onyx/llm/multi_llm.py").read_text(encoding="utf-8"))


def _completion_def() -> ast.FunctionDef:
    for node in ast.walk(_multi_llm_tree()):
        if isinstance(node, ast.FunctionDef) and node.name == "_completion":
            return node
    raise AssertionError("_completion not found")


def test_completion_gate_is_first_statement() -> None:
    first = _completion_def().body[0]
    assert isinstance(first, ast.Expr)
    assert isinstance(first.value, ast.Call)
    assert isinstance(first.value.func, ast.Name)
    assert first.value.func.id == "enforce_llm_egress"


def test_only_completion_transport_calls_litellm_completion() -> None:
    source = (BACKEND / "onyx/llm/multi_llm.py").read_text(encoding="utf-8")
    body = ast.get_source_segment(source, _completion_def()) or ""
    assert "litellm.completion(" in body
    outside = source.replace(body, "")
    assert "litellm.completion(" not in outside
