"""Trusted egress scope tests (SD-024).

Layers:
- pure derivation from verified facts (no I/O);
- generator lifecycle with a fake provider stream whose transport is recorded;
- thread concurrency with separate generators;
- source wiring of the production call sites.

No real provider, no database. Every denied call proves the transport was not invoked.
"""

from __future__ import annotations

import ast
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest

import hnydaqd.policy.llm_egress as egress
from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.llm_egress import (
    LlmDestination,
    LlmEgressDenied,
    current_egress_context,
    guard_llm_transport,
    llm_egress_scope,
)
from hnydaqd.policy.llm_scope import (
    ChatEgressFacts,
    derive_chat_egress_context,
    iter_under_egress,
)
from hnydaqd.policy.release_state import ReleaseStatus

BACKEND = Path(__file__).resolve().parents[2]
DEST = LlmDestination(provider="openai", endpoint="https://api.openai.com/v1")
RAW = ClassificationLevel.RAW_SECRET.value
PUBLIC = ClassificationLevel.PUBLIC.value
RELEASED = ReleaseStatus.RELEASED.value


def _facts(**overrides: object) -> ChatEgressFacts:
    owner = uuid4()
    values: dict[str, object] = {
        "tenant_id": "tenant-a",
        "requesting_user_id": owner,
        "session_owner_id": owner,
        "session_protected": True,
        "history_classes": (RAW, RAW),
        "history_statuses": (RELEASED, RELEASED),
    }
    values.update(overrides)
    return ChatEgressFacts(**values)  # type: ignore[arg-type]


def _derive(facts: ChatEgressFacts | None = None) -> object:
    return derive_chat_egress_context(facts or _facts(), DEST)


def _decide_with_transport(context: object) -> tuple[bool, list[str]]:
    calls: list[str] = []
    with llm_egress_scope(context):  # type: ignore[arg-type]
        try:
            guard_llm_transport(DEST, lambda: calls.append("sent"))
            return True, calls
        except LlmEgressDenied:
            return False, calls


# Derivation from verified facts.


def test_verified_non_protected_session_derives_but_stays_denied() -> None:
    # Legacy unprotected session: stamps say RAW_SECRET, so the class stays RAW_SECRET.
    context = _derive(_facts(session_protected=False))
    assert context is not None
    assert context.protection_class is ClassificationLevel.RAW_SECRET  # type: ignore[attr-defined]
    allowed, calls = _decide_with_transport(context)
    assert not allowed and calls == []


def test_protected_session_denied_and_transport_not_called() -> None:
    context = _derive(_facts(session_protected=True))
    allowed, calls = _decide_with_transport(context)
    assert not allowed and calls == []


def test_missing_protection_state_derives_nothing() -> None:
    assert _derive(_facts(session_protected=None)) is None


def test_missing_classification_derives_unknown_class_and_denies() -> None:
    context = _derive(_facts(session_protected=False, history_classes=(RAW, None)))
    assert context is not None and context.protection_class is None  # type: ignore[attr-defined]
    allowed, calls = _decide_with_transport(context)
    assert not allowed and calls == []


def test_unrecognized_classification_string_derives_unknown_class() -> None:
    context = _derive(_facts(session_protected=False, history_classes=("SECRET_PLUS",)))
    assert context is not None and context.protection_class is None  # type: ignore[attr-defined]


def test_missing_release_status_denies() -> None:
    context = _derive(_facts(history_statuses=(RELEASED, None)))
    assert context is not None and not context.all_released  # type: ignore[attr-defined]
    allowed, calls = _decide_with_transport(context)
    assert not allowed and calls == []


@pytest.mark.parametrize(
    "status", [ReleaseStatus.HELD.value, ReleaseStatus.DISCARDED.value, "PENDING"]
)
def test_blocking_status_denies(status: str) -> None:
    context = _derive(_facts(history_statuses=(RELEASED, status)))
    assert context is not None and not context.all_released  # type: ignore[attr-defined]


def test_missing_provenance_is_always_untrusted() -> None:
    # No stored origin evidence exists, so provenance is untrusted for every input.
    for protected in (True, False):
        for classes in ((PUBLIC,), (RAW,), (PUBLIC, RAW)):
            context = _derive(
                _facts(session_protected=protected, history_classes=classes)
            )
            assert context is not None
            assert context.provenance_trusted is False  # type: ignore[attr-defined]
            allowed, calls = _decide_with_transport(context)
            assert not allowed and calls == []


def test_ownership_mismatch_derives_nothing() -> None:
    assert _derive(_facts(session_owner_id=uuid4())) is None


def test_anonymous_or_missing_owner_derives_nothing() -> None:
    assert _derive(_facts(session_owner_id=None)) is None


def test_missing_requesting_identity_derives_nothing() -> None:
    assert _derive(_facts(requesting_user_id=None)) is None


@pytest.mark.parametrize("tenant", [None, ""])
def test_missing_tenant_derives_nothing(tenant: str | None) -> None:
    assert _derive(_facts(tenant_id=tenant)) is None


def test_provider_authorization_missing_denies() -> None:
    context = _derive(_facts(session_protected=False))
    assert egress.find_destination_authorization(DEST, "tenant-a") is None
    allowed, calls = _decide_with_transport(context)
    assert not allowed and calls == []


def test_derivation_never_marks_provenance_trusted_for_any_input() -> None:
    # Only a future origin store may set provenance_trusted. Walk every combination.
    options = (None, PUBLIC, RAW, "SECRET_PLUS")
    for protected in (None, True, False):
        for klass in options:
            for status in (None, RELEASED, ReleaseStatus.HELD.value):
                context = _derive(
                    _facts(
                        session_protected=protected,
                        history_classes=(klass,),
                        history_statuses=(status,),
                    )
                )
                if context is not None:
                    assert context.provenance_trusted is False  # type: ignore[attr-defined]


# Generator lifecycle. The fake provider records every transport call.


def _provider_stream(
    record: list[str], chunks: tuple[str, ...] = ("a", "b")
) -> Iterator[str]:
    def generate() -> Iterator[str]:
        # Authorization is checked before every provider request, including mid-stream.
        guard_llm_transport(DEST, lambda: record.append("request"))
        for chunk in chunks:
            yield chunk
            guard_llm_transport(DEST, lambda: record.append("request"))

    return generate()


def _public_context() -> object:
    # A test-only context with trusted provenance, so the allowed path is reachable.
    return egress.EgressContext(
        tenant_id="tenant-a",
        purpose=egress.EgressPurpose.CHAT_COMPLETION,
        destination=DEST,
        protection_class=ClassificationLevel.PUBLIC,
        all_released=True,
        provenance_trusted=True,
    )


def test_scope_is_valid_during_streaming_and_absent_between_chunks() -> None:
    record: list[str] = []
    seen_by_consumer: list[object] = []
    stream = iter_under_egress(_public_context(), lambda: _provider_stream(record))  # type: ignore[arg-type]
    seen_by_consumer.extend(current_egress_context() for _ in stream)
    assert seen_by_consumer == [None, None]
    assert record == ["request", "request", "request"]


def test_authorization_checked_before_first_provider_request() -> None:
    record: list[str] = []
    protected = egress.EgressContext(
        tenant_id="tenant-a",
        purpose=egress.EgressPurpose.CHAT_COMPLETION,
        destination=DEST,
        protection_class=ClassificationLevel.RAW_SECRET,
        all_released=True,
        provenance_trusted=True,
    )
    stream = iter_under_egress(protected, lambda: _provider_stream(record))
    with pytest.raises(LlmEgressDenied):
        next(stream)
    assert record == []


def test_scope_cleaned_up_after_completion() -> None:
    record: list[str] = []
    for _ in iter_under_egress(_public_context(), lambda: _provider_stream(record)):  # type: ignore[arg-type]
        pass
    assert current_egress_context() is None


def test_exception_inside_provider_does_not_leak_context() -> None:
    def failing() -> Iterator[str]:
        yield "first"
        raise RuntimeError("provider failed")

    stream = iter_under_egress(_public_context(), failing)  # type: ignore[arg-type]
    assert next(stream) == "first"
    with pytest.raises(RuntimeError):
        next(stream)
    assert current_egress_context() is None


def test_early_consumer_termination_closes_inner_under_scope_and_resets() -> None:
    closed_with: list[object] = []

    def provider() -> Iterator[str]:
        try:
            yield "a"
            yield "b"
        finally:
            closed_with.append(current_egress_context())

    stream = iter_under_egress(_public_context(), provider)  # type: ignore[arg-type]
    assert next(stream) == "a"
    stream.close()
    assert closed_with and closed_with[0] is not None
    assert current_egress_context() is None


def test_cancellation_during_stream_does_not_leak_context() -> None:
    class Cancelled(Exception):
        pass

    def provider() -> Iterator[str]:
        yield "a"
        raise Cancelled()

    stream = iter_under_egress(_public_context(), provider)  # type: ignore[arg-type]
    next(stream)
    with pytest.raises(Cancelled):
        next(stream)
    assert current_egress_context() is None


def test_nested_none_scope_clears_outer_context() -> None:
    with llm_egress_scope(_public_context()):  # type: ignore[arg-type]
        with llm_egress_scope(None):
            assert current_egress_context() is None
        assert current_egress_context() is not None
    assert current_egress_context() is None


# Concurrency: separate streams never share authorization.


def test_concurrent_streams_keep_their_own_authorization() -> None:
    barrier = threading.Barrier(2)
    results: dict[str, list[bool]] = {}

    def run(name: str, context: object) -> None:
        record: list[str] = []
        stream = iter_under_egress(context, lambda: _provider_stream(record))  # type: ignore[arg-type]
        outcomes: list[bool] = []
        try:
            barrier.wait()
            outcomes.extend(True for _ in stream)
        except LlmEgressDenied:
            outcomes.append(False)
        results[name] = outcomes

    public = _public_context()
    protected = egress.EgressContext(
        tenant_id="tenant-a",
        purpose=egress.EgressPurpose.CHAT_COMPLETION,
        destination=DEST,
        protection_class=ClassificationLevel.RAW_SECRET,
        all_released=True,
        provenance_trusted=True,
    )
    threads = [
        threading.Thread(target=run, args=("public", public)),
        threading.Thread(target=run, args=("protected", protected)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results["public"] and all(results["public"])
    assert results["protected"] == [False]


def test_thread_without_scope_is_denied() -> None:
    def call() -> bool:
        try:
            guard_llm_transport(DEST, lambda: True)
            return True
        except LlmEgressDenied:
            return False

    with llm_egress_scope(_public_context()):  # type: ignore[arg-type]
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(call).result() is False


# Source wiring of the production call sites.


def _source(relative: str) -> str:
    return (BACKEND / relative).read_text(encoding="utf-8")


def test_runtime_stream_is_wrapped_by_per_call_context() -> None:
    source = _source("onyx/agents/runtime.py")
    assert "iter_under_egress(" in source
    assert "generation_context.egress" in source


def test_subagents_do_not_inherit_chat_context() -> None:
    tree = ast.parse(_source("onyx/chat/agent.py"))
    build = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "build_chat_agent"
    )
    source = ast.get_source_segment(_source("onyx/chat/agent.py"), build) or ""
    assert "is_subagent or setup.egress_facts is None" in source


def test_turn_setup_carries_facts_read_after_verification() -> None:
    source = _source("onyx/chat/process_message.py")
    assert "egress_facts = ChatEgressFacts(" in source
    assert "session_owner_id=chat_session.user_id" in source
    assert "history_statuses=" in source


def test_generation_context_has_egress_field() -> None:
    assert "egress: EgressContext | None = None" in _source("onyx/llm/interfaces.py")
