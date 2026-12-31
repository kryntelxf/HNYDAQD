"""Retrieval-time classification gate for Onyx search results.

This is the HNYDAQD enforcement point for chunks that were retrieved from the
Onyx document index and are about to be processed by an LLM (selection model,
section expansion, or the answering model).

Design rules:
- Classification comes ONLY from trusted metadata written by the HNYDAQD
  ingestion boundary. Missing, malformed, or unmanaged metadata is RAW_SECRET.
- The effective ceiling is min(role clearance, provider ceiling for EVERY LLM
  that will see the content). Role clearance alone is not enough: an OWNER must
  not be able to push RAW_SECRET into an external provider.
- One decision per tool invocation (after multi-query fusion), one audit event
  per decision, counts only. No chunk content is ever written to audit.
- This module does NOT import Onyx, so it can be unit-tested in isolation.
"""

from __future__ import annotations

import hashlib
import logging
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.disclosure.window import default_windowed_ledger, ledger_limits
from hnydaqd.dlp.fingerprint import no_verbatim_level, register_protected_text
from hnydaqd.identity.roles import ROLE_MAX_CLEARANCE, UserRole
from hnydaqd.policy.client_identity import FIXED_CLIENT_CEILINGS
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY,
    HNYDAQD_MANAGED_METADATA_KEY,
    HNYDAQD_MANAGED_VALUE,
)
from hnydaqd.providers.onyx import classify_onyx_llm_provider
from hnydaqd.providers.router import PROVIDER_MAX_LEVEL

logger = logging.getLogger(__name__)

T = TypeVar("T")

GATE_MODE_ENV = "HNYDAQD_RETRIEVAL_GATE"
MODE_ENFORCE = "enforce"
MODE_AUDIT = "audit"
MODE_OFF = "off"
_MAX_AUDITED_DOC_IDS = 20


def gate_mode() -> str:
    """Return enforce | audit | off. Unknown values fail closed to enforce."""
    raw = os.environ.get(GATE_MODE_ENV, MODE_ENFORCE).strip().lower()
    if raw in (MODE_AUDIT, MODE_OFF):
        return raw
    return MODE_ENFORCE


def _as_values(raw: Any) -> list[str]:
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    return []


def classification_from_metadata(metadata: Any) -> ClassificationLevel:
    """Resolve a chunk classification from index metadata, failing closed."""
    if not isinstance(metadata, dict):
        return ClassificationLevel.RAW_SECRET

    managed = [v.strip().lower() for v in _as_values(metadata.get(HNYDAQD_MANAGED_METADATA_KEY))]
    if not managed or any(v != HNYDAQD_MANAGED_VALUE for v in managed):
        return ClassificationLevel.RAW_SECRET

    raw_levels = _as_values(metadata.get(HNYDAQD_CLASSIFICATION_METADATA_KEY))
    if not raw_levels:
        return ClassificationLevel.RAW_SECRET

    strictest = ClassificationLevel.PUBLIC
    for raw in raw_levels:
        try:
            level = ClassificationLevel(raw.strip())
        except ValueError:
            return ClassificationLevel.RAW_SECRET
        if CLASSIFICATION_RANK[level] > CLASSIFICATION_RANK[strictest]:
            strictest = level
    return strictest


def provider_ceiling(llm_provider: str) -> ClassificationLevel:
    """Highest classification a given Onyx LLM provider may receive.

    Fixed client ceilings win over the operator-driven classification, so no
    HNYDAQD_* variable can raise them.
    """
    fixed = FIXED_CLIENT_CEILINGS.get(llm_provider)
    if fixed is not None:
        return fixed
    return PROVIDER_MAX_LEVEL[classify_onyx_llm_provider(llm_provider)]


def effective_ceiling(
    user_role: UserRole, llm_providers: Iterable[str]
) -> ClassificationLevel:
    """min(role clearance, ceiling of every provider that will see content)."""
    ceiling = ROLE_MAX_CLEARANCE.get(user_role, ClassificationLevel.PUBLIC)
    for provider in llm_providers:
        candidate = provider_ceiling(provider)
        if CLASSIFICATION_RANK[candidate] < CLASSIFICATION_RANK[ceiling]:
            ceiling = candidate
    return ceiling


@dataclass(frozen=True)
class GateDecision(Generic[T]):
    allowed: list[T]
    blocked_count: int
    ceiling: ClassificationLevel
    mode: str
    blocked_by_level: dict[str, int] = field(default_factory=dict)
    ledger_blocked_count: int = 0

    @property
    def enforced(self) -> bool:
        return self.mode == MODE_ENFORCE


def _chunk_level(chunk: Any) -> ClassificationLevel:
    try:
        return classification_from_metadata(getattr(chunk, "metadata", None))
    except Exception:  # noqa: BLE001 - any failure must fail closed
        return ClassificationLevel.RAW_SECRET


def _metadata_is_malformed(chunk: Any) -> bool:
    """True when a chunk's control metadata has an invalid shape. Refused for every
    role, including OWNER. Any error counts as malformed."""
    try:
        from hnydaqd.policy.metadata_disclosure import Trust, assess_metadata_mapping

        return assess_metadata_mapping(getattr(chunk, "metadata", None)).trust is Trust.MALFORMED
    except Exception:  # noqa: BLE001 - fail closed
        return True


def _hash_id(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


def gate_retrieved_chunks(
    chunks: Sequence[T],
    *,
    user_id: str,
    user_role: UserRole,
    llm_providers: Iterable[str],
    purpose: str = "search_tool",
) -> GateDecision[T]:
    """Filter retrieved chunks before any LLM processes them."""
    mode = gate_mode()
    providers = list(llm_providers)
    ceiling = effective_ceiling(user_role, providers)

    if mode == MODE_OFF or not chunks:
        return GateDecision(allowed=list(chunks), blocked_count=0, ceiling=ceiling, mode=mode)

    ceiling_rank = CLASSIFICATION_RANK[ceiling]
    allowed: list[T] = []
    blocked_by_level: dict[str, int] = {}
    blocked_doc_ids: list[str] = []

    for chunk in chunks:
        if _metadata_is_malformed(chunk):
            blocked_by_level["MALFORMED"] = blocked_by_level.get("MALFORMED", 0) + 1
            continue
        level = _chunk_level(chunk)
        if CLASSIFICATION_RANK[level] <= ceiling_rank:
            allowed.append(chunk)
            continue
        blocked_by_level[level.value] = blocked_by_level.get(level.value, 0) + 1
        if len(blocked_doc_ids) < _MAX_AUDITED_DOC_IDS:
            blocked_doc_ids.append(_hash_id(getattr(chunk, "document_id", "unknown")))

    blocked_count = len(chunks) - len(allowed)

    if blocked_count > 0:
        default_audit_sink.record(
            event_type=AuditEventType.CONTEXT_BLOCKED,
            actor_id=user_id,
            details={
                "purpose": purpose,
                "mode": mode,
                "enforced": mode == MODE_ENFORCE,
                "role": user_role.value,
                "ceiling": ceiling.value,
                "providers": sorted(set(providers)),
                "blocked_count": blocked_count,
                "blocked_by_level": blocked_by_level,
                "blocked_doc_id_hashes": blocked_doc_ids,
            },
        )
        logger.warning(
            "HNYDAQD retrieval gate (%s): %d/%d chunks above ceiling %s",
            mode,
            blocked_count,
            len(chunks),
            ceiling.value,
        )

    # Cumulative disclosure: budget distinct sensitive material per user/window.
    released = allowed if mode == MODE_ENFORCE else list(chunks)
    admitted, ledger_blocked = _apply_disclosure_ledger(
        released, user_id=user_id, mode=mode, purpose=purpose
    )

    # Output DLP: remember what was released to the model at/above the
    # no-verbatim level so the answer stream cannot echo it word for word.
    _register_for_output_dlp(admitted)

    if mode == MODE_AUDIT:
        return GateDecision(
            allowed=list(chunks),
            blocked_count=blocked_count,
            ceiling=ceiling,
            mode=mode,
            blocked_by_level=blocked_by_level,
            ledger_blocked_count=ledger_blocked,
        )

    return GateDecision(
        allowed=admitted,
        blocked_count=blocked_count,
        ceiling=ceiling,
        mode=mode,
        blocked_by_level=blocked_by_level,
        ledger_blocked_count=ledger_blocked,
    )


def _apply_disclosure_ledger(
    released: Sequence[T], *, user_id: str, mode: str, purpose: str
) -> tuple[list[T], int]:
    """Drop chunks beyond the user's sensitive-disclosure budget (enforce mode)."""
    limits = ledger_limits()
    if not limits.enabled or not released:
        return list(released), 0

    threshold = CLASSIFICATION_RANK[limits.level]
    items: list[tuple[str, str]] = []
    positions: list[int] = []
    for index, chunk in enumerate(released):
        if CLASSIFICATION_RANK[_chunk_level(chunk)] < threshold:
            continue
        doc_id = str(getattr(chunk, "document_id", "unknown"))
        items.append((doc_id, f"{doc_id}:{getattr(chunk, 'chunk_id', None)}"))
        positions.append(index)
    if not items:
        return list(released), 0

    verdicts = default_windowed_ledger.admit(user_id, items, limits)
    dropped = {positions[i] for i, ok in enumerate(verdicts) if not ok}
    if not dropped:
        return list(released), 0

    docs_used, chunks_used = default_windowed_ledger.usage(user_id)
    default_audit_sink.record(
        event_type=AuditEventType.DISCLOSURE_DETECTED,
        actor_id=user_id,
        details={
            "purpose": purpose,
            "mode": mode,
            "enforced": mode == MODE_ENFORCE,
            "dropped_chunks": len(dropped),
            "window_seconds": limits.window_seconds,
            "max_docs": limits.max_docs,
            "max_chunks": limits.max_chunks,
            "docs_in_window": docs_used,
            "chunks_in_window": chunks_used,
            "ledger_level": limits.level.value,
        },
    )
    logger.warning(
        "HNYDAQD disclosure ledger (%s): %d chunk(s) over budget for one user",
        mode,
        len(dropped),
    )
    if mode == MODE_ENFORCE:
        return [c for i, c in enumerate(released) if i not in dropped], len(dropped)
    return list(released), len(dropped)


def _register_for_output_dlp(released: Sequence[Any]) -> None:
    threshold = CLASSIFICATION_RANK[no_verbatim_level()]
    for chunk in released:
        try:
            if CLASSIFICATION_RANK[_chunk_level(chunk)] < threshold:
                continue
            content = getattr(chunk, "content", None)
            if isinstance(content, str) and content:
                register_protected_text(content)
        except Exception:  # noqa: BLE001 - DLP registration must never break search
            logger.debug("HNYDAQD DLP registration failed", exc_info=True)
