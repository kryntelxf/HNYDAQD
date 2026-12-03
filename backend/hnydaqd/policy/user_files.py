"""Classification guard for user-uploaded / project files.

Onyx injects user files straight into the LLM prompt (attachments, project
context files, file_reader tool). Those files carry no HNYDAQD classification,
so this guard applies ONE operator-defined classification to all of them and
requires every LLM that will see the turn to be allowed to receive it.

Default is CONFIDENTIAL: user uploads are of unknown sensitivity, so they may
only go to enterprise-safe or private providers. Set
HNYDAQD_USER_FILE_CLASSIFICATION=INTERNAL to relax, RAW_SECRET to tighten.
An invalid value fails closed to RAW_SECRET.

No Onyx imports: unit-testable in isolation.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass

from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy.retrieval import MODE_ENFORCE, MODE_OFF, gate_mode, provider_ceiling

logger = logging.getLogger(__name__)

USER_FILE_CLASSIFICATION_ENV = "HNYDAQD_USER_FILE_CLASSIFICATION"
DEFAULT_USER_FILE_CLASSIFICATION = ClassificationLevel.CONFIDENTIAL


def user_file_classification() -> ClassificationLevel:
    raw = os.environ.get(USER_FILE_CLASSIFICATION_ENV)
    if raw is None or not raw.strip():
        return DEFAULT_USER_FILE_CLASSIFICATION
    try:
        return ClassificationLevel(raw.strip().upper())
    except ValueError:
        return ClassificationLevel.RAW_SECRET


@dataclass(frozen=True)
class UserFileDecision:
    allowed: bool
    classification: ClassificationLevel
    blocked_providers: tuple[str, ...]
    mode: str


def check_user_files_for_providers(
    *,
    user_id: str,
    llm_providers: Iterable[str],
    file_count: int,
    purpose: str = "user_files",
) -> UserFileDecision:
    """Decide whether this turn's user files may go to all given providers."""
    mode = gate_mode()
    classification = user_file_classification()
    providers = sorted(set(llm_providers))

    if mode == MODE_OFF or file_count <= 0:
        return UserFileDecision(True, classification, (), mode)

    needed = CLASSIFICATION_RANK[classification]
    blocked = tuple(
        p for p in providers if CLASSIFICATION_RANK[provider_ceiling(p)] < needed
    )
    if blocked:
        default_audit_sink.record(
            event_type=AuditEventType.CONTEXT_BLOCKED,
            actor_id=user_id,
            details={
                "purpose": purpose,
                "mode": mode,
                "enforced": mode == MODE_ENFORCE,
                "classification": classification.value,
                "file_count": file_count,
                "blocked_providers": list(blocked),
            },
        )
        logger.warning(
            "HNYDAQD user-file guard (%s): %d file(s) classified %s, providers %s",
            mode,
            file_count,
            classification.value,
            list(blocked),
        )

    return UserFileDecision(
        allowed=(not blocked) or mode != MODE_ENFORCE,
        classification=classification,
        blocked_providers=blocked,
        mode=mode,
  )
