import os
from collections import Counter

from fastapi import APIRouter
from pydantic import BaseModel

from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import CLASSIFICATION_RANK
from hnydaqd.disclosure.window import ledger_limits
from hnydaqd.ingestion.validation import ingest_default_classification
from hnydaqd.policy.egress import SANDBOX_AS_EXTERNAL_ENV
from hnydaqd.policy.retrieval import gate_mode
from hnydaqd.policy.user_files import user_file_classification
from hnydaqd.providers.router import PROVIDER_MAX_LEVEL

router = APIRouter(prefix="/hnydaqd", tags=["hnydaqd-security"])


class AuditSummary(BaseModel):
    total_events: int
    integrity_ok: bool
    persistent: bool = False
    persist_failures: int = 0
    # Counts over the records still held in memory (capped at 10,000 newest).
    events_by_type: dict[str, int] = {}


class ControlSummary(BaseModel):
    """Effective, non-secret control settings of this process."""

    gate_mode: str
    ingest_default_classification: str
    user_file_classification: str
    disclosure_ledger_enabled: bool
    sandbox_treated_as_external: bool
    # Onyx Craft is outside HNYDAQD controls; True means an uncovered path is on.
    craft_enabled: bool = False


class ClassificationSummary(BaseModel):
    level: str
    rank: int


class ProviderSummary(BaseModel):
    provider: str
    max_classification: str


class SecurityStatusResponse(BaseModel):
    audit: AuditSummary
    controls: ControlSummary | None = None
    classifications: list[ClassificationSummary]
    providers: list[ProviderSummary]


def _events_by_type() -> dict[str, int]:
    counts: Counter[str] = Counter()
    for record in default_audit_sink.get_records():
        event = record.get("event_type")
        counts[str(getattr(event, "value", event))] += 1
    return dict(counts)


@router.get("/status", response_model=SecurityStatusResponse)
def get_security_status() -> SecurityStatusResponse:
    """Ringkasan status keamanan HNYDAQD untuk dashboard."""
    sink = default_audit_sink
    try:
        integrity_ok = sink.verify_integrity()
    except Exception:
        integrity_ok = False

    return SecurityStatusResponse(
        audit=AuditSummary(
            total_events=sink.count(),
            integrity_ok=integrity_ok,
            persistent=sink.persistent,
            persist_failures=sink.persist_failures,
            events_by_type=_events_by_type(),
        ),
        controls=ControlSummary(
            gate_mode=gate_mode(),
            ingest_default_classification=ingest_default_classification().value,
            user_file_classification=user_file_classification().value,
            disclosure_ledger_enabled=ledger_limits().enabled,
            sandbox_treated_as_external=(
                os.environ.get(SANDBOX_AS_EXTERNAL_ENV, "").strip().lower() == "true"
            ),
            craft_enabled=os.environ.get("ENABLE_CRAFT", "").strip().lower() == "true",
        ),
        classifications=[
            ClassificationSummary(level=level.value, rank=rank)
            for level, rank in CLASSIFICATION_RANK.items()
        ],
        providers=[
            ProviderSummary(
                provider=provider.value,
                max_classification=level.value,
            )
            for provider, level in PROVIDER_MAX_LEVEL.items()
        ],
    )
