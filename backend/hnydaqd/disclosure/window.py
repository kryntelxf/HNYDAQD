"""Windowed cumulative-disclosure ledger.

Question it answers: "Could many individually permitted retrievals, taken
together, reconstruct a protected corpus?"

Model: per user, within a sliding time window, count DISTINCT sensitive
documents and DISTINCT sensitive chunks released. Re-reading something already
counted in the window is free (so normal follow-up questions are not punished);
enumerating new material is budgeted. Over budget => the new chunks are dropped
(no exception, no 500) and a DISCLOSURE_DETECTED audit event is recorded.

Honest limits:
- Process-local memory. Several API workers each keep their own ledger, so the
  effective budget is multiplied by the worker count. Shared storage (Redis)
  is a follow-up.
- Default limits are NOT calibrated against real usage. Tune with
  HNYDAQD_LEDGER_* before relying on them.
- Counts what was released, not what was understood or paraphrased.

No Onyx imports: unit-testable in isolation.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from hnydaqd.config import ClassificationLevel

WINDOW_ENV = "HNYDAQD_LEDGER_WINDOW_SECONDS"
MAX_DOCS_ENV = "HNYDAQD_LEDGER_MAX_DOCS"
MAX_CHUNKS_ENV = "HNYDAQD_LEDGER_MAX_CHUNKS"
LEVEL_ENV = "HNYDAQD_LEDGER_LEVEL"

DEFAULT_WINDOW_SECONDS = 3600
DEFAULT_MAX_DOCS = 50
DEFAULT_MAX_CHUNKS = 500
MAX_TRACKED_USERS = 10_000


@dataclass(frozen=True)
class LedgerLimits:
    window_seconds: int
    max_docs: int
    max_chunks: int
    level: ClassificationLevel

    @property
    def enabled(self) -> bool:
        return self.max_docs > 0 and self.max_chunks > 0


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default  # invalid value never silently disables the control


def ledger_limits() -> LedgerLimits:
    raw_level = os.environ.get(LEVEL_ENV, "").strip().upper()
    try:
        level = (
            ClassificationLevel(raw_level)
            if raw_level
            else ClassificationLevel.CONFIDENTIAL
        )
    except ValueError:
        level = ClassificationLevel.CONFIDENTIAL
    return LedgerLimits(
        window_seconds=max(1, _int_env(WINDOW_ENV, DEFAULT_WINDOW_SECONDS)),
        max_docs=_int_env(MAX_DOCS_ENV, DEFAULT_MAX_DOCS),
        max_chunks=_int_env(MAX_CHUNKS_ENV, DEFAULT_MAX_CHUNKS),
        level=level,
    )


def _h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


class _UserState:
    __slots__ = ("docs", "chunks")

    def __init__(self) -> None:
        self.docs: dict[str, float] = {}
        self.chunks: dict[str, float] = {}


class WindowedDisclosureLedger:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._users: OrderedDict[str, _UserState] = OrderedDict()
        self._lock = threading.Lock()

    def admit(
        self,
        user_id: str,
        items: Sequence[tuple[str, str]],
        limits: LedgerLimits,
    ) -> list[bool]:
        """items: (document_key, chunk_key) per chunk. Returns admit flags."""
        now = self._clock()
        cutoff = now - limits.window_seconds
        with self._lock:
            state = self._users.get(user_id)
            if state is None:
                state = _UserState()
                self._users[user_id] = state
                while len(self._users) > MAX_TRACKED_USERS:
                    self._users.popitem(last=False)
            else:
                self._users.move_to_end(user_id)
            state.docs = {k: t for k, t in state.docs.items() if t > cutoff}
            state.chunks = {k: t for k, t in state.chunks.items() if t > cutoff}

            verdicts: list[bool] = []
            for doc_key, chunk_key in items:
                dk, ck = _h(doc_key), _h(chunk_key)
                if ck in state.chunks:
                    state.chunks[ck] = now
                    state.docs[dk] = now
                    verdicts.append(True)
                    continue
                doc_ok = dk in state.docs or len(state.docs) < limits.max_docs
                chunk_ok = len(state.chunks) < limits.max_chunks
                if doc_ok and chunk_ok:
                    state.docs[dk] = now
                    state.chunks[ck] = now
                    verdicts.append(True)
                else:
                    verdicts.append(False)
            return verdicts

    def usage(self, user_id: str) -> tuple[int, int]:
        with self._lock:
            state = self._users.get(user_id)
            return (len(state.docs), len(state.chunks)) if state else (0, 0)

    def clear(self) -> None:
        with self._lock:
            self._users.clear()


default_windowed_ledger = WindowedDisclosureLedger()
