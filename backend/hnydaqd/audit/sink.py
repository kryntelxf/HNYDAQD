"""Hash-chained audit sink with optional append-only file persistence.

Modes:
- Memory only (default, `AuditSink()`): records live in this process and are
  lost on restart. The in-memory chain is verified with `verify_integrity()`.
- File persistence (`AuditSink(persist_path=...)` or env HNYDAQD_AUDIT_FILE for
  the default sink): every record is appended as one JSON line. Appends take an
  exclusive file lock and continue the chain from the LAST LINE OF THE FILE, so
  several processes sharing one file (API workers, background workers) extend
  one consistent chain. Verify the file with `hnydaqd.audit.verify`.

Honest limits:
- A hash chain is tamper-EVIDENT, not tamper-proof. Someone with write access to
  the file can rewrite the whole chain consistently, or truncate the tail
  without detection. Real immutability needs external anchoring (WORM storage,
  periodic hash publication to another system).
- File locking relies on flock on a local filesystem (not network filesystems).
- If a write fails, the record is kept in memory, an ERROR is logged, and
  `persist_failures` is incremented. Availability wins over blocking the user.
- No rotation or size cap on the file yet.
"""

import hashlib
import json
import logging
import os
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Deque, Dict, List, Optional

from hnydaqd.audit.events import AuditEventType

try:  # POSIX only; Windows falls back to the thread lock.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64
AUDIT_FILE_ENV = "HNYDAQD_AUDIT_FILE"
DEFAULT_MAX_MEMORY_RECORDS = 10_000
_TAIL_READ_BYTES = 65_536


class AuditIntegrityError(Exception):
    """Dilempar ketika rantai audit rusak (tamper terdeteksi)."""

    pass


@dataclass
class AuditRecord:
    event_type: AuditEventType
    actor_id: str
    details: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)
    previous_hash: str = ""
    record_hash: str = ""

    def compute_hash(self) -> str:
        """Menghitung hash dari isi record + hash record sebelumnya."""
        payload = {
            "event_type": self.event_type.value,
            "actor_id": self.actor_id,
            "details": self.details,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
        }
        serialized = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def to_json_line(self) -> str:
        return (
            json.dumps(
                {
                    "event_type": self.event_type.value,
                    "actor_id": self.actor_id,
                    "details": self.details,
                    "timestamp": self.timestamp,
                    "previous_hash": self.previous_hash,
                    "record_hash": self.record_hash,
                },
                sort_keys=True,
                default=str,
            )
            + "\n"
        )

    @classmethod
    def from_json_line(cls, line: str) -> "AuditRecord":
        data = json.loads(line)
        return cls(
            event_type=AuditEventType(data["event_type"]),
            actor_id=data["actor_id"],
            details=data["details"],
            timestamp=data["timestamp"],
            previous_hash=data["previous_hash"],
            record_hash=data["record_hash"],
        )


class AuditSink:
    def __init__(
        self,
        persist_path: Optional[str] = None,
        max_memory_records: int = DEFAULT_MAX_MEMORY_RECORDS,
    ) -> None:
        self._persist_path = persist_path or None
        self._records: Deque[AuditRecord] = deque()
        self._max_memory = max(1, max_memory_records)
        self._base_hash = GENESIS_HASH  # previous_hash of the oldest kept record
        self._last_hash: str = GENESIS_HASH
        # Search runs in parallel threads; the hash chain must be serialized.
        self._lock = threading.Lock()
        self.persist_failures = 0

    @property
    def persistent(self) -> bool:
        return self._persist_path is not None

    def record(
        self,
        event_type: AuditEventType,
        actor_id: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditRecord:
        with self._lock:
            record = AuditRecord(
                event_type=event_type,
                actor_id=actor_id,
                details=details or {},
            )
            persisted = False
            if self._persist_path:
                try:
                    self._append_to_file(record)
                    persisted = True
                except Exception:  # noqa: BLE001 - never break the caller
                    self.persist_failures += 1
                    logger.error(
                        "HNYDAQD audit: failed to persist record to %s "
                        "(kept in memory only)",
                        self._persist_path,
                        exc_info=True,
                    )
            if not persisted:
                record.previous_hash = self._last_hash
                record.record_hash = record.compute_hash()
            self._last_hash = record.record_hash
            self._remember(record)

        logger.debug(
            "Audit: %s oleh %s (hash=%s)",
            event_type.value,
            actor_id,
            record.record_hash[:12],
        )
        return record

    def _remember(self, record: AuditRecord) -> None:
        self._records.append(record)
        while len(self._records) > self._max_memory:
            dropped = self._records.popleft()
            self._base_hash = dropped.record_hash

    def _append_to_file(self, record: AuditRecord) -> None:
        assert self._persist_path is not None
        directory = os.path.dirname(self._persist_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        fd = os.open(
            self._persist_path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600
        )
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            record.previous_hash = self._read_last_hash(fd)
            record.record_hash = record.compute_hash()
            data = record.to_json_line().encode("utf-8")
            written = os.write(fd, data)
            if written != len(data):
                raise OSError("short write to audit file")
            os.fsync(fd)
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @staticmethod
    def _read_last_hash(fd: int) -> str:
        size = os.fstat(fd).st_size
        if size == 0:
            return GENESIS_HASH
        start = max(0, size - _TAIL_READ_BYTES)
        tail = os.pread(fd, size - start, start)
        lines = [ln for ln in tail.split(b"\n") if ln.strip()]
        if not lines:
            return GENESIS_HASH
        try:
            return json.loads(lines[-1].decode("utf-8"))["record_hash"]
        except Exception as exc:  # noqa: BLE001
            # Do not silently start a new chain over a damaged file.
            raise OSError("audit file tail is unreadable; refusing to append") from exc

    def verify_integrity(self) -> bool:
        """Verify the records held in memory.

        Memory-only mode: full chain continuity plus per-record hashes.
        Persistent mode: per-record hashes only, because other processes may
        interleave records into the shared file chain. Use
        `hnydaqd.audit.verify` for the file chain.
        """
        expected_previous = self._base_hash

        for i, record in enumerate(self._records):
            if not self.persistent:
                if record.previous_hash != expected_previous:
                    raise AuditIntegrityError(
                        f"Record #{i} memiliki previous_hash yang salah."
                    )
            recomputed = record.compute_hash()
            if recomputed != record.record_hash:
                raise AuditIntegrityError(
                    f"Record #{i} telah diubah (hash tidak cocok)."
                )
            expected_previous = record.record_hash

        return True

    def get_records(self) -> List[Dict[str, Any]]:
        return [asdict(r) for r in self._records]

    def count(self) -> int:
        return len(self._records)


def _default_sink() -> AuditSink:
    return AuditSink(persist_path=os.environ.get(AUDIT_FILE_ENV, "").strip() or None)


# Instance global default untuk dipakai aplikasi
default_audit_sink = _default_sink()
