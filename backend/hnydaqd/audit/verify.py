"""Verify a persisted HNYDAQD audit file.

Usage:
    python -m hnydaqd.audit.verify /var/log/onyx/hnydaqd-audit.jsonl

Exit code 0 = chain intact, 1 = tampering or corruption detected, 2 = usage.
Detects modified, reordered, or removed records in the MIDDLE of the file. It
cannot detect truncation of the tail or a fully rewritten consistent chain;
anchor the latest hash externally for that.
"""

import json
import sys
from dataclasses import dataclass
from typing import Optional

from hnydaqd.audit.sink import GENESIS_HASH, AuditIntegrityError, AuditRecord


@dataclass(frozen=True)
class FileVerification:
    records: int
    last_hash: str


def verify_audit_file(path: str) -> FileVerification:
    expected_previous = GENESIS_HASH
    count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = AuditRecord.from_json_line(line)
            except (ValueError, KeyError, TypeError) as exc:
                raise AuditIntegrityError(f"Line {number}: unreadable record.") from exc
            if record.previous_hash != expected_previous:
                raise AuditIntegrityError(
                    f"Line {number}: chain broken (previous_hash mismatch)."
                )
            if record.compute_hash() != record.record_hash:
                raise AuditIntegrityError(f"Line {number}: record was modified.")
            expected_previous = record.record_hash
            count += 1
    return FileVerification(records=count, last_hash=expected_previous)


def main(argv: Optional[list[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m hnydaqd.audit.verify <audit-file>", file=sys.stderr)
        return 2
    try:
        result = verify_audit_file(args[0])
    except AuditIntegrityError as exc:
        print(f"TAMPER/CORRUPTION DETECTED: {exc}")
        return 1
    except OSError as exc:
        print(f"cannot read file: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": "ok", "records": result.records, "last_hash": result.last_hash}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
