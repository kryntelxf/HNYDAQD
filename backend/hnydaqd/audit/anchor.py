"""External anchoring for the audit hash chain.

A hash chain alone cannot reveal that the TAIL of the file was cut off, or that
the whole chain was rewritten consistently. An anchor is a small statement
"at time T the file had N records and the last hash was H". Store anchors
somewhere the audited host cannot modify (a private repo, email, a ticket).
Later, `check` proves the file still contains that exact history:

- fewer than N records now  -> tail truncation detected
- record N has a different hash -> history before the anchor was rewritten

Optional HMAC: set HNYDAQD_AUDIT_ANCHOR_KEY so an attacker who can edit the
anchor file cannot forge a matching anchor. The key must NOT be stored on the
same host as the audit file, or it protects nothing.

CLI:
    python -m hnydaqd.audit.anchor create <audit-file> [--out anchors.jsonl]
    python -m hnydaqd.audit.anchor check  <audit-file> <anchors.jsonl>
Exit codes: 0 ok, 1 tampering/mismatch, 2 usage or unreadable input.
"""

import hashlib
import hmac
import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from hnydaqd.audit.sink import AuditIntegrityError
from hnydaqd.audit.verify import verify_audit_file

ANCHOR_KEY_ENV = "HNYDAQD_AUDIT_ANCHOR_KEY"
ANCHOR_VERSION = 1


class AnchorMismatchError(AuditIntegrityError):
    """The audit file does not match a previously issued anchor."""


@dataclass(frozen=True)
class AnchorCheck:
    anchors_checked: int
    authenticated: int  # anchors whose HMAC was verified
    unauthenticated: int  # anchors without HMAC, or HMAC not checked (no key)
    records: int


def _key_from_env() -> Optional[bytes]:
    raw = os.environ.get(ANCHOR_KEY_ENV, "")
    return raw.encode("utf-8") if raw.strip() else None


def _canonical(anchor: Dict[str, Any]) -> bytes:
    body = {
        "version": anchor["version"],
        "created_at": anchor["created_at"],
        "records": anchor["records"],
        "last_hash": anchor["last_hash"],
    }
    return json.dumps(body, sort_keys=True).encode("utf-8")


def _sign(anchor: Dict[str, Any], key: bytes) -> str:
    return hmac.new(key, _canonical(anchor), hashlib.sha256).hexdigest()


def create_anchor(path: str, key: Optional[bytes] = None) -> Dict[str, Any]:
    """Verify the chain, then return an anchor for its current state."""
    result = verify_audit_file(path)
    anchor: Dict[str, Any] = {
        "version": ANCHOR_VERSION,
        "created_at": time.time(),
        "records": result.records,
        "last_hash": result.last_hash,
    }
    if key:
        anchor["hmac"] = _sign(anchor, key)
    return anchor


def _hashes_at(path: str, wanted: set[int]) -> tuple[Dict[int, str], int]:
    """One pass: record_hash after N records, for each wanted N, plus total."""
    from hnydaqd.audit.sink import GENESIS_HASH, AuditRecord

    found: Dict[int, str] = {}
    if 0 in wanted:
        found[0] = GENESIS_HASH
    count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            count += 1
            if count in wanted:
                found[count] = AuditRecord.from_json_line(line).record_hash
    return found, count


def check_anchors(
    path: str, anchors: List[Dict[str, Any]], key: Optional[bytes] = None
) -> AnchorCheck:
    chain = verify_audit_file(path)  # the chain itself must be intact first
    for number, anchor in enumerate(anchors, start=1):
        for required in ("version", "created_at", "records", "last_hash"):
            if required not in anchor:
                raise AnchorMismatchError(f"Anchor {number}: missing field '{required}'.")

    authenticated = 0
    unauthenticated = 0
    for number, anchor in enumerate(anchors, start=1):
        if "hmac" in anchor and key:
            if not hmac.compare_digest(str(anchor["hmac"]), _sign(anchor, key)):
                raise AnchorMismatchError(
                    f"Anchor {number}: HMAC invalid (forged, edited, or wrong key)."
                )
            authenticated += 1
        else:
            unauthenticated += 1

    wanted = {int(a["records"]) for a in anchors}
    hashes, total = _hashes_at(path, wanted)
    for number, anchor in enumerate(anchors, start=1):
        n = int(anchor["records"])
        if n > total:
            raise AnchorMismatchError(
                f"Anchor {number}: file has {total} records but {n} were anchored "
                "(tail truncation or deletion)."
            )
        if hashes.get(n) != anchor["last_hash"]:
            raise AnchorMismatchError(
                f"Anchor {number}: history up to record {n} differs from the anchor "
                "(chain was rewritten)."
            )
    return AnchorCheck(
        anchors_checked=len(anchors),
        authenticated=authenticated,
        unauthenticated=unauthenticated,
        records=chain.records,
    )


def _load_anchors(path: str) -> List[Dict[str, Any]]:
    anchors: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                anchors.append(json.loads(line))
    return anchors


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    usage = (
        "usage: python -m hnydaqd.audit.anchor create <audit-file> [--out FILE]\n"
        "       python -m hnydaqd.audit.anchor check <audit-file> <anchors-file>"
    )
    if not args:
        print(usage, file=sys.stderr)
        return 2
    command, rest = args[0], args[1:]
    key = _key_from_env()
    try:
        if command == "create" and len(rest) in (1, 3):
            out = None
            if len(rest) == 3:
                if rest[1] != "--out":
                    print(usage, file=sys.stderr)
                    return 2
                out = rest[2]
            anchor = create_anchor(rest[0], key)
            line = json.dumps(anchor, sort_keys=True)
            if out:
                fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, (line + "\n").encode("utf-8"))
                finally:
                    os.close(fd)
            print(line)
            if not key:
                print(
                    f"note: {ANCHOR_KEY_ENV} not set; anchor is unsigned. Store it "
                    "where the audited host cannot edit it.",
                    file=sys.stderr,
                )
            return 0
        if command == "check" and len(rest) == 2:
            result = check_anchors(rest[0], _load_anchors(rest[1]), key)
            print(
                json.dumps(
                    {
                        "status": "ok",
                        "records": result.records,
                        "anchors_checked": result.anchors_checked,
                        "authenticated": result.authenticated,
                        "unauthenticated": result.unauthenticated,
                    }
                )
            )
            if result.unauthenticated:
                print(
                    "warning: some anchors were not HMAC-verified (no key set or "
                    "anchor unsigned).",
                    file=sys.stderr,
                )
            return 0
    except AuditIntegrityError as exc:
        print(f"TAMPER/MISMATCH DETECTED: {exc}")
        return 1
    except (OSError, ValueError) as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return 2
    print(usage, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
