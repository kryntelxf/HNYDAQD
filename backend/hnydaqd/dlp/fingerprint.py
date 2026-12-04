"""Verbatim-leak DLP for content that must never be echoed word for word.

Idea: when a chunk at or above the no-verbatim level (default RAW_SECRET) is
released to an LLM, we remember salted hashes of its word shingles (never the
plaintext). The answer stream is then scanned; any run of words that matches a
protected shingle is replaced with [REDACTED] BEFORE the text is emitted or
persisted. The model may still use the content to reason; it may not repeat it.

Streaming rule: to catch a shingle spanning several tokens, the scanner holds
back the last (SHINGLE_WORDS - 1) words while protected content is registered.
When nothing is registered the scanner is a zero-delay pass-through.

Limits (documented, not hidden): paraphrase, translation, encoding, or
character-by-character spelling are NOT detected. This is a tripwire for
verbatim reproduction, not a complete DLP. Process-local registry.

No Onyx imports: unit-testable in isolation.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time

from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import ClassificationLevel

logger = logging.getLogger(__name__)

NO_VERBATIM_LEVEL_ENV = "HNYDAQD_NO_VERBATIM_LEVEL"
DLP_TTL_ENV = "HNYDAQD_DLP_TTL_SECONDS"
SHINGLE_WORDS = 6
MAX_ENTRIES = 200_000
DEFAULT_TTL_SECONDS = 3600
REDACTION_MARK = "[REDACTED] "

_WORD_RE = re.compile(r"\w+", re.UNICODE)
_PIECE_RE = re.compile(r"\s*\S+\s*|\s+")


def no_verbatim_level() -> ClassificationLevel:
    raw = os.environ.get(NO_VERBATIM_LEVEL_ENV)
    if raw is None or not raw.strip():
        return ClassificationLevel.RAW_SECRET
    try:
        return ClassificationLevel(raw.strip().upper())
    except ValueError:
        return ClassificationLevel.RAW_SECRET  # fail closed


def _ttl_seconds() -> int:
    try:
        return max(60, int(os.environ.get(DLP_TTL_ENV, DEFAULT_TTL_SECONDS)))
    except ValueError:
        return DEFAULT_TTL_SECONDS


def word_key(piece: str) -> str:
    """Normalized key of one whitespace-delimited piece ('' if no word chars)."""
    return "".join(_WORD_RE.findall(piece.lower()))


class ProtectedContentRegistry:
    """Salted shingle hashes of protected text, with TTL and a size cap."""

    def __init__(self) -> None:
        self._salt = secrets.token_bytes(32)
        self._expiry: dict[bytes, float] = {}
        self._lock = threading.Lock()

    def _digest(self, keys: list[str]) -> bytes:
        return hmac.new(
            self._salt, "\x1f".join(keys).encode("utf-8"), hashlib.sha256
        ).digest()[:12]

    def shingle_hash(self, keys: list[str]) -> bytes:
        return self._digest(keys)

    def register(self, text: str) -> int:
        keys = [k for k in (word_key(p) for p in text.split()) if k]
        if len(keys) < SHINGLE_WORDS:
            return 0
        expires = time.monotonic() + _ttl_seconds()
        hashes = [
            self._digest(keys[i : i + SHINGLE_WORDS])
            for i in range(len(keys) - SHINGLE_WORDS + 1)
        ]
        with self._lock:
            self._purge_locked()
            for h in hashes:
                self._expiry[h] = expires
            if len(self._expiry) > MAX_ENTRIES:
                overflow = len(self._expiry) - MAX_ENTRIES
                for h in sorted(self._expiry, key=self._expiry.get)[:overflow]:
                    del self._expiry[h]
        return len(hashes)

    def contains(self, digest: bytes) -> bool:
        with self._lock:
            expires = self._expiry.get(digest)
            return expires is not None and expires > time.monotonic()

    def is_active(self) -> bool:
        with self._lock:
            self._purge_locked()
            return bool(self._expiry)

    def clear(self) -> None:
        with self._lock:
            self._expiry.clear()

    def _purge_locked(self) -> None:
        now = time.monotonic()
        for h in [h for h, exp in self._expiry.items() if exp <= now]:
            del self._expiry[h]


default_registry = ProtectedContentRegistry()


def register_protected_text(text: str, registry: ProtectedContentRegistry | None = None) -> int:
    return (registry or default_registry).register(text)


class _Piece:
    __slots__ = ("text", "key", "redact")

    def __init__(self, text: str, key: str) -> None:
        self.text = text
        self.key = key
        self.redact = False


class StreamingLeakScanner:
    """Per-stream scanner: feed() tokens, flush() at the end of the stream."""

    def __init__(self, registry: ProtectedContentRegistry | None = None) -> None:
        self._registry = registry or default_registry
        self._carry = ""
        self._pending: list[_Piece] = []
        self._in_redaction = False
        self.redaction_count = 0
        self._audited = False

    def feed(self, text: str) -> str:
        if not text:
            return ""
        if not self._pending and not self._carry and not self._registry.is_active():
            return text  # zero-delay pass-through when nothing is protected

        data = self._carry + text
        self._carry = ""
        pieces = _PIECE_RE.findall(data)
        if pieces and not pieces[-1][-1:].isspace():
            self._carry = pieces.pop()  # possibly an incomplete word

        for piece in pieces:
            self._pending.append(_Piece(piece, word_key(piece)))
            self._check_latest()
        return self._release(keep_keyed=SHINGLE_WORDS - 1)

    def flush(self) -> str:
        if self._carry:
            carry, self._carry = self._carry, ""
            self._pending.append(_Piece(carry, word_key(carry)))
            self._check_latest()
        return self._release(keep_keyed=0)

    def _check_latest(self) -> None:
        keyed = [p for p in self._pending if p.key]
        if len(keyed) < SHINGLE_WORDS or not self._pending[-1].key:
            return
        window = keyed[-SHINGLE_WORDS:]
        if self._registry.contains(self._registry.shingle_hash([p.key for p in window])):
            for p in window:
                p.redact = True

    def _release(self, keep_keyed: int) -> str:
        """Release pending pieces, retaining the last `keep_keyed` keyed words."""
        if keep_keyed <= 0:
            released, self._pending = self._pending, []
        else:
            keyed_seen = 0
            cut = 0  # fewer than keep_keyed keyed pieces: retain everything
            for index in range(len(self._pending) - 1, -1, -1):
                if self._pending[index].key:
                    keyed_seen += 1
                    if keyed_seen == keep_keyed:
                        cut = index
                        break
            released, self._pending = self._pending[:cut], self._pending[cut:]

        out: list[str] = []
        for p in released:
            if p.redact:
                if not self._in_redaction:
                    out.append(REDACTION_MARK)
                    self._in_redaction = True
                    self.redaction_count += 1
                    self._audit_once()
            else:
                self._in_redaction = False
                out.append(p.text)
        return "".join(out)

    def _audit_once(self) -> None:
        if self._audited:
            return
        self._audited = True
        default_audit_sink.record(
            event_type=AuditEventType.DLP_REDACTION,
            actor_id="output_stream",
            details={"purpose": "verbatim_leak", "detector": "shingle_fingerprint"},
        )
        logger.warning("HNYDAQD DLP: verbatim protected content redacted in output")
