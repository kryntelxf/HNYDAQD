"""Output DLP for files produced by tools (for example the Python sandbox).

Generated files reach the user through the file store, bypassing the chat
renderer. Text files are scanned with the same verbatim-leak scanner used for the
answer stream. Binary formats (images, PDF, office documents, archives) CANNOT be
scanned here and are passed through unchanged; that is a documented gap.

No Onyx imports: unit-testable in isolation.
"""

from __future__ import annotations

from dataclasses import dataclass

from hnydaqd.dlp.fingerprint import StreamingLeakScanner, default_registry

_TEXT_MIME_EXACT = frozenset(
    {
        "application/json",
        "application/xml",
        "application/x-yaml",
        "application/yaml",
        "application/csv",
        "application/javascript",
        "application/x-ndjson",
    }
)


@dataclass(frozen=True)
class ArtifactScan:
    content: bytes
    redacted: bool
    scanned: bool  # False when the format cannot be scanned (binary) or DLP is idle


def is_scannable_text(mime_type: str) -> bool:
    mime = (mime_type or "").split(";")[0].strip().lower()
    return mime.startswith("text/") or mime in _TEXT_MIME_EXACT or mime.endswith("+json")


def redact_generated_file(content: bytes, mime_type: str) -> ArtifactScan:
    if not default_registry.is_active():
        return ArtifactScan(content=content, redacted=False, scanned=False)
    if not is_scannable_text(mime_type):
        return ArtifactScan(content=content, redacted=False, scanned=False)
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return ArtifactScan(content=content, redacted=False, scanned=False)

    scanner = StreamingLeakScanner()
    cleaned = scanner.feed(text) + scanner.flush()
    if scanner.redaction_count == 0:
        return ArtifactScan(content=content, redacted=False, scanned=True)
    return ArtifactScan(content=cleaned.encode("utf-8"), redacted=True, scanned=True)


def redact_text(text: str) -> str:
    """One-shot verbatim-leak redaction for a complete (non-streamed) string."""
    if not text or not default_registry.is_active():
        return text
    scanner = StreamingLeakScanner()
    return scanner.feed(text) + scanner.flush()
