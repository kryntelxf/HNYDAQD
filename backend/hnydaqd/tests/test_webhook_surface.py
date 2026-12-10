"""Guards the unauthenticated webhook surface.

Reads source text only. The webhook server is unauthenticated by design. Today
EVENT_SOURCE_MODULES is empty, so it serves only /health and metrics. Enabling
an event source opens a route that HNYDAQD has not audited, so this test fails
until that source's audit is recorded in docs/hnydaqd/THREAT_MODEL.md.
"""

import os
import re

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SOURCES = os.path.join(BACKEND, "onyx", "connectors", "event_inbox", "sources.py")
AUDITED_SOURCES: frozenset[str] = frozenset()


def _enabled_sources() -> list[str]:
    with open(SOURCES, encoding="utf-8") as handle:
        text = handle.read()
    block = re.search(r"EVENT_SOURCE_MODULES[^=]*=\s*\((.*?)\)", text, re.S)
    assert block, "EVENT_SOURCE_MODULES not found"
    lines = [line.split("#", 1)[0] for line in block.group(1).splitlines()]
    return re.findall(r"[\"']([\w.]+)[\"']", "\n".join(lines))


def test_no_unaudited_webhook_source_is_enabled() -> None:
    enabled = _enabled_sources()
    unaudited = [s for s in enabled if s not in AUDITED_SOURCES]
    assert not unaudited, (
        f"Unaudited webhook source(s) enabled: {unaudited}. Audit the route "
        "(signature, body limit, classification) and add it to AUDITED_SOURCES."
    )
