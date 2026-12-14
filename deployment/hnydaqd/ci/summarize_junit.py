#!/usr/bin/env python3
"""Summarize a pytest JUnit report: exact counts, failures grouped by cause, skip reasons.

Usage: python3 summarize_junit.py <junit.xml> [summary.md]

The grouping is a heuristic based on the error text. It points at a likely cause and does
not prove it. Read the failing test before deciding anything.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from collections import defaultdict


def classify(text: str) -> str:
    if "ProviderRoutingError" in text:
        return "policy gate (ProviderRoutingError)"
    if "ModuleNotFoundError" in text or "ImportError" in text:
        return "environment (import error)"
    if "fixture" in text and "not found" in text:
        return "environment (missing fixture)"
    if "AttributeError" in text or "TypeError" in text:
        return "implementation or test API mismatch"
    if "AssertionError" in text:
        return "assertion (needs review)"
    return "other"


def summarize(path: str) -> str:
    root = ET.parse(path).getroot()
    totals = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    failures: dict[str, list[tuple[str, str]]] = defaultdict(list)
    skips: dict[str, list[str]] = defaultdict(list)

    for case in root.iter("testcase"):
        name = f"{case.get('classname')}::{case.get('name')}"
        failure = case.find("failure")
        error = case.find("error")
        skipped = case.find("skipped")
        if failure is not None or error is not None:
            node = failure if failure is not None else error
            message = node.get("message") or ""
            text = message + "\n" + (node.text or "")
            totals["failed" if failure is not None else "errors"] += 1
            first_line = message.splitlines()[0][:200] if message else ""
            failures[classify(text)].append((name, first_line))
        elif skipped is not None:
            totals["skipped"] += 1
            reason = (skipped.get("message") or "").strip()[:200] or "(no reason given)"
            skips[reason].append(name)
        else:
            totals["passed"] += 1

    failed_total = totals["failed"] + totals["errors"]
    lines = [
        "# Upstream test summary",
        "",
        f"- PASS: {totals['passed']}",
        f"- FAIL: {failed_total}",
        f"- SKIP: {totals['skipped']}",
        "",
        "## Failures grouped by likely cause (heuristic)",
    ]
    if not failures:
        lines.append("None.")
    for cause in sorted(failures):
        lines.append(f"\n### {cause}: {len(failures[cause])}")
        for name, first_line in failures[cause]:
            lines.append(f"- `{name}` — {first_line}")

    lines.append("\n## Skipped tests by reason")
    if not skips:
        lines.append("None.")
    for reason in sorted(skips):
        lines.append(f"\n### {reason}: {len(skips[reason])}")
        for name in skips[reason]:
            lines.append(f"- `{name}`")
    return "\n".join(lines) + "\n"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    report = summarize(sys.argv[1])
    print(report)
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w", encoding="utf-8") as handle:
            handle.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
