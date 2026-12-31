"""Temporary probe on a throwaway branch: run upstream MCP suites and report summaries."""

import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]


def _run(paths: list[str]) -> tuple[int, str]:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rfEs", "-p", "no:cacheprovider", *paths],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        timeout=1500,
        check=False,
    )
    text = result.stdout[-6000:] + "\n--- stderr ---\n" + result.stderr[-2000:]
    return result.returncode, text


def test_upstream_mcp_unit_suite() -> None:
    code, text = _run(["tests/unit/onyx/server/features/mcp"])
    assert code == 0, "upstream MCP unit suite reported failures\n" + text


def test_upstream_mcp_external_suite() -> None:
    # ee/onyx is absent in this fork, so this module cannot import. Reported as a limitation.
    code, text = _run(
        [
            "tests/external_dependency_unit/server/features/mcp",
            "--ignore=tests/external_dependency_unit/server/features/mcp/test_mcp_user_group_deletion.py",
        ]
    )
    # Always fail so the summary appears in the report. Results are informational.
    pytest.fail(f"EXTERNAL PROBE exit={code}\n{text}")
