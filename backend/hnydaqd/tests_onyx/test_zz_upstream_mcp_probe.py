"""Temporary probe on a throwaway branch: run upstream MCP suites and print summaries."""

import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]


def _run(config: pytest.Config, paths: list[str], label: str) -> int:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider", *paths],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        timeout=1500,
        check=False,
    )
    tw = config.get_terminal_writer()
    tw.line(f"=== PROBE {label} exit={result.returncode} ===")
    tw.line(result.stdout[-30000:])
    tw.line(result.stderr[-4000:])
    return result.returncode


def test_upstream_mcp_unit_suite(pytestconfig: pytest.Config) -> None:
    code = _run(pytestconfig, ["tests/unit/onyx/server/features/mcp"], "unit")
    assert code == 0, "upstream MCP unit suite reported failures"


def test_upstream_mcp_external_suite(pytestconfig: pytest.Config) -> None:
    # Informational: needs running services. Output is printed, not asserted.
    # ee/onyx is absent in this fork, so this module cannot import. Reported as a limitation.
    _run(
        pytestconfig,
        [
            "tests/external_dependency_unit/server/features/mcp",
            "--ignore=tests/external_dependency_unit/server/features/mcp/test_mcp_user_group_deletion.py",
        ],
        "external",
    )
