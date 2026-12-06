"""Tests for generated-file output DLP (synthetic data only)."""

import pytest

from hnydaqd.dlp.artifacts import is_scannable_text, redact_generated_file, redact_text
from hnydaqd.dlp.fingerprint import default_registry, register_protected_text
from hnydaqd.policy.egress import (
    EXTERNAL_IN_CODE_TOOL_NAMES,
    SANDBOX_AS_EXTERNAL_ENV,
    SANDBOX_TOOL_NAMES,
    external_in_code_tool_names,
)

SECRET = (
    "HNYDAQD synthetic alpha procedure step one mix seventy three units "
    "of sample zulu at room temperature"
)


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    default_registry.clear()
    monkeypatch.delenv(SANDBOX_AS_EXTERNAL_ENV, raising=False)


def test_idle_registry_passes_files_through_unscanned() -> None:
    result = redact_generated_file(SECRET.encode(), "text/plain")
    assert result.content == SECRET.encode()
    assert result.scanned is False and result.redacted is False


def test_text_file_with_protected_content_is_redacted() -> None:
    register_protected_text(SECRET)
    result = redact_generated_file(f"report\n{SECRET}\nend".encode(), "text/csv")
    assert result.redacted is True and result.scanned is True
    assert b"zulu" not in result.content
    assert b"[REDACTED]" in result.content
    assert result.content.startswith(b"report")


def test_clean_text_file_is_unchanged_but_scanned() -> None:
    register_protected_text(SECRET)
    body = b"just a harmless file with several ordinary words inside"
    result = redact_generated_file(body, "text/plain; charset=utf-8")
    assert result.content == body
    assert result.scanned is True and result.redacted is False


def test_binary_formats_are_not_scanned() -> None:
    register_protected_text(SECRET)
    result = redact_generated_file(SECRET.encode(), "image/png")
    assert result.scanned is False
    assert result.content == SECRET.encode()  # documented gap


def test_non_utf8_text_is_not_scanned() -> None:
    register_protected_text(SECRET)
    result = redact_generated_file(b"\xff\xfe\x00bad", "text/plain")
    assert result.scanned is False


def test_json_variants_count_as_text() -> None:
    assert is_scannable_text("application/json")
    assert is_scannable_text("application/vnd.api+json")
    assert not is_scannable_text("application/pdf")
    assert not is_scannable_text("")


def test_sandbox_tools_are_not_external_by_default() -> None:
    assert external_in_code_tool_names() == EXTERNAL_IN_CODE_TOOL_NAMES
    assert "PythonTool" not in external_in_code_tool_names()


def test_sandbox_tools_become_external_when_operator_opts_in(monkeypatch) -> None:
    monkeypatch.setenv(SANDBOX_AS_EXTERNAL_ENV, "true")
    names = external_in_code_tool_names()
    assert SANDBOX_TOOL_NAMES <= names
    assert EXTERNAL_IN_CODE_TOOL_NAMES <= names


def test_redact_text_is_passthrough_when_idle() -> None:
    assert redact_text(SECRET) == SECRET
    assert redact_text("") == ""


def test_redact_text_removes_protected_content() -> None:
    register_protected_text(SECRET)
    out = redact_text(f"Agent says: {SECRET}. Done.")
    assert "zulu" not in out
    assert "[REDACTED]" in out
    assert out.startswith("Agent says:")


def test_redact_text_keeps_clean_text_intact() -> None:
    register_protected_text(SECRET)
    text = "A clean answer with enough ordinary words to pass the window."
    assert redact_text(text) == text
