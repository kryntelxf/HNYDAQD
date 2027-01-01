"""Static wiring checks for the SQL release-state read paths (SD-019).

These tests read source text. They do not execute SQL. They prove that each
read path calls the shared filter or gate, not that the SQL is correct against
PostgreSQL. Database integration tests for these paths are still required.
"""

from __future__ import annotations

from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _read(relative: str) -> str:
    return (BACKEND / relative).read_text(encoding="utf-8")


def test_owner_and_share_file_access_use_shared_release_filter() -> None:
    source = _read("onyx/access/access.py")
    assert "release_display_filter()" in source
    # The old per-branch bypass must stay removed.
    assert "_released_message_condition" not in source


def test_chat_search_message_arm_uses_shared_release_filter() -> None:
    source = _read("onyx/db/chat_search.py")
    assert "release_display_filter()" in source
    assert "ReleaseStatus.RELEASED.value" not in source


def test_display_replay_requests_release_visible_messages() -> None:
    source = _read("onyx/server/query_and_chat/chat_backend.py")
    assert "release_visible_only=True" in source


def test_slack_copy_uses_strict_release_gate() -> None:
    source = _read("onyx/db/chat.py")
    assert "session_protected=True," in source
    assert "if release_visible_only:" in source


def test_rename_naming_is_gated_on_readable_history() -> None:
    source = _read("onyx/server/query_and_chat/chat_backend.py")
    assert "for message in full_history" in source
    assert "history_readable(" in source
