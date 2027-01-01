"""Guards against a missing or misapplied edit to a patched Onyx file.

Reads source text only (no Onyx import), so it runs in the lightweight workflow.
Each patched Onyx file must still contain the marker of its HNYDAQD hook. A file
that was overwritten with the wrong content, or whose edit was skipped, fails
here with the file name instead of failing later with an unrelated ImportError.
"""

import os

import pytest

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

MARKERS = {
    "onyx/main.py": ["mount_hnydaqd_api"],
    "onyx/server/query_and_chat/chat_backend.py": ["resolve_hnydaqd_role"],
    "onyx/chat/process_message.py": ["check_user_files_for_providers"],
    "onyx/chat/renderer.py": ["StreamingLeakScanner", "_dlp_flush"],
    "onyx/tools/tool_constructor.py": ["hnydaqd_external_tool_blocked"],
    "onyx/tools/tool_implementations/search/search_tool.py": [
        "_apply_hnydaqd_gate",
        "hnydaqd_client",
    ],
    "onyx/tools/tool_implementations/open_url/open_url_tool.py": ["gate_chunks_for_user"],
    "onyx/tools/tool_implementations/python/python_tool.py": ["redact_generated_file"],
    "onyx/tools/tool_implementations/coding_agent/coding_agent_tool.py": ["redact_text"],
    "onyx/connectors/connector_runner.py": ["strip_reserved_metadata"],
    "onyx/indexing/embedder.py": ["classification_from_metadata"],
    "onyx/server/documents/document.py": ["gate_chunks_for_user"],
    "onyx/server/onyx_api/ingestion.py": ["cc_pair_id=target_cc_pair_id"],
    "onyx/server/features/search/api.py": [
        "Search API endpoints",
        "CLIENT_HEADER",
        "hnydaqd_client=hnydaqd_client",
    ],
    "onyx/mcp_server/tools/search.py": ["CLIENT_HEADER"],
    "onyx/auth/permissions.py": ["hnydaqd_actor"],
}

# Symbols that must NOT appear: signs that the wrong file content was pasted in.
FORBIDDEN = {
    "onyx/server/features/search/api.py": ["ChatSessionCreationResponse"],
}


def _read(relative: str) -> str:
    with open(os.path.join(BACKEND, relative), encoding="utf-8") as handle:
        return handle.read()


@pytest.mark.parametrize("relative", sorted(MARKERS))
def test_patched_file_contains_its_hnydaqd_hook(relative: str) -> None:
    source = _read(relative)
    missing = [marker for marker in MARKERS[relative] if marker not in source]
    assert not missing, f"{relative} is missing HNYDAQD hook marker(s): {missing}"


@pytest.mark.parametrize("relative", sorted(FORBIDDEN))
def test_patched_file_does_not_contain_foreign_content(relative: str) -> None:
    source = _read(relative)
    present = [symbol for symbol in FORBIDDEN[relative] if symbol in source]
    assert not present, f"{relative} contains foreign symbol(s): {present}"


def test_hnydaqd_import_is_not_duplicated_in_search_api() -> None:
    source = _read("onyx/server/features/search/api.py")
    assert source.count("from hnydaqd.policy.onyx_gate import CLIENT_HEADER") == 1
