"""Structure guard for the external tool gate in tool_constructor (source only).

The gate needs a DB session and the Onyx stack, so these checks read the source.
They keep each external tool branch wired to the per-destination check, and they
keep the removed turn-level helpers out.
"""

import ast
import os

_SOURCE = os.path.join(
    os.path.dirname(__file__), "..", "..", "onyx", "tools", "tool_constructor.py"
)
_GATE = "hnydaqd_external_tool_blocked"
_REMOVED = ("tool_removed_by_egress_guard", "external_tools_blocked")


def _tree() -> ast.Module:
    with open(_SOURCE, encoding="utf-8") as handle:
        return ast.parse(handle.read())


def _gate_calls() -> list[ast.Call]:
    return [
        node
        for node in ast.walk(_tree())
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == _GATE
    ]


def test_every_external_tool_path_calls_the_destination_gate() -> None:
    # OpenAPI, MCP, image generation, web search, OpenURL, and the generic in-code
    # path (sandbox tools). Each one must call the gate.
    assert len(_gate_calls()) >= 6


def test_removed_turn_level_helpers_are_gone() -> None:
    names = {node.id for node in ast.walk(_tree()) if isinstance(node, ast.Name)} | {
        alias.name
        for node in ast.walk(_tree())
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    for removed in _REMOVED:
        assert removed not in names, f"{removed} must not be used"


def test_gate_is_called_with_a_destinations_argument_everywhere() -> None:
    for call in _gate_calls():
        keywords = {keyword.arg for keyword in call.keywords}
        assert "destinations" in keywords, "every gate call names its destinations"
        assert "tool_label" in keywords, "every gate call names the tool"
