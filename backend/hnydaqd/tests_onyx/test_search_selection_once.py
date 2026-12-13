"""Regression: the selection model is created once per search invocation.

Calls the real SearchTool._resolve_selection_llm with a stand-in self. The factory is the
only stand-in, and every call to it is counted.
"""

from types import SimpleNamespace


def _resolve(fake):
    from onyx.tools.tool_implementations.search.search_tool import SearchTool

    return SearchTool._resolve_selection_llm(fake)


def test_factory_is_called_once_across_gate_and_selection() -> None:
    calls = {"n": 0}
    selection = SimpleNamespace(name="selection")

    def factory():
        calls["n"] += 1
        return selection

    fake = SimpleNamespace(llm=SimpleNamespace(name="primary"), _selection_llm_factory=factory)
    assert _resolve(fake) is selection  # used by the HNYDAQD gate
    assert _resolve(fake) is selection  # used by the selection step
    assert calls["n"] == 1


def test_failed_factory_falls_back_to_primary_once() -> None:
    calls = {"n": 0}
    primary = SimpleNamespace(name="primary")

    def factory():
        calls["n"] += 1
        raise RuntimeError("selection model unavailable")

    fake = SimpleNamespace(llm=primary, _selection_llm_factory=factory)
    assert _resolve(fake) is primary
    assert _resolve(fake) is primary
    assert calls["n"] == 1


def test_no_factory_uses_primary() -> None:
    primary = SimpleNamespace(name="primary")
    fake = SimpleNamespace(llm=primary, _selection_llm_factory=None)
    assert _resolve(fake) is primary
