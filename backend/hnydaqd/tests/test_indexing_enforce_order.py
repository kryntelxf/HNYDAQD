"""Structure of the indexing egress gate (pure AST, no Onyx import).

Unbound data is refused before any database session is opened. Bound non-PRIVATE
sends still pass the destination-grant check inside _enforce.
"""

import ast
from pathlib import Path

_SRC = Path(__file__).resolve().parents[2] / "onyx" / "indexing" / "hnydaqd_egress.py"


def _tree() -> ast.Module:
    return ast.parse(_SRC.read_text(encoding="utf-8"))


def _func(name: str) -> ast.FunctionDef:
    return next(
        n for n in _tree().body if isinstance(n, ast.FunctionDef) and n.name == name
    )


def _call_names(node: ast.AST) -> set[str]:
    return {
        n.func.id
        for n in ast.walk(node)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }


def test_unbound_branch_returns_before_any_session() -> None:
    enforce = _func("_enforce")
    unbound = next(
        n
        for n in ast.walk(enforce)
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.Compare)
        and isinstance(n.test.left, ast.Name)
        and n.test.left.id == "cc_pair_id"
    )
    assert "_refuse_unbound" in _call_names(unbound)
    assert not any(isinstance(n, ast.With) for n in ast.walk(unbound))
    # The session appears only after the unbound branch in the bound path.
    with_lines = [n.lineno for n in ast.walk(enforce) if isinstance(n, ast.With)]
    assert with_lines and min(with_lines) > unbound.end_lineno


def test_refuse_unbound_checks_ceiling_and_never_touches_database() -> None:
    fn = _func("_refuse_unbound")
    assert "assert_provider_allowed" in _call_names(fn)
    names = _call_names(fn)
    assert "get_session_with_current_tenant" not in names
    assert "is_destination_permitted" not in names
    assert not any(isinstance(n, ast.With) for n in ast.walk(fn))


def test_bound_path_keeps_grant_check_for_non_private() -> None:
    text = ast.unparse(_func("_enforce"))
    assert "is_destination_permitted" in text
    assert "ProviderType.PRIVATE" in text
