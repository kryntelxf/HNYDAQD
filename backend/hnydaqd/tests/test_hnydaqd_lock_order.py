"""Pure structure tests: every trust mutation checks permission under the guard lock."""

import ast
from pathlib import Path

SERVICE = (
    Path(__file__).resolve().parents[2] / "onyx" / "db" / "hnydaqd_connector_trust.py"
)
MUTATING_PREFIXES = ("assign_", "revoke_", "set_", "emergency_")


def _functions() -> dict[str, ast.FunctionDef]:
    tree = ast.parse(SERVICE.read_text(encoding="utf-8"))
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}


def _calls(func: ast.FunctionDef, name: str) -> list[int]:
    return [
        n.lineno
        for n in ast.walk(func)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == name
    ]


def test_locked_helper_takes_the_guard_before_the_check() -> None:
    helper = _functions()["_require_locked"]
    lock_lines = _calls(helper, "_lock_holders")
    check_lines = _calls(helper, "require_restricted_permission")
    assert lock_lines and check_lines
    assert max(lock_lines) < min(check_lines)


def test_mutations_never_check_permission_without_the_lock() -> None:
    offenders: list[str] = []
    for name, func in _functions().items():
        if (
            name.startswith(MUTATING_PREFIXES)
            and name != "emergency_restore_holder__no_commit"
        ):
            if _calls(func, "require_restricted_permission"):
                offenders.append(name)
    assert offenders == [], f"unlocked permission check in: {offenders}"


def test_mutations_use_the_locked_check() -> None:
    expected = {
        "assign_restricted_permission__no_commit",
        "revoke_restricted_permission__no_commit",
        "set_connector_trust__no_commit",
        "revoke_connector_trust__no_commit",
        "set_destination_authorization__no_commit",
        "revoke_destination_authorization__no_commit",
    }
    functions = _functions()
    for name in expected:
        assert _calls(functions[name], "_require_locked"), name


def test_read_path_keeps_the_unlocked_check() -> None:
    # Reads do not change holders, so they need no guard lock.
    assert _calls(
        _functions()["get_active_connector_trust"], "require_restricted_permission"
    )
