"""Source checks for the destination grant API (pure, no database).

The route must use only the restricted-permission dependency. Standard permission
checks, superuser status, and the admin-panel permission must not appear in it.
"""

import ast
from pathlib import Path

ROUTE_FILE = (
    Path(__file__).resolve().parents[2]
    / "onyx"
    / "server"
    / "features"
    / "hnydaqd"
    / "destination_auth.py"
)
FORBIDDEN_NAMES = {
    "require_permission",
    "has_permission",
    "is_superuser",
    "FULL_ADMIN_PANEL_ACCESS",
    "current_admin_user",
    "current_user_with_permissions",
}


def _names(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.alias):
            found.add(node.name)
    return found


def test_route_uses_no_standard_or_admin_permission_checks() -> None:
    tree = ast.parse(ROUTE_FILE.read_text(encoding="utf-8"))
    assert _names(tree) & FORBIDDEN_NAMES == set()


def test_route_uses_the_manage_permission_guard() -> None:
    source = ROUTE_FILE.read_text(encoding="utf-8")
    assert "require_hnydaqd_restricted_permission(" in source
    assert "Permission.HNYDAQD_DESTINATION_AUTH_MANAGE" in source


def test_every_route_depends_on_the_manage_guard() -> None:
    tree = ast.parse(ROUTE_FILE.read_text(encoding="utf-8"))
    routes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and any(
            isinstance(d, ast.Call)
            and isinstance(d.func, ast.Attribute)
            and d.func.attr in {"post", "get", "put", "delete", "patch"}
            for d in node.decorator_list
        )
    ]
    assert len(routes) == 2
    for route in routes:
        source = ast.get_source_segment(ROUTE_FILE.read_text(encoding="utf-8"), route)
        assert source is not None and "Depends(_manage_guard)" in source
        # Onyx's startup auth check reads direct dependencies only.
        assert "Depends(current_user)" in source
