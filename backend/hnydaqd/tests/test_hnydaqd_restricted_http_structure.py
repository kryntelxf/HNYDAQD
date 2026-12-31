"""Pure structure tests: HNYDAQD restricted permissions never use the admin path."""

import ast
import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
AUTHZ_MODULE = BACKEND / "onyx" / "auth" / "hnydaqd_restricted_permissions.py"
FORBIDDEN_NAMES = {
    "require_permission",
    "has_permission",
    "has_global_permission",
    "get_effective_permissions",
}
RESTRICTED_VIA_ADMIN_PATH = re.compile(
    r"require_permission\(\s*Permission\.HNYDAQD_", re.MULTILINE
)


def _imported_and_used_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom | ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def test_authz_dependency_never_uses_the_admin_permission_path() -> None:
    assert not (_imported_and_used_names(AUTHZ_MODULE) & FORBIDDEN_NAMES)


def test_authz_dependency_uses_the_explicit_assignment_check() -> None:
    names = _imported_and_used_names(AUTHZ_MODULE)
    assert "require_restricted_permission" in names
    assert "record_permission_check_allowed" in names


def test_no_route_guards_hnydaqd_permission_with_the_admin_dependency() -> None:
    offenders: list[str] = []
    for root in (BACKEND / "onyx", BACKEND / "ee"):
        for path in root.rglob("*.py"):
            if RESTRICTED_VIA_ADMIN_PATH.search(path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(BACKEND)))
    assert offenders == []
