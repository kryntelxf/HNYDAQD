"""Regression test: every HNYDAQD ORM constructor passes its required columns.

A non-null column without a default is required at insert time. Constructors that
omit one fail on PostgreSQL, not in pure tests. This test reads the required columns
from onyx/db/models.py and checks each constructor call site with `ast`. It needs no
database and no Onyx import.
"""

import ast
import os

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MODELS = "onyx/db/models.py"
CALL_SITES = [
    "onyx/db/hnydaqd_connector_trust.py",
    "tests/external_dependency_unit/db/test_hnydaqd_connector_trust.py",
    "tests/external_dependency_unit/db/test_hnydaqd_indexing_egress.py",
]
MODELS_UNDER_TEST = {
    "HnydaqdConnectorTrust",
    "HnydaqdDestinationAuthorization",
    "HnydaqdPermissionAssignment",
    "HnydaqdTrustAudit",
    "HnydaqdPermissionGuard",
}
_DEFAULTED = {"default", "server_default", "autoincrement"}


def _parse(path: str) -> ast.Module:
    with open(os.path.join(BACKEND, path), encoding="utf-8") as handle:
        return ast.parse(handle.read())


def _required_columns() -> dict[str, set[str]]:
    required: dict[str, set[str]] = {}
    for node in _parse(MODELS).body:
        if not isinstance(node, ast.ClassDef) or node.name not in MODELS_UNDER_TEST:
            continue
        columns: set[str] = set()
        for item in node.body:
            if not (
                isinstance(item, ast.AnnAssign)
                and isinstance(item.value, ast.Call)
                and isinstance(item.value.func, ast.Name)
                and item.value.func.id == "mapped_column"
            ):
                continue
            kwargs = {kw.arg: kw.value for kw in item.value.keywords}
            if kwargs.keys() & _DEFAULTED:
                continue
            annotation = ast.unparse(item.annotation)
            if "None" in annotation:
                continue
            nullable = kwargs.get("nullable")
            not_null = isinstance(nullable, ast.Constant) and nullable.value is False
            if not_null or "primary_key" in kwargs:
                assert isinstance(item.target, ast.Name)
                columns.add(item.target.id)
        required[node.name] = columns
    return required


def _constructor_calls(path: str) -> list[tuple[str, set[str], int]]:
    calls: list[tuple[str, set[str], int]] = []
    for node in ast.walk(_parse(path)):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in MODELS_UNDER_TEST
        ):
            keywords = {kw.arg for kw in node.keywords if kw.arg is not None}
            calls.append((node.func.id, keywords, node.lineno))
    return calls


def test_required_columns_are_found_for_every_model() -> None:
    required = _required_columns()
    assert set(required) == MODELS_UNDER_TEST
    assert "granted_via" in required["HnydaqdPermissionAssignment"]
    assert "actor_kind" in required["HnydaqdTrustAudit"]


def test_every_constructor_passes_all_required_columns() -> None:
    required = _required_columns()
    missing: list[str] = []
    for path in CALL_SITES:
        for name, keywords, line in _constructor_calls(path):
            absent = required[name] - keywords
            if absent:
                missing.append(f"{path}:{line} {name} missing {sorted(absent)}")
    assert not missing, "\n".join(missing)


def test_permission_assignment_sites_are_scanned() -> None:
    # Guards the scan itself: an empty scan would pass the test above for free.
    sites = [
        call
        for path in CALL_SITES
        for call in _constructor_calls(path)
        if call[0] == "HnydaqdPermissionAssignment"
    ]
    assert len(sites) >= 4
