"""Registers the shared PostgreSQL grant fixtures for tests in this directory."""

import pytest

from hnydaqd.tests_onyx.pg_grant_fixtures import (
    db,  # noqa: F401
    same_session,  # noqa: F401
    tenant,  # noqa: F401
)
from onyx.utils.variable_functionality import global_version


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "ee_only: needs a real EE build. Deselected, not run, in MIT builds.",
    )


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Deselect EE-only tests in MIT. A deselected test is reported as not verified."""
    if global_version.is_ee_version():
        return
    ee_items = [item for item in items if item.get_closest_marker("ee_only")]
    if not ee_items:
        return
    config.hook.pytest_deselected(items=ee_items)
    items[:] = [item for item in items if item not in ee_items]
