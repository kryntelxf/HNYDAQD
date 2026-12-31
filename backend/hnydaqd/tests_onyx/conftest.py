"""Registers the shared PostgreSQL grant fixtures for tests in this directory."""

from hnydaqd.tests_onyx.pg_grant_fixtures import (
    db,  # noqa: F401
    same_session,  # noqa: F401
    tenant,  # noqa: F401
)
