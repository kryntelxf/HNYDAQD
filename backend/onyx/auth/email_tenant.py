"""Tenant resolution for requests that carry only an email address.

Pure logic with injected lookup and validation, so it runs without the
database stack. Callers pass the real EE lookup and schema validator.

Single-tenant keeps the documented default schema when the lookup returns
nothing. Multi-tenant never selects the default schema: the default schema
belongs to no tenant, so an unresolved or invalid result returns None.
"""

from __future__ import annotations

from collections.abc import Callable


def resolve_email_tenant(
    email: str,
    *,
    multi_tenant: bool,
    default_schema: str,
    lookup: Callable[[str], str | None],
    is_valid_schema_name: Callable[[str], bool],
) -> str | None:
    """Return the tenant schema for ``email``, or None when it cannot be resolved.

    ``lookup`` may raise. The exception propagates so callers keep their own
    error handling.
    """
    tenant_id = lookup(email)
    if not multi_tenant:
        return tenant_id if tenant_id is not None else default_schema
    if not isinstance(tenant_id, str) or not is_valid_schema_name(tenant_id):
        return None
    if tenant_id == default_schema:
        return None
    return tenant_id
