"""Tenant resolution for email-only requests (verification and login).

In multi-tenant mode an unresolved tenant must never become the default
schema. Single-tenant keeps the default schema as its documented fallback.
"""

import pytest

from onyx.auth.email_tenant import resolve_email_tenant

DEFAULT = "public"
EMAIL = "person@example.com"


def _valid(name: str) -> bool:
    return name.startswith("tenant_") and name.replace("_", "").isalnum()


def _resolve(lookup, *, multi_tenant: bool) -> str | None:  # type: ignore[no-untyped-def]
    return resolve_email_tenant(
        EMAIL,
        multi_tenant=multi_tenant,
        default_schema=DEFAULT,
        lookup=lookup,
        is_valid_schema_name=_valid,
    )


# Single-tenant: behavior is unchanged.


def test_single_tenant_without_mapping_uses_default_schema() -> None:
    assert _resolve(lambda _email: None, multi_tenant=False) == DEFAULT


def test_single_tenant_keeps_a_mapped_schema() -> None:
    assert _resolve(lambda _email: "tenant_a", multi_tenant=False) == "tenant_a"


# Multi-tenant: a valid tenant follows the intended path.


def test_multi_tenant_valid_mapping_resolves_to_that_tenant() -> None:
    assert _resolve(lambda _email: "tenant_a", multi_tenant=True) == "tenant_a"


# Multi-tenant: every unresolved case is rejected, never the default schema.


def test_multi_tenant_missing_resolver_is_rejected() -> None:
    # Without the EE module, the noop lookup returns None.
    assert _resolve(lambda _email: None, multi_tenant=True) is None


@pytest.mark.parametrize("raw", ["", "not a schema", "Tenant-A", "../other"])
def test_multi_tenant_invalid_schema_is_rejected(raw: str) -> None:
    assert _resolve(lambda _email: raw, multi_tenant=True) is None


def test_multi_tenant_never_selects_the_default_schema() -> None:
    assert _resolve(lambda _email: DEFAULT, multi_tenant=True) is None


def test_multi_tenant_non_string_result_is_rejected() -> None:
    assert _resolve(lambda _email: 42, multi_tenant=True) is None  # type: ignore[return-value]


def test_lookup_errors_propagate_to_the_caller() -> None:
    def failing(_email: str) -> str | None:
        raise RuntimeError("ambiguous membership")

    with pytest.raises(RuntimeError, match="ambiguous membership"):
        _resolve(failing, multi_tenant=True)
