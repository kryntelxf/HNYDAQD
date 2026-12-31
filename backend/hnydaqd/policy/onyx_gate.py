"""Thin Onyx-facing helpers around the retrieval gate.

Keeps the Onyx call sites to one line each. Onyx objects are only duck-typed
here (user.id, llm.config.model_provider); nothing from Onyx is imported.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any, TypeVar

from hnydaqd.identity.onyx_user import resolve_hnydaqd_role
from hnydaqd.policy.client_identity import (
    CLIENT_MCP,
    MCP_CLIENT_PROVIDER,
    client_provider,
)
from hnydaqd.policy.retrieval import gate_retrieved_chunks

__all__ = ["CLIENT_HEADER", "CLIENT_MCP", "MCP_CLIENT_PROVIDER", "client_providers"]

T = TypeVar("T")

# Token for the search "decision model" (a hosted ranking API). Treated as an
# EXTERNAL provider unless the operator lists it in HNYDAQD_PRIVATE_LLM_PROVIDERS.
DECISION_MODEL_PROVIDER = "decision_model"
UNKNOWN_PROVIDER = "unknown"

# Search results returned through Onyx's own MCP server go to the CLIENT's model,
# which is outside the boundary. The MCP server marks its calls with this header;
# the search API then treats the result as bound for that external model.
# A caller can only make itself stricter by sending the header, never looser.
CLIENT_HEADER = "X-HNYDAQD-Client"


def llm_provider_name(llm: Any) -> str:
    """Provider name of an Onyx LLM; unknown => EXTERNAL (fail closed)."""
    try:
        name = llm.config.model_provider
        return str(name) if name else UNKNOWN_PROVIDER
    except Exception:  # noqa: BLE001
        return UNKNOWN_PROVIDER


def client_providers(client: str | None) -> list[str]:
    """Extra provider tokens for a search whose result leaves for a client model."""
    provider = client_provider(client)
    return [provider] if provider is not None else []


def gate_chunks_for_user(
    chunks: Sequence[T],
    *,
    user: Any,
    llm_providers: Iterable[str],
    purpose: str,
) -> list[T]:
    """Return only the chunks this user may expose to ALL given providers.

    Pass an empty provider list for direct display to the user (no LLM).
    """
    user_id = getattr(user, "id", None)
    decision = gate_retrieved_chunks(
        chunks,
        user_id=str(user_id) if user_id else "anonymous",
        user_role=resolve_hnydaqd_role(user),
        llm_providers=llm_providers,
        purpose=purpose,
    )
    return decision.allowed
