"""Tool-egress guard: send data to external tools only with destination authorization.

Problem: a turn's model may hold content above INTERNAL. An external tool (MCP
server, custom OpenAPI tool, web search, image generation, URL fetch) can carry
that content out in its arguments. Prompt injection makes this a real path.

Rule (per tool, per destination):
  An external tool is kept in the turn only when its destination has an active
  TOOL grant, and the turn's ceiling fits that grant and the tool clearance.
  Provider names and labels never grant. A missing destination, a missing or
  revoked grant, a refused audit write, or an unknown provider removes the tool.
  Only the ceiling input comes from the provider. A ceiling never grants access.

This module holds the pure decision. The DB lookup and audit live in
onyx.db.hnydaqd_connector_trust.check_tool_destination.
"""

from __future__ import annotations

import logging
import os

from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import default_audit_sink
from hnydaqd.config import CLASSIFICATION_RANK, ClassificationLevel
from hnydaqd.policy.client_identity import FIXED_CLIENT_CEILINGS
from hnydaqd.policy.retrieval import MODE_ENFORCE, MODE_OFF, gate_mode, provider_ceiling

logger = logging.getLogger(__name__)

# In-code Onyx tools that send data to third parties. MCP servers and custom
# OpenAPI tools are identified by the caller (they are not classes).
EXTERNAL_IN_CODE_TOOL_NAMES = frozenset({"ImageGenerationTool", "WebSearchTool"})

# Sandbox tools. Onyx documents their sessions as network-restricted, but that
# isolation is enforced in the separate code-interpreter service, which this
# repository cannot verify. Operators who do not accept that can opt in to
# treating them as external with HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL=true. They then
# have no fixed destination, so they are refused.
SANDBOX_TOOL_NAMES = frozenset({"PythonTool", "BashTool", "CodingAgentTool"})
SANDBOX_AS_EXTERNAL_ENV = "HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL"


def external_in_code_tool_names() -> frozenset[str]:
    """Built-in tools to check as external when they run."""
    if os.environ.get(SANDBOX_AS_EXTERNAL_ENV, "").strip().lower() == "true":
        return EXTERNAL_IN_CODE_TOOL_NAMES | SANDBOX_TOOL_NAMES
    return EXTERNAL_IN_CODE_TOOL_NAMES


# Pre-2P names that were PRIVATE. Their tools stay removed. These lists only
# RESTRICT the ceiling input. They never grant PRIVATE and never raise a ceiling.
_PRE_2P_RESTRICTED_LLM_NAMES = frozenset({"ollama", "ollama_chat", "lm_studio"})
_PRIVATE_LABEL_ENV = "HNYDAQD_PRIVATE_LLM_PROVIDERS"
_ENTERPRISE_SAFE_LABEL_ENV = "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS"


def _configured_names(name: str) -> frozenset[str]:
    raw = os.environ.get(name, "")
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def tool_egress_ceiling(llm_provider: str) -> ClassificationLevel:
    """Level the turn may hold. It only ever restricts. It never grants."""
    normalized = llm_provider.strip().lower()
    fixed = FIXED_CLIENT_CEILINGS.get(llm_provider)
    if fixed is not None:
        return fixed
    ceiling = provider_ceiling(llm_provider)
    restricted = ceiling
    if normalized in _PRE_2P_RESTRICTED_LLM_NAMES or normalized in _configured_names(
        _PRIVATE_LABEL_ENV
    ):
        restricted = ClassificationLevel.RAW_SECRET
    elif normalized in _configured_names(_ENTERPRISE_SAFE_LABEL_ENV):
        restricted = ClassificationLevel.CONFIDENTIAL
    if CLASSIFICATION_RANK[restricted] > CLASSIFICATION_RANK[ceiling]:
        return restricted
    return ceiling


def external_tool_blocked(
    *,
    user_id: str,
    llm_provider: str,
    tool_label: str,
    authorized: bool | None,
) -> bool:
    """True when this external tool must be removed from the turn.

    authorized: True when an active TOOL grant covers the destination and level.
    False when the check refused. None when the check or its audit failed. None
    always removes the tool, so an audit failure fails closed, even in audit mode.
    """
    mode = gate_mode()
    if mode == MODE_OFF:
        return False
    if authorized is True:
        return False
    if authorized is None:
        logger.error(
            "HNYDAQD tool egress: destination check failed for %s; tool removed",
            tool_label,
        )
        return True

    default_audit_sink.record(
        event_type=AuditEventType.ACCESS_DENIED,
        actor_id=user_id,
        details={
            "purpose": "external_tool_egress",
            "mode": mode,
            "enforced": mode == MODE_ENFORCE,
            "tool": tool_label,
            "provider": llm_provider,
            "provider_ceiling": tool_egress_ceiling(llm_provider).value,
        },
    )
    logger.warning(
        "HNYDAQD egress guard (%s): external tool %s %s for provider %s",
        mode,
        tool_label,
        "removed" if mode == MODE_ENFORCE else "would be removed",
        llm_provider,
    )
    return mode == MODE_ENFORCE
