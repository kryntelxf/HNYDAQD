"""Tool-egress guard: keep sensitive context away from external tools.

Problem: once a turn runs on a provider that may receive content above
INTERNAL (private / enterprise-safe), that content can sit in the model context.
Any tool that sends data to a third party (MCP servers, custom OpenAPI tools,
web search, URL fetch, image generation) could then carry it out in its
arguments. Prompt injection makes this a realistic exfiltration path.

Rule (stateless, no per-turn taint tracking):
  If the turn's LLM may hold more than INTERNAL, external tools are removed
  from that turn unless the operator explicitly acknowledges the risk with
  HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM=true.

This is deliberately blunt and conservative; per-tool allow-lists are a later
refinement. No Onyx imports: unit-testable in isolation.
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

ALLOW_EXTERNAL_TOOLS_ENV = "HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM"

# In-code Onyx tools that send data to third parties. MCP servers and custom
# OpenAPI tools are identified by the caller (they are not classes).
EXTERNAL_IN_CODE_TOOL_NAMES = frozenset({"ImageGenerationTool", "WebSearchTool"})

# Sandbox tools. Onyx documents their sessions as network-restricted, but that
# isolation is enforced in the separate code-interpreter service, which this
# repository cannot verify. Operators who do not accept that can opt in to
# treating them as external with HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL=true.
SANDBOX_TOOL_NAMES = frozenset({"PythonTool", "BashTool", "CodingAgentTool"})
SANDBOX_AS_EXTERNAL_ENV = "HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL"


def external_in_code_tool_names() -> frozenset[str]:
    """Built-in tools to remove when external tools are blocked."""
    if os.environ.get(SANDBOX_AS_EXTERNAL_ENV, "").strip().lower() == "true":
        return EXTERNAL_IN_CODE_TOOL_NAMES | SANDBOX_TOOL_NAMES
    return EXTERNAL_IN_CODE_TOOL_NAMES


# Tool-egress decision, kept identical to the pre-Sprint-2P rule. A drop in the
# LLM trust ceiling must not relax tool removal. These lists only RESTRICT. They
# never grant PRIVATE and never raise a ceiling.
_PRE_2P_RESTRICTED_LLM_NAMES = frozenset({"ollama", "ollama_chat", "lm_studio"})
_PRIVATE_LABEL_ENV = "HNYDAQD_PRIVATE_LLM_PROVIDERS"
_ENTERPRISE_SAFE_LABEL_ENV = "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS"


def _configured_names(name: str) -> frozenset[str]:
    raw = os.environ.get(name, "")
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def tool_egress_ceiling(llm_provider: str) -> ClassificationLevel:
    """Ceiling that decides tool removal. It is never below the pre-2P decision."""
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


def _acknowledged() -> bool:
    return os.environ.get(ALLOW_EXTERNAL_TOOLS_ENV, "").strip().lower() == "true"


def external_tools_blocked(*, user_id: str, llm_provider: str) -> bool:
    """True when external tools must be removed from a turn on this provider."""
    mode = gate_mode()
    if mode == MODE_OFF:
        return False

    ceiling = tool_egress_ceiling(llm_provider)
    if CLASSIFICATION_RANK[ceiling] <= CLASSIFICATION_RANK[ClassificationLevel.INTERNAL]:
        return False  # model can never hold sensitive context
    if _acknowledged():
        return False

    default_audit_sink.record(
        event_type=AuditEventType.ACCESS_DENIED,
        actor_id=user_id,
        details={
            "purpose": "external_tool_egress",
            "mode": mode,
            "enforced": mode == MODE_ENFORCE,
            "provider": llm_provider,
            "provider_ceiling": ceiling.value,
        },
    )
    logger.warning(
        "HNYDAQD egress guard (%s): external tools %s for provider %s (ceiling %s)",
        mode,
        "removed" if mode == MODE_ENFORCE else "would be removed",
        llm_provider,
        ceiling.value,
    )
    return mode == MODE_ENFORCE


def tool_removed_by_egress_guard(blocked: bool, tool_name: str) -> bool:
    """Fail-closed: when external tools are blocked for this turn, the
    tool is removed.
    The name is accepted so the call sites stay readable. It does not
    relax the decision.
    """
    return blocked
