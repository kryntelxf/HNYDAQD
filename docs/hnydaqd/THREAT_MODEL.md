# HNYDAQD Threat Model and Enforcement Matrix

Evidence levels: **WIRED** (called from the live Onyx path, unit-tested in
isolation, not yet run against a live Onyx), **LIBRARY ONLY** (tested, but not
called by Onyx), **OPEN** (not implemented). See README.md.

Core principle: the LLM is never the security boundary. Authorization and
classification happen before content reaches a model, tool, or provider.

## Enforcement matrix

| Control | Status | Onyx integration point | Known gap |
|---|---|---|---|
| Role from authenticated user (admin via Onyx permission; allow-lists, never email substrings) | WIRED | `identity/onyx_user.py`, used by the gates | Onyx permission call unverified at runtime |
| Retrieval gate: min(role clearance, every LLM provider ceiling) | WIRED | `SearchTool.search()` (covers chat, deep research, sub-agents, search API) | Chunks lacking trusted metadata are RAW_SECRET, so unmanaged corpora are blocked by default |
| Admin search retrieval gate (B1) | WIRED | `query_backend.py` `admin_search` | None |
| Contextual RAG LLM egress gate (B2) | WIRED | `indexing_pipeline.py` `add_document_summaries`, `add_chunk_summaries` | None |
| Indexed document open | WIRED | `OpenURLTool` indexed retrieval | none known |
| Chunk display API | WIRED | `/document/chunk-info` (role clearance only) | `document-size-info` returns token counts only, not gated |
| Decision model / selection LLM accounted as providers | WIRED | `SearchTool._apply_hnydaqd_gate` | Decision endpoint treated as EXTERNAL unless operator declares otherwise |
| User and project files | WIRED | `prepare_chat_turn()` guard, one decision per turn | One classification for all files; indexed user files have no HNYDAQD metadata |
| Tool egress (MCP, custom OpenAPI, web search, image gen, URL fetch) | WIRED | `tool_constructor` keeps a tool only with an active `tool` grant per destination (`onyx/tools/hnydaqd_tool_gate.py`). Web fetch and the web crawler have no fixed destination and are refused | No admin route for grants. Grants have no expiry. A revoked grant applies from the next turn. Sandbox tools (Python/Bash/coding agent) are kept by default because Onyx documents their sessions as network-restricted; that isolation lives in the separate code-interpreter service and is NOT verified here. `HNYDAQD_TREAT_SANDBOX_AS_EXTERNAL=true` removes them on private models |
| Index-time embedding and contextual-RAG provider check | WIRED | `embedder.py`, `policy/indexing.py` | Only on paths that call these hooks |
| Connector metadata spoofing (`hnydaqd.*` keys) | WIRED | `ConnectorRunner` strips keys except trusted file connector | Indexing paths not using `ConnectorRunner` unaudited |
| Output DLP: verbatim tripwire for RAW_SECRET content | WIRED | `MessageRenderer._append` + flush points; Python sandbox stdout/stderr and generated TEXT files (`python_tool.py`); coding-agent final answer (`coding_agent_tool.py`) | No paraphrase/translation/encoding detection; process-local; binary generated files (images, PDF, office), Slack, non-streaming APIs, and the code shown in tool calls are NOT scanned |
| Cumulative disclosure ledger (distinct docs/chunks per window) | WIRED | inside the retrieval gate | Process-local; defaults not calibrated; no step-up authorization |
| Hash-chained audit trail | WIRED (file persistence, opt-in via `HNYDAQD_AUDIT_FILE`) | `audit/sink.py` default sink; verifier `python -m hnydaqd.audit.verify` | Tamper-evident only. Tail truncation and rewrites ARE detectable if the operator periodically creates anchors (`python -m hnydaqd.audit.anchor`) and stores them off-host; that process is manual and not automated. No rotation; one chain per volume; memory-only when the variable is empty |
| Envelope encryption (AES-256-GCM) | LIBRARY ONLY | none | Not applied to any stored data; key not read from environment |
| Security status API and dashboard | LIBRARY ONLY | not mounted in Onyx | Unreachable in a stock deployment |
| Pattern-based output DLP (`dlp/output.py`) | LIBRARY ONLY | none | Generic patterns, false positives likely |
| Ingestion validation | PARTIAL | file connector and ingestion API | No malware scanning |

## Threats

| ID | Threat | Status | Basis |
|---|---|---|---|
| T-001 | Stolen credentials | PARTIAL | Onyx auth; gates still bound what a stolen low-role account can reach. No MFA in HNYDAQD. |
| T-002 | Compromised Owner | PARTIAL | RAW_SECRET only reaches private models; ledger and verbatim DLP limit bulk extraction. Owner is not exempt from them. |
| T-003 | Compromised Administrator | PARTIAL | Admin is OWNER unless `HNYDAQD_OWNER_EMAILS` narrows it. Every mutating request under /admin or /manage is audited (method, path, status, acting Onyx user id when authorization ran, otherwise a credential hash; no bodies). Audit chain is not immutable. |
| T-004 | Malicious insider (bulk reads) | PARTIAL | Windowed ledger is WIRED. Budgets multiply if several API replicas or workers run. |
| T-005 | Malicious document or tool result (prompt injection) | PARTIAL (structural containment only) | Authorization never depends on model output: roles come from authentication, classification from trusted metadata, and removed tools cannot be called. An injected instruction therefore cannot raise clearance, reclassify content, or reach tools that were removed. It CAN still steer the model's answers and use any tool left available. There is no content-level injection detection. MCP/tool-result handling code was not read line by line. |
| T-006 | Cumulative disclosure | PARTIAL | Windowed ledger is WIRED. Not calibrated; not shared across replicas. |
| T-007 | Compromised or hijacked agent/tool | PARTIAL | Egress guard removes external tools on sensitive models; sandbox output is scanned for verbatim protected text. Sandbox network isolation is claimed by Onyx but unverified here. The base compose runs the code-interpreter service as root with the host Docker socket mounted, so a sandbox escape would reach the host. |
| T-008 | Provider disclosure | PARTIAL | Provider ceilings enforced at retrieval, files, and embedding. Depends on correct operator provider lists. |
| T-009 | Export abuse | OPEN | Export events are not gated. |
| T-010 | Encryption failure or absence | OPEN | Library exists but protects no data. |
| T-011 | Role spoofing via email | MITIGATED in code | Substring roles removed; exact verified allow-lists only. |
| T-012 | Spoofed classification from a source system | PARTIAL | Reserved keys stripped for non-trusted connectors; retrieval requires managed marker. |
| T-013 | Exfiltration through tool arguments | PARTIAL | See egress row. |
| T-014 | Verbatim echo of RAW_SECRET in answers | PARTIAL | See output DLP row. |
| T-015 | Audit tampering or loss | PARTIAL | Hash chain detects edits and middle deletions. Off-host anchors detect tail truncation and consistent rewrites of anchored history, but only for history anchored before the attack and only if anchors are really kept off the audited host. Nothing automated creates or stores anchors yet. |

## Residual risks

- Paraphrase, translation, summarization, or encoding of protected content.
- Screen capture or manual copying by authorized users; collusion.
- Compromise of the host, the process memory, or the master key.
- Operator misconfiguration (for example listing an external provider as private).
- Everything marked "not audited" above.

## Slack outbound (SD-021)

- Threat: protected or `RAW_SECRET` content leaves through Slack. Entry points: regular bot answer, the
  SHOW_EVERYONE button. Mitigation: `slack_outbound_allowed` with no verified destination authorization,
  so both paths deny. Residual: the gate depends on the destination decision staying `False` until approved.
- Threat: a client sets provenance or classification. Mitigation: no request field exists. Residual: origin is not stored yet.

## LLM provider egress (SD-022)

- Threat: protected content reaches an LLM provider through chat, streaming, agent, tool, secondary, or fallback calls.
  Mitigation: one gate at the start of `LitellmLLM._completion`, with a per-request scope. No scope denies.
- Threat: a configured provider name is treated as approval. Mitigation: no verified store; environment is not authorization.
- Residual: other transports (embedding, image, rerank, voice, tools, sandbox) are not gated yet.

## Chat turn egress context (SD-024)

- Threat: a stale or foreign context reaches a provider stream. Mitigation: facts come from the session
  owner check and per-message history checks. Derivation requires identity, tenant, and owner match.
- Threat: a context stays active between yields and leaks into consumer code. Mitigation: the scope wraps
  only the factory and each `next()`. Lifecycle tests cover exceptions, early close, and cancellation.
- Threat: provenance is assumed. Mitigation: `provenance_trusted` is always `False` until an origin store
  is verified.
- Residual: the new user message stamp is a constant, not a read-back value. Subagents, restoration, and
  secondary flows deny. Database-backed loading is not yet executed.
