# HNYDAQD Test Matrix

Maps the intended security scenarios to the tests that actually exist.

Ringkasan status: CI-PROVEN berarti tes berjalan di CI. Itu tidak sama dengan bukti bahwa kontrol bekerja di Onyx yang berjalan. Pembuktian itu hanya datang dari runbook E2E yang belum dijalankan.

Status: **CI-PROVEN** (a test runs in CI), **PARTIAL** (tested in part, see note),
**NOT TESTED**. "Isolated" tests live in `backend/hnydaqd/tests/` and run without
Onyx. "In Onyx" tests live in `backend/hnydaqd/tests_onyx/` and run inside real
Onyx code in the `HNYDAQD Onyx Integration` workflow. No test runs a complete chat
on a live Onyx stack.

| Scenario | Status | Tests | Note |
|---|---|---|---|
| Authorized user retrieves permitted classification | CI-PROVEN | isolated: `test_owner_with_private_provider_sees_raw_secret`, `test_scientist_on_enterprise_safe_gets_confidential` | Gate level |
| Unauthorized user cannot retrieve protected classification | CI-PROVEN | isolated: `test_investor_on_private_provider_sees_only_internal_and_below`; in Onyx: `test_open_url_blocks_raw_secret_for_non_admin_even_on_private` | |
| Role comes from authentication, never from content or email text | CI-PROVEN | isolated: `test_email_substring_never_grants_scientist`, `test_scientist_requires_exact_verified_allowlist`; in Onyx: `test_real_onyx_user_roles` | |
| Search path: protected chunk removed before model context | PARTIAL | in Onyx: `test_search_tool_gate_*` | Calls the real gate method with a stand-in object; the full `SearchTool.search()` is not executed |
| Tool path: `open_url` cannot bypass the gate | CI-PROVEN | in Onyx: `test_open_url_*` | ACL and section building are stubbed |
| Agent / deep-research path | PARTIAL | none at agent level | Covered by construction: agents use the same tool instances (code reading) |
| Federated retrieval path | PARTIAL | isolated: `test_federated_chunk_*` | Chunks without trusted metadata are blocked; real federated retrieval is not executed |
| Multi-query / repeated queries cannot bypass disclosure limits | PARTIAL | isolated: `test_gate_budget_is_cumulative_across_calls` | Tested at gate level; a real multi-query SearchTool run is not |
| Spoofed classification from a connector | CI-PROVEN | isolated: `test_spoofed_public_becomes_raw_secret_after_strip`; in Onyx: `test_connector_runner_strips_untrusted_reserved_metadata`, `test_stripped_spoof_is_raw_secret_after_real_encoding` | |
| Classification survives index encoding | PARTIAL | in Onyx: `test_classification_survives_real_onyx_metadata_encoding` | Real Onyx encode/decode; a running OpenSearch is not used |
| User and project files respect provider ceiling | PARTIAL | isolated: `test_user_files.py` | Guard function tested; `prepare_chat_turn` not executed |
| External tools need a `tool` grant per destination | PARTIAL | isolated: `test_egress.py`, `test_tool_destination_policy.py`, `test_tool_constructor_gate_structure.py`, `test_destination_auth_api_structure.py` (source-level); PostgreSQL in CI: `hnydaqd/tests_onyx/test_destination_grants_postgres.py` (grant, expiry, revocation, tenant, audit, audit-failure, tool execution after committed and uncommitted revocation, MCP destination, restricted permission, last holder). Unit: `test_tool_egress_recheck.py`, `egress_double.py` | Real grant rows and real recheck; session factories redirected to the test session. Admin HTTP route authorization and migration downgrade are not covered in CI. Older files in `external_dependency_unit` are not run by any workflow |
| Output DLP: protected text cannot be echoed (answer stream) | CI-PROVEN | isolated: `test_output_dlp.py`; in Onyx: `test_renderer_redacts_protected_text_in_stream_and_saved_answer` | Verbatim only; paraphrase is not detected |
| Output DLP: sandbox text output, text files, coding-agent answer | PARTIAL | isolated: `test_artifact_dlp.py` | Scanner tested; `python_tool` / `coding_agent_tool` bodies not executed (import only) |
| Cumulative disclosure budget | CI-PROVEN | isolated: `test_windowed_ledger.py` | Defaults not calibrated |
| Audit records decisions without content | CI-PROVEN | isolated: audit assertions in the gate, ledger, DLP, egress tests | |
| Audit chain integrity, persistence, multi-process safety | CI-PROVEN | isolated: `test_audit_persistence.py` | |
| Audit tail truncation / rewrite detected via anchors | CI-PROVEN | isolated: `test_audit_anchor.py` | Needs the operator to create and store anchors |
| Revocation takes effect on the next request | CI-PROVEN | in Onyx: `test_revocation_takes_effect_on_the_next_request` | Environment allow-lists need a restart to change |
| Encryption at rest | NOT TESTED | `test_encryption*` covers the library only | Not applied to any data |
| Prompt injection from tool or document content | NOT TESTED | none | Contained structurally, not detected (see SD-013) |
| Sandbox network isolation | NOT TESTED | none | Enforced outside this repository |
| Complete chat on a live Onyx stack | NOT TESTED | none | Requires a Docker host. A runbook and tools exist (`E2E_RUNBOOK.md`, `scripts/hnydaqd_e2e/`, tools unit-tested in `test_e2e_tools.py`) but it has never been run |
| Privileged admin requests are audited with the acting user | PARTIAL | isolated: `test_admin_audit.py` (named actor and credential-hash fallback) | Middleware and the `request.state` hand-off were tested with FastAPI stand-ins; the real Onyx permission dependency was not exercised end to end |
| Webhook server exposes no unaudited event source | CI-PROVEN | isolated: `test_webhook_surface.py` | Guards the source list only; signature verification and body limit are not exercised with real requests |
| Patched Onyx files still carry their HNYDAQD hooks | CI-PROVEN | isolated: `test_patch_markers.py` | Source-text check only; it proves the hook text is present, not that the hook runs |
| Status API reports effective controls and audit counts | PARTIAL | isolated: `test_api_mount.py` | Counts cover only records still in memory (newest 10,000) |
| Admin search gate prevents RAW_SECRET leak (B1) | PARTIAL | isolated: structural; in Onyx: `test_admin_search_gate.py` | Structural tests pass; behavioral tests require full Onyx CI |
| Contextual RAG LLM egress gate (B2) | PARTIAL | isolated: structural; in Onyx: `test_contextual_rag_gate.py` | Structural tests pass; behavioral tests require full Onyx CI |
| Step-up re-authentication for bulk access | NOT TESTED | none | Not implemented; needs a decision on the verification method |
| HELD and DISCARDED never readable, whatever the session flag; NULL denied for provider context (SD-019) | PARTIAL | isolated: `test_legacy_release_state_enforcement.py`, `test_checkpoint_resume_gate.py`, `test_release_state.py`, `test_b4_destination_wiring.py` | Pure predicates and static wiring only. SQL read paths (`access.py`, `chat_search.py`, `chat.py` replay and Slack copy), `load_message_branch`, and the resume gate in `run_store.py` were not executed (no `sqlalchemy`, no PostgreSQL) |
| Slack copy keeps source provenance; Slack denies protected content of every class (SD-020) | PARTIAL | isolated: `test_sprint1c_slack_boundary.py` | Pure predicates and wiring only. `test_slack_response_copy.py` (DB) and the button path were not executed |
| Outbound Slack gate: ordinary, protected, RAW_SECRET, unknown origin, unauthorized destination (SD-021) | PARTIAL | isolated: `test_sprint2a_outbound_provenance.py` | Pure predicates and source order only. Slack bot send path and button path not executed. No database test |
| LLM egress gate: protected, RAW_SECRET, CONFIDENTIAL, INTERNAL, unknown class, untrusted provenance, blocking status, verified authorization, mismatched authorization, fallback, streaming before payload, context across threads, concurrency (SD-022) | PARTIAL | isolated: `test_sprint2b_llm_egress.py` | Pure decision, fake transport, context propagation, and source wiring only. No real provider call, no PostgreSQL. Embedding and other transports not covered |
| Accepted input source: missing or unrecognized metadata is UNKNOWN, never HUMAN; server HUMAN and AGENT kept; display and downgrade rules (SD-026) | PARTIAL | isolated: `test_sprint2e_input_source.py` | Pure helpers and source-level wiring only. `_accepted_inputs`, `write_response_items`, and replay not executed (no PostgreSQL, no `sqlalchemy`). Existing DB tests set explicit metadata and were not run |
| Chat turn trusted context: owner, tenant, protection, class, release, untrusted provenance, missing facts, subagent and restoration no-context, generator lifecycle, thread and concurrent streams (SD-024) | PARTIAL | isolated: `test_sprint2c_trusted_scope.py` | Pure derivation, fake provider generators, source wiring. `prepare_chat_turn` fact loading and `build_chat_agent` not executed (no PostgreSQL, no `sqlalchemy`). No real provider call |
| MCP credentials need a `credential` grant at RAW_SECRET; tool or OAuth grants never cover them | PARTIAL | in Onyx: `test_mcp_execution_postgres.py` (tool-only and PUBLIC-tool cases, credential revocation after construction, sandbox refusal), `test_mcp_api_outbound_postgres.py` (save credentials with tool-only grant), `test_oauth_destination_postgres.py` (bearer request to MCP resource needs credential) | Real PostgreSQL grant rows. The HTTP and SDK layers are real in the API and OAuth tests. Upstream MCP unit suites are not run by this workflow |
| Each OAuth metadata host needs its own grant before the request is sent | PARTIAL | in Onyx: `test_oauth_discovery_postgres.py` (refusal before the authorization server request; positive case with grants) | The HTTP layer is a recording `MockTransport` that stands in for remote servers. Real remote hosts are not used |
| OAuth endpoint identity ignores query and fragment; userinfo refused | CI-PROVEN | isolated: `test_oauth_endpoint_identity.py`; in Onyx: `test_oauth_destination_postgres.py::test_oauth_identity_ignores_query_and_fragment` | |
| Sandbox MCP gate: PUBLIC is no shortcut; credential injection needs a credential grant | PARTIAL | in Onyx: `test_mcp_execution_postgres.py::test_sandbox_refuses_tool_grant_without_credential_grant` | Resolver is run with the real gate and patched credential source |
| SSE OAuth refresh: denial ends the call; expired token is never a fallback; valid token used after a non-denial failure | PARTIAL | in Onyx: `test_mcp_execution_postgres.py::test_sse_refresh_outcome_never_falls_back_to_expired_token` | Refresh function is patched to raise. The denial itself is covered by the OAuth destination tests, not by this test |
| MCP HTTP clients do not follow redirects | PARTIAL | isolated: `test_mcp_ssrf.py::test_factory_uses_guard_transport` (attribute only); upstream: `test_mcp_oauth_discovery.py::test_redirect_from_metadata_stops_discovery_without_requesting_target` | The attribute check does not prove runtime behavior. The discovery test runs a real redirect response through the factory |
| MCP transport refuses credentials without a CREDENTIAL grant, before any connection opens | PARTIAL | upstream unit: `test_mcp_client_credential_gate.py` | Fails when the transport gate is removed. Not in a HNYDAQD workflow |
| Upstream MCP unit suite with explicit destination grants | PARTIAL | upstream unit: `backend/tests/unit/onyx/server/features/mcp/` (passed in CI probe run `53056882595`) | Grants come from a default-deny test double for the PostgreSQL lookup. Not in a HNYDAQD workflow |
| MIT public update drops MCP grant rows (`mcp_server__user`, `mcp_server__user_group`) | PARTIAL | external: `test_mcp_grant_reconciliation.py::test_public_update_in_mit_drops_stale_grant_rows` (fails without the fix in probe run `53059471529`, passes with it in `53059473766`) | Not in a HNYDAQD workflow. EE revival path is not tested |
| External MCP suite with real PostgreSQL grants | PARTIAL | external: `backend/tests/external_dependency_unit/server/features/mcp/` (48 passed, 1 failed in CI probe run `53056882595`) | `test_mcp_user_group_deletion.py` cannot import `ee.onyx`. `test_omitted_mcp_grant_dimensions_are_preserved` needs EE group logic |
| Migration downgrade refused while `credential` grants exist | CI-PROVEN | in Onyx: `test_migration_lifecycle_postgres.py` (two databases, alembic subprocess) | Runs in the Onyx integration job |

