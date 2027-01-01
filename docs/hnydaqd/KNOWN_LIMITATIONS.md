# HNYDAQD Known Limitations

For acquirers and auditors. This lists what is not done and what is not proven.

## Milestone 1: runtime proof of the security status API (COMPLETE, scoped)

Scope: `GET /hnydaqd/status` on the real `get_application()`, and the
authentication and authorization path that protects it. This is not a claim
about the whole product.

- Base: `0d71f24` (origin/main).
- Branch: `dev/hnydaqd-milestone1-status-api-runtime`. No pull request, no merge.
- Test implementation commit: `85b4732`.
- Mutation workflow commit: `06dd62f` (adds mutation steps only; no production
  code change).
- Run `52100568550` (SHA `0d8fd94`): failed in cleanup, before V1-V3 assertions
  ran. Fixed in `85b4732`.
- Run `52101319857` (SHA `85b4732`): success. T0-T6 and V1-V3 passed.
- Run `52103356218` (SHA `06dd62f`, `mount_mutation=remove-mount`): failure,
  expected. Normal steps passed.
- Run `52104191893` (SHA `06dd62f`, default `none`): success. Positive control.
  Mutation steps skipped.

Evidence, in CI with PostgreSQL 15 (Alembic-migrated) and Redis 7.4 on loopback:

- V1: admin valid bearer token returns 200 and the expected schema.
- V2: non-admin valid bearer token returns 403 with `INSUFFICIENT_PERMISSIONS`.
- V3: the same admin token, after revoke, returns 403 with `SESSION_TERMINATED`.
  Redis state changes from SESSION to TERMINATED.
- T3: anonymous and malformed bearer requests are refused by real authentication.
- Dependency overrides: V1, V2, V3, and T3 use none (`override_count == 0`).
  T2, T4, T5, and T6 override `current_user` to set the identity. T1 mount
  failure injects an error into `_admin_dependency`.
- Mutation: removing the `mount_hnydaqd_api` call in the runner checkout only
  (not committed) makes these tests fail. T1 control: `route_count` 0, expected
  1. T1 mount: `error_log_calls` 0, expected 1. T5 and T6: `identity_calls` 0,
  expected 1. T5 and T6 stopped before the status assertion, so their HTTP status
  was not observed.
- Positive control: the same commit without mutation passes all tests.
- `tests_onyx`: 78 passed, 19 skipped. The skip count matches the baseline run
  `52097950014`.

Not proven by Milestone 1:

- Production security, encryption at rest, DLP, and multi-replica state.
- Mount behavior for routes other than the status API.
- The 19 skipped tests in `tests_onyx` were not analysed.
- Load and concurrency behavior of the authentication path.
- Schema mismatch: the model declares `ON DELETE CASCADE` on
  `user__user_group.user_id`, but migration `a570b80a5f20` does not. Test
  cleanup removes memberships first. Production delete does the same
  (`onyx/db/users.py`). Not fixed here.
- The admin audit record for the status API was not verified by this milestone.

Separate open issue (not fixed, cause not investigated):

- The upstream informational step reports 11 failed and 2392 passed. The same
  11 test IDs appear in runs `52101319857`, `52103356218`, and `52104191893`.
  They are in `backend/tests/unit/onyx/indexing/`: 3 in `test_embedder.py` and
  8 in `test_indexing_pipeline.py`. One observed error reads
  `Provider EXTERNAL tidak boleh menerima data RAW_SECRET`. This milestone does
  not assume they share a cause with Milestone 1.

## Not proven

- **Limited runtime proof against Onyx.** The security status API and its
  authentication path are proven against the real Onyx app (see Milestone 1).
  Other Onyx integration points (SearchTool, OpenURLTool, tool constructor,
  renderer, connector runner, embedder, chat turn preparation, chunk-info API)
  are not covered by that proof. Their coverage by `tests_onyx/` was not
  re-audited for this change.
- **Index metadata roundtrip** (`hnydaqd.*` keys surviving storage and retrieval).
  Onyx's own encode/decode functions are exercised in CI (`tests_onyx`), and code
  reading shows the OpenSearch search excludes only vector fields from `_source`
  and maps `metadata_list` as a plain keyword array, so metadata should return
  unchanged. A test against a running OpenSearch is NOT done. Failure mode is
  fail-closed (content blocked), not a leak.
- **Onyx permission call** used to detect admins has not been run in a live
  instance. If it fails, users are demoted to INVESTOR, never promoted.
- Defaults of the disclosure ledger (50 documents, 500 chunks per hour) are
  guesses, not calibrated.

## Not implemented

- **Encryption is not applied.** `encryption/envelope.py` is a tested library;
  nothing in Onyx calls it and `HNYDAQD_MASTER_KEY` is not read.
- **Audit immutability.** Audit can be persisted to an append-only hash-chained
  file (`HNYDAQD_AUDIT_FILE`). That is tamper-EVIDENT, not tamper-proof. Anchoring
  tooling exists (`python -m hnydaqd.audit.anchor create|check`) and detects tail
  truncation and rewrites of anchored history, but creating anchors and storing
  them off the audited host is a MANUAL operator process; nothing schedules it.
  Activity after the latest anchor is not protected against truncation. WORM
  storage, file rotation, and a single chain across services are not done. If
  the variable is empty, audit is memory-only and lost on restart.
- **Shared state across replicas.** Ledger and DLP registry are process-local.
  The default compose runs one uvicorn process in `api_server`, and chat turns
  run as threads in that process, so they are consistent there. Running several
  API replicas or uvicorn workers splits the state: ledger budgets multiply and
  the DLP registry may miss content retrieved by another replica. Shared storage
  is not implemented.
- **Security status dashboard UI** is not implemented. The status API is mounted
  in Onyx, admin-only (see Milestone 1). No dashboard is covered by that proof.
- **MFA/SSO** beyond what Onyx provides; KMS/HSM; malware scanning on ingestion;
  per-tenant key separation; export gating; step-up authorization; anomaly
  detection.
- **Per-tool egress allow-lists.** The egress guard is a single global switch.
- **Paraphrase-resistant DLP.** Output DLP catches verbatim runs of 6+ words only.

## Not audited

- **Admin audit names the user only when authorization ran.** Requests rejected
  before the permission dependency are recorded with a credential hash instead
  (`hnydaqd/audit/admin_actions.py`). A named actor is the Onyx user id, so this
  record links to the account but not to a person's identity outside Onyx.
- **Sandbox isolation.** Configuration is verified by reading code and compose files.
  No runtime isolation test has been run. Three components are separate:
  - Craft per-user sandbox containers (`build_container_create_kwargs` in
    `backend/onyx/server/features/build/sandbox/docker/docker_sandbox_manager.py`).
    They do not mount the Docker socket. They set `cap_drop=ALL`,
    `no-new-privileges`, and `privileged=False`. They have no host bind mounts.
    In proxy mode, init runs as root and then drops to UID 1000.
  - Docker socket on control-plane services. The craft overlay
    (`deployment/docker_compose/docker-compose.craft.yml`) mounts the host Docker socket
    into `api_server`, `background`, and `sandbox-proxy`. The compose file states that this
    is root-equivalent on the host. The `sandbox-proxy` mount is read-only, but a read-only
    bind does not restrict Docker API calls over a socket. `sandbox-proxy` sits on the
    sandbox bridge, and sandboxes send their egress traffic to it. A flaw in its request
    handling would therefore be a path from sandbox code to the host. No such flaw is
    confirmed, and no exploit was run.
  - Code-interpreter service. The base compose (`deployment/docker_compose/docker-compose.yml`,
    service `code-interpreter`) runs as `root` and mounts the host Docker socket for the
    `docker-out-of-docker` mode. The service is not on the sandbox bridge. The base and prod
    compose files publish no port. The dev file publishes port 8000. The Python client
    (`code_interpreter_client.py`) sends no authentication header. Whether the service
    enforces authentication, and which network peers can reach it, is not verified here.
- MCP/tool-result handling was assessed architecturally (authorization never
  depends on model output), not by reading every result-handling code path.
  There is no content-level prompt-injection detection.
- Output surfaces still uncovered: binary files generated by the sandbox, the
  code text shown in tool-call displays, Slack bot, non-streaming APIs. The
  coding-agent final answer is now scanned where it is created.
- Queued or resumed turns: whether they rebuild tools through the guarded path.
- Knowledge-graph tool internals.
- Indexing paths that bypass `ConnectorRunner`.

## Behavior operators must know

- Default is fail-closed. Documents without trusted HNYDAQD metadata are
  RAW_SECRET, so an unmanaged Onyx corpus is hidden from the model by default.
- User/project files default to CONFIDENTIAL, so turns with files are rejected on
  external providers until the operator changes the classification or provider.
- External tools need an active `tool` destination grant. The former operator
  acknowledgement, `HNYDAQD_ALLOW_EXTERNAL_TOOLS_ON_PRIVATE_LLM`, no longer has
  effect. Each grant has a required expiry. An expired, revoked, or other-tenant
  grant is denied. The gate runs again right before each external request, so a
  revocation affects a tool built earlier in the turn. Web fetch has no fixed
  destination, so it is refused. Web search uses only its fixed search endpoint and
  returns snippets. The dynamic crawler content path is refused, with no fallback.
- Authorization point: the recheck reads the grant in its own statement. A revocation
  that commits before that statement starts is denied. A revocation that has not
  committed is not seen, so that execution is allowed. A request that passed the
  recheck before the revocation commits is not stopped. The recheck does not hold a
  transaction open across the external call. The residual window is therefore between
  the recheck and the send. Closing it needs a lock held across the request, which
  this design does not use. The PostgreSQL test
  `test_uncommitted_revocation_does_not_affect_check` documents this point.
- `HNYDAQD_RETRIEVAL_GATE=off` turns off both the construction gate and the
  execution-time recheck. The default is `enforce`, and an unknown value is
  `enforce`. `audit` logs and does not block.
- The `tool` grant API is `POST /hnydaqd/destination-authorizations` and
  `POST /hnydaqd/destination-authorizations/revoke`. It requires
  `HNYDAQD_DESTINATION_AUTH_MANAGE`, with no admin-panel or superuser bypass. It has no
  list route. Its PostgreSQL grant tests run in CI only from `backend/hnydaqd/tests_onyx/test_destination_grants_postgres.py`. The older files in `external_dependency_unit` are not run by any workflow.
- The Alembic chain had two heads at `66c30a3`. A merge revision
  (`e8b3c1a04d27`) joins them. Upgrade, downgrade, and upgrade on PostgreSQL have not
  run here.
- Use `HNYDAQD_RETRIEVAL_GATE=audit` to observe impact before enforcing.

## Remediasi dan Risiko Terbuka (B1 & B2)

- **Remediasi B1 (Admin Search):** Gate `gate_chunks_for_user` telah ditambahkan sebelum `SearchDoc.from_chunks_or_sections`. Ini memastikan admin non-OWNER tidak melihat `RAW_SECRET`.
- **Remediasi B2 (Contextual RAG):** Guard `_enforce_contextual_rag_policy` telah ditambahkan di `add_document_summaries` dan `add_chunk_summaries` untuk mencegah pengiriman dokumen ke provider yang tidak diizinkan.
- **Risiko Terbuka:** 
  1. Image summarization (`file_processing/image_summarization.py`) belum diguard.
  2. Federated Slack (`slack_search_utils.py`) belum diguard.
  3. Dokumen yang ditolak pada B2 akan gagal dan dicoba ulang (fail-closed), yang bisa menambah antrean gagal jika deployment belum memakai provider private.
  4. Tes perilaku (behavioral tests) di `tests_onyx/` berjalan di CI dengan PostgreSQL dan Redis. Run `52101319857` dan `52104191893`: 78 passed, 19 skipped, 0 failed. Ini tidak berarti seluruh sistem Onyx sudah diuji secara live.

## Legacy message release state (SD-019)

- Legacy rows: `protected_context=False` comes from the migration default. Production code never
  writes `False`. No historical signal proves a row is non-protected. The predicates treat these
  rows as unprotected only for compatibility. They are not verified non-protected.
- `NULL` release status denies in provider context, checkpoint resume, and external destinations,
  in every session. Owner policy: no authorization proves that unclassified history may reach a model.
  Effect: legacy unprotected sessions cannot continue an old branch, and auto-naming falls back to the
  default name for them. Data is not backfilled and not changed.
- `NULL` stays visible to the owner in a non-protected session (replay, search, file access). It is
  never treated as `RELEASED`.
- Legacy sessions skip the protected-session history check. The checks in SD-019 still apply to
  `HELD`, `DISCARDED`, and `NULL` content in those sessions.
- Database paths (`load_message_branch`, `read_resume_protection__no_commit`, the resume gate in
  `run_store.py`) were not executed here. The required `sqlalchemy` package is missing.
- `continuation_readable` exists only in an uncommitted worktree change. It is not in HEAD.
  The HEAD equivalent is `history_readable`.
- `hnydaqd/policy/release_state.py` fails `ruff format --check` at HEAD, in `child_output_readable`.
  This change does not reformat unrelated lines.

## What this means for acquisition

A buyer receives a working, unit-tested security design with real integration
points in Onyx, and a documented list of unproven areas. It should not be
described as production-ready or audited. Recommended pre-transfer work:
an Onyx integration test job, persistent audit storage, shared ledger/DLP state,
encryption wiring with a KMS, and an independent security review.

## Release state: production writers and image files (SD-020)

- No production code writes `HELD` or `DISCARDED`. The predicates enforce them, but no current
  write produces them. Release enforcement for those values is not exercised by real data yet.
- Generated image files (`CHAT_IMAGE_GEN`) carry only `chat_session_id` in their metadata. The
  image branch of `user_can_access_chat_file` checks the session, not the message. A file cannot
  be tied to a `HELD` or `DISCARDED` message, because no link exists. A `PUBLIC` unprotected share
  exposes such a file by id. This is not a proven bypass, because no `HELD` writer exists. Fixing it
  needs a message link in the schema.
- Slack button sends are denied for all content (SD-021).

## Slack outbound and provenance (SD-021)

- Slack answers are not delivered by the bot, and the button denies, until a verified destination authorization exists.
- `RAW_SECRET` is a default stamp on every new message. It does not show actual sensitivity.
- Origin is not stored. The origin column design exists, but no migration is created or run.
- No session is verified non-protected. The ordinary-content path in `slack_outbound_allowed` cannot be reached in production today.
- Provider transmission of protected content is not covered by this gate. It is outside this sprint.

## LLM provider egress (SD-022)

- Production chat LLM calls now carry a per-call context (SD-024), but they still deny: provenance is never
  trusted, because no origin store exists, and protected sessions have no provider authorization.
- Secondary LLM flows, subagents, and the restoration path have no context and deny.
- Environment variables that name providers are not authorization. No verified authorization store exists.
- Embedding, image generation, rerank, voice, web search, MCP and custom tools, sandbox, webhook, and
  Slack federated search are not covered by this gate.
- Onyx tests that call the LLM class without a scope now deny. Not run here.

## Chat turn egress context (SD-024)

- The chat turn derives trusted facts, but no chat LLM call passes the gate yet. `provenance_trusted` is
  always `False`. No origin store exists, and SD-023 is design only.
- The new user message is stamped from constants, not read back from the database.
- Subagents, restoration, and secondary flows deny. Their use needs a separate purpose and evidence.
- Database-backed fact loading was not executed here.

## Message provenance (SD-025)

- No trusted origin exists for ordinary human chat messages. Ordinary LLM calls stay denied.
- Fixed in SD-026: `_accepted_inputs` no longer records a message without `InputMessageMetadata` as
  HUMAN. Stored HUMAN fallback rows from before the fix are not backfilled and remain a false claim.
- `SendMessageRequest.origin` is client-supplied. It must not be used as trust.
- Every stored row is RAW_SECRET and every session is protected by default. Ordinary chat cannot pass
  the class gate even with a provenance source.

## Input source rollout (SD-026)

- The fix stops false HUMAN attribution. It does not establish message provenance, and it does not
  restore LLM functionality.
- Deploy every instance to a version with `InputSource.UNKNOWN` together. Old readers fail on
  stored "unknown" values.

## Provider trust and local model boundary (provider track)

Scope: the LLM and embedding trust classes, the local embedding endpoint check,
and the trust-mutation lock protocol. This is not a claim about the whole product.

- Verified by pure tests only (no PostgreSQL, no listener, no Docker): the
  endpoint allowlist, label and name refusals, the no-redirect transport, and the
  AST placement checks. The pure suite passes; these checks do not prove runtime
  behavior.
- Not executed here: PostgreSQL authorization tests, the revocation race test,
  the real HTTP listener tests, the document-boundary tests, and migration
  upgrade, downgrade, and upgrade. They require PostgreSQL and Docker.
- The endpoint check does not prove network isolation. Isolation is a deployment
  responsibility (see DEPLOYMENT.md).
- No LLM path is verified as local. Every LLM provider is EXTERNAL until a
  verification mechanism exists and is tested at runtime.
- Enterprise-safe LLM labels no longer raise the retrieval ceiling. A grant-aware
  retrieval path is not implemented.
- The global `require_permission` path still admits `FULL_ADMIN_PANEL_ACCESS`
  holders. HNYDAQD permissions avoid that path, but the global function is not
  changed.
- A restricted-permission route check can be stale between the check and the
  handler. The route guard is not authoritative for mutations; the mutations
  re-check under the guard lock.

## MCP execution gate (MIT)

Scope: which users may run an MCP server in MIT, and what the setup and status paths
do. This section does not cover provider trust or the OAuth destination model.

- Two checks, kept apart:
  - Visibility (`user_can_access_mcp_server`, `_add_mcp_server_access_filter`) decides
    who sees, lists, or attaches a server.
  - Execution (`user_can_execute_mcp_server`, `_add_mcp_server_execution_filter`) decides
    who may build a tool, run a call, receive credentials, or set up the server.
  A user who can see a server can still be denied execution.
- EE returns the access filter for execution. MIT admits only public servers for
  execution, to every user, admins included. A restricted server stays visible to its
  grantees in MIT, but it cannot run.
- The edition test `is_ee_version()` checks code presence. It is not a license check.
- The setup gate `_ensure_mcp_setup_policy` runs in MIT before outbound traffic or
  credential changes. It runs at six points:
  - admin OAuth discovery (`_get_authorized_discovery_url`, route `/admin/mcp/oauth/discover`);
  - connect (`_connect_oauth`);
  - OAuth callback (`process_oauth_callback`), after the one-time attempt is consumed and
    before the code exchange;
  - tool discovery (`_discover_mcp_server_tools`);
  - credential save (`save_user_credentials`);
  - setup validation for an existing server (`_validate_mcp_setup`).
  In EE the gate returns at once.
- Baseline already denied setup of existing private servers in MIT, with `EE_REQUIRED` or
  `INSUFFICIENT_PERMISSIONS`. The gate adds a second denial on those paths. Fail-before
  evidence exists only for the OAuth callback and admin discovery. The baseline completed
  the callback and awaited discovery for a private server. Credential save has no
  fail-before evidence. The baseline failed earlier, at request parsing.
- Metadata redaction: `_redact_private_connection_details` clears the OAuth endpoints,
  scopes, auth parameters, setup mode, user credentials, and admin credentials of a
  non-public server. It applies to callers who are neither the owner nor an admin. It runs
  in every edition.
- `policy_blocked` is a separate API field. It is true when the caller cannot execute the
  server. It does not change the stored connection status. The chat status
  (`getMcpChatStatus`) returns `policy_blocked` before the other states. The prompt picker
  omits blocked servers for empty and non-empty queries.
- Evidence, all for head `e276391` on `hnydaqd/sprint-2p-execution-gate` (24 commits on
  `88e520e`, from `7f01dae` to `e276391`):
  - Integration log `ci_integ_e276391.txt`: HNYDAQD tests in real Onyx code show 247 passed,
    19 skipped, and 1 deselected. The renderer regression shows 79 passed. Upstream unit
    suites that touch the patched modules show 2384 passed (informational).
  - Downgrade probe file `test_mcp_downgrade_execution_postgres.py`: 19 of 19 passed in the
    same log.
  - Jest log `ci_jest_e276391.txt`: 411 suites and 4704 tests passed.
  - Fail-before: probe branch `hnydaqd/tmp-downgrade-execution-tests`, run `53077254320`
    (commit `ef6a225`, base `88e520e`). Sixteen of 19 tests failed. Four test groups failed
    for each principal (direct, group, owner, admin): execution denial, tool build, sandbox
    credentials, and Craft config. The three guard tests passed.
  - The evidence index does not record the run ID for the `e276391` integration job.
- Not proven by this section:
  - The revocation race (see the revocation guarantee below, and B6).
  - EE behavior of the gate. The `ee_only` tests are deselected in MIT. No EE run was done.
  - Frontend lint, format, and type-coverage checks. No local or CI run covers them
    (see PROJECT_STATUS).
  - Translation quality of the seven new locale keys. A native speaker has not reviewed them.
    `tools/i18n/check_copy_changes.py` passed against `88e520e`.

## MCP credentials and OAuth destinations

- Credentials are RAW_SECRET. This covers MCP API keys, configured headers, OAuth
  access tokens, refresh tokens, and client secrets. A grant needs purpose
  `credential` at RAW_SECRET for an MCP server, or purpose `oauth` at RAW_SECRET for an
  OAuth endpoint. A `tool` or `oauth` grant never covers a credential. A `tool` grant
  never covers an OAuth credential.
- Each OAuth endpoint needs its own grant. This includes discovery, protected
  resource metadata, authorization server metadata, registration, token, and refresh
  URLs. A grant on the MCP server does not cover a host named in metadata.
- The OAuth endpoint identity is scheme, host, port, and path. Query and fragment are
  not part of it. A URL with userinfo is refused. Admins grant that identity.
- MCP HTTP clients do not follow redirects. A redirect target would skip the destination
  check. An MCP server that answers with a redirect must be configured at its final URL.
- The sandbox MCP gate uses purpose `tool` at INTERNAL. A grant at PUBLIC does not
  authorize sandbox traffic. Credential injection also needs purpose `credential`.
- An SSE tool refreshes its OAuth token before the call. A denied refresh ends the
  call. A token that is still valid may be sent when refresh fails for another reason.
  An expired token is never sent as a fallback.
- Migration `a9c2e7f41b06` widens the purpose check to include `credential`. Its
  downgrade stops while any `credential` grant exists.
- Existing MCP servers need `credential` grants before their tools run again. This is
  an operational change. Tools without the grant are left out of the turn.
- Remaining gap: a grant can be revoked between the last check and the first byte
  sent. The check runs immediately before each send, so the window is small. It is
  not zero.
- Remaining gap: the credential check is per server URL. Two servers on one host with
  different paths need separate grants.
- Upstream MCP unit tests (`backend/tests/unit/onyx/server/features/mcp/`) and external
  MCP tests (`backend/tests/external_dependency_unit/server/features/mcp/`) are not in
  any HNYDAQD workflow. A CI probe ran them on a temporary branch with the same tests.
  In CI probe run `53056882595` (branch `hnydaqd/tmp-validate-f1363a7`, SHA `bbbec13`):
  the upstream unit probe passed. The external probe passed 48 tests and failed 1.
  Limitations:
  - `test_mcp_user_group_deletion.py` cannot be imported. It imports `ee.onyx`. The
    checkout has `backend/ee/` with only `__init__.py`. The probe excludes this file with
    `--ignore`. It is not deleted or skipped.
  - `test_omitted_mcp_grant_dimensions_are_preserved` fails. It expects the EE override
    of `make_mcp_server_private` to remove user and group rows. This checkout has no EE
    override, so the MIT stub runs and changes nothing. The failure is not verified as an
    upstream failure. It is not verified as an HNYDAQD security defect either.
  - Main workflow run `53056872473` (SHA `f1363a7`) does not run the external MCP suite.
- MIT public update drops MCP grant rows. Before this change, the MIT stub of
  `make_mcp_server_private` left `mcp_server__user` and `mcp_server__user_group` rows
  when a server became public. The docstring of `_apply_mcp_server_access` says public
  servers clear grants. A later EE restriction that omits a dimension could revive the
  old rows. The stub now deletes both row sets for the server. Probe run `53059471529`
  (tests without the fix) fails `test_public_update_in_mit_drops_stale_grant_rows`.
  Probe run `53059473766` (with the fix) passes it.
- Not tested: a revival by an EE restriction. The EE override is not in this checkout.
- Outbound authorization does not read MCP grant rows. Tool egress uses the destination
  grant tables through `hnydaqd_external_tool_blocked`. The sandbox credential path checks
  the destination grants, then `user_can_execute_mcp_server`. Rows can only widen
  credential use inside the sandbox path. They cannot open an egress destination.
- MCP execution checks. Each tool build checks execution access for every persona, custom
  agents included (`tool_constructor.py`). Each execution checks it again in a short
  session (`MCPTool._user_still_has_access`). The sandbox resolver checks it before each
  credential resolve. Attaching a tool to an agent checks visibility once (`persona.py`).
  Existing attachments are not rechecked there.
- Revocation guarantee for an MCP tool call, in the order the code runs:
  1. Execution-access read, `MCPTool._user_still_has_access`. This is the linearization
     point for execution access. A revocation committed before this read denies the call.
  2. Destination grant read, `recheck_tool_egress`.
  3. SSE OAuth refresh, when it applies. This is a network call.
  4. Credential grant read, `recheck_credential_egress`.
  5. `call_mcp_tool`. Its first send to the server is `initialize`.
  Each check uses its own short session, closed before the next step. No database
  transaction is held across a network call.
- Residual race: a revocation committed after step 1 does not stop a call that already
  passed the check. This includes a revocation committed after step 4 and before step 5.
  Revocation does not cancel a request that has already left. The claim is limited to
  calls that start their access read after the revocation commits.
- Downgrade from EE to MIT. Verified in code:
  - `_add_mcp_server_access_filter` grants visibility through public, a direct row, group
    membership, the owner email, or the admin bypass. In MIT, persisted rows keep granting
    visibility. Execution does not use this filter in MIT (see MCP execution gate).
  - In MIT, `_apply_mcp_server_access` rejects any change that keeps a server private
    (`EE_REQUIRED`). An admin cannot narrow a restricted server in MIT. The options are to
    make it public (access widens to all users) or to delete it (owner or admin, `MANAGE_ACTIONS`).
  - Loading EE code does not unlock paid features. Features are gated on the license
    (`set_is_ee_if_available`). Behavior under a lapsed license is not verified.
  - MIT execution policy is decided and implemented. A restricted (non-public) server
    grants no execution in MIT, to every user, admins included. Fail-before: probe branch
    `hnydaqd/tmp-downgrade-execution-tests`, run `53077254320` (commit `ef6a225`, base
    `88e520e`). Sixteen of 19 tests failed. The three guard tests passed. On `e276391`, all 19
    pass in `ci_integ_e276391.txt`. The tests seed restricted rows directly. No EE run was done.
- Regression tests in `test_mcp_execution_postgres.py`: `test_revoked_access_stops_an_installed_tool`
  and `test_custom_agent_builds_no_tool_without_access`. They run in the HNYDAQD Onyx
  integration job. Fail-before: run `53063289549` (branch `hnydaqd/tmp-tool-revocation-fail`)
  fails exactly these two tests. Pass: run `53063292149` (branch `hnydaqd/tmp-tool-revocation-pass`)
  passes them. The unit test double `mcp_access_allowed` covers the tools unit tests only.
  The execution gate also has these PostgreSQL suites: `test_mcp_execution_gate_routes_postgres.py`,
  `test_mcp_execution_http_postgres.py`, and `test_mcp_downgrade_execution_postgres.py`.
  Their results are in MCP execution gate (MIT).
- Strict typing: the upstream `mypy-check` job runs `ty check`, not mypy. This run did not
  execute `ty`. The `ty` binary is not installed, and runtime dependencies are missing.
  Network access is off, so nothing was installed. Strict typing is not verified.
- Upstream unit tests use a test double for the grant lookup (`conftest.py`, `_grants.py`).
  The double is default-deny and test-only. The gate code runs. Denials are proven in the
  PostgreSQL suites, not in these tests.
- A redirect from the MCP server URL or from a metadata URL ends OAuth discovery as
  `unreachable`. Discovery does not follow the redirect and does not request its target.
  The status is not `metadata_missing`. The API status set is unchanged.

