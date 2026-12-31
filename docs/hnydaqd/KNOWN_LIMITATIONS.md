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
- **Sandbox isolation itself.** Onyx documents Python/Bash sessions as having no
  network access, enforced in the separate code-interpreter service. This
  repository cannot verify that. The base compose runs that service as `root`
  with the host Docker socket mounted (`docker-out-of-docker`); a sandbox escape
  would therefore reach the host. Review or replace that mode before any
  sensitive deployment.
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
- On private or enterprise-safe models, external tools are removed unless the
  operator acknowledges the risk.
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
