# HNYDAQD Security Decisions

## SD-001: Extend Onyx, keep its ACL
Onyx ACL answers "may this user access this resource". HNYDAQD adds "may this
exact content go to this exact model, tool, or screen now". Both are required.
Changes to Onyx are small hooks that call into `backend/hnydaqd/`.

## SD-002: The LLM is never the security boundary
Classification comes only from trusted metadata written by HNYDAQD ingestion.
Missing, malformed, or unmanaged metadata is RAW_SECRET. Users and models cannot
reclassify content.

## SD-003: Effective ceiling = min(role clearance, every provider ceiling)
An OWNER on an external model still receives at most INTERNAL. Every model that
will see the content (answering model, selection model, hosted decision model)
is counted. Unknown providers are EXTERNAL.

## SD-004: One gate decision per tool invocation
The gate runs after multi-query fusion in `SearchTool.search()`, not in the
lowest retrieval function, to avoid duplicate decisions and audit noise, while
still sitting before any LLM processing. `open_url` and the chunk API have their
own hooks because they retrieve indexed content directly.

## SD-005: Roles never come from email substrings or chat content
Admin status comes from Onyx permissions. SCIENTIST/AUDITOR require exact,
verified emails in operator allow-lists. Default is INVESTOR.

## SD-006: Verbatim DLP uses fingerprints, not plaintext
RAW_SECRET content released to a model is remembered as salted shingle hashes
with a TTL. Answers may use it but may not repeat 6+ consecutive words. This is
a tripwire, not complete DLP.

## SD-007: Cumulative disclosure budgets distinct material
Re-reading counted material is free; enumerating new sensitive documents or
chunks is budgeted per user and window. Over budget means dropped, not 500.

## SD-008: Tools are an egress channel
Each external tool needs an active destination grant of purpose `tool` for its
destination. A grant covers only the turn level up to INTERNAL. Provider names,
labels, and the acknowledgement variable grant nothing. A missing destination,
a refused check, or a failed audit write removes the tool.

## SD-009: Fail closed, with an explicit rollout valve
`HNYDAQD_RETRIEVAL_GATE=audit` logs without blocking; `off` must be set
explicitly. Invalid configuration values never disable a control.

## SD-011: Audit is an append-only file, chained from the file itself
Each append takes an exclusive file lock and continues the chain from the last
line of the file, so API workers and background workers share one consistent
chain. A damaged tail stops appends (counted as a persist failure) instead of
silently starting a new chain. A write failure never blocks the user request.
Chosen over a database table to avoid Onyx schema migrations in a prototype.

**Provider Configuration Audit Exception (2026-12-28, approved design direction, not yet implemented).** A change to an `LLMProvider` that affects trust (endpoint, provider type, model, network or egress profile, declared logging or storage policy) is audited synchronously to an external, append-only sink. The sink must acknowledge the intent before the local change is committed, and must acknowledge a COMMIT record after it. A provider counts as verified only after that COMMIT is acknowledged. If the sink does not acknowledge the intent, the change is rejected (fail-closed) and the configuration is not changed. If the local change is committed but the sink does not acknowledge the COMMIT record, the configuration stays changed, and the provider counts as EXTERNAL until the COMMIT is acknowledged (see Part 1, sections 7.3 and 7.4). An applied change invalidates the previous verification at once. This exception covers `LLMProvider` writes only. It does not cover other `/admin` or `/manage` routes, and it does not change the non-blocking rule for ordinary requests. It replaces the file-only mechanism for these changes. See `docs/hnydaqd/PROVIDER_TRUST_SPEC_PART1.md` and `docs/hnydaqd/PROVIDER_TRUST_SPEC_PART2.md`.

## SD-012: Anchors are plain statements stored outside the audited host
An anchor says "N records, last hash H at time T". It needs no infrastructure,
so a founder can keep anchors in a private repository, an email thread, or a
ticket. An optional HMAC (HNYDAQD_AUDIT_ANCHOR_KEY) protects an anchor store
that is only semi-trusted. A key kept on the audited host protects nothing
against an attacker who controls that host; the value of an anchor comes from
where it is stored.

## SD-013: Contain prompt injection structurally, not by detecting it
HNYDAQD does not try to recognise malicious instructions. It makes sure a
manipulated model cannot exceed what authentication and trusted metadata allow:
no clearance from model output, no reclassification, no tools that were removed
for the turn, and no verbatim echo of RAW_SECRET through the answer stream or
sandbox text output. Residual risk (misleading answers, use of tools that remain)
is accepted and documented.

## SD-010: Documentation states evidence level
Controls are labeled WIRED, LIBRARY ONLY, or OPEN. Passing unit tests is not
presented as proof of security.

## Keputusan desain (2026-12-28)

### Persetujuan desain (2026-12-28, D1–D8)
Status: APPROVED DESIGN DIRECTION. Bukan izin implementasi.

- D1 O3: tanda tangan approver, kunci publik saja di aplikasi.
- D2 pembagian kunci hanya untuk pemulihan.
- D3 2-dari-3 sebagai rancangan awal untuk rahasia non-personal. Kunci privat approver tidak dibagi.
- D4 PROVIDER_APPROVER: identitas bernama, MFA, pemohon bukan pengesah, independensi dari proses di luar aplikasi.
- D5 independensi tidak terbukti, provider EXTERNAL.
- D6 audit provider sinkron, fail-closed.
- D7 SD-011 disesuaikan (Provider Configuration Audit Exception).
- D8 kontrol egress eksternal belum boleh diklaim tersedia.

Spesifikasi: `PROVIDER_TRUST_SPEC_PART1.md` (bagian 1–8) dan `PROVIDER_TRUST_SPEC_PART2.md` (bagian 9–14). Keputusan terbuka ada di bagian 12 Part 2.

### Amendemen Provider Configuration Audit Exception (2026-12-28, revisi 2)
- Status PRIVATE hanya boleh dihasilkan setelah COMMIT eksternal diakui sink. Lihat Provider Configuration Audit Exception di atas dan `PROVIDER_TRUST_SPEC_PART1.md` 7.3.
- Tata kelola register kunci publik berstatus usulan. Pemilik register independensi belum ditetapkan dan merupakan penghambat operasional.

## SD-018: DG-1 scope correction (2026-12-31)

Status: PROVISIONAL. Supersedes the scope described in SD-017.

- The gate reads the session that owns the checkpoint: the chat session of the resumed response
  (`ChatMessage.chat_session_id` of `saved.message_id`). The checkpoint row is keyed by that message.
  Its question, steps, and the earlier runs of its agent are stored in that session.
- Root ancestry is not used to choose the session. A child run's session is its own `ChatSession`,
  linked to its spawning message. The root session is a different session.
- The read is `read_resume_protection__no_commit` (`onyx/db/chat_checkpoint.py`). It returns None
  when the response or its session is missing, or when the protection flag is missing. The resume
  then fails closed with `PROTECTED_CONTEXT_DENIED`.
- Gate and claim run in one transaction. READ COMMITTED does not lock the rows the gate reads. A writer
  that commits between the gate read and the claim is not seen. The claim locks the response row only.
  See the race analysis in the session report. Not claimed safe.
- Evidence: six application tests in `tests/external_dependency_unit/chat/test_run_store.py`
  (DG-1 section). NOT EXECUTED in this environment. Pure tests: `test_checkpoint_resume_gate.py`.
- Summary scope: the summary lookup on the resume path (`find_summary_for_ancestry`) filters on the
  response's own `chat_session_id`. Compaction writes the summary row into that same session, stamped
  with `STAMP_PROTECTION` and `STAMP_STATUS` (`RELEASED`), at `onyx/db/chat_response.py:632-633`.
  The gate therefore reads `RELEASED` for the summary row. The row is not `HELD`.
- Retry scope: `dispatch_pending_chat_messages` reaches `start_chat_turn`, then the turn that calls
  `store.resume` (`onyx/chat/execution.py`, around line 684). The gate covers this path because
  `resume` is the single entry for it. Evidence is by code path. No application test exercises
  the denied retry.

## Race contract (DG-1, no locks added)

- Current limitation: the gate and the claim share a transaction. READ COMMITTED does not lock the rows
  the gate reads. A `DISCARDED` write that commits between them is not seen. Atomicity is not claimed.
- No production writer sets `DISCARDED` today. The risk is latent.
- Contract: any future production transition to `DISCARDED` must coordinate with checkpoint resume
  through a shared, consistent locking protocol.
- Required before that writer ships: an agreed lock order across the session row and the response row,
  deadlock review across all paths that lock them, and concurrency tests that fail without the lock.
- Atomicity becomes an acceptance requirement when that writer is introduced.

## SD-019: No session flag overrides HELD or DISCARDED (2026-12-31)

Status: PROVISIONAL. Enforced by pure predicates. Database wiring not executed in this environment.

- Invariant: no session protection flag overrides a message `HELD` or `DISCARDED` status. This applies
  to protected and unprotected sessions, and to legacy rows.
- Enforced on three paths:
  - History and summary reads: `history_readable` (`hnydaqd/policy/release_state.py`), used by
    `load_message_branch` and the summary lookup (`onyx/db/chat.py`).
  - Checkpoint resume: `checkpoint_resume_allowed` (`hnydaqd/policy/checkpoint_resume_rules.py`).
    Before this fix, `HELD` resumed in a protected session. That was a defect.
  - External destinations: `external_destination_readable` (`hnydaqd/policy/release_state.py`).
- Unknown status strings deny in every session.
- Missing status (`NULL`) denies in every session for provider context, checkpoint resume, and
  external destinations. Owner policy: `NULL` never enters a model prompt without a provable
  authorization path. Pre-release-state rows hold `NULL`, so legacy continuation and rename naming
  now refuse. This is an explicit, visible limitation. Owner direction: no backfill, no change to
  existing rows, no promotion of `NULL` to `RELEASED`.
- Display (session replay, search, file access for the owner) keeps `NULL` visible only in a
  non-protected session. `display_readable` and `release_display_filter` (`onyx/db/release_state_filters.py`)
  mirror each other.
- Copy to a new session (Slack thread copy) copies only `RELEASED` content with a known class.
- Legacy rows (`protected_context=False` from the migration default) are not treated as verified
  non-protected. This change does not classify them. See KNOWN_LIMITATIONS.
- Test change: `test_protected_session_with_readable_statuses_resumes` no longer lists `HELD` as a
  resumable status. The old assertion contradicted this invariant. Owner review required.
- Evidence: `hnydaqd/tests/test_legacy_release_state_enforcement.py`. Ten of its cases failed before
  the fix and pass after it. SQL read-path wiring: `onyx/access/access.py` (`user_can_access_chat_file`),
  `onyx/db/chat_search.py`, `onyx/db/chat.py` (`get_chat_messages_by_session(release_visible_only=...)`,
  Slack copy), and `onyx/server/query_and_chat/chat_backend.py` (replay, rename gate). Database tests
  for these paths were not executed in this environment.

## SD-020: Copies keep source provenance; Slack boundary (2026-12-31)

Status: PROVISIONAL. Pure predicates and source-text wiring. Database paths not executed.

- Flow traced. The seed endpoint (`seed_chat_from_slack`, `chat_backend.py`) copies from a Slack
  thread session into a new Onyx session. The new session is protected (`create_chat_session`
  sets `protected_context=True`). No code path copies Onyx messages into Slack. Sending to Slack
  happens only in the button handler (`handle_buttons.py`), which calls `external_destination_readable`.
- Copies keep provenance. `copy_provenance` (`hnydaqd/policy/release_state.py`) returns the source
  classification and `RELEASED`. Only a source that `history_readable` accepts with
  `session_protected=True` can be copied. Other sources raise before any row is written.
  Before this change, every copy was stamped `RAW_SECRET`/`RELEASED`, which lost the source class.
- A copy never gains a higher class or a new release decision.
- Slack has no verified clearance in the schema. Protected content of every class is denied.
- Superseded by SD-021: the Slack button path now denies all content without destination authorization.
- Owner-visible seed scope: the seed endpoint allows copying from sessions owned by the requester,
  or by the anonymous user (public channel replies). Unchanged.
- Evidence: `hnydaqd/tests/test_sprint1c_slack_boundary.py`. Database integration test
  `tests/external_dependency_unit/db/test_slack_response_copy.py` was not executed here.

## SD-021: Outbound Slack gate and content provenance (2026-12-31)

Status: PROVISIONAL. Pure predicates and source-order wiring. Slack and database paths not executed.

### Outbound paths traced
- Regular bot answer: `handle_regular_answer` posts the answer blocks with `respond_in_thread_or_channel`.
  No protection or release check existed. Bot sessions come from `chat_utils.create_chat_session`,
  which sets `protected_context=True`. This was the largest outbound gap.
- Button actions: `handle_buttons` (SHOW_EVERYONE) posts a stored message. Its check was
  `external_destination_readable`, which allowed unprotected `RAW_SECRET` content.
- Standard answers: admin-configured text, not session content. Not gated by this decision.
- Error and status posts: no session content.

### Decision
- `slack_outbound_allowed` (`hnydaqd/policy/outbound_slack.py`) requires: verified destination
  authorization, a trusted origin, an unprotected verified session, a known `PUBLIC` class, and `RELEASED`.
- `slack_destination_authorized()` returns `False`. No verified Slack clearance exists in the schema or
  configuration. Workspace authentication and tokens do not count.
- The regular answer sends a fixed notice instead of the answer. The button denies with `PROTECTED_CONTEXT_DENIED`.
- Owner rule 2 applies: `RAW_SECRET` is not releasable because a message is `RELEASED`.

### Effect
- Slack answers are no longer delivered. This is the intended fail-closed result until a destination
  authorization exists. It changes the product behavior of the Slack bot. Owner approval needed.

### Provenance: what `RAW_SECRET` represents
- `RAW_SECRET` is the stamp constant `STAMP_PROTECTION`. It is written at every creation site:
  - `db/chat.py`: root message, stop placeholder, `create_new_chat_message`;
  - `db/chat_response.py`: compaction summary, child question, child response.
- The stamp does not depend on content. No code classifies content. No code reads a session classification.
- New sessions are protected (`create_chat_session`). Only the migration default `False` yields
  unprotected sessions, and no code verifies that value.
- Conclusion: `RAW_SECRET` is a conservative default. It is not evidence that content is sensitive.
- Origin is not stored. No client input can set protection or classification (no request model or
  endpoint accepts those fields; checked).

### Design (not implemented, no migration created)
- Add `chat_message.origin VARCHAR(32) NULL`. Server code sets it at each creation site.
  NULL means unknown and never becomes trusted. No backfill. No promotion of existing rows.
- Migration must be additive, nullable, no default, and deterministic. Migration tests with seeded rows
  come before any production run. Production execution is not authorized.
- Copies keep source `origin`, classification, and status (`copy_provenance`, SD-020).

### Open owner decisions
- Which classes count as ordinary (`ORDINARY_CLASSES` contains only `PUBLIC`).
- How a session becomes verified non-protected. No writer does this today.
- Whether bot answers may ever reach Slack. This needs a verified destination authorization.

- Evidence: `hnydaqd/tests/test_sprint2a_outbound_provenance.py`, `test_sprint1c_slack_boundary.py`.

## SD-022: LLM provider egress gate (2026-12-31)

Status: PROVISIONAL. Pure decision, transport guard with a fake transport, and source wiring tested.
No real provider call and no database path executed.

- Single transport boundary: `LitellmLLM._completion` (`onyx/llm/multi_llm.py`). `invoke_raw` and
  `stream_raw` both call it. The only `litellm.completion(` call is inside it (checked by test).
- The gate is the first statement of `_completion`. It runs before payload construction and before
  any network call. It calls `enforce_llm_egress` (`hnydaqd/policy/llm_egress.py`).
- Context: a `ContextVar` set by `llm_egress_scope`. Threads do not inherit it, so a worker thread
  without a scope denies. Copied contexts carry it. Nothing is stored on an LLM instance.
- Decision: deny on missing context, destination mismatch, unknown endpoint, unknown classification,
  any non-RELEASED message, or untrusted provenance. `PUBLIC` with trusted provenance is allowed
  without authorization. All other classes need a verified `DestinationAuthorization` matching
  provider, endpoint, tenant, purpose, policy version, and class.
- No verified authorization store exists. `find_destination_authorization` returns `None`.
  Environment variables such as `HNYDAQD_PRIVATE_LLM_PROVIDERS` are configuration, not authorization.
- Production chat calls now receive a per-call context from SD-024. Every other production caller
  still has no scope and denies with reason "no egress context".

### Not covered by this gate
- Embedding (`onyx/indexing/embedder.py`, `search_nlp_models`): Sprint 3.
- Image generation (`server/manage/image_generation`, image tools): separate transport, not LLM class.
- Rerank, voice (STT/TTS), web search, MCP and custom tools, sandbox and build sessions, webhook server,
  Slack federated search, file processing: separate transports, not inspected in this sprint.
- Direct `litellm` helpers in `onyx/llm/utils.py`, `prompt_cache`, `model_capabilities`: not transmission
  of user content, but not proven by this sprint.

### Test impact
- Onyx tests that call the LLM class without a scope now deny. They are not runnable here (dependencies missing).
  Owner must decide whether to add scopes to those tests or accept the denial.

## SD-023: Persisted message origin (design only, 2026-12-31)

Status: DESIGN. No migration created. Compatibility and rollback tests need PostgreSQL, which is unavailable.

### Proposed schema
- Column `chat_message.origin VARCHAR(32) NULL`. No default. No backfill. No CHECK until all writers are verified.
- Values (enum `MessageOrigin` already exists in `onyx.server.query_and_chat.models` for another purpose;
  the new enum uses `ContentOrigin` in `hnydaqd/policy/outbound_slack.py`): USER_PROVIDED, MODEL_GENERATED,
  SYSTEM_GENERATED, COMPACTION_SUMMARY, COPIED. NULL means unknown.

### Writers (six sites, server-side only)
1. Root message (`get_or_create_root_message`): SYSTEM_GENERATED.
2. Stop placeholder (`reserve_*` terminated response): SYSTEM_GENERATED.
3. `create_new_chat_message`: caller supplies origin from server code. No request field can supply it.
4. Compaction summary (`chat_response.py`): COMPACTION_SUMMARY.
5. Child question (`chat_response.py`): USER_PROVIDED for instructions, otherwise SYSTEM_GENERATED.
6. Child response (`chat_response.py`): MODEL_GENERATED.

### Copy and edit
- Copy (`copied_from`): keeps source origin and source classification and status (SD-020).
- Edit (`reserved_message_id`): does not change origin.

### Legacy and compatibility
- Existing rows: NULL, unknown. Never backfilled. Never treated as trusted.
- Old application instances during rolling deploy write NULL. NULL denies the gate.
- Rollback: drop the column only after the code that reads it is reverted. Dropping the column with the
  new code still deployed makes every origin unknown, which denies. This is the safe direction.

### Why origin does not grant clearance
- Origin is an input to provenance only. Classification, release status, session protection,
  destination authorization, and purpose are separate inputs. A trusted origin alone allows nothing.
  USER_INPUT does not mean PUBLIC. SYSTEM_GENERATED does not mean safe for a provider. COPIED keeps
  the source restrictions. SYNTHETIC needs a manifest and origin evidence, not a flag.

### Open before migration
- Prove the six writers above are the only writers (grep covers `ChatMessage(`; bulk and raw SQL not seen).
- Decide the classification for ordinary content (`ORDINARY_CLASSES`).
- Run migration tests on seeded rows once PostgreSQL is available.

## SD-024: Trusted egress context for chat turns (2026-12-31)

Status: PROVISIONAL. Pure derivation, generator lifecycle, and thread concurrency tested with a fake
provider stream. The database-backed fact loading was not executed (no PostgreSQL, no `sqlalchemy`).
No real provider call was made.

Trust separation. Four inputs stay separate. None grants another:
- Trusted context: session owner, requesting user, tenant, protection flag, all read by server code.
- Classification: stored stamp per message. Stamps are a default, not content analysis.
- Release state: stored status per message. Only RELEASED passes, and only with a known class.
- Provenance: where content came from. No stored origin evidence exists (SD-023 is design only), so
  `provenance_trusted` is always `False`.
- Destination authorization: separate, still `find_destination_authorization` returns `None`.

Flow:
- `_load_session` (ownership check) and `load_message_branch` (per-message `history_readable`) run first.
- `prepare_chat_turn` builds `ChatEgressFacts` from those values and `get_current_tenant_id()`.
  The new user message is taken as `RAW_SECRET`/`RELEASED` from the creation constants, not read back.
- `build_chat_agent` derives an `EgressContext` for each LLM from `llm.config` (provider, endpoint).
- `GenerationContext.egress` carries it. `runtime.generate()` wraps `llm.stream` with
  `iter_under_egress`.

Derivation rules (`derive_chat_egress_context`):
- Returns None when tenant, requesting user, or session owner is missing, when they differ, or when the
  protection flag is None.
- Protected session: class `RAW_SECRET`. Non-protected: the highest stored class, or None if any class
  is missing or unknown.
- `all_released` comes from `payload_all_released`. Any missing or non-RELEASED status makes it false.

Streaming lifecycle (`iter_under_egress`):
- The scope is active only during the factory call and each `next()`.
- The scope is never active between yields, so consumer code runs with no context.
- Closing the wrapper closes the inner stream under the same scope.
- Exceptions and early close leave no context behind.

Not covered:
- Subagents (`is_subagent=True`) get no context and deny.
- Restoration path (`onyx/chat/restoration.py`, direct `ChatAgent`): no context, denies.
- Secondary flows (`onyx/secondary_llm_flows/`, indexing, Slack search helpers, naming, image
  summarization): no context, deny.

Product impact:
- Chat LLM calls still deny in practice. Every ordinary path needs `provenance_trusted=True`, and no
  verified origin source exists. Protected sessions need provider authorization, which does not exist.
- Owner decision needed: the origin store (SD-023) must exist before any non-protected call can pass.

## SD-025: Message provenance trace (2026-12-31)

Status: FINDINGS AND DECISION NEEDED. No trust code added. No migration. Evidence is code reading;
no PostgreSQL run.

### Writer inventory (production)
- Root message (`get_or_create_root_message`, db/chat.py): SYSTEM, server-created, no user input.
- Stop placeholder (`reserve_*`, db/chat.py): server-created, fixed text.
- `create_new_chat_message` (db/chat.py): callers are the send path (USER row, process_message.py
  ~606), queued or accepted input (process_message.py ~432, AGENT_RESULTS or USER), session
  duplication from Slack (db/chat.py ~724, COPY), and the pytest seeding helper (not a product path).
- Compaction summary (chat_response.py ~625): model-generated text, server-created.
- Child question and child response (chat_response.py ~777-800): agent instruction or agent results.
- Streamed assistant output: stored as `ChatResponseItem` rows (chat_response.py ~1040-1080), not as
  new `ChatMessage` text. `update_db_session_with_messages` (db/chat.py ~1566) has no production caller.
- Pending human input (`submit_human_message__no_commit`, chat_inputs.py ~259): `ChatInput`
  with `source=HUMAN`. Caller: `submit_pending_chat_message` (WRITE_CHAT, plain `current_user`).
- Agent input (chat_inputs.py ~865): `ChatInput` with `source=AGENT`, server-created invocation.

### Verified facts
- `ChatMessage` has no sender, origin, or source column. Its `request_params` column is in use for
  LLM request parameters, so it cannot carry origin.
- The main send route (`handle_send_chat_message`) admits the anonymous user (`allow_anonymous=True`).
  Anonymous human text therefore enters the same first-turn path.
- The first-turn user text (process_message.py ~606) creates a `ChatMessage` with no `ChatInput`
  row. Nothing records its source.
- History for the model comes from `convert_chat_history` (chat_utils.py), which builds `UserMessage`
  with `PromptMetadata`. No origin reaches the prompt.
- Slack questions reach `run_chat_turn` directly with the Slack user (possibly anonymous). The
  Slack context is an in-process argument, not stored per message.
- `SendMessageRequest.origin` is client-supplied. The server overrides it only for API key and PAT
  callers (chat_backend.py ~1093). It drives telemetry and sandbox tool gating (process_message.py
  ~552). It is forged-able and must not establish trust.
- `SendMessageRequest.additional_context` is client-supplied and enters the prompt.
- `_accepted_inputs` (chat_response.py ~932-950) sets `source` to `InputSource.HUMAN` when message
  metadata is not `InputMessageMetadata`. First-turn user messages carry `PromptMetadata`, so every
  such message is recorded as HUMAN. This fallback is pre-existing HEAD code. It manufactures
  provenance from missing data and is a defect to fix before any origin is trusted.
- `ALL_PROVIDERS_PROTECTED = True` (`hnydaqd/policy/release_state.py`) and `create_chat_session`
  set `protected_context=True`. All stamped rows are RAW_SECRET.

### Assessment
- A trusted source for ordinary human history does not exist. Queued and follow-up human input has
  a server-set `ChatInput.source`, copied into the response item only when metadata is
  `InputMessageMetadata`. First-turn and Slack text has no trustworthy source, and the fallback
  hides that.
- Migration-free derivation is not possible. The only columns that could hold origin are in use
  (`request_params`), or not per-message (`ChatSession`).
- Even perfect provenance does not open ordinary chat. Every row is RAW_SECRET and every session is
  protected. The class gate denies first. Provenance is a second blocker.

### Proposed design (for owner approval, not implemented)
- Column `chat_message.origin VARCHAR(32) NULL` (SD-023), written only by server code paths listed
  above. Values split by trust: AUTHENTICATED_HUMAN (plain `current_user`, non-anonymous, from the
  send or pending-input route), ANONYMOUS_HUMAN (never trusted), EXTERNAL_SLACK (never trusted for
  ordinary), AGENT, SYSTEM, MODEL_GENERATED, COMPACTION, COPIED (inherits source), UNKNOWN.
- Origin grants no release, destination, or protection right. It is one input among several.
- Legacy NULL denies. No backfill. Rolling deploy: old writers write NULL, which denies.
- Done in SD-026: the `_accepted_inputs` HUMAN fallback now yields UNKNOWN. That change was independent
  of any migration and should be approved separately.
- Owner decision: the ordinary classification and the protected-session default. Without a decision
  on those, no provenance design opens ordinary chat.

### Test design (to implement after approval)
- Authenticated human input, unauthenticated or anonymous identity, Slack-originated input, agent input,
  copied messages, legacy NULL origin, forged client `origin`, mixed-provenance history (one unknown
  row denies the whole payload), protected content (denies with or without origin), and no
  transport call on denial.

## SD-026: No false HUMAN attribution for accepted inputs (2026-12-31)

Status: IMPLEMENTED, narrow. Owner approved this change alone. Pure helpers and source-level
wiring tested. Database-backed storage was not executed (no PostgreSQL, no `sqlalchemy`).

Root cause (verified by code reading, pre-existing at HEAD `355bea2`):
- `_accepted_inputs` (`onyx/db/chat_response.py`) recorded `source=InputSource.HUMAN` when the
  message metadata was not `InputMessageMetadata`.
- First-turn user text is built by `convert_chat_history` (`onyx/chat/chat_utils.py`) with
  `PromptMetadata`. It reaches the fallback on the send path, shared by the HTTP route
  (`allow_anonymous=True`) and by Slack (`run_chat_turn`). So anonymous and Slack first-turn text
  was recorded as HUMAN.

Change:
- `InputSource.UNKNOWN = "unknown"` (`onyx/agents/models.py`). Existing values are unchanged.
- `input_source_of(metadata)`: the recorded source for `InputMessageMetadata` (including
  subclasses). Anything else, including `None`, is UNKNOWN.
- `_accepted_inputs` uses `input_source_of`. The HUMAN fallback is gone.
- `shows_as_user_message(source)`: HUMAN and UNKNOWN. Used by replay and live display
  (`onyx/chat/presentation.py`). Without it, first-turn user messages would stop showing. This is
  display only, not trust.
- `source_may_change(stored, incoming)`: a stored HUMAN may become UNKNOWN on re-save. Nothing may
  upgrade. Without this, a response saved before the upgrade would fail with "Accepted inputs cannot
  change", because the stored row says HUMAN and the new computation says UNKNOWN.

What this does not do:
- It does not establish message provenance. A recorded HUMAN source still comes only from server
  paths that wrote a `ChatInput` row (SD-025).
- It does not grant release, destination, or protection rights. It does not change protected-session
  defaults, RAW_SECRET defaults, `ALL_PROVIDERS_PROTECTED`, provider authorization, or the egress gate.
  `InputSource` is not an input of `llm_egress.py` or `llm_scope.py` (tested).
- It restores no LLM functionality.

Downstream consumers checked:
- `presentation.py` `user_message_packets`: display predicate updated (above).
- `chat_response.py` `accepted_input_messages` (replay): passes `item.source` through unchanged.
- `run_store.py` (copies the in-memory source), `citation_utils.py` and `agents/models.py`
  (AGENT_RESULT checks only), `chat_inputs.py` (queries `ChatInput`, which never stores UNKNOWN).
- Web client: does not read input source. Message type is used instead.
- No production reader treats a non-HUMAN source as trusted.

Compatibility and rollout:
- Readers that do not know "unknown" fail to parse a response item that stores it. Old instances
  that restore such a response raise a validation error. Deploy every instance to this version
  together. Do not roll back to a version without `InputSource.UNKNOWN` after UNKNOWN rows exist.
- No schema change. `ChatInput.source` is a non-native Enum column. "unknown" (7 characters) is
  shorter than the longest existing value, so the stored width does not change. `ChatInput` never
  writes UNKNOWN.
- Existing stored HUMAN fallback rows are not backfilled. They keep HUMAN until a re-save downgrades
  them. Their HUMAN value is still a false claim and must not be used as trust.

Tests: `hnydaqd/tests/test_sprint2e_input_source.py` (28 tests). Before the change, the module could
not import the helpers. The `else InputSource.HUMAN` line was present at `chat_response.py:964`.
