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
If a model may hold more than INTERNAL, external tools are removed from the
turn (blunt by design) unless the operator accepts the risk.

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
