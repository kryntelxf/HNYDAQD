# Security behavior matrix (SD-027)

Status: DOCUMENTATION ONLY. No code, workflow, or schema changed. Expected behavior comes from
the code paths named below. Evidence level is marked per row:

- CODE: the decision function exists and is read in this matrix.
- PURE: a pure test covers the decision. No database.
- DB: a database-backed test covers it. Not run in this sandbox (no PostgreSQL).

Rule for every row: a session flag is not a clearance. Ordinary content in an unprotected session
is not safe to send to a provider. Each decision below needs its own input.

## Inputs

- Session: `protected_context` (B3). Every session created by code is protected. The migration
  default is `False`, so legacy rows are unprotected (`ALL_PROVIDERS_PROTECTED = True` governs
  providers, not this default).
- Content: `protection_class` and `release_status` per message. Stamps are RAW_SECRET and RELEASED
  for all writers. These are defaults, not classification.
- Provenance: no stored origin. `provenance_trusted` is always `False` (SD-024). Input source
  `UNKNOWN` (SD-026) is a display and storage label, not trust.
- Destination authorization: none. `find_destination_authorization` returns `None`. Slack
  destination authorization returns `False`.

## Matrix

| Case | History display | Checkpoint resume | LLM transmission | External sharing (Slack) | Evidence |
|---|---|---|---|---|---|
| A. Ordinary session, ordinary content (unprotected, PUBLIC, RELEASED, known class, trusted origin) | Shown (`display_readable`, `history_readable`) | Allowed (no HELD, DISCARDED, or NULL) | Denied. Provenance untrusted, no destination authorization, no production writer creates this case | Denied. Needs trusted origin, destination authorization, unprotected session, PUBLIC, RELEASED | CODE, PURE (`test_sprint2a_outbound_provenance`, `test_sprint2b_llm_egress`) |
| B. Protected session, ordinary content (protected, PUBLIC, RELEASED) | Shown to owner with known class | Allowed | Denied. Payload class is RAW_SECRET for a protected session, and no provider authorization exists | Denied. Protected session blocks Slack | CODE, PURE (`test_sprint2c_trusted_scope`) |
| C. Protected session, protected content (protected, RAW_SECRET, RELEASED) | Shown to owner. Hidden from other readers through ACL | Allowed if no HELD, DISCARDED, or NULL | Denied. `ALL_PROVIDERS_PROTECTED` and no authorization | Denied. Protected content never goes to Slack, even when RELEASED | CODE, PURE, DB (`test_run_store` checkpoint tests, not run) |
| D. Unknown provenance (any content, origin not established) | Unchanged. Display depends on class and status, not origin | Unchanged. Resume depends on status only | Denied. `provenance_trusted` is `False` | Denied. `ContentOrigin.UNKNOWN` is not trusted | CODE, PURE |
| D2. Input source `UNKNOWN` (SD-026), first-turn user text | Shown as the user's message (`shows_as_user_message`) | Unchanged | Not an egress input. Denied by the gate | Not an egress input. Denied | PURE (`test_sprint2e_input_source`). DB not run |
| E. Legacy message (NULL class and status, no backfill) | Shown only in an unprotected session to its owner (`display_readable`). Not in model history (`history_readable` denies NULL) | Refused in every session | Denied. Class is None | Denied | CODE, PURE (`test_checkpoint_resume_gate`, `test_release_state`) |
| F. HELD message | Hidden everywhere (`display_readable`) | Refused in every session (HELD refuses) | Denied. Payload not released | Denied | CODE, PURE. No production writer sets HELD |
| F2. DISCARDED message | Hidden everywhere | Refused. Protected session with DISCARDED refuses, and the rule covers every session | Denied | Denied | CODE, PURE, DB (`test_run_store` 3515-3612, not run) |
| G. Provider authorization absent (any content, any session) | Unaffected | Unaffected | Denied, whatever the class. Environment variables such as `HNYDAQD_PRIVATE_LLM_PROVIDERS` are configuration, not authorization | Denied. Slack destination authorization is `False` | CODE, PURE |

## Notes per decision

- History display uses `display_readable` (live and replay). History for the model uses
  `history_readable`, which is stricter: NULL denies everywhere.
- Checkpoint resume uses `checkpoint_resume_allowed`. The session flag is not an input (it is
  unused).
- LLM transmission uses the gate at `LitellmLLM._completion` and the per-call context of SD-024.
  Chat ordinary calls stay denied because provenance is untrusted and no authorization exists.
- External sharing uses `slack_outbound_allowed` and `external_destination_readable`. Both deny
  without destination authorization.
- Child outputs use `child_output_readable` (`ALL_PROVIDERS_PROTECTED`, no clearance source). They
  follow the same denial as LLM transmission for protected content.

## What the matrix does not claim

- It does not show that ordinary chat works. Row A is not produced by any writer today.
- It does not show DB behavior. Every DB row above is "not run" in this sandbox.
- It does not show runtime behavior of Slack or the UI. Those are source-level findings.

## Open decisions (owner)

- Whether any session becomes verified unprotected (no writer exists).
- Whether any content class is ordinary (`ORDINARY_CLASSES = {PUBLIC}`, no classifier).
- Whether origin is stored per message (SD-023). Not approved.
- Provider authorization mechanism. Not approved.
