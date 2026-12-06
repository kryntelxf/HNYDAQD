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
