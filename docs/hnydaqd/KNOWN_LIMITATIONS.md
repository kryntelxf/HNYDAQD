# HNYDAQD Known Limitations

For acquirers and auditors. This lists what is not done and what is not proven.

## Not proven

- **No runtime proof against Onyx.** CI installs only a few Python packages and
  runs `backend/hnydaqd/tests/`. Onyx is not installed, so the Onyx integration
  points (SearchTool, OpenURLTool, tool constructor, renderer, connector runner,
  embedder, chat turn preparation, chunk-info API) are not executed by CI. They
  have only been compile-checked.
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
- **Security status API/dashboard** are not mounted in Onyx.
- **MFA/SSO** beyond what Onyx provides; KMS/HSM; malware scanning on ingestion;
  per-tenant key separation; export gating; step-up authorization; anomaly
  detection.
- **Per-tool egress allow-lists.** The egress guard is a single global switch.
- **Paraphrase-resistant DLP.** Output DLP catches verbatim runs of 6+ words only.

## Not audited

- Python/bash/code-interpreter sandbox network access.
- Handling of tool and MCP results as untrusted input (prompt injection).
- Output surfaces other than the main chat renderer (coding-agent final output,
  tool outputs, Slack bot, non-streaming APIs).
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

## What this means for acquisition

A buyer receives a working, unit-tested security design with real integration
points in Onyx, and a documented list of unproven areas. It should not be
described as production-ready or audited. Recommended pre-transfer work:
an Onyx integration test job, persistent audit storage, shared ledger/DLP state,
encryption wiring with a KMS, and an independent security review.
