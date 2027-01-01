# HNYDAQD Project Status

No calendar dates are promised. "Done" has three different meanings.

## Track status

Two tracks use different names. "Sprint 2P" is no longer used for both.

- MCP execution gate (MIT). Implemented on `hnydaqd/sprint-2p-execution-gate` at
  `e276391`. The CI evidence is in KNOWN_LIMITATIONS.md, section "MCP execution gate (MIT)".
  Open: the revocation race (B6), EE verification, frontend checks, and locale review.
- Provider trust and local model boundary (provider track). Documented in KNOWN_LIMITATIONS.md,
  section "Provider trust and local model boundary (provider track)". This update did not
  re-verify that track.
- Eleven workflow runs on `e276391` are queued. They have not started. They are not test
  failures. Their jobs request runner labels, and no runner has picked them up. The cause is not verified.
- Frontend checks are not verified. `ods type-coverage typescript --check`, `bun run lint`,
  and `bun run format:check` have no local path here: `web/node_modules` is absent, `ods` is
  not installed, and network access is off. `Quality Checks PR` is disabled, so CI does not
  run them on pull requests either.

## Tier A: demonstrable prototype (synthetic data only)

Goal: a technical reviewer can see the security layer working.

Done:
- Role resolution from authenticated Onyx users (no email-substring roles).
- Retrieval gate with provider-aware ceilings, applied to SearchTool (and thereby
  deep research and sub-agents), `open_url`, and the chunk API.
- User/project file guard, tool-egress guard, index-time embedding policy,
  connector metadata sanitization.
- Output DLP (answer stream, sandbox text output, generated text files,
  coding-agent answer) and a cumulative-disclosure ledger.
- Persistent hash-chained audit with a verifier and external anchoring tooling.
- CI: isolated unit tests, tests that run inside real Onyx code, SBOM, demo.

Remaining:
- A full run of ingest -> retrieval -> model -> answer on a live Onyx stack with a
  synthetic corpus. This has never been done; all evidence so far is unit tests
  and in-process tests.
- Calibrating default ledger limits against realistic usage.
- Validating the deployment overlay with `docker compose config` and a real run.

## Tier B: diligence-ready

Goal: an acquirer's engineers can verify the claims without trusting us.

Remaining, beyond Tier A:
- Resolve ownership and licensing of the HNYDAQD layer (see LICENSE_INVENTORY.md).
  This needs an intellectual-property lawyer.
- Decide on encryption: wire it to real storage with a KMS, or keep the claim
  "not implemented" and rely on host/volume encryption.
- Review the Docker socket mounts on `api_server`, `background`, and `sandbox-proxy` (craft
  overlay), and on the base compose `code-interpreter` service. Decide on hardening, or on a
  separate host for these services.
- Add runtime tests for sandbox isolation. Existing tests check configuration only.
- Cover remaining output surfaces (binary sandbox files, Slack, non-streaming).
- Operational routine for audit anchors (create and store off-host).
- Independent security review by people outside this project.
- Revocation race: a revocation committed after the first access read does not stop a call
  already past it (see KNOWN_LIMITATIONS.md). Not closed.
- EE verification of the MCP execution gate and EE compatibility in general. No EE run exists.
- Native-speaker review of the seven new locale keys in nine locale files.
- Owner action: make the frontend checks runnable, either by enabling `Quality Checks PR`
  with available runners or by approving a dependency install from the lockfile.

## Tier C: production-ready

Penetration test, KMS/HSM, monitoring and alerting, backup and restore drills,
incident response, shared state for multi-replica deployments, support process.
Not a near-term goal; do not claim it.

## What not to say externally yet

"Secure", "audited", "production-ready", "encrypted at rest by HNYDAQD",
"tamper-proof audit". See KNOWN_LIMITATIONS.md for the precise statements.
