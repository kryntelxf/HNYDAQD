# HNYDAQD Project Status

No calendar dates are promised. "Done" has three different meanings.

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
- Review or replace the code-interpreter deployment mode (root + Docker socket).
- Cover remaining output surfaces (binary sandbox files, Slack, non-streaming).
- Operational routine for audit anchors (create and store off-host).
- Independent security review by people outside this project.

## Tier C: production-ready

Penetration test, KMS/HSM, monitoring and alerting, backup and restore drills,
incident response, shared state for multi-replica deployments, support process.
Not a near-term goal; do not claim it.

## What not to say externally yet

"Secure", "audited", "production-ready", "encrypted at rest by HNYDAQD",
"tamper-proof audit". See KNOWN_LIMITATIONS.md for the precise statements.
