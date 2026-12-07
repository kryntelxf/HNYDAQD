# HNYDAQD Diligence Package

What a potential acquirer or partner can be given, in stages. It never includes
raw confidential data, encryption keys, provider credentials, or unrestricted
access to production systems.

## Stage 1: public evidence (no agreement needed)

- Source of the HNYDAQD layer (subject to the licensing decision in
  LICENSE_INVENTORY.md) and the list of modified Onyx files.
- THREAT_MODEL.md (enforcement matrix with evidence levels), KNOWN_LIMITATIONS.md,
  SECURITY_DECISIONS.md, PROJECT_STATUS.md.
- CI results: isolated tests, in-Onyx tests, SBOM artifacts, library-level demo.

## Stage 2: reproducible technical checks (after an NDA)

The acquirer reproduces results themselves, with synthetic data only:

1. Run the test suites in CI or locally (`backend/hnydaqd/tests`, `tests_onyx`).
2. Deploy the stack with the overlay in `deployment/hnydaqd/` and a synthetic
   corpus; start with `HNYDAQD_RETRIEVAL_GATE=audit`, then `enforce`.
3. Verify audit integrity:
   `python -m hnydaqd.audit.verify <file>` and
   `python -m hnydaqd.audit.anchor check <file> <anchors>`.
4. Review SBOMs and license inventory.

## Stage 3: legal agreement, then controlled data room

- Private data room with named reviewers; watermarking and access logging.
- Walkthroughs with synthetic data. The confidential dataset itself is shown only
  through controlled demonstrations, never copied.

## Stage 4: staged transfer (only after a signed agreement)

1. Due diligence and agreement.
2. Transfer of source and infrastructure definitions.
3. Rotate ALL secrets and keys on the acquirer's side; old keys are revoked.
4. Acquirer provisions its own infrastructure and ingests its own data.
5. Validation using the same checks as Stage 2.
6. Final handover and revocation of founder access.

## What is NOT provided at any stage before agreement

Production database dumps, object-storage contents, encryption keys, provider API
keys, infrastructure credentials, unrestricted admin accounts.

## Honest status

See PROJECT_STATUS.md. Several areas are unproven or open (live end-to-end run,
encryption, sandbox hosting mode, independent review). Offer the evidence above,
not assurances.
