# HNYDAQD Documentation

HNYDAQD adds a classification, authorization, and disclosure-control layer on
top of Onyx FOSS. **It is a security prototype, not a production-ready or
independently audited product.**

## Documents

- [THREAT_MODEL.md](./THREAT_MODEL.md): enforcement matrix and threat status.
- [KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md): what is NOT done or NOT proven.
- [SECURITY_DECISIONS.md](./SECURITY_DECISIONS.md): why it is built this way.
- [DEPLOYMENT.md](./DEPLOYMENT.md): configuration and rollout.
- [E2E_RUNBOOK.md](./E2E_RUNBOOK.md): step-by-step live check with a recording mock model (never executed).
- [TEST_MATRIX.md](./TEST_MATRIX.md): which scenarios are actually tested, and how.
- [LICENSE_INVENTORY.md](./LICENSE_INVENTORY.md): what is ours vs Onyx's.
- [PROJECT_STATUS.md](./PROJECT_STATUS.md): what "done" means, tier by tier.
- [DILIGENCE_PACKAGE.md](./DILIGENCE_PACKAGE.md): what can be shown to acquirers, in stages.

## Evidence levels used in these documents

- **WIRED**: called from the live Onyx code path AND unit-tested in isolation.
  Not yet exercised against a running Onyx instance.
- **LIBRARY ONLY**: code and unit tests exist, but nothing in Onyx calls it.
- **OPEN**: not implemented.

"Tests pass" never means "secure". CI currently runs only the isolated unit
tests in `backend/hnydaqd/tests/` (without Onyx installed), so the Onyx
integration points are not executed by CI.

## Where things are

- Source: `backend/hnydaqd/`
- Onyx integration points: see the matrix in THREAT_MODEL.md
- Deployment overlay: `deployment/hnydaqd/`
- CI: `.github/workflows/final-hnydaqd.yml`, `hnydaqd-onyx-integration.yml`, `hnydaqd-sbom.yml`, `hnydaqd-demo.yml`
