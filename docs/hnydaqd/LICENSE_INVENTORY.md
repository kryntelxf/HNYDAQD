# HNYDAQD License Inventory

This document separates HNYDAQD-original code from inherited Onyx code. It is an
engineering inventory, NOT legal advice.

## OPEN ISSUE: ownership and licensing of the HNYDAQD layer

The repository is public and its root `LICENSE` is MIT. Files under
`backend/hnydaqd/`, `docs/hnydaqd/`, and `deployment/hnydaqd/` currently have no
separate license. In a public MIT-licensed repository, a third party may argue
that these files are covered by the same MIT grant. If the HNYDAQD layer is meant
to be a proprietary, exclusive asset, this must be resolved with an intellectual
property lawyer BEFORE discussions with acquirers. Code that was already public
cannot be taken back. Typical options: make the repository private, or move the
HNYDAQD layer to a separate private repository with an explicit license.

## HNYDAQD original code

- `backend/hnydaqd/`, `docs/hnydaqd/`, `deployment/hnydaqd/`
- Workflows: `final-hnydaqd.yml`, `hnydaqd-onyx-integration.yml`,
  `hnydaqd-sbom.yml`, `hnydaqd-demo.yml`
- Declared third-party dependency (`backend/hnydaqd/requirements.txt`):
  `cryptography` (Apache-2.0 OR BSD-3-Clause), permissive.

## Inherited Onyx code (MIT) that HNYDAQD MODIFIES

These Onyx files contain small HNYDAQD hooks. They remain Onyx MIT-licensed code
with HNYDAQD modifications; the Onyx MIT notice must stay.

- `backend/onyx/server/query_and_chat/chat_backend.py`
- `backend/onyx/chat/process_message.py`
- `backend/onyx/chat/renderer.py`
- `backend/onyx/tools/tool_constructor.py`
- `backend/onyx/tools/tool_implementations/search/search_tool.py`
- `backend/onyx/tools/tool_implementations/open_url/open_url_tool.py`
- `backend/onyx/tools/tool_implementations/python/python_tool.py`
- `backend/onyx/tools/tool_implementations/coding_agent/coding_agent_tool.py`
- `backend/onyx/connectors/connector_runner.py`
- `backend/onyx/connectors/file/connector.py`
- `backend/onyx/indexing/embedder.py`
- `backend/onyx/server/documents/document.py`
- `backend/onyx/server/onyx_api/ingestion.py`

Verify against upstream with `git diff <upstream>/main --stat` before relying on
this list; it was compiled from the project history, not generated.

## Other inherited Onyx code

All remaining files are from the Onyx FOSS project under MIT (root `LICENSE`).
`web/src/ee/` is under the Onyx Enterprise License (`web/src/ee/LICENSE`). Do not
redistribute a build that includes it unless those terms are met. `backend/ee/`
contains only an `__init__.py` in this repository.

## SBOMs

The `HNYDAQD SBOM` workflow produces two CycloneDX artifacts:
- `hnydaqd-sbom`: only the HNYDAQD layer's own declared dependencies.
- `onyx-backend-sbom`: Onyx backend requirements (`backend/requirements/default.txt`).
  This step is non-blocking and unproven; check that the artifact exists.

The web frontend dependencies are NOT covered by any SBOM yet.

## Naming note

The workflow called "HNYDAQD E2E Demo" runs a library-level demo
(`hnydaqd.demo.e2e_demo`). It is not an end-to-end run on a live Onyx stack.

## Distribution checklist

- [ ] Resolve ownership/licensing of the HNYDAQD layer (see open issue above).
- [ ] Remove or license `web/src/ee/`.
- [ ] Attach both SBOMs and a frontend dependency inventory.
- [ ] Include the Onyx MIT notice verbatim.
- [ ] Confirm no raw confidential data exists anywhere in the repository.
