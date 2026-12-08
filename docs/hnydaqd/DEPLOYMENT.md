# HNYDAQD Deployment Guide

Prototype guidance. Read KNOWN_LIMITATIONS.md first.

## Run

```bash
cp deployment/hnydaqd/.env.template deployment/hnydaqd/.env.hnydaqd
# edit .env.hnydaqd, then export its values or load them into your shell/.env
docker compose -f deployment/docker_compose/docker-compose.yml \
               -f deployment/hnydaqd/docker-compose.hnydaqd.yml up -d
```

The overlay passes the same HNYDAQD settings to `api_server` AND `background`.
Both must have them: retrieval, chat, tools, and output DLP run in the API
server; indexing, embedding, and connector sanitization run in the background
workers. Other services (for example `mcp_server`, `webhook_server`) are not
covered by the overlay and have not been audited.

## Embedding provider note

Documents classified above INTERNAL cannot be embedded by a provider that is not
declared private. If your embedding model server runs inside your own boundary
(the default bundled server does), set `HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true`;
otherwise ingestion of RAW_SECRET or CONFIDENTIAL documents fails by design.

## Recommended rollout

1. Start with `HNYDAQD_RETRIEVAL_GATE=audit` and read the logs/audit events to
   see what would be blocked.
2. Declare your trusted providers: `HNYDAQD_PRIVATE_LLM_PROVIDERS`,
   `HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS`, and the embedding equivalents.
   Set `HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true` only if that is true.
3. Set role allow-lists (`HNYDAQD_OWNER_EMAILS`, `HNYDAQD_SCIENTIST_EMAILS`).
4. Ingest protected documents through the HNYDAQD path so they carry trusted
   metadata. Anything without it is treated as RAW_SECRET.
5. Switch to `enforce` (leave the variable empty).

## Audit trail

With the overlay, audit records go to `/var/log/onyx/hnydaqd-audit.jsonl` in
each of `api_server` and `background` (two volumes, so two chains). Verify with:

```bash
docker compose exec api_server python -m hnydaqd.audit.verify /var/log/onyx/hnydaqd-audit.jsonl
docker compose exec background python -m hnydaqd.audit.verify /var/log/onyx/hnydaqd-audit.jsonl
```

Exit code 0 means the chain is intact. Export and anchor the latest hash
somewhere you control; the chain alone cannot reveal tail truncation.

## Anchoring the audit trail

Create an anchor regularly (for example daily and before any handover) and store
it OFF the server:

```bash
docker compose exec api_server python -m hnydaqd.audit.anchor create /var/log/onyx/hnydaqd-audit.jsonl
```

Copy the printed JSON line somewhere the server cannot edit (private repo,
email, ticket). Later, bring the audit file and your saved anchors together:

```bash
python -m hnydaqd.audit.anchor check hnydaqd-audit.jsonl anchors.jsonl
```

Exit code 0 means every anchored point is still in the file. Exit code 1 means
the file was truncated or rewritten. `HNYDAQD_AUDIT_ANCHOR_KEY` optionally signs
anchors with an HMAC; it protects only anchors stored on a semi-trusted medium.

## Do not

- Put real confidential data in the public repository.
- Treat green unit tests as proof that the integration works; run your own
  end-to-end checks with synthetic data first.
- Present the audit file as immutable evidence; it is tamper-evident only.
