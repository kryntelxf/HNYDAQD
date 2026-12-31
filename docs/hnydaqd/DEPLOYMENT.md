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

Documents classified above INTERNAL need an embedding path that HNYDAQD can
verify as local. Only the embedding model server can be PRIVATE, and only when
all of these hold:

- `HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true`.
- The server host is an IP literal in 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12,
  or 192.168.0.0/16, or `::1`.
- `HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT` equals `host:port` exactly.

Hostnames are refused, including Docker service names. The bundled compose
files set `MODEL_SERVER_HOST` and `INDEXING_MODEL_SERVER_HOST` to service names
(`inference_model_server`, `indexing_model_server`). Until you set both to an IP
literal on a network you control, RAW_SECRET and CONFIDENTIAL documents fail
closed by design.

Labels do not grant PRIVATE. `HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS` and
`HNYDAQD_PRIVATE_LLM_PROVIDERS` have no effect on trust. Built-in names such as
`ollama` and `lm_studio` are EXTERNAL. Cloud providers are never PRIVATE.

Trust boundary: an IP literal in a private range does not prove that the
network is isolated, or that the process listening there is trustworthy. Network
isolation and trust in local services remain deployment responsibilities. The
check blocks the transport from reaching a hostname, a public address, or a
redirect target. It does not prove the network is safe.

## Compatibility impact (Sprint 2P)

- LLM providers are EXTERNAL, including `ollama`, `ollama_chat`, and `lm_studio`.
  Their ceiling is INTERNAL. RAW_SECRET and CONFIDENTIAL context no longer reach
  them, even for owners.
- External tools (web search, MCP, custom OpenAPI, image generation) stay in a
  turn only with an active destination grant of purpose `tool` for each of their
  destinations. Provider names and labels grant nothing. Each grant needs an
  expiry (at most 366 days ahead). Web fetch and the dynamic web crawler have no
  fixed destination, so they stay off. Grants are managed through
  `POST /hnydaqd/destination-authorizations` and
  `POST /hnydaqd/destination-authorizations/revoke` by an actor with
  `HNYDAQD_DESTINATION_AUTH_MANAGE`. Apply migrations to one head with
  `alembic upgrade head` after the merge revision `e8b3c1a04d27`.
- `HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS` no longer raises the LLM ceiling to
  CONFIDENTIAL. Retrieval has no destination-grant check, so a label cannot
  carry that ceiling safely.
- Embedding documents for an enterprise-safe provider still need an active
  destination grant.
- Default bundled model server: refused until configured with an IP literal (see
  above).

## Recommended rollout

1. Start with `HNYDAQD_RETRIEVAL_GATE=audit` and read the logs/audit events to
   see what would be blocked.
2. Do not declare LLM providers private. No label makes a provider PRIVATE.
   Set `HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true` and the endpoint only for a
   model server that uses an IP literal in an allowed private range and that you
   control. Grant destinations explicitly for enterprise-safe providers.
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
