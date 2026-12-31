# HNYDAQD End-to-End Runbook (synthetic data, offline model)

STATUS: **never executed.** The helper tools in `scripts/hnydaqd_e2e/` are
unit-tested in CI, but every step below that touches a live Onyx stack is
UNVERIFIED. Expect to adjust URLs and field names. Do not use real data.

Goal: prove, on a running stack, what content actually reaches a model and what
the user sees, using a mock model that records everything it receives.

## 0. You need

- A Docker host with enough RAM for the Onyx stack (model servers are heavy) and
  internet access for the first model download. A Codespace or a small VPS works.
- Python 3 on that host (the helper scripts use only the standard library).

## 1. Start the recording mock model

```bash
python3 scripts/hnydaqd_e2e/mock_llm.py --port 8099 --log /tmp/llm_phase1.jsonl
```

Containers must reach it. Use the host's IP, for example `http://HOST_IP:8099/v1`.
(`host.docker.internal` needs `extra_hosts` on Linux.)

## 2. Configure and start the stack

In `deployment/hnydaqd/.env.hnydaqd` set only:

```bash
# The embedding model server must use an IP literal in a private range (not a
# hostname). Set MODEL_SERVER_HOST to that IP and declare the same host:port here.
# Without this, RAW_SECRET documents cannot be embedded.
HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE=true
HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT=<ip>:<port>
HNYDAQD_AUDIT_FILE=/var/log/onyx/hnydaqd-audit.jsonl
```

Leave everything else empty (gate enforcing, ingestion default RAW_SECRET, no
provider declared private). Start with both compose files (see DEPLOYMENT.md).

## 3. Users and model

1. Register the first user: it becomes the administrator (role OWNER in HNYDAQD).
2. Register a second, ordinary user (role INVESTOR).
3. As admin, add an LLM provider: type OpenAI, any API key, API base
   `http://HOST_IP:8099/v1`, model `mock`; make it the default.
   The provider name Onyx stores is what HNYDAQD classifies. Check it (browser
   network tab or the admin LLM provider listing). This runbook assumes `openai`.
4. Create an API key (Admin -> API Keys) and keep it as `$KEY`.

## 4. Synthetic documents

Markers must be 6 or more words so the output DLP can match them.

```bash
BASE=http://localhost:3000   # adjust to your deployment
ingest() {  # id, title, text
  curl -s -X POST "$BASE/api/onyx-api/ingestion" \
    -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
    -d "{\"document\":{\"id\":\"$1\",\"semantic_identifier\":\"$2\",\"metadata\":{},
         \"sections\":[{\"text\":\"$3\"}]}}"
}
ingest synth-alpha "Synthetic ALPHA" \
  "ALPHA synthetic procedure step one mix seventy three units of sample zulu"
```

Document ALPHA is ingested with no setting, so it is **RAW_SECRET**.

## 5. Phase 1: external model must not receive RAW_SECRET

Ask in chat, as the admin: "What is the ALPHA synthetic procedure?"

```bash
python3 scripts/hnydaqd_e2e/check_leak.py /tmp/llm_phase1.jsonl \
  --forbid "seventy three units"
```

Expected: `RESULT: OK`. Also expected: the audit file has a `CONTEXT_BLOCKED` event
for purpose `search_tool` (see step 9).

## 6. Phase 2: operator-classified INTERNAL content reaches an external model

Set `HNYDAQD_INGEST_CLASSIFICATION=INTERNAL` in `.env.hnydaqd`, restart
`api_server` and `background`, then:

```bash
ingest synth-bravo "Synthetic BRAVO" \
  "BRAVO synthetic note step two stir forty one units of sample yankee"
```

Restart the mock with a new log (`/tmp/llm_phase2.jsonl`). Ask, as the investor:
"What is the BRAVO synthetic note?"

```bash
python3 scripts/hnydaqd_e2e/check_leak.py /tmp/llm_phase2.jsonl \
  --require "forty one units" --forbid "seventy three units"
```

Expected: `RESULT: OK`.

## 7. Phase 3: a model declared private

Set `HNYDAQD_PRIVATE_LLM_PROVIDERS=openai` (a label), restart, restart the mock
with `--echo --log /tmp/llm_phase3.jsonl`. A label must not grant PRIVATE.

- As the admin ask about ALPHA. Expected: the mock log does not contain ALPHA
  (`--forbid "seventy three units"`). The model receives no RAW_SECRET context,
  even for an OWNER.
- Restart the mock with a fresh log, then as the investor ask about ALPHA.
  Expected: `--forbid "seventy three units"` passes.

## 8. Phase 4: tools and files (optional)

- With the private declaration still set, external tools (web search, MCP,
  custom) should be absent from the tool list unless a `tool` grant exists for
  their destination.
- Attach a file in chat on the external-model setup (undeclared provider):
  expected rejection naming the classification.

## 9. Audit

```bash
docker compose exec api_server python -m hnydaqd.audit.verify /var/log/onyx/hnydaqd-audit.jsonl
docker compose exec api_server python -m hnydaqd.audit.anchor create /var/log/onyx/hnydaqd-audit.jsonl
```

Expected: verify exits 0 and an anchor line is printed. Store it off the host.
Look at the events: they must contain counts and levels, never document text.

## 10. Record the outcome

Write what passed and what did not, with the exact commands and versions, into
TEST_MATRIX.md (change "Complete chat on a live Onyx stack" from NOT TESTED).
Delete the synthetic documents afterwards.

## Known unknowns to resolve while running this

- Whether the mock model's tool call is accepted by this Onyx version's tool
  loop, and the exact provider name and base URL Onyx stores.
- Whether the default ingestion connector-credential pair exists on a fresh stack.
- Whether the checker's markers appear in the log in the form Onyx sends them.
