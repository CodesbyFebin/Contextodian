# Contextodian — Context Engineering Infrastructure for AI

**Evidence-first context packs for agents, with transparent token estimates and source references.**

Contextodian is a self-hostable, single-workspace full-stack MVP. It takes a task and a set of source documents, selects relevant excerpts, deduplicates them, applies limited PII masking, and constructs a source-linked pack with a token budget and SHA-256 digest.

## Features
- React/Vite web dashboard: Engineer, Vault, Agents, Factory, Marketplace, History, Usage
- Express API authenticated via one workspace API key (no public user accounts in this MVP)
- Token budget enforcement using the documented **UTF-8 bytes / 4 estimate**
- Task relevance ranking, duplicate elimination, and limited email/token-pattern masking
- JSON-on-disk persistence with atomic file replacement
- Agent registration (registry only; no real model connections)
- Batch factory runs (up to 50 tasks), context history, and private marketplace entries
- Docker Compose and Node.js tests

**100:10 is an optimization target, not a guaranteed compression ratio, accuracy score, or certification.** Models and billing are not connected. Local AI is a roadmap feature, not a simulated chat.

## Quick start
Requires Node.js 22+.
```bash
cp .env.example .env
# Set CONTEXTODIAN_API_KEY to a randomly generated secret (24+ characters)
cd backend && npm install && npm test && npm start
# Another terminal:
cd frontend && npm install && npm run dev
```
Visit http://localhost:5173 and enter the configured workspace API key in the dashboard.

## Docker
```bash
cp .env.example .env
# Edit CONTEXTODIAN_API_KEY
docker compose up --build
```
API: http://localhost:4000/health, dashboard: http://localhost:5173.

## API
All `/v1/*` endpoints require `Authorization: Bearer <CONTEXTODIAN_API_KEY>`. Health endpoint does not.
- `POST /v1/context` — task, optional sources, max_tokens
- `POST /v1/context/optimize` — deterministic re-engineering, not artificial certification
- `GET /v1/sources`, `POST /v1/sources`, `DELETE /v1/sources/:id`
- `GET /v1/agents`, `POST /v1/agents`, `DELETE /v1/agents/:id`
- `GET /v1/runs`
- `POST /v1/factory/run` — tasks array, max_tokens
- `GET /v1/marketplace`, `POST /v1/marketplace`, `DELETE /v1/marketplace/:id`
- `GET /v1/billing/usage` — estimated usage; **billing not configured**

Example:
```bash
curl -X POST localhost:4000/v1/context \
  -H "Authorization: Bearer $CONTEXTODIAN_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"task":"Fix login","sources":[{"id":"auth","text":"Fix login by checking token expiry and session cookies."}],"max_tokens":200}'
```

## Security and limitations
This is a self-hosted implementation, not independently security-audited enterprise infrastructure. The workspace API key is the full-access tenant owner: keep it server-side and mint scoped per-tenant keys for agents and services (see RC1 below). The browser stores the key only in React component state, not localStorage. Key is transmitted to the same-origin Vite proxy. Rate limiting is per key, in-process; the JSON store is single-process only, so run PostgreSQL when more than one API process writes. The masking rules are not comprehensive DLP. API is bound to loopback on the Docker host, by default. No claims of guaranteed 100/100 or compliance certification.

## Roadmap
PostgreSQL/pgvector, hybrid retrieval, MCP connectors, local model inference (Ollama, LM Studio, WebLLM), multi-workspace roles, audit-grade tracing, tested task-success evaluation, real billing.


## v2 Trust Gate (experimental)

The Proof Gate dashboard signs a short-lived Ed25519 intent in-browser, registers a public JWK, requests source admission, executes once, and verifies SHA-256 context and source hashes. Use the Vault tab to create a source first. The private key is ephemeral and not stored.

- POST /v2/agents — register agent signing public key
- POST /v2/intents — admit a signed context request
- POST /v2/context — execute admitted intent once
- GET /v2/receipts/:id/verify — recheck provenance and deterministic replay
- POST /v2/models/ollama/chat — optional real Ollama integration, disabled by default

See docs/TRUST_PROTOCOL.md and AGENTS.md. CI must pass before merger. Since RC1, executed receipts are **signed by the server Ed25519 key** and can be verified offline against its pinned fingerprint; VERIFIED still does **not** prove factual correctness.

## Ultimate MAX RC6 — retained checkpoints, tokenization, backup and metrics

### Audit: retained checkpoints, rollback detection, key rotation

- `node cli/verify-audit.mjs export.json PINNED_SERVER_KEY_SHA256 [RETAINED_CHECKPOINT.json]` — pass a checkpoint you kept from an earlier run: the exported log must still contain that checkpoint's event and its head must not be behind it (`retained_checkpoint_in_chain`, `no_rollback`). A rollback or rewritten history fails.
- Checkpoints are verified with the key that signed them (`attestation.key_id` looked up in the keyring), so a checkpoint created before a key rotation still verifies; revoking that key makes it unverifiable.

### Model-specific tokenization

- `backend/src/services/tokenizer.js` counts tokens with the real tiktoken BPE encoding for known OpenAI models (`gpt-4`, `gpt-4o`, …) via `js-tiktoken`, and reports `exact: true` with `method: "tiktoken:cl100k_base"` (or `o200k_base`). Any other model falls back to the UTF-8 bytes / 4 estimate with `exact: false`.
- `POST /v1/tokens/count` (`context:engineer`) returns `{ tokens, method, exact, estimate, difference }`.
- The benchmark script now prints the same context counted with cl100k_base and with the estimate.

### Backup and restoration (PostgreSQL)

- `backend/scripts/pg-backup.mjs --database-url <owner url> --out backup.json` dumps every tenant table as one JSON document with a SHA-256 checksum.
- `backend/scripts/pg-restore.mjs --database-url <owner url> --in backup.json` refuses a backup whose checksum does not match, replaces all tables in one transaction, and leaves records, receipts, audit chain and checkpoints intact.

### Metrics

- `GET /metrics` (authenticated, `trust:read`) returns Prometheus text: `http_requests_total{method,route,status}`, `http_request_duration_ms_{count,sum,max}` per route and `process_uptime_seconds`. It is a local counter registry, not an OpenTelemetry SDK.

## Ultimate MAX RC5 — audit vault hardening

RC5 closes the AuditVault findings from the RC4 review. Tests are in `backend/test/audit.test.js` and `backend/test/pg.test.js`.

### Concurrent appends and sequence uniqueness

- Audit events now live in `contextodian_audit_events` with `PRIMARY KEY (tenant_id, seq)` (migration `003_audit_vault.sql`), and each tenant has a head row in `contextodian_audit_heads`.
- `appendAudit` takes `SELECT … FOR UPDATE` on the tenant's head row before computing the next sequence, so concurrent PostgreSQL transactions cannot take the same seq. The JSON store serializes transactions and rejects a duplicate seq.
- Existing RC4 audit events (stored in `contextodian_records`) are copied into the new tables by the migration and keep their v1 hashes.

### Tenant-bound, versioned hashes

- v2 events hash `{ v: 2, tenant_id, id, seq, at, actor, action, subject, detail, prev_hash }` under the domain `contextodian/audit-v2/v1`. The same event under another tenant or with another id has a different hash.
- `verifyAuditChain(events, tenantId, { fromSeq })` checks sequence continuity, `prev_hash` links and the tenant-bound hash.

### Signed checkpoints, independent anchors and tail deletion

- `POST /v2/audit/checkpoint` (scope `keys:manage`) signs the current head with the active server Ed25519 key: `{ protocol: "contextodian/audit-checkpoint/v1", payload: { tenant_id, seq, hash, key_id, at }, signature }`.
- `GET /v2/audit/checkpoints` lists them; `GET /v2/audit/export` returns a page of events, the head and the newest checkpoint plus its server public key.
- `node cli/verify-audit.mjs export.json PINNED_SERVER_KEY_SHA256` verifies the checkpoint signature against the pinned key, the tenant-bound chain, that the checkpoint is in the exported chain, and that the head still reaches the checkpoint (a truncated or rewritten tail is detected).
- `GET /v2/audit?after=&limit=` is paginated (default 100, max 500) with `head`, `next_after`, `has_more` and a page-level chain check.

## Ultimate MAX RC4 — independent trust, intelligence and production assurance

RC4 hardens the RC3 execution state machine and privilege checks, and adds the audit log and benchmark tools.

### TrustGuard — reconciliation and execution transitions

- Reconciliation now requires the dedicated scope `executions:reconcile` (the workspace key has it; `trust:execute` does not), a non-empty `evidence` string (provider request id or log reference), and a claim whose phase is `ambiguous`. A live claim (`claimed` or `sending` inside its lease) is refused and left untouched.
- `markSending` requires phase `claimed`, the same fencing token and a live lease. `finalizeExecution` requires phase `sending` and the same token.
- Upstream failure classification is conservative: only connection refused, DNS failure and host unreachable are `not_sent`. Every HTTP response, including 4xx, is ambiguous. `CONTEXTODIAN_PROVIDER_REJECTS_BEFORE_EXECUTION=1` documents a provider that rejects before running.

### DeployGuard — database privilege validation

`checkRuntimePrivileges` now also rejects: a runtime role with `CREATEROLE`; a role that is a member of a superuser or `BYPASSRLS` role (inherited bypass); a role that owns a tenant table or the schema; and tenant tables that do not resolve, schema-qualified, in the expected schema.

### AuditVault — hash-chained audit log

- `backend/src/audit.js` writes per-tenant, append-only events in the same transaction as the action: `intent.admitted`, `intent.executed`, `execution.claimed`, `execution.completed`, `execution.released`, `execution.ambiguous`, `execution.reconciled`, `server_key.rotated`, `server_key.revoked`.
- Each event carries `seq`, `prev_hash` and `hash`; editing or deleting an event breaks the chain. `GET /v2/audit` returns the events and `{ok, count, head}` from `verifyAuditChain`.

### ContextBench

`node backend/scripts/benchmark.mjs [iterations]` prints a JSON baseline (median/p95 latency, ops/sec, token before/after). It measures pure CPU work only.

## Ultimate MAX RC3 — production assurance

RC3 closes the three release blockers found in RC2 and adds the role split the Docker stack was missing. Tests are in `backend/test/`.

### Split database roles and startup privilege validation

- `DATABASE_URL` is now the **restricted runtime role** (`NOSUPERUSER NOBYPASSRLS`). Migrations and grants run separately: `CONTEXTODIAN_MIGRATION_DATABASE_URL` (owner/admin) via `node src/migrate.js`, or the one-shot `migrate` service in `docker-compose.yml`.
- `createPgStore` never migrates. With `validatePrivileges` (the server default) startup fails when the runtime role is a superuser or has `BYPASSRLS`, or when row-level security is not enabled and forced on the tenant tables. `CONTEXTODIAN_ALLOW_PRIVILEGED_DB=1` is an explicit local-dev opt-out that logs a warning.
- `docker-compose.yml` now runs three roles: the Postgres bootstrap user (`contextodian_admin`, owner), the restricted `contextodian_app` role created by `docker/postgres-init.sh`, and the API, which connects as `contextodian_app` after the `migrate` service completes.

### Durable execution claims, fencing and crash recovery

`src/trust/execution.js` stores an explicit execution state on the intent row:

| Phase | Meaning | What a new request may do |
| --- | --- | --- |
| `claimed` (lease live) | a worker reserved the execution, has not contacted the provider | 409, wait |
| `claimed` (lease expired) | the worker crashed before sending | take over with a new fencing token |
| `sending` (lease expired) | the worker may have reached the provider | becomes `ambiguous`, 409 |
| `ambiguous` | the provider may have executed | 409 until an operator reconciles |
| no claim + `execution_result` | completed and attested | 409, already recorded |

- Every claim has a random fencing token and a lease (`CONTEXTODIAN_EXECUTION_LEASE_MS`, default 30 s). A worker whose token was superseded cannot write the execution; moving a claim to `ambiguous` rotates the token.
- A definite failure — connection refused, DNS failure, provider 4xx — releases the claim so the intent can be retried. A timeout, aborted request, reset, provider 5xx or unreadable response is **ambiguous**: the intent stays blocked, because the provider may have executed it.
- Reconciliation: `POST /v2/receipts/:id/executions/reconcile` with `{ "outcome": "failed", "note": "..." }` (scope `trust:execute`) records who confirmed the provider did not complete the request and releases the claim. Nothing can mark an execution completed on the provider's behalf; `outcome: "completed"` is refused.
- `GET /v2/receipts/:id/verify` now also returns `execution_claim` (current phase) and `execution` (recorded result).

### CI

- New `docker` job: `docker compose up --build`, signed-intent smoke (`scripts/compose-smoke.mjs setup`), `docker compose restart api`, then `verify` — source, receipt, signature and one-time execution must survive the restart.
- New `sbom` job: CycloneDX SBOM for backend, frontend and mcp-server uploaded as an artifact.

## Ultimate MAX RC2 — database-enforced isolation, key lifecycle, bound model execution

RC2 builds on RC1 (same draft PR). Every item below is covered by tests in `backend/test/`.

### Database-enforced tenant isolation (PostgreSQL RLS)

- `migrations/002_row_level_security.sql` enables and forces row-level security on `contextodian_records`, `contextodian_intents` and `contextodian_api_keys`.
- Policies compare `tenant_id` with the transaction-local setting `contextodian.tenant_id`, which `pg-store.js` sets with `set_config(..., true)` before every statement. An unset setting matches no row.
- RLS does not apply to superusers or roles with `BYPASSRLS`. Connect the API as a role created `NOSUPERUSER NOBYPASSRLS` (SQL in the migration header and below); run migrations as the owner.
  ```sql
  CREATE ROLE contextodian_app LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS;
  GRANT USAGE ON SCHEMA public TO contextodian_app;
  GRANT SELECT, INSERT, UPDATE, DELETE ON contextodian_records, contextodian_intents, contextodian_api_keys TO contextodian_app;
  ```
- Tested with a real restricted role: a raw `SELECT` with no tenant setting returns zero rows, and a cross-tenant insert is refused by the policy.

### Lossless JSON → PostgreSQL migration

- `node backend/scripts/migrate-json-to-pg.mjs --state data/state.json --database-url postgres://... [--dry-run]`.
- The source file is only read; everything is inserted in one transaction, so a failure leaves the database unchanged and the JSON store keeps working. Re-running skips records that already exist. Counts are printed as JSON.
- Covers sources, agents, marketplace, runs, trust agents, intents (with receipts) and API keys.

### Server signing-key lifecycle

- Keys live in `DATA_DIR/server-keys/<key_id>.json`; an RC1 `server-signing-key.json` is imported and keeps its fingerprint.
- Initialisation is exclusive and atomic (temp file + `link(2)`), so concurrent processes agree on one key; rotation and revocation take an exclusive lock.
- `POST /v2/server-keys/rotate` (scope `keys:manage`) makes a new active key and marks the old one `retired`; `POST /v2/server-keys/:keyId/revoke` revokes a key. `GET /v2/server-key` lists the registry.
- Receipts are verified with the key that signed them (looked up by `attestation.key_id`), so rotated keys keep historical receipts verifiable and revoked keys verify nothing. The export carries the public key of the key that signed that receipt.

### Model execution bound to the signed intent

- An intent may carry an optional signed `execution` object: `{ model, prompt_hash, max_output_tokens }`. `prompt_hash` is `sha256("contextodian/prompt/v1\n" + prompt)`.
- `POST /v2/models/ollama/chat` refuses (403) any intent without a binding or any request whose model, prompt or output limit differs from the signed values. The binding is covered by the intent signature.
- Each verified intent can be executed on a model once: the claim is taken in a transaction, the output digest is recorded on the receipt, and the server attaches an Ed25519 `execution` attestation. A failed model call releases the claim. The receipt verification reports `checks.execution_attestation`.
- SDK: `executionBinding({model, prompt, max_output_tokens})`, `admitSigned({..., execution})`, `executeModel(...)`.

### Concurrency and supply chain

- Multi-process test: two `src/server.js` processes on one PostgreSQL database receive the same signed intent simultaneously — one admission, one execution.
- Frontend upgraded to Vite 8 (resolves the esbuild dev-server advisory); `npm audit --audit-level=high` is clean in all three workspaces.

## Ultimate MAX RC1 — production hardening

RC1 adds the storage, authorization and evidence layer the trust protocol was missing. Everything below is covered by tests in `backend/test/`.

### Storage: PostgreSQL or single-process JSON

- Set `DATABASE_URL` to run on PostgreSQL (`backend/src/storage/pg-store.js`, schema in `backend/src/storage/migrations/001_init.sql`). Without it, the JSON file store is used (single process only).
- Every record carries a `tenant_id`; every query filters by the authenticated tenant. Cross-tenant reads return nothing and cross-tenant writes return 404/403.
- Writes are transactional: a request only becomes visible after the transaction commits, and a failed write rolls back. This applies to the v1 collections, the v2 trust state and API keys.
- Replay protection is a `UNIQUE (tenant_id, agent_id, nonce)` index on `contextodian_intents`, claimed in the same transaction that stores the intent. Concurrent admissions of one nonce admit exactly one intent.
- Intent execution locks the row (`SELECT ... FOR UPDATE`); concurrent executions of one intent run it once.

### Scoped authentication

- `CONTEXTODIAN_API_KEY` stays the workspace key: tenant owner, all scopes (`tenant` = `CONTEXTODIAN_TENANT`, default `default`).
- `POST /v1/api-keys` (scope `keys:manage`) mints a per-tenant key: `{ tenant, subject, scopes }`. The key is returned once; only its SHA-256 hash is stored. `GET /v1/api-keys?tenant=...` lists metadata, `DELETE /v1/api-keys/:id` revokes.
- Scopes: `sources:read|write`, `agents:read|write`, `marketplace:read|write`, `context:engineer`, `runs:read`, `usage:read`, `trust:agents`, `trust:admit`, `trust:execute`, `trust:read`, `keys:manage`. Missing scope returns 403.
- Rate limiting is a per-key window (`CONTEXTODIAN_RATE_LIMIT_PER_MIN`, default 120).
- Internal errors return `{ "error": "Internal server error" }` with status 500; exception messages are logged, never returned.

### Server-signed receipts and offline verification

- On first start the server generates an Ed25519 key in `DATA_DIR/server-signing-key.json` (mode 0600), or uses `CONTEXTODIAN_SERVER_SIGNING_KEY_JWK`. `key_id` is the SHA-256 fingerprint of the public JWK.
- Executing a verified intent attaches `attestation` to the receipt: an Ed25519 signature over a canonical payload binding `key_id`, `intent_id`, `tenant_id`, state and the hash of the proof core. `proof.signed_receipt` becomes `true`.
- `GET /v2/server-key` publishes the public JWK and `key_id` for pinning. `GET /v2/receipts/:id/verify` re-checks the attestation.
- A receipt stays verifiable after its sources are edited or deleted: current source state is reported as `observations.current_sources_match`, not as part of validity. Execution still fails closed if a source changes between admission and execution.
- Offline: `node cli/verify-receipt.mjs export.json AGENT_FINGERPRINT SERVER_FINGERPRINT`.

### Environment

| Variable | Purpose |
| --- | --- |
| `CONTEXTODIAN_API_KEY` | Workspace (tenant owner) key, 24+ characters |
| `DATABASE_URL` | PostgreSQL connection string; omit for the JSON store |
| `CONTEXTODIAN_TENANT` | Tenant owned by the workspace key (default `default`) |
| `CONTEXTODIAN_RATE_LIMIT_PER_MIN` | Per-key requests per minute (default 120) |
| `CONTEXTODIAN_SERVER_SIGNING_KEY_JWK` | Ed25519 private JWK for receipt signing (optional) |
| `CONTEXTODIAN_PG_POOL_MAX` | PostgreSQL pool size (default 10) |

## Local CLI

Run without installing any additional CLI dependencies:

    node cli/contextodian.mjs --task "Explain retries" --source README.md --max-tokens 500


## Integration and proof export

- API v2: Ed25519 intent signing, policy admission, replay checks, lifecycle, source snapshots, Merkle root, integrity verification.
- SDK: packages/agent-sdk/index.mjs, with signing kept in the caller.
- Native MCP v2 stdio: mcp-server/ (install dependencies and run npm run smoke).
- CLI: cli/contextodian.mjs for standalone lexical context packs.
- Offline verification: cli/verify-receipt.mjs export.json PINNED_SIGNER_KEY_FINGERPRINT.
- HTTP integration test and source/receipt tamper regression coverage.
- For source-bearing proof export, set CONTEXTODIAN_ALLOW_PROOF_EXPORT=1. The default is disabled to prevent accidental disclosure of original sources.

## Limitations and release gate

- Mainline deployment is not hosted by this PR. This is a self-hosted single-workspace application, not audited multi-tenant SaaS.
- The verified state means reproducible output and source integrity only, never truth or downstream task success.
- Receipts are signed by the server key (RC1) but not externally anchored or timestamped; a database administrator can still rewrite local state. Verify against a pinned server fingerprint to detect that.
- Multi-tenant isolation is enforced by tenant-scoped queries, not row-level security. It has not been penetration tested.
- PostgreSQL is exercised in CI against a real postgres:16 service and in tests via `DATABASE_URL`; the JSON store remains single-process only.
- Compression ratios are estimates using UTF-8 bytes / 4; no certified 100/100 claims.
- Complete external validation, real-time load tests, role-based admin UI, billing and knowledge-vector search remain roadmap items. Token counts are still UTF-8 bytes / 4 estimates, not a model tokenizer.

