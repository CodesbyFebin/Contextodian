# Feature-preservation matrix

Each row names a feature, where it lives and the test or CI job that would fail if it broke.
This is a map of existing evidence, not a new certification.

| Feature | Code | Test / job |
| --- | --- | --- |
| Context engineering (relevance, dedupe, budget, digest) | `backend/src/services/context-engine.js` | `backend/test/engine.test.js`, `http.test.js` |
| Token estimates (UTF-8 bytes / 4) | `context-engine.js` | `engine.test.js` |
| Model-specific tokenization (gpt-4, gpt-3.5-turbo, gpt-4o, gpt-4o-mini) | `services/tokenizer.js`, `services/model-context.js` | `tokenizer.test.js`, `tokenizer-conformance.test.js` |
| Quality-aware compression (`optimizeModelContext`) | `services/model-context.js` | `model-context.test.js`, `tokenizer-conformance.test.js` |
| Scoped per-tenant API keys, scopes, rate limits | `auth.js` | `auth.test.js`, `security-regressions.test.js`, `adversarial.test.js` |
| Tenant isolation in queries + PostgreSQL RLS | `storage/pg-store.js`, `storage/migrations/002_row_level_security.sql` | `pg.test.js` (RLS role test) |
| Runtime role privilege validation | `storage/pg-roles.js` | `pg.test.js` (privilege escalation tests, server startup) |
| Transactional writes, rollback | `storage/json-store.js`, `pg-store.js` | `http.test.js`, `concurrency.test.js`, `pg.test.js` |
| Signed intents, replay protection, receipts | `trust/protocol.js`, `routes/trust.js` | `trust.test.js`, `attestation.test.js`, `concurrency.test.js`, `pg.test.js` |
| Server-signed receipts, offline verifier | `trust/signing.js`, `cli/verify-receipt.mjs` | `attestation.test.js`, `offline-verify.test.js` |
| Signing-key rotation, revocation, history | `trust/keyring.js` | `keylifecycle.test.js` |
| Bound model execution, fencing, crash recovery, reconcile | `trust/execution.js`, `routes/ollama.js` | `execution.test.js`, `execution-recovery.test.js` |
| Audit chain, checkpoints, anchors, equivocation | `audit.js`, `cli/verify-audit.mjs` | `audit.test.js`, `audit-anchor.test.js`, `audit-equivocation.test.js`, `pg.test.js` |
| RFC 3161 timestamp CLI | `cli/timestamp-audit.mjs` | `timestamp.test.js`, CI `timestamp-live` |
| PostgreSQL backup and restore | `storage/pg-backup.js`, `scripts/pg-backup.mjs`, `pg-restore.mjs` | `pg.test.js` (backup/restore), CI `docker` |
| JSON → PostgreSQL migration | `storage/migrate-json.js`, `scripts/migrate-json-to-pg.mjs` | `pg.test.js` |
| Historical receipts (unsigned RC1 receipts still verify) | `trust/protocol.js` | `attestation.test.js` ("without attestation still verifies") |
| Agent SDK | `packages/agent-sdk/index.mjs` | `packages/agent-sdk/test.mjs`, CI `sdk` |
| MCP server tools | `mcp-server/src/index.mjs` | `mcp-server/smoke.mjs`, CI `mcp` |
| Frontend dashboard | `frontend/src/App.jsx` | CI `frontend` build, CI `browsers (chromium/firefox/webkit)` |
| Metrics endpoint | `metrics.js` | `metrics.test.js`, `adversarial.test.js` (label injection) |
| Real-model benchmark (100 deterministic cases) | `scripts/model-benchmark.mjs` | CI `real-model` |
| Reproducible build + SBOM + provenance | `scripts/repro-build.sh`, CI jobs | CI `reproducible-build`, `sbom`, provenance attestation |
| Docker Compose stack (roles, migrate, restart persistence) | `docker-compose.yml`, `docker/postgres-init.sh`, `scripts/compose-smoke.mjs` | CI `docker` |
