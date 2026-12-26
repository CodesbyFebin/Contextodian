# RC2 evidence — production trust, security and reliability

Branch: `feat/ultimate-3.0-max-rc1` (same draft PR #5) · Draft only, no merge, no release.
Base for this round: RC1 commit `826ee9f`.

## Review findings → change → test

| RC2 finding / tracker item | Status | Change | Test |
| --- | --- | --- | --- |
| Database tenant isolation (no RLS) | Fixed | `migrations/002_row_level_security.sql` enables and forces RLS on `contextodian_records`, `contextodian_intents`, `contextodian_api_keys`; `pg-store.js` sets `contextodian.tenant_id` transaction-locally before every statement; key lookup policy uses `contextodian.api_key_hash` | `test/pg.test.js` → "row-level security enforces tenant isolation for a non-superuser role" (raw `SELECT` with no setting returns 0 rows; cross-tenant insert refused by policy) |
| Signing-key lifecycle (single key, no history) | Fixed | `src/trust/keyring.js`: registry of key files with `active`/`retired`/`revoked`; `POST /v2/server-keys/rotate`, `POST /v2/server-keys/:keyId/revoke`, `GET /v2/server-key` lists the registry; verification resolves the signing key by `attestation.key_id` | `test/keylifecycle.test.js` → "rotation retires the old key, revocation stops it verifying", "HTTP: receipts verify across rotation and stop verifying after revocation", "export carries the public key of the key that signed that receipt" |
| Concurrent key initialisation (not exclusive/atomic) | Fixed | Key file is written to a temp path and linked with `link(2)` (fails on EEXIST); rotation/revocation hold an exclusive lock file | `test/keylifecycle.test.js` → "concurrent initialisation in four processes yields one key" |
| Model execution binding (caller-controlled model, prompt, limit) | Fixed | Optional signed `execution: { model, prompt_hash, max_output_tokens }` in the intent; `checkExecutionBinding` in `protocol.js`; Ollama route refuses 403 on any mismatch or missing binding | `test/execution.test.js` → "model execution must match the signed execution binding", "an intent without a signed execution binding cannot reach the model" |
| Execution replay through the Ollama route | Fixed | One-time execution claim written in a transaction before the model call; result recorded on the receipt with an Ed25519 execution attestation; a failed call releases the claim | `test/execution.test.js` → same test (second call 409), "a failed model call releases the claim so the intent can be retried", "tampering with the recorded execution output is detected" |
| JSON → PostgreSQL data migration with rollback | Fixed | `src/storage/migrate-json.js` + `scripts/migrate-json-to-pg.mjs` (`--dry-run`); one transaction; source file never modified; idempotent | `test/pg.test.js` → "JSON state migrates losslessly, is idempotent and rolls back on failure" |
| Multi-process transaction and replay protection tests | Fixed | Two real `src/server.js` processes on one PostgreSQL database | `test/pg.test.js` → "two server processes share one nonce claim and one execution" |
| Vite/esbuild advisory | Fixed | Frontend upgraded to Vite 8; `npm audit` clean in backend, frontend, mcp-server | `npm run build` in frontend; CI `security` job |
| Trusted timestamps (RFC 3161) | Not done | — | — |
| Docker Compose startup / restart / persistence tests | Not done | Compose file unchanged from RC1 (adds a `postgres` service) | — |
| Cross-browser E2E (Chromium, Firefox, WebKit) | Not done | — | — |
| Model-specific token counting | Not done | — | — |
| SBOM, build provenance, reproducible builds | Not done | — | — |
| OpenTelemetry, audit logs, health metrics | Not done | `/health` reports storage kind, signed receipts and the active server key id | — |

## Test evidence map (new in RC2)

| Test file | What it proves |
| --- | --- |
| `backend/test/keylifecycle.test.js` | One key under concurrent init; rotation keeps history; revocation stops verification; legacy RC1 key import; env key selection; HTTP rotation/revocation end to end; export uses the signing key's public key |
| `backend/test/execution.test.js` | Signed execution binding enforced before any model call; one execution per intent; claim released on upstream failure; output tampering detected; execution attestation verifies |
| `backend/test/pg.test.js` (extended) | RLS under a `NOSUPERUSER NOBYPASSRLS` role; lossless JSON→PostgreSQL migration, dry-run, idempotency, rollback; two-process concurrency |

## What was run

- `cd backend && npm test` — 49 tests: 42 pass, 7 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 49 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- `node --test packages/agent-sdk/test.mjs` — 5 pass.
- `cd mcp-server && npm run smoke` — passed.
- `cd frontend && npm ci && npm run build` — built with Vite 8; `npm audit --audit-level=high` clean in all three workspaces.
- CI on the RC2 commit 232d6dc (run 51853040421), all seven jobs green: backend (Node 22), backend (Node 24), postgres (postgres:16 service — 49 tests, 49 pass, 0 skipped, including the RLS, migration and two-process tests), frontend (Vite 8 build), mcp, sdk, security.

## Not done in RC2

- RFC 3161 trusted timestamps; external anchoring of receipts.
- Docker Compose startup/restart tests (no Docker in the authoring environment).
- Browser E2E (Chromium/Firefox/WebKit) and accessibility tests.
- Model-specific token counting.
- SBOM, provenance attestations, reproducible builds.
- OpenTelemetry traces and audit log export.
- Row-level security depends on the deployment connecting as a non-superuser role; the migration cannot enforce that, and the README documents the role setup.
- The review findings were re-derived by inspecting the pinned RC1 commit; the two multi-process and RLS tests were executed here and in CI, but no external penetration test was performed.
