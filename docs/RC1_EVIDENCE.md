# RC1 evidence — production security and persistence

Branch: `feat/ultimate-3.0-max-rc1` · Draft PR #5 only, no merge, no release.

This document maps the 20 static findings from the MAX audit to what RC1 changed and to the test that demonstrates it. RC2 (see docs/RC2_EVIDENCE.md) adds row-level security, key lifecycle, bound model execution, JSON→PostgreSQL migration and multi-process tests on top of this. A finding is "fixed" only where a test would fail without the change. Nothing here is a claim of independent audit, penetration testing or a 100/100 score.

## Finding status

| ID | Finding | RC1 status | Evidence |
| --- | --- | --- | --- |
| C01 | Shared workspace key gives broad access without per-agent authorization | Fixed | Scoped per-tenant API keys (`POST /v1/api-keys`, `src/auth.js`); `test/auth.test.js` → "scoped API keys are tenant-bound, scope-limited and revocable" (403 on out-of-scope routes) |
| C02 | No tenant isolation or workspace-scoped queries | Fixed | `tenant_id` on every record, every store query filters by the authenticated tenant; `test/auth.test.js` (cross-tenant list/delete/admit), `test/pg.test.js` → "tenant-scoped records, unique keys and transactional rollback" |
| C03 | Main branch mutates v1 state before persistence succeeds | Fixed | PR #4 change kept and re-expressed on top of transactional writes; `test/http.test.js` → "failed v1 writes leave stored and visible data intact" |
| C04 | v2 trust routes also mutate state before successful persistence | Fixed | Trust writes run in one store transaction; `test/concurrency.test.js` → "failed trust-state persistence leaves the intent usable and not admitted", `test/pg.test.js` rollback case |
| C05 | Receipts are not signed by a trusted server identity | Fixed | Server Ed25519 attestation (`src/trust/signing.js`, `verifyAttestation` in `src/trust/protocol.js`); `test/attestation.test.js`, `test/offline-verify.test.js` |
| C06 | Replay protection is not backed by transactional database constraints | Fixed | `UNIQUE (tenant_id, agent_id, nonce)` on `contextodian_intents`, claimed in the intent transaction; `test/pg.test.js` → "the nonce unique index makes replay protection durable", `test/concurrency.test.js` → "concurrent admissions of the same nonce admit exactly one intent" |
| C07 | JSON storage unsuitable for concurrent API processes | Mitigated | PostgreSQL store added (`src/storage/pg-store.js`, `migrations/001_init.sql`); JSON store documented as single-process only |
| C08 | Agent registration lacks granular enrollment authorization | Fixed | `POST /v2/agents` requires `trust:agents`; `test/auth.test.js` (403 for a key without it) |
| C09 | No signing-key rotation or revocation lifecycle | Partial | API key revocation added (`DELETE /v1/api-keys/:id`, tested). Server signing-key rotation is not implemented |
| C10 | Global rate limiting instead of per-tenant/per-agent quotas | Fixed | Per-key 60 s window (`src/auth.js`); `test/auth.test.js` → "rate limiting is per key, not one global counter" |
| C11 | Historical verification depends on current source availability | Fixed | `current_sources_match` is an observation, not a validity check; `test/attestation.test.js` → "historical verification does not depend on current source availability" |
| C12 | Proof exports can contain original sensitive source content | Open (unchanged) | Export stays disabled unless `CONTEXTODIAN_ALLOW_PROOF_EXPORT=1`; it still contains source snapshots by design |
| C13 | Ollama requests not bound to a signed model-and-prompt execution intent | Open (RC3) | Not changed in RC1 |
| C14 | Ollama fetch does not explicitly disable redirects | Fixed | `redirect: 'error'` in `src/routes/ollama.js` (no automated test: requires a live Ollama endpoint) |
| C15 | Unbounded collection growth and synchronous full-state disk writes | Partial | PostgreSQL removes full-state rewrites; the JSON store is unchanged (single-process only) |
| C16 | Error responses expose internal exception messages | Fixed | Error middleware returns `{"error":"Internal server error"}` for 5xx; `test/auth.test.js` → "internal failures return a generic error, not the exception message", `test/http.test.js` |
| C17 | Token counts are byte-based estimates | Open (RC2) | Unchanged |
| C18 | Dependency lockfiles absent | Fixed | `backend/package-lock.json`, `frontend/package-lock.json`, `mcp-server/package-lock.json`; CI uses `npm ci` |
| C19 | CI lacks Node 22/24 matrix and browser E2E gates | Partial | Matrix added for the backend job, plus a PostgreSQL service job and a dependency-audit job. Browser E2E not added |
| C20 | No committed license, security policy or security-scanning workflow | Fixed | `LICENSE` (MIT), `SECURITY.md`, `security` job in `.github/workflows/ci.yml` (`npm audit --omit=dev --audit-level=high`) |

## Test evidence map

| Test file | What it proves |
| --- | --- |
| `backend/test/auth.test.js` | Scoped keys, tenant isolation, revocation, per-key rate limit, sanitized 5xx errors |
| `backend/test/attestation.test.js` | Signed receipt verifies; tampered signature/payload/proof fails; unsigned legacy receipt still verifies; history survives source deletion |
| `backend/test/concurrency.test.js` | Concurrent admits → exactly one 200; concurrent execute → exactly one 200; 12 parallel writes lose nothing; failed trust persist leaves nothing admitted |
| `backend/test/pg.test.js` | Real PostgreSQL: tenant scoping, unique nonce index across connections, transactional rollback, concurrent HTTP admit/execute, restart survival with a persistent signing key. Skipped when `DATABASE_URL` is unset |
| `backend/test/offline-verify.test.js` | `cli/verify-receipt.mjs` verifies a server-signed receipt against pinned agent + server fingerprints and rejects wrong pins and tampered payloads |
| `backend/test/http.test.js` | Existing end-to-end flow still passes; failed writes roll back and return a generic 500 |
| `backend/test/trust.test.js`, `engine.test.js` | Existing protocol and engine behaviour unchanged |
| `packages/agent-sdk/test.mjs` | SDK still signs verifiable intents |
| `mcp-server/smoke.mjs` | MCP stdio server still lists its five tools |

## What was run

- `cd backend && npm test` — 35 tests: 31 pass, 4 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=... npm test` — 35 tests, all pass (PostgreSQL 19 embedded server, local sandbox, Node 20.20.2).
- `node --test packages/agent-sdk/test.mjs` — 3 pass.
- `cd mcp-server && npm run smoke` — passed.
- `cd frontend && npm run build` — built.
- CI on draft PR #5 (commit f2bb4e4), all jobs green: backend (Node 22), backend (Node 24), postgres (postgres:16 service — 35 tests, 35 pass, 0 skipped), frontend, mcp, sdk, security. Run 51851763122.

## Not done in RC1

- Signing-key rotation and revocation; receipt timestamps from an external anchor.
- Row-level security in PostgreSQL (isolation is enforced by tenant-scoped queries and covered by tests, not by database policies).
- Data migration from an existing JSON `state.json` into PostgreSQL.
- Model tokenizer, hybrid retrieval, MCP transport changes, durable job queues (RC2/RC3).
- Docker Compose with the new `postgres` service was not started in this environment.
- Browser E2E tests and penetration testing.
