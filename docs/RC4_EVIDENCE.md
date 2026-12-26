# RC4 evidence — independent trust, intelligence and production assurance

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC3 commit `2571224`.

## RC3 review findings → change → test

| RC3 finding | Status | Change | Test |
| --- | --- | --- | --- |
| Active execution reconciliation (live claim could be cleared) | Fixed | `reconcileExecution` accepts only a claim whose phase is `ambiguous`; a live `claimed`/`sending` claim is refused 409 and left untouched | `test/execution-recovery.test.js` → "a live claim cannot be reconciled: only an ambiguous outcome can" |
| Reconciliation authorization | Fixed | Dedicated scope `executions:reconcile` (not `trust:execute`), non-empty `evidence` required and recorded with actor, time and claim details | same file → "upstream 5xx is ambiguous…" (403 for a trust:execute key, 400 without evidence, evidence recorded) |
| Conservative upstream classification | Fixed | Only connection refused, DNS failure and host unreachable are `not_sent`; every HTTP response including 4xx is ambiguous unless `CONTEXTODIAN_PROVIDER_REJECTS_BEFORE_EXECUTION=1` | `test/execution.test.js` → "a provider 4xx is ambiguous unless the provider is documented to reject before running" |
| Execution lease enforcement | Fixed | `markSending` requires phase `claimed`, same token, live lease; `finalizeExecution` requires phase `sending` and the same token | `test/execution-recovery.test.js` → "markSending and finalizeExecution enforce phase, lease and token" |
| Database privilege validation | Fixed | `checkRuntimePrivileges` also rejects `CREATEROLE`, membership of a superuser/`BYPASSRLS` role, ownership of a tenant table or the schema, and tenant tables that do not resolve schema-qualified in the expected schema | `test/pg.test.js` → "privilege validation rejects escalation paths and unqualified tables" |

## RC4 scope tracker

| Deliverable | Status | Evidence |
| --- | --- | --- |
| TrustGuard (reconciliation authorization, strict transitions, replay resistance) | Done | `src/trust/execution.js`, `src/auth.js` scope, `execution-recovery.test.js` |
| DeployGuard (privilege validation, escalation paths, schema-qualified tables) | Done | `src/storage/pg-roles.js`, pg test above |
| AuditVault (tamper-evident audit log) | Done (hash chain; not externally signed) | `src/audit.js`, `GET /v2/audit`, `test/audit.test.js` |
| ContextBench (reproducible benchmarks) | Done (CPU micro-benchmark) | `backend/scripts/benchmark.mjs` |
| TimeProof (RFC 3161 timestamps) | Not done | — |
| ContextEngine (model-specific tokenizers, truncation policies) | Not done | — |
| ContextTrace (OpenTelemetry, metrics) | Not done | — |
| ContextStudio (three-browser E2E, accessibility) | Not done | — |
| SupplyShield (signed provenance, reproducible builds) | Partial | CycloneDX SBOM in CI (from RC3); no signed provenance, no reproducible-build check |

## What was run

- `cd backend && npm test` — 64 tests: 54 pass, 10 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 64 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- New `backend/test/audit.test.js` (3 tests); `execution-recovery.test.js` extended to 9; `execution.test.js` 4; `pg.test.js` 10.
- `node backend/scripts/benchmark.mjs 200` on this sandbox (Node 20.20.2, linux/x64): engineerContext over 400 lines, 800-token budget — median 2.276 ms, p95 5.014 ms, 386 ops/s; Ed25519 intent verify — median 0.098 ms, 9186 ops/s; 8150 → 789 tokens (100:9.7, UTF-8 bytes / 4 estimate). These are single-machine CPU numbers, not a throughput claim.
- CI on the RC4 commit 69ccb22 (run 51856303534), 9/9 jobs green: backend (Node 22), backend (Node 24), postgres (postgres:16 service, 64 tests, 64 pass, 0 skipped), frontend, mcp, sdk, security, docker (compose up + restart smoke), sbom.

## Not done in RC4

- RFC 3161 trusted timestamps (no TSA client, no pinned trust anchors).
- Model-specific tokenization and truncation policies; token counts remain UTF-8 bytes / 4.
- Chromium/Firefox/WebKit E2E, accessibility checks.
- Signed build provenance and reproducible-build verification.
- OpenTelemetry traces/metrics.
- The audit chain is hash-chained inside the tenant's store, not externally signed or anchored; it detects edits through the API and store, not a store administrator who rewrites the whole chain.
- Reconciliation still cannot reconstruct a completed-but-lost provider response.
