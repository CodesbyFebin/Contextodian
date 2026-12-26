# RC3 evidence — production assurance

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC2 commit `f28d093`.

## RC2 review findings → change → test

| RC2 finding | Status | Change | Test |
| --- | --- | --- | --- |
| Docker database privilege bypass (API connects as the bootstrap superuser) | Fixed | `docker-compose.yml`: `postgres` bootstrap user is the owner; `docker/postgres-init.sh` creates `contextodian_app` (`NOSUPERUSER NOBYPASSRLS`); a one-shot `migrate` service runs migrations with the owner URL; the API connects as `contextodian_app` | CI `docker` job: compose up, signed-intent smoke, `docker compose restart api`, verify |
| Migrations share the runtime connection pool | Fixed | `createPgStore` no longer migrates; `src/migrate.js` + `storage/pg-roles.js` run migrations and grants with `CONTEXTODIAN_MIGRATION_DATABASE_URL` | `test/pg.test.js` → "migrations and grants run as the owner role; the runtime role is validated" |
| Startup privilege enforcement missing | Fixed | `checkRuntimePrivileges` rejects a superuser/`BYPASSRLS` role and any tenant table without RLS enabled+forced; server exits non-zero; `CONTEXTODIAN_ALLOW_PRIVILEGED_DB=1` is an explicit local-dev opt-out | `test/pg.test.js` → "server refuses to start with a privileged database role and runs with split roles" |
| Execution crash recovery (claim left locked after a crash) | Fixed | `src/trust/execution.js`: claim phases `claimed` → `sending` → result, lease with fencing token; an expired `claimed` lease is recoverable, an expired `sending` lease becomes `ambiguous` | `test/execution-recovery.test.js` → "crash before sending…", "crash while sending…" |
| Ambiguous upstream failures (claim released after timeouts, allowing duplicate execution) | Fixed | `classifyUpstreamFailure`: only connection refused / DNS / provider 4xx release the claim; timeout, abort, reset, 5xx and unreadable responses become `ambiguous` and block retries | `test/execution-recovery.test.js` → "upstream 5xx is ambiguous…", "a timeout is ambiguous…", "a connection refused is definite…" |
| Fencing (stale worker writing after a takeover) | Fixed | `finalizeExecution` checks the fencing token; ambiguity rotates the token | `test/execution-recovery.test.js` → "a stale worker holding a superseded token cannot write the execution" |
| Reconciliation path for ambiguous outcomes | Added | `POST /v2/receipts/:id/executions/reconcile` (`trust:execute`), only `outcome: "failed"`; records actor, time, note | `test/execution-recovery.test.js` → "upstream 5xx is ambiguous…" (scope check, wrong outcome 400, reconcile then retry) |

## RC3 scope tracker

| Priority | Workstream | Status | Evidence |
| --- | --- | --- | --- |
| P0 | Separate database migration and runtime roles | Done | `src/migrate.js`, `src/storage/pg-roles.js`, compose `migrate` service; pg test above |
| P0 | Startup privilege validation | Done | `checkRuntimePrivileges`; pg test above |
| P0 | Docker RLS enforcement | Done | compose role split; CI `docker` job |
| P0 | Durable execution fencing | Done | `src/trust/execution.js`; `execution-recovery.test.js` |
| P0 | Crash recovery and ambiguous failure handling | Done | same file; recovery tests |
| P1 | RFC 3161 trusted timestamps | Not done | — |
| P1 | Model-specific tokenizer | Not done | — |
| P1 | Docker persistence tests | Done (CI) | `scripts/compose-smoke.mjs`, CI `docker` job; not run in the authoring sandbox (no Docker) |
| P1 | Chromium, Firefox and WebKit tests | Not done | — |
| P1 | Accessibility verification | Not done | — |
| P1 | SBOM | Partial | CycloneDX SBOM per workspace in the CI `sbom` job (artifact); no signed provenance attestation |
| P1 | Signed provenance | Not done | — |
| P2 | Reproducible builds | Not done | — |
| P2 | OpenTelemetry | Not done | — |
| P2 | Audit-log export | Not done | — |
| P2 | Performance benchmarks | Not done | — |

## What was run

- `cd backend && npm test` — 58 tests: 49 pass, 9 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 58 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- New test file `backend/test/execution-recovery.test.js` (7 tests) and two new PostgreSQL tests in `backend/test/pg.test.js`.
- CI on the final RC3 commit (run 51855184469), all nine jobs green: backend (Node 22), backend (Node 24), postgres (postgres:16 service, 58 tests), frontend, mcp, sdk, security, docker (compose up → smoke setup → `docker compose restart api` → smoke verify: both phases ok), sbom (CycloneDX artifact).

## Not done in RC3

- RFC 3161 timestamps, model-specific tokenizer, browser E2E (Chromium/Firefox/WebKit), accessibility checks, signed provenance and reproducible builds, OpenTelemetry, audit-log export, performance benchmarks.
- The Docker Compose stack and the `docker` CI job could not be executed in the authoring sandbox (no Docker); they run in CI only.
- Reconciliation cannot reconstruct a completed-but-lost provider response: such an intent stays blocked until an operator confirms the provider did not complete it.
- Lease timing assumes workers share a reasonably accurate clock; the lease is measured with each worker's own clock.
