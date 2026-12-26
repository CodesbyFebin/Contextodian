# RC5 evidence — audit vault hardening

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC4 commit `9824545`.

## RC4 review findings → change → test

| RC4 finding | Status | Change | Test |
| --- | --- | --- | --- |
| Concurrent audit appends (same seq computed twice) | Fixed | `contextodian_audit_events` PK `(tenant_id, seq)` + per-tenant head row locked `FOR UPDATE` before the next seq is computed; JSON store rejects a duplicate seq | `test/pg.test.js` → "concurrent audit appends take distinct sequence numbers" (12 concurrent transactions → seq 1..12, one chain); the two-process test also checks one chain across processes |
| Complete chain rewriting | Fixed (detectable) | signed checkpoints (`POST /v2/audit/checkpoint`, Ed25519 by the server key); `verifyAuditExport` / `cli/verify-audit.mjs` verify signature against a pinned key fingerprint | `test/audit.test.js` → "signed checkpoints verify, and a truncated tail is detected against them" |
| Tail deletion detection | Fixed (with a retained checkpoint) | export always carries the newest checkpoint; `no_tail_deletion` compares the exported head with the checkpoint seq | same test: events at/after the checkpoint removed → `no_tail_deletion: false`, `ok: false` |
| Unbounded audit reads | Fixed | paginated `GET /v2/audit?after=&limit=` (default 100, max 500), indexed `(tenant_id, seq)` reads; `GET /v2/audit/export` paginated too | "audit reads are paginated and audit events are tenant-scoped" |
| Audit identity binding | Fixed | v2 hash binds `tenant_id`, event `id` and a version tag; v1 (RC4) events still verify | "audit log is hash-chained, tenant-bound…" (same event under another tenant or id hashes differently) |

## RC5 scope tracker

| Deliverable | Status | Evidence |
| --- | --- | --- |
| AuditVault MAX (concurrent append safety, signed checkpoints, independent verifier) | Done | `src/audit.js`, `src/storage/*`, `cli/verify-audit.mjs`, tests above |
| DeployGuard (backup restoration, restricted-role regression) | Partial | restricted-role regression tests from RC4; no backup/restore procedure |
| TimeProof (real RFC 3161 timestamps) | Not done | — |
| ContextEngine MAX (model-specific tokenization, quality-aware truncation) | Not done | — |
| ContextStudio (Chromium/Firefox/WebKit, accessibility) | Not done | — |
| ContextTrace (OpenTelemetry) | Not done | — |
| SupplyShield (signed provenance, reproducible builds) | Partial | CycloneDX SBOM in CI (RC3); no signed provenance, no reproducible-build check |
| ContextBench MAX (real-model benchmarks) | Partial | CPU micro-benchmark from RC4; no real-model quality/latency benchmarks |
| ReleaseGuard (automated acceptance gates) | Partial | CI jobs + evidence docs; no single automated gate checklist |

## What was run

- `cd backend && npm test` — 66 tests: 55 pass, 11 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 66 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- `test/audit.test.js` (4 tests), `test/pg.test.js` (11 tests incl. concurrent audit appends and the two-process chain check).
- CI on the RC5 commit 5fefb14 (run 51858378663), 9/9 jobs green: backend (Node 22), backend (Node 24), postgres (postgres:16 service, 66 tests, 66 pass, 0 skipped), frontend, mcp, sdk, security, docker (compose up + restart smoke), sbom. An earlier run on 92532b1 failed the docker job because the migration did not grant the runtime role on the new audit tables; fixed in 5fefb14.

## Not done in RC5

- RFC 3161 trusted timestamps, model-specific tokenizer, quality-aware context optimization, Chromium/Firefox/WebKit E2E, accessibility audit, signed build provenance and reproducible builds, OpenTelemetry, backup/restore verification, real-model performance benchmarks.
- Checkpoints are signed by the same server key that signs receipts; an external anchor (TSA or a third-party log) is not implemented. A store administrator who rewrites the whole chain from genesis and re-signs a new checkpoint is not caught without a checkpoint retained elsewhere.
