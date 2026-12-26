# RC6 evidence — retained checkpoints, tokenization, backup, metrics

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC5 commit `7ce4c64`.

## RC6 scope tracker

| Deliverable | Status | Change / evidence |
| --- | --- | --- |
| Independently retained audit checkpoint verification | Done | `verifyAuditExport(..., { retained })` + `cli/verify-audit.mjs export.json PIN [RETAINED.json]`; `audit.test.js` → "a retained checkpoint detects rollback…" |
| Rollback detection | Done | `retained_checkpoint_in_chain` and `no_rollback` checks; the CLI exits non-zero on a rolled-back export |
| Historical key rotation compatibility | Done | checkpoints verified with the key named by `key_id` (keyring lookup); a pre-rotation checkpoint still verifies after rotation, fails after revocation — same test |
| Real RFC 3161 trusted timestamps | Not done | — |
| Model-specific tokenization | Done | `src/services/tokenizer.js` (js-tiktoken cl100k_base / o200k_base, exact flag, estimate fallback); `POST /v1/tokens/count`; `test/tokenizer.test.js` |
| Quality-aware truncation | Not done | — |
| Chromium / Firefox / WebKit E2E | Not done | — |
| WCAG 2.2 AA accessibility testing | Not done | — |
| Signed provenance | Not done | CycloneDX SBOM in CI only (RC3) |
| Reproducible builds | Not done | — |
| OpenTelemetry | Partial | `GET /metrics` Prometheus counters/durations (local registry, no OTel SDK, no traces) — `test/metrics.test.js` |
| PostgreSQL backup and restoration | Done | `src/storage/pg-backup.js`, `scripts/pg-backup.mjs`, `scripts/pg-restore.mjs` (checksum-verified, single-transaction restore); `pg.test.js` → "backup and restore reproduce the database…" |
| Reproducible real-model quality/performance benchmarks | Partial | CPU micro-benchmark from RC4, now with cl100k_base vs estimate counts; no real-model quality or latency runs |

## What was run

- `cd backend && npm test` — 72 tests: 60 pass, 12 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 72 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- New: `test/tokenizer.test.js` (3), `test/metrics.test.js` (1), `audit.test.js` retained-checkpoint test (5 total), `pg.test.js` backup/restore test (12 total).
- Benchmark: `node backend/scripts/benchmark.mjs 50` — engineerContext 400 lines / 800-token budget, median 2.276 ms in the RC4 run; the same 789-token estimate counts as 722 tokens with cl100k_base (gpt-4) — the estimate over-counts by 67 tokens (~9%).
- CI on the RC6 commit: backend (22, 24), postgres service, frontend, mcp, sdk, security, docker, sbom.

## Not done in RC6

- RFC 3161 timestamps (no TSA client), quality-aware truncation, Chromium/Firefox/WebKit E2E, WCAG 2.2 AA accessibility audit, signed build provenance, reproducible-build verification, OpenTelemetry SDK/traces, real-model quality and performance benchmarks.
- Tokenization is exact only for OpenAI tiktoken encodings; local model tokenizers are not bundled, so other models still get the byte estimate (flagged `exact: false`).
- The audit export is a page (default 1000 events); full-history verification needs `after=` paging and a retained checkpoint.
