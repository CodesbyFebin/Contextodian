# RC7 evidence — equivocation detection, multi-anchor verification, security regressions

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC6 head `d39bb00` (CI run 51869800746, 15/15 green).

## RC7 changes

| Item | Change | Evidence |
| --- | --- | --- |
| Equivocation detection | `verifyAuditExport(..., { retained })` accepts one or more anchors; `no_equivocation` fails when two retained anchors commit to different hashes at the same sequence number (a split view). `anchors` reports the count | `backend/test/audit-equivocation.test.js` |
| Independent external checkpoint retention | The CLI takes any number of retained anchor files: `node cli/verify-audit.mjs export.json PIN [ANCHOR.json ...]`; each anchor is verified with its own pinned key, not the server's candidate key | same test (CLI exit 0 with one anchor, non-zero on the split pair) |
| Rollback detection | unchanged from RC6 (`retained_prefix`, `no_rollback`, `no_checkpoint_rollback`) and re-exercised with multiple anchors | same test |
| Historical security exploit regression tests | `backend/test/security-regressions.test.js` re-asserts C01/C02 (tenant + scope boundary), C05 (tampered attestation), C06 (replay), C16 (generic 500), C10 (per-key rate limit) over HTTP | 5 tests |
| Timestamp-live bounded retries, multiple TSAs, diagnostics | Done in RC6 follow-up (`feb607d`, `779ddb2`): 3 attempts with backoff, comma-separated TSA list, fetch cause printed; CI run 51869323682 passed via Sectigo after DigiCert refused the connection | `cli/timestamp-audit.mjs`, CI `timestamp-live` |
| Exact supported-model tokenization, quality-aware compression, WCAG 2.2 AA, browser E2E, reproducible build, OTel, DR restore | Delivered in the RC6 integration commits `a09c2b2` / `1c9c46c` (not re-implemented here) | their tests in `backend/test`, `frontend/e2e`, CI jobs |

## What was run

- `cd backend && npm ci && npm test` — 85 tests: 73 pass, 12 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 85 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- New: `backend/test/audit-equivocation.test.js` (1), `backend/test/security-regressions.test.js` (5).
- CI on the RC7 commit: see the PR run for the head commit.

## Not done in RC7

- No new RFC 3161 work beyond the RC6 CLI (a publicly trusted TSA is still an external dependency; one reachable provider is not a guarantee).
- No new real-model benchmark runs; the RC6 negative evidence (0/5 exact answers for both full and compressed context on `smollm2:135m`) stands unchanged.
- Manual accessibility / assistive-technology review remains manual; automated axe checks are not a WCAG certification.
- Equivocation detection needs two retained anchors from independent observers; a single observer cannot detect a split view on its own.
