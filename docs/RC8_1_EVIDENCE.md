# RC8.1–RC10 evidence — expanded real-model benchmark, feature matrix

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC8 head `bf0a66f` (CI run 51877842714, 15/15 green).

## What this round adds

| Item | Change | Evidence |
| --- | --- | --- |
| 100 reproducible real-model benchmark cases | `backend/scripts/model-benchmark.mjs`: the five original RC6 cases are unchanged; 95 more are generated from a fixed-seed generator (mulberry32, seed 20261226) across the same five question kinds. 100 cases × 2 variants = 200 model calls. Prompt format, options (temperature 0, seed 42, num_predict 24, num_ctx 4096) and scoring (`answer.trim() === expected`) are unchanged. `--dry-run` prints the case count and `cases_digest` without a model | `node backend/scripts/model-benchmark.mjs --dry-run` → 100 cases, digest `3b283fcb…` (stable across runs); CI `real-model` job |
| CI timeout for the benchmark | `real-model` timeout raised 20 → 45 minutes for 200 model calls | `.github/workflows/ci.yml` |
| Feature-preservation matrix | `docs/FEATURE_MATRIX.md`: feature → code → test/job, one row per feature | the matrix itself |

## Observed 100-case run (CI run 51879296809, commit `96248f6`, job `real-model`)

Model `smollm2:135m` (digest pinned in the job), 100 cases, 200 calls, `cases_digest 3b283fcb…`.

| Variant | Cases | Exact answers | Median prompt tokens | Median wall time |
| --- | --- | --- | --- | --- |
| full context | 100 | 0 | 1253 | 2323 ms |
| compressed context | 100 | 0 | 95 | 272 ms |

Token reduction 92.4% (1253 → 95), median wall-time ratio ~8.5×. Exact-answer accuracy **0/100 for both variants**:
the scoring is unchanged, the negative result stands, and the ≥90% target is not met.

## Still open after this round

- The ≥90% exact-answer target is not met by any run (0/100 on `smollm2:135m`); the negative evidence is preserved.
- A second pinned model in the benchmark job: not added (the job pins `smollm2:135m` only).
- Exact local-model tokenization: only the four supported OpenAI BPE encodings are exact; local models still get the byte estimate flagged `exact: false`.
- Manual WCAG 2.2 AA / assistive-technology review: not performed (automated axe checks only).
- Independent adversarial assessment by a third party: not performed (the adversarial suite is written by the same project).
- Fresh disaster-recovery drill on a separate database and signing-key restore: the backup/restore test and compose restore job exist; no new drill this round.
- Signed reproducible release artifacts: reproducible-build job and provenance attestation exist; no release artifact was produced (nothing released).
- 100/100: not claimed.
