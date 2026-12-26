# RC8–RC10 evidence — tokenizer conformance, adversarial tests, qualification ledger

Branch: `feat/ultimate-3.0-max-rc1` (draft PR #5) · Draft only, no merge, no release.
Base for this round: RC7 head `0ce323e` (CI run 51870461699, 15/15 green).

## What this round adds

| Item | Change | Evidence |
| --- | --- | --- |
| Exact supported-model tokenization — conformance | Fixed reference counts from the pinned js-tiktoken encodings asserted for `gpt-4`, `gpt-3.5-turbo`, `gpt-4o`, `gpt-4o-mini`; the tokenizer service and the model-context selector must agree; unsupported models fail closed in the selector and estimate (flagged `exact: false`) in the tokenizer service | `backend/test/tokenizer-conformance.test.js` |
| Quality-aware adaptive compression — budget conformance | The model-context optimizer stays inside the model-token budget, reports `after.tokens` equal to the model-token count of the emitted context, reports coverage in [0,1], and rejects an unsupported tokenizer model | same file |
| Independent adversarial testing | New HTTP-level suite: forged/malformed credentials, wrong-key and post-signature-edited intents, smuggled intent fields, source changed after admission (fails closed, state DENIED), malformed JSON, prototype-pollution payload, 3 MB body (413), wrong parameter types, control characters in a path cannot forge a metrics line, cross-tenant receipt/reconcile/audit access refused, proof export off by default | `backend/test/adversarial.test.js` (7 tests) |

## Qualification ledger after this round

| Gate | Status | Evidence |
| --- | --- | --- |
| RC7 TSA fallback, live RFC 3161 verification | Done | CI `timestamp-live` passed on `feb607d`, `d39bb00`, `0ce323e` (Sectigo after DigiCert refused) |
| Multi-anchor verification, equivocation detection | Done | `audit-equivocation.test.js` |
| Historical security regressions | Done | `security-regressions.test.js` |
| Exact supported-model tokenization | Done for the four supported OpenAI models | `tokenizer-conformance.test.js` |
| Quality-aware adaptive compression | Implemented in RC6 (`model-context.js`), conformance asserted now | `tokenizer-conformance.test.js` |
| Independent adversarial testing | Done (HTTP suite above) | `adversarial.test.js` |
| External checkpoint retention | Done (operator keeps anchor files; CLI takes many) | `cli/verify-audit.mjs` |
| Expanded real-model benchmarks | Not done in this round — the RC6 benchmark (`smollm2:135m`, 0/5 exact answers, 92.5% token reduction) stands unchanged as the only real-model evidence | — |
| Manual WCAG 2.2 AA / assistive-technology review | Not done — automated axe checks in the browser job are not a manual certification | — |
| Fresh disaster-recovery drill | Not run this round — backup/restore test and compose restore job from RC6 stand | — |
| Complete feature-preservation audit | Partial — historical receipts, SDK, MCP and legacy APIs are covered by existing tests; no formal audit document | — |
| Signed reproducible build qualification | Unchanged from RC6 (reproducible-build job + provenance attestation) | — |
| Evidence-backed 100/100 | Not claimed — real-model answer quality and manual accessibility remain open | — |

## What was run

- `cd backend && npm test` — 96 tests: 84 pass, 12 PostgreSQL tests skipped without `DATABASE_URL`.
- `cd backend && DATABASE_URL=… npm test` — 96 tests, all pass (PostgreSQL 19 embedded server, Node 20.20.2 sandbox).
- New: `tokenizer-conformance.test.js` (4), `adversarial.test.js` (7).
- CI on the RC8 commit: see the PR run for the head commit.
