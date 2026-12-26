# Ultimate MAX RC6 — qualification ledger

Baseline: 7ce4c6426628617ce4b4718ae15f6a72f62d275d (RC5, draft PR #5).
GitHub run 51858731390 had nine successful jobs. RC6 is not release approval.

* Audit verifier requires a complete, ordered chain starting at genesis and a head
  matching the exported final event. Unknown hash versions fail closed. Existing
  v1/v2 events and old receipt reconstruction are unchanged. An independent
  retained anchor blocks rollback and replacement even after a server key rotates.
* The anchor must be stored outside the audited server's control. Create a JSON
  document with `checkpoint`, `public_key`, and `pin` (the independently
  authenticated historical public-key fingerprint). Independently authenticate
  the new key fingerprint after rotation. Never derive the anchor from an
  untrusted candidate export. Invoke
  `node cli/verify-audit.mjs export.json CURRENT_KEY_PIN retained.json`.
  Without the last argument the legacy CLI verifies integrity, NOT rollback
  protection. A retained checkpoint proves its prefix, not later unsigned events.
  Export pages beyond the first must be assembled into a full contiguous export
  with the final matching head before verification. Retain the anchor securely.
* RFC 3161: `node cli/timestamp-audit.mjs stamp retained.json response.tsr
  independently-trusted-ca.pem https://YOUR-TSA` generates a SHA-256 timestamp
  request with nonce and validates the reply before saving. Use `verify` with
  the same first three paths to recheck offline. The CA file must be provisioned
  independently; no self-declared TSA trust. Test uses real OpenSSL TSA signing
  with a temporary test-only certificate, not a public timestamp authority.
* Opt-in v1 context/factory request field `tokenizer_model` supports gpt-4,
  gpt-3.5-turbo, gpt-4o, gpt-4o-mini via pinned js-tiktoken. Unsupported models
  fail rather than estimate. The result counts serialized context only and
  selects complete excerpts using query-term coverage. This is a heuristic,
  not semantic validation. Legacy v2 receipts use the unchanged algorithm.
* Browser CI runs signed proof flow and axe WCAG 2.0/2.1/2.2 AA tags on all nine
  views across Chromium, Firefox and WebKit. Automated scans do not certify
  full WCAG compliance; manual assistive-technology review remains necessary.
* Reproducible frontend build script compares two clean output trees and packs
  deterministic tar. CI push job requests GitHub signed artifact provenance.
* Docker CI tests restoration into a separate PostgreSQL database and compares
  tenant tables; RLS is checked under the restricted role. Signing-key registry
  is a separate persistent volume and must be backed up securely with database.
* `node backend/scripts/model-benchmark.mjs MODEL DIGEST` requires an installed
  Ollama model and exact digest. Outputs raw/compressed per-case answers,
  accuracy and provider metrics. No model benchmark result is claimed without
  execution. It is a small fixed smoke benchmark, not broad quality validation.

Local test results and final workflow conclusions must be recorded from actual
execution, not inferred from the workflow configuration.
* OpenTelemetry: set `CONTEXTODIAN_OTLP_TRACES_URL` to a trusted collector's
  OTLP HTTP traces endpoint. Disabled by default. Request spans include method,
  route template and HTTP status; no raw paths, headers, inputs or tenant IDs.
  An integration test captures actual exported OTLP data on loopback. Metrics,
  distributed propagation and production collector qualification are not claimed.

Concurrent successor a6264c1 was preserved as the direct parent; its additional
token count endpoint, Prometheus metrics and logical backup/restore utilities
remain available. See RC6_PREDECESSOR_EVIDENCE.md for its original reported
results. Logical backup now uses a repeatable-read snapshot across tables and
validates table coverage/counts before restore. Metrics no longer use raw paths
for unmatched routes. The old raw checkpoint input still works when the same
independently pinned key signed both checkpoints; use the envelope for rotation.

Integrated local Node 24 run: 78 tests, 66 passed, 12 PostgreSQL tests skipped
(no database URL). SDK 5/5 and MCP stdio smoke passed on the RC5-based local
implementation; the integration preserved the successor's SDK/MCP unchanged.
Local frontend compiled and the two build output trees matched. Browser download
was blocked locally; three-browser qualification is a CI gate.

Follow-up: OpenTelemetry SDK/exporter upgraded to 2.8.0/0.219.0 after
npm audit identified a moderate baggage-allocation advisory in the older
version. Production backend npm audit at moderate threshold returned zero
vulnerabilities and the actual OTLP exporter regression passed. Backup and
restore now set row_security=off transaction-locally, so an RLS-constrained
role cannot silently capture only a subset of tenants.

The public-TSA CI job sends only a disposable synthetic checkpoint imprint to
DigiCert over HTTPS; verifies its signed response using the runner's independent
system CA bundle; and retains the response as a CI artifact. No user or
production records are transmitted. Local external-network access is restricted.
Latest pre-push backend suite: 79 tests, 67 passed, 12 PostgreSQL skipped.

## Public TSA smoke (timestamp-live) — 2026-12-26

`timestamp-live` failed on `1c9c46c` with `fetch failed` while contacting `https://timestamp.digicert.com`
(the runner got `ECONNREFUSED`; the OpenSSL verification steps never ran). `cli/timestamp-audit.mjs`
now reports the fetch cause and retries transient failures, and accepts a comma-separated list of TSA
URLs. The CI job defaults to `https://timestamp.digicert.com,https://timestamp.sectigo.com,https://tsa.cesnet.cz:3162/tsa`
(override with the repository variable `CONTEXTODIAN_TSA_URL`). On run 51869323682 (commit `feb607d`)
DigiCert was still refused and the Sectigo TSA answered: the RFC 3161 reply verified against the
system CA bundle and the checkpoint, and all 15 jobs passed. That is one public TSA reachable from a
GitHub-hosted runner on that day, not a guarantee of availability.
