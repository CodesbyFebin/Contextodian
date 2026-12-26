# Contextodian Engineering Rules

Mission: evidence-first, local-first context for agents.

- Never treat absence of telemetry as a healthy result.
- Never equate API authentication with signed-intent authorization.
- Enforce explicit DESIRED, SIGNED, ADMITTED, EXECUTING, OBSERVED and VERIFIED states.
- Fail closed if a source changes between admission and execution.
- The v2 proof gate verifies integrity and deterministic reproducibility, NOT semantic truth.
- Source digests and event hashes are SHA-256; executed receipts are signed by the server Ed25519 key (key id = SHA-256 fingerprint of its public JWK). They are not externally anchored or timestamped.
- A receipt proves integrity, authorization and deterministic reproduction. It never proves factual truth or task success.
- Every stored record carries a tenant_id, every query filters by the authenticated tenant, and PostgreSQL row-level security enforces the same boundary in the database.
- Model executions must match the signed execution binding of the intent; never accept caller-supplied model, prompt or output limits after admission.
- A verified intent is executed on a model at most once; the execution is recorded and attested.
- Only an ambiguous execution claim can be reconciled, only with evidence, only with the executions:reconcile scope.
- Never treat an upstream HTTP response as proof that the provider did not execute; only connection-level failures are definite.
- API keys are stored only as SHA-256 hashes; the plaintext is returned once at creation.
- The 100:10 ratio is a target, not a guarantee, certification, or performance benchmark.
- Do not invent model output, uptime, billing figures, integrations, compliance, or task success.
- Add regression tests for every security-sensitive protocol change.
- Keep secrets and private keys out of source, logs and Git history.
- Never merge when required CI checks fail.
