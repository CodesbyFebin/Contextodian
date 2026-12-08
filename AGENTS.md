# Contextodian Engineering Rules

Mission: evidence-first, local-first context for agents.

- Never treat absence of telemetry as a healthy result.
- Never equate API authentication with signed-intent authorization.
- Enforce explicit DESIRED, SIGNED, ADMITTED, EXECUTING, OBSERVED and VERIFIED states.
- Fail closed if a source changes between admission and execution.
- The v2 proof gate verifies integrity and deterministic reproducibility, NOT semantic truth.
- Source digests and event hashes are SHA-256; receipts are not server-signed or externally anchored.
- The 100:10 ratio is a target, not a guarantee, certification, or performance benchmark.
- Do not invent model output, uptime, billing figures, integrations, compliance, or task success.
- Add regression tests for every security-sensitive protocol change.
- Keep secrets and private keys out of source, logs and Git history.
- Never merge when required CI checks fail.
