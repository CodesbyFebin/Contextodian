# Security Policy

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and use **Report a vulnerability** (GitHub private vulnerability reporting). Please do not open a public issue for an exploitable problem.

Include the affected version or commit, the endpoint or file, and the smallest reproduction you have. We aim to acknowledge a report within 7 days.

## Supported versions

Only the `main` branch and the latest release candidate receive fixes. Pre-release branches are not supported after they are merged or abandoned.

## Scope

In scope:

- Authentication and authorization: workspace key, scoped API keys, tenant isolation.
- The trust protocol: signed intents, replay protection, receipts, attestation and the offline verifier.
- Storage: PostgreSQL store and the JSON store, including transaction rollback behaviour.
- The HTTP API, the MCP server and the SDK.
- The Ollama adapter.

Out of scope:

- Anything that requires holding the workspace key or the server signing key.
- Local denial of service by the operator (the deployment is self-hosted and single-tenant per process).
- Claims of factual correctness of generated context or model output. A VERIFIED receipt proves integrity, authorization and deterministic reproduction only.

## Known limitations

See the "Limitations and release gate" section of README.md and docs/TRUST_PROTOCOL.md. In short: receipts are server-signed but not externally timestamped; the signing key has no rotation lifecycle yet; tenant isolation is enforced by tenant-scoped queries rather than row-level security; token counts are UTF-8 byte estimates; the JSON store is single-process only.
