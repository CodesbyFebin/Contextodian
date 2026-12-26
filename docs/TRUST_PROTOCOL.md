# Contextodian Trust Protocol (experimental)

This implementation provides Ed25519 signed intent admission, durable nonce replay protection, source snapshot hashing, deterministic context replay, SHA-256 Merkle roots, a state-transition hash chain, and (RC1) server-signed receipts that verify offline against a pinned server key. It is not external attestation or timestamping, immutable storage, semantic verification, or task success verification.

## State separation

DESIRED → SIGNED → ADMITTED → EXECUTING → OBSERVED → VERIFIED. Alternative terminal states: DENIED, UNVERIFIED. VERIFIED means source integrity and deterministic reproduction only.

## Key registration

POST /v2/agents with a JSON body containing name and public_key (Ed25519 public JWK). All /v2 endpoints require the workspace Bearer API key. Keep the private key only in the trusted client.

## Intent signing

Sign the UTF-8 bytes of the string "contextodian/intent/v1" followed by one newline and recursively sorted-key canonical JSON of exactly these properties: agent_id, task, source_ids, max_tokens, nonce, expires_at.

The expires_at field must be an ISO date no more than five minutes in the future. The nonce must be a unique 16–128 character alphanumeric, hyphen or underscore token for each agent.

POST /v2/intents with intent and base64url encoded Ed25519 signature. Execute once using POST /v2/context with intent_id. Independently recheck by GET /v2/receipts/:id/verify.

## Server-signed receipts (RC1)

The server holds one Ed25519 signing key. Its key id is the SHA-256 fingerprint of the public JWK:

    key_id = sha256("contextodian/signer-key/v1\n" + canonical(public_jwk))

When an admitted intent executes, the receipt gets an `attestation`:

    {
      "protocol": "contextodian/receipt/v1",
      "alg": "Ed25519",
      "key_id": "<64 hex>",
      "issued_at": "<ISO time>",
      "payload": {
        "protocol": "contextodian/receipt/v1",
        "key_id": "...", "intent_id": "...", "tenant_id": "...",
        "state": "VERIFIED", "proof_hash": "<sha256 of the proof core>", "issued_at": "..."
      },
      "signature": "<base64url Ed25519 over 'contextodian/receipt/v1\n' + canonical(payload)>"
    }

The proof core is `{ intent_hash, pack_hash, merkle_root, source_hashes }`, so changing any proof field breaks both `proof_hash` and the attestation. Verification checks the signature, the key id against the pinned server key, the tenant, the terminal state and the proof hash. `GET /v2/server-key` publishes the key for pinning. A receipt created before RC1 has no attestation; it still verifies for integrity and reports `signed_receipt: false`.

The signing key is created in `DATA_DIR/server-signing-key.json` (mode 0600) on first start, or supplied as `CONTEXTODIAN_SERVER_SIGNING_KEY_JWK`. Losing or rotating that file changes the key id, so previously pinned receipts no longer verify as server-signed. Key rotation is not implemented yet.

## Bound model execution (RC2)

An intent may include one more signed field:

    "execution": { "model": "llama3.2:1b", "prompt_hash": "<64 hex>", "max_output_tokens": 64 }

`prompt_hash = sha256("contextodian/prompt/v1\n" + prompt)`. The field is inside the signed intent, so changing model, prompt or output limit breaks the intent signature. `POST /v2/models/ollama/chat` accepts a request only when all three match the binding, the intent is VERIFIED and its receipt still verifies, and no execution has been claimed for that intent. The claim and the recorded result are written to the intent row in separate transactions; a failed upstream call releases the claim.

The recorded result is `record.execution_result = { model, prompt_hash, max_output_tokens, output_digest, done, completed_at, attestation }` where `output_digest = sha256("contextodian/output/v1\n" + answer)` and the attestation is an Ed25519 signature over a canonical payload binding `key_id`, `intent_id`, `tenant_id`, model, prompt hash, output limit, output digest and the receipt key id. Receipt verification adds `checks.execution_attestation`. An execution attestation proves which model was asked, with which prompt, and what output was recorded; it does not prove the output is correct.

## Audit chain (RC4/RC5)

Per-tenant audit events are appended in the same transaction as the action they describe, in `contextodian_audit_events` (PK `tenant_id, seq`) with a head row in `contextodian_audit_heads`. `appendAudit` locks the head row (`SELECT … FOR UPDATE`), so concurrent transactions take distinct sequence numbers.

v2 events hash `{ v: 2, tenant_id, id, seq, at, actor, action, subject, detail, prev_hash }` under `contextodian/audit-v2/v1`; RC4 events (no `version`) keep the v1 hash. Checkpoints are Ed25519 signatures by the server key over `{ tenant_id, seq, hash, key_id, at }` and are exported with the log for offline verification (`cli/verify-audit.mjs`). A verifier that keeps a checkpoint detects a rewritten or truncated tail. Passing a checkpoint retained from an earlier run (`cli/verify-audit.mjs export.json PIN RETAINED.json`) also detects a rollback: the exported chain must still contain the checkpoint's event (`retained_checkpoint_in_chain`) and its head must not be behind it (`no_rollback`). Checkpoints verify with the key named by `key_id`, so rotation keeps old checkpoints verifiable and revocation ends it.

## Execution state machine (RC3)

A model execution is a durable, leased, fenced state stored on the intent row (`src/trust/execution.js`):

    claimed --markSending--> sending --response--> execution_result (attested)
       |                        |
       | lease expired          | lease expired / timeout / reset / 5xx / unreadable body
       v                        v
    recoverable claim        ambiguous (blocked)
                                |
                                | operator reconcile: outcome "failed"
                                v
                              claim cleared, retry allowed

- Each claim has a fencing token and a lease. A worker that lost its lease writes nothing: the token check on `finalizeExecution` rejects it. Becoming `ambiguous` rotates the token.
- `not_sent` failures (connection refused, DNS failure, provider 4xx) release the claim. Everything else after the request was sent is ambiguous and blocks retries.
- Reconciliation is the only way out of `ambiguous`: `POST /v2/receipts/:id/executions/reconcile` with `{"outcome":"failed","evidence":"<provider request id or log reference>"}` records the actor, time and evidence, and releases the claim. A completed execution cannot be reconstructed or marked complete by an operator.
- RC4: reconciliation requires the dedicated scope `executions:reconcile` (the workspace key has it; `trust:execute` does not), requires non-empty `evidence`, and only accepts a claim whose phase is `ambiguous`. A live claim (`claimed` or `sending` inside its lease) is refused with 409 and left untouched.
- RC4: `markSending` requires phase `claimed`, the same fencing token and a live lease; `finalizeExecution` requires phase `sending` and the same token.
- RC4: only connection-level failures (connection refused, DNS failure, host unreachable) count as `not_sent`. Every HTTP response, including 4xx, is ambiguous unless the operator sets `CONTEXTODIAN_PROVIDER_REJECTS_BEFORE_EXECUTION=1` for a provider documented to reject requests before running them.

## Database roles (RC3)

The runtime connection (`DATABASE_URL`) must be a role without `SUPERUSER` and without `BYPASSRLS`, and the server refuses to start otherwise. Migrations and the grants for the runtime role run with a separate owner connection (`CONTEXTODIAN_MIGRATION_DATABASE_URL`, `node src/migrate.js`).

## Signing-key lifecycle (RC2)

Keys are kept in `DATA_DIR/server-keys/<key_id>.json` with a status of `active`, `retired` or `revoked`. One key is active at a time. `POST /v2/server-keys/rotate` creates a new active key and retires the previous one; `POST /v2/server-keys/:keyId/revoke` revokes a key (the only active key cannot be revoked). Receipts are verified with the key named by `attestation.key_id`, so:

- a retired key still verifies the receipts it signed (historical verification);
- a revoked key verifies nothing;
- new receipts are signed by the active key.

A key file is created by writing a temp file and calling `link(2)`, which fails if the name already exists, so concurrent processes cannot create two keys; rotation and revocation hold an exclusive lock file. Keys are files on disk: every process that must verify receipts needs the same `DATA_DIR` (or a shared volume).

## Database-enforced tenant isolation (RC2)

`migrations/002_row_level_security.sql` turns on (and forces) row-level security on the three tenant tables. Policies require `tenant_id = current_setting('contextodian.tenant_id', true)`; pg-store sets that setting transaction-locally before every statement. The api-key lookup policy allows selecting exactly the row whose hash is presented (`contextodian.api_key_hash`). Superusers and `BYPASSRLS` roles bypass RLS, so the application must connect as a `NOSUPERUSER NOBYPASSRLS` role.

## Durable replay protection (RC1)

On PostgreSQL the nonce is claimed by a `UNIQUE (tenant_id, agent_id, nonce)` index on `contextodian_intents`, inserted in the same transaction that stores the intent. A second admission with the same nonce fails the transaction with 409 and leaves no record. Intent execution locks the row with `SELECT ... FOR UPDATE`, so one intent executes once even under concurrent requests. The JSON store enforces the same rules inside one serialized transaction, for a single process only.

## Integrity limits

Receipts are signed by the server but not externally anchored or timestamped: a database administrator who also holds the signing key can rewrite local state and re-sign it. Verify against a pinned server fingerprint to detect tampering by anyone without the key. SHA-256 is used instead of BLAKE3 and there are no STARK proofs. Source changes are denied after admission. A receipt stays verifiable after its sources are edited or deleted: current source state is reported as `observations.current_sources_match` and is not part of the receipt's validity.

The engine estimates tokens from UTF-8 bytes divided by four. This is not an exact tokenizer. Limited redaction is not complete DLP. Relevance uses lexical overlap. A result labelled VERIFIED does not imply factual correctness or agent task completion.

## Ollama connection

Set ENABLE_OLLAMA=1 and OLLAMA_URL to an approved loopback or Docker-internal host (localhost, 127.0.0.1, ::1, ollama). POST /v2/models/ollama/chat with a verified intent_id, model, prompt, max_output_tokens. Only already-verified context can be sent to a local model. Ollama must be installed and running separately.

## Production blockers after RC2

Done in RC1: scoped per-tenant API keys, PostgreSQL transactional persistence with tenant-scoped queries, server-signed receipts, offline verification, durable replay protection, per-key rate limiting, sanitized error responses, Ollama redirect refusal.

Done in RC2: row-level security, JSON-to-PostgreSQL migration with rollback, signing-key rotation/revocation with historical verification, model execution bound to the signed intent with one-time execution attestation, multi-process concurrency tests, Vite advisory resolved.

Done in RC3: split database roles with startup privilege validation, Docker RLS enforcement, durable execution claims with fencing, crash recovery and ambiguous-failure handling, Docker Compose restart smoke test in CI, CycloneDX SBOM in CI.

Still open: externally anchored timestamps (RFC 3161), per-source ACLs, audit-grade DLP/redaction, TLS termination, real tokenizer evaluation, model-specific context routing, cross-node cache, browser E2E and accessibility tests, signed provenance/reproducible builds, OpenTelemetry, audit-log export, performance benchmarks, and an externally audited policy engine.
