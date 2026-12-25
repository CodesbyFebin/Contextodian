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

## Durable replay protection (RC1)

On PostgreSQL the nonce is claimed by a `UNIQUE (tenant_id, agent_id, nonce)` index on `contextodian_intents`, inserted in the same transaction that stores the intent. A second admission with the same nonce fails the transaction with 409 and leaves no record. Intent execution locks the row with `SELECT ... FOR UPDATE`, so one intent executes once even under concurrent requests. The JSON store enforces the same rules inside one serialized transaction, for a single process only.

## Integrity limits

Receipts are signed by the server but not externally anchored or timestamped: a database administrator who also holds the signing key can rewrite local state and re-sign it. Verify against a pinned server fingerprint to detect tampering by anyone without the key. SHA-256 is used instead of BLAKE3 and there are no STARK proofs. Source changes are denied after admission. A receipt stays verifiable after its sources are edited or deleted: current source state is reported as `observations.current_sources_match` and is not part of the receipt's validity.

The engine estimates tokens from UTF-8 bytes divided by four. This is not an exact tokenizer. Limited redaction is not complete DLP. Relevance uses lexical overlap. A result labelled VERIFIED does not imply factual correctness or agent task completion.

## Ollama connection

Set ENABLE_OLLAMA=1 and OLLAMA_URL to an approved loopback or Docker-internal host (localhost, 127.0.0.1, ::1, ollama). POST /v2/models/ollama/chat with a verified intent_id, model, prompt, max_output_tokens. Only already-verified context can be sent to a local model. Ollama must be installed and running separately.

## Production blockers after RC1

Done in RC1: scoped per-tenant API keys, PostgreSQL transactional persistence with tenant-scoped queries, server-signed receipts, offline verification, durable replay protection, per-key rate limiting, sanitized error responses, Ollama redirect refusal.

Still open: externally anchored timestamps, signing-key rotation and revocation, per-source ACLs, audit-grade DLP/redaction, TLS termination, real tokenizer evaluation, model-specific context routing, cross-node cache, and an externally audited policy engine.
