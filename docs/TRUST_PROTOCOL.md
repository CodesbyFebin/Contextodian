# Contextodian Trust Protocol (experimental)

This implementation provides Ed25519 signed intent admission, nonce replay protection, source snapshot hashing, deterministic context replay, SHA-256 Merkle roots, and a state-transition hash chain. It is not external attestation, immutable storage, semantic verification, task success verification, or cryptographically signed server receipts.

## State separation

DESIRED → SIGNED → ADMITTED → EXECUTING → OBSERVED → VERIFIED. Alternative terminal states: DENIED, UNVERIFIED. VERIFIED means source integrity and deterministic reproduction only.

## Key registration

POST /v2/agents with a JSON body containing name and public_key (Ed25519 public JWK). All /v2 endpoints require the workspace Bearer API key. Keep the private key only in the trusted client.

## Intent signing

Sign the UTF-8 bytes of the string "contextodian/intent/v1" followed by one newline and recursively sorted-key canonical JSON of exactly these properties: agent_id, task, source_ids, max_tokens, nonce, expires_at.

The expires_at field must be an ISO date no more than five minutes in the future. The nonce must be a unique 16–128 character alphanumeric, hyphen or underscore token for each agent.

POST /v2/intents with intent and base64url encoded Ed25519 signature. Execute once using POST /v2/context with intent_id. Independently recheck by GET /v2/receipts/:id/verify.

## Integrity limits

Receipts are not signed by the server and are not externally anchored. A database administrator can rewrite local state and proof history. SHA-256 is used instead of BLAKE3 and there are no STARK proofs. Source changes are denied after admission and later integrity checks fail if sources are mutated.

The engine estimates tokens from UTF-8 bytes divided by four. This is not an exact tokenizer. Limited redaction is not complete DLP. Relevance uses lexical overlap. A result labelled VERIFIED does not imply factual correctness or agent task completion.

## Ollama connection

Set ENABLE_OLLAMA=1 and OLLAMA_URL to an approved loopback or Docker-internal host (localhost, 127.0.0.1, ::1, ollama). POST /v2/models/ollama/chat with a verified intent_id, model, prompt, max_output_tokens. Only already-verified context can be sent to a local model. Ollama must be installed and running separately.

## Production blockers

Replace the single API key with per-user and per-workspace auth, move persistence to transactional database, externally anchor or sign server receipts, complete per-source ACL, audit redaction, configure TLS and secret rotation, test concurrency and replay across nodes, add real tokenizer evaluation, independent verifier, and externally audited policy engine.
