# Integrating an agent

Use packages/agent-sdk/index.mjs from Node.js 22 or above. It signs Ed25519 requests locally and never transmits the private key.

1. Register a public signing key once with registerSigner.
2. Create a Vault source with the REST API and preserve its source ID.
3. Call admitSigned with agent_id, task, source_ids, max_tokens, privateKey.
4. Call execute(admission.id), then verify(admission.id).
5. Check state === VERIFIED and verification.ok before injecting context into your agent.

Keep the Ed25519 signer public key fingerprint in your independent trust store. Verification without a pinned key establishes only local integrity, not signer identity.

To export original source snapshots for offline verification, explicitly set CONTEXTODIAN_ALLOW_PROOF_EXPORT=1. This is disabled by default because exported snapshots contain the original unredacted sources. Save the JSON to a secure file and run:

    node cli/verify-receipt.mjs export.json YOUR_PINNED_SIGNER_FINGERPRINT

The offline command recomputes the deterministic evidence from the bundled snapshot. It cannot verify whether the actual Vault still matches the snapshot or prove the repository is untampered; a third-party timestamp/receipt signature would be needed for stronger authenticity.
