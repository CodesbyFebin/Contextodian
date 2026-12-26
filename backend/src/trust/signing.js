import { createPrivateKey, createPublicKey, randomUUID, sign } from 'node:crypto';
import { canonical, hash, proofCoreOf } from './protocol.js';

// RC1: receipts are signed by a server-held Ed25519 key. The key id is the SHA-256
// fingerprint of the public JWK, so an offline verifier can pin it before trusting a receipt.
// RC2: the same signer attests model executions bound to a signed intent.
export function createServerSigner({ privateKey, publicKeyJwk }) {
  const keyId = hash('signer-key', publicKeyJwk);
  const signPayload = (domain, payload) =>
    sign(null, Buffer.from(domain + '\n' + canonical(payload)), privateKey).toString('base64url');
  return {
    keyId,
    publicKeyJwk,
    attest(record) {
      const issued_at = new Date().toISOString();
      const payload = {
        protocol: 'contextodian/receipt/v1',
        key_id: keyId,
        intent_id: record.id,
        tenant_id: record.tenant_id ?? null,
        state: record.state,
        proof_hash: hash('proof', proofCoreOf(record.proof)),
        issued_at
      };
      return { protocol: 'contextodian/receipt/v1', alg: 'Ed25519', key_id: keyId, issued_at, payload,
        signature: signPayload('contextodian/receipt/v1', payload) };
    },
    attestCheckpoint({ tenant_id, seq, hash: headHash, at, id = randomUUID() }) {
      const payload = { protocol: 'contextodian/audit-checkpoint/v1', tenant_id, seq, hash: headHash,
        key_id: keyId, at };
      return { id, protocol: 'contextodian/audit-checkpoint/v1', alg: 'Ed25519', key_id: keyId, at,
        payload, signature: signPayload('contextodian/audit-checkpoint/v1', payload) };
    },
    attestExecution(record, execution) {
      const issued_at = new Date().toISOString();
      const payload = {
        protocol: 'contextodian/execution/v1',
        key_id: keyId,
        intent_id: record.id,
        tenant_id: record.tenant_id ?? null,
        model: execution.model,
        prompt_hash: execution.prompt_hash,
        max_output_tokens: execution.max_output_tokens,
        output_digest: execution.output_digest,
        receipt_key_id: record.attestation?.key_id ?? null,
        issued_at
      };
      return { protocol: 'contextodian/execution/v1', alg: 'Ed25519', key_id: keyId, issued_at, payload,
        signature: signPayload('contextodian/execution/v1', payload) };
    }
  };
}

export function signerFromPrivateJwk(privateJwk) {
  const privateKey = createPrivateKey({ key: privateJwk, format: 'jwk' });
  const publicKeyJwk = createPublicKey(privateKey).export({ format: 'jwk' });
  return createServerSigner({ privateKey, publicKeyJwk });
}
