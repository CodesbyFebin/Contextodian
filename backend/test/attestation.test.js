import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { createTrustEngine, canonical, hash, verifyAttestation } from '../src/trust/protocol.js';
import { createServerSigner } from '../src/trust/signing.js';

function fixture({ signed = true } = {}) {
  const db = { sources: [{ id: 'doc1', text: Array(100).fill('Retry failed requests with backoff.').join('\n') }],
    trust_agents: [], intents: [], proofs: [] };
  const serverKeys = generateKeyPairSync('ed25519');
  const serverSigner = createServerSigner({
    privateKey: serverKeys.privateKey, publicKeyJwk: serverKeys.publicKey.export({ format: 'jwk' }) });
  const options = { serverSigner: signed ? serverSigner : undefined, tenantId: 'acme' };
  const trust = createTrustEngine(db, options);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = trust.registerAgent({ name: 'test', public_key: publicKey.export({ format: 'jwk' }) });
  const intent = { agent_id: agent.id, task: 'Retry requests', source_ids: ['doc1'], max_tokens: 250,
    nonce: randomUUID(), expires_at: new Date(Date.now() + 60000).toISOString() };
  const signature = sign(null, Buffer.from('contextodian/intent/v1\n' + canonical(intent)), privateKey).toString('base64url');
  return { db, trust, intent, signature, serverSigner, serverPublicKey: serverSigner.publicKeyJwk };
}

test('executed receipt carries a server Ed25519 attestation that verifies', () => {
  const f = fixture();
  const admitted = f.trust.admit({ intent: f.intent, signature: f.signature });
  const executed = f.trust.execute({ intent_id: admitted.id });
  const record = f.db.intents[0];
  assert.equal(record.proof.signed_receipt, true);
  assert.equal(record.attestation.key_id, f.serverSigner.keyId);
  assert.equal(record.attestation.key_id, hash('signer-key', f.serverPublicKey));
  assert.equal(verifyAttestation(record, f.serverPublicKey), true);
  assert.equal(executed.verification.checks.server_attestation, true);
  assert.equal(executed.verification.signed_receipt, true);
  assert.equal(executed.verification.ok, true);
  assert.equal(record.tenant_id, 'acme');
  assert.equal(record.attestation.payload.tenant_id, 'acme');
});

test('tampering with a signed receipt is detected', () => {
  const f = fixture();
  const admitted = f.trust.admit({ intent: f.intent, signature: f.signature });
  f.trust.execute({ intent_id: admitted.id });
  const record = f.db.intents[0];

  const original = structuredClone(record);
  record.attestation.signature = record.attestation.signature.replace(/^./, c => c === 'A' ? 'B' : 'A');
  assert.equal(verifyAttestation(record, f.serverPublicKey), false);
  Object.assign(record, structuredClone(original));

  record.attestation.payload.state = 'UNVERIFIED';
  assert.equal(verifyAttestation(record, f.serverPublicKey), false);
  Object.assign(record, structuredClone(original));

  record.attestation.payload.tenant_id = 'other-tenant';
  assert.equal(verifyAttestation(record, f.serverPublicKey), false);
  Object.assign(record, structuredClone(original));

  // Swapping the proof breaks both the proof hash and the attestation.
  record.proof.pack_hash = 'f'.repeat(64);
  assert.equal(verifyAttestation(record, f.serverPublicKey), false);
  Object.assign(record, structuredClone(original));

  // A different server key (different key id) must not verify the receipt.
  const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  assert.equal(verifyAttestation(record, other), false);
  assert.equal(verifyAttestation(record, null), false);

  // The engine's verification reports the failed attestation check on a tampered proof.
  record.proof.pack_hash = 'e'.repeat(64);
  const reverified = createTrustEngine({ ...f.db, intents: [record], proofs: [] },
    { serverPublicKey: f.serverPublicKey }).verify(record.id);
  assert.equal(reverified.verification.checks.server_attestation, false);
  assert.equal(reverified.verification.ok, false);
});

test('a receipt without attestation still verifies but is reported unsigned', () => {
  const f = fixture({ signed: false });
  const admitted = f.trust.admit({ intent: f.intent, signature: f.signature });
  const executed = f.trust.execute({ intent_id: admitted.id });
  assert.equal(f.db.intents[0].attestation, undefined);
  assert.equal(executed.verification.signed_receipt, false);
  assert.equal(executed.verification.ok, true);
  assert.equal('server_attestation' in executed.verification.checks, false);
});

test('historical verification does not depend on current source availability', () => {
  const f = fixture();
  const admitted = f.trust.admit({ intent: f.intent, signature: f.signature });
  f.trust.execute({ intent_id: admitted.id });
  f.db.sources.length = 0;
  const verification = f.trust.verify(admitted.id).verification;
  assert.equal(verification.ok, true);
  assert.equal(verification.observations.current_sources_match, false);
  assert.equal(verification.checks.server_attestation, true);
});
