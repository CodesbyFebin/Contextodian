#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { createTrustEngine, hash } from '../backend/src/trust/protocol.js';

const filename = process.argv[2];
const pin = process.argv[3];
const serverPin = process.argv[4];
const HEX64 = /^[a-f0-9]{64}$/;
if (!filename || !HEX64.test(pin || '') || (serverPin !== undefined && !HEX64.test(serverPin))) {
  console.error('Usage: node cli/verify-receipt.mjs export.json TRUSTED_AGENT_KEY_SHA256 [TRUSTED_SERVER_KEY_SHA256]');
  console.error('Pass the server key fingerprint (GET /v2/server-key -> key_id) to verify a server-signed receipt.');
  process.exit(2);
}
try {
  const exported = JSON.parse(readFileSync(filename, 'utf8'));
  if (exported.protocol !== 'contextodian/proof-export/v1') throw Error('Unsupported export');
  const agentKey = exported.signer_public_key;
  const fingerprint = hash('signer-key', agentKey);
  if (fingerprint !== pin) throw Error('Signer public key does not match the independently pinned fingerprint');
  const record = exported.record;

  // RC1: server-signed receipts are verified offline against an independently pinned server key.
  const serverKey = exported.server_public_key ?? null;
  const serverFingerprint = serverKey ? hash('signer-key', serverKey) : null;
  if (record.attestation) {
    if (!serverKey) throw Error('Receipt is server-signed but the export carries no server public key');
    if (!serverPin) throw Error('Pinned server key fingerprint (4th argument) is required for a server-signed receipt');
    if (serverFingerprint !== serverPin)
      throw Error('Server public key does not match the independently pinned fingerprint');
    if (record.attestation.key_id !== serverPin)
      throw Error('Receipt attestation key_id does not match the pinned server key');
  }

  const db = { sources: record.snapshots.map(x => ({ id: x.id, text: x.text })),
    trust_agents: [{ id: record.intent.agent_id, public_key: agentKey }], intents: [record], proofs: [] };
  const validation = createTrustEngine(db, { serverPublicKey: serverKey }).verify(record.id);
  console.log(JSON.stringify({ fingerprint, server_fingerprint: serverFingerprint,
    signed_receipt: validation.verification.signed_receipt, offline_snapshot_only: true,
    result: validation.verification }, null, 2));
  if (!validation.verification.ok) process.exitCode = 1;
} catch (error) { console.error('Proof verification failed:', error.message); process.exitCode = 1; }
