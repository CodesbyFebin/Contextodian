import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startApp, signedIntent } from './support/fixture.mjs';
import { hash } from '../src/trust/protocol.js';

const verifier = fileURLToPath(new URL('../../cli/verify-receipt.mjs', import.meta.url));

function runVerifier(args) {
  return new Promise(resolve => {
    execFile(process.execPath, [verifier, ...args], (error, stdout, stderr) =>
      resolve({ code: error?.code ?? 0, stdout, stderr }));
  });
}

test('a server-signed receipt verifies offline against pinned keys', async () => {
  const app = await startApp();
  try {
    const source = await app.request('/v1/sources',
      { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents',
      { body: { name: 'offline', public_key: publicKey.export({ format: 'jwk' }) } });
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
    const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    assert.equal(executed.data.state, 'VERIFIED');

    const record = await app.store.transaction(tx => tx.getIntent('default', admitted.data.id));
    const exportDoc = { protocol: 'contextodian/proof-export/v1',
      signer_public_key: publicKey.export({ format: 'jwk' }),
      server_public_key: app.keyring.activeSigner().publicKeyJwk, server_key_id: app.keyring.activeKeyId(), record };
    const dir = mkdtempSync(join(tmpdir(), 'contextodian-export-'));
    const file = join(dir, 'export.json');
    writeFileSync(file, JSON.stringify(exportDoc));

    const agentPin = hash('signer-key', exportDoc.signer_public_key);
    const serverPin = app.keyring.activeKeyId();
    const ok = await runVerifier([file, agentPin, serverPin]);
    assert.equal(ok.code, 0, ok.stderr);
    const parsed = JSON.parse(ok.stdout);
    assert.equal(parsed.result.ok, true);
    assert.equal(parsed.signed_receipt, true);
    assert.equal(parsed.server_fingerprint, serverPin);

    // Wrong pinned server key fails.
    const wrongPin = await runVerifier([file, agentPin, '0'.repeat(64)]);
    assert.notEqual(wrongPin.code, 0);
    assert.match(wrongPin.stderr, /pinned fingerprint/);

    // A signed receipt cannot be verified without pinning the server key.
    const noServerPin = await runVerifier([file, agentPin]);
    assert.notEqual(noServerPin.code, 0);
    assert.match(noServerPin.stderr, /Pinned server key fingerprint/);

    // Tampering with the exported receipt breaks verification.
    exportDoc.record.attestation.payload.state = 'UNVERIFIED';
    writeFileSync(file, JSON.stringify(exportDoc));
    const tampered = await runVerifier([file, agentPin, serverPin]);
    assert.notEqual(tampered.code, 0);
  } finally { await app.close(); }
});
