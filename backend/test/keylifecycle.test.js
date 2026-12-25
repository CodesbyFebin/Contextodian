import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKeyring } from '../src/trust/keyring.js';
import { startApp, signedIntent } from './support/fixture.mjs';
import { hash } from '../src/trust/protocol.js';

const keyringUrl = new URL('../src/trust/keyring.js', import.meta.url).href;

const runNode = (args, options = {}) => new Promise(resolve => {
  execFile(process.execPath, args, options, (error, stdout, stderr) =>
    resolve({ code: error?.code ?? 0, stdout: stdout.trim(), stderr: stderr.trim() }));
});

test('keyring: concurrent initialisation in four processes yields one key', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-keys-'));
  const code = `const { createKeyring } = await import(${JSON.stringify(keyringUrl)});
console.log(createKeyring({ dataDir: ${JSON.stringify(dataDir)} }).activeKeyId());`;
  const results = await Promise.all(Array.from({ length: 4 }, () =>
    runNode(['--input-type=module', '-e', code])));
  for (const result of results) assert.equal(result.code, 0, result.stderr);
  const ids = new Set(results.map(r => r.stdout));
  assert.equal(ids.size, 1, 'all processes must agree on one active key: ' + [...ids].join(', '));
  const keyring = createKeyring({ dataDir });
  assert.equal(keyring.list().length, 1);
  assert.equal(keyring.activeKeyId(), [...ids][0]);
});

test('keyring: rotation retires the old key, revocation stops it verifying', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-keys-'));
  const keyring = createKeyring({ dataDir });
  const first = keyring.activeKeyId();
  const rotated = keyring.rotate();
  assert.notEqual(rotated.key_id, first);
  assert.equal(rotated.previous_key_id, first);
  assert.equal(keyring.activeKeyId(), rotated.key_id);

  // A retired key is still in the registry so historical receipts keep verifying.
  const status = keyring.list().find(k => k.key_id === first);
  assert.equal(status.status, 'retired');
  assert.ok(keyring.publicKeyFor(first));
  assert.ok(keyring.publicKeyFor(rotated.key_id));

  // Revoking it removes it from verification.
  keyring.revoke(first);
  assert.equal(keyring.publicKeyFor(first), null);
  assert.equal(keyring.list().find(k => k.key_id === first).status, 'revoked');
  assert.throws(() => keyring.revoke('0'.repeat(64)), /Unknown server key/);
});

test('keyring: the only active key cannot be revoked', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-keys-'));
  const keyring = createKeyring({ dataDir });
  assert.throws(() => keyring.revoke(keyring.activeKeyId()), /only active signing key/);
  assert.ok(keyring.publicKeyFor(keyring.activeKeyId()));
});

test('keyring: an RC1 key file is imported and keeps its fingerprint', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-keys-'));
  const pair = generateKeyPairSync('ed25519');
  const privateJwk = pair.privateKey.export({ format: 'jwk' });
  const publicJwk = pair.publicKey.export({ format: 'jwk' });
  writeFileSync(join(dataDir, 'server-signing-key.json'), JSON.stringify({ private_jwk: privateJwk, public_jwk: publicJwk }));
  const keyring = createKeyring({ dataDir });
  assert.equal(keyring.activeKeyId(), hash('signer-key', publicJwk));
});

test('keyring: CONTEXTODIAN_SERVER_SIGNING_KEY_JWK selects the signing key', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-keys-'));
  const pair = generateKeyPairSync('ed25519');
  const privateJwk = pair.privateKey.export({ format: 'jwk' });
  const keyring = createKeyring({ dataDir, env: { CONTEXTODIAN_SERVER_SIGNING_KEY_JWK: JSON.stringify(privateJwk) } });
  assert.equal(keyring.activeKeyId(), hash('signer-key', pair.publicKey.export({ format: 'jwk' })));
});

test('HTTP: receipts verify across rotation and stop verifying after revocation', async () => {
  const app = await startApp();
  try {
    const source = await app.request('/v1/sources',
      { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents',
      { body: { name: 'rotation', public_key: publicKey.export({ format: 'jwk' }) } });
    const runIntent = async () => {
      const admitted = await app.request('/v2/intents',
        { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
      const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
      assert.equal(executed.status, 200);
      return { intentId: admitted.data.id, attestation: executed.data.attestation };
    };
    const before = await runIntent();
    const firstKey = before.attestation.key_id;
    assert.equal(firstKey, app.keyring.activeKeyId());

    const rotated = await app.request('/v2/server-keys/rotate', { body: {} });
    assert.equal(rotated.status, 200);
    assert.notEqual(rotated.data.key_id, firstKey);
    assert.equal((await app.request('/v2/server-key')).data.key_id, rotated.data.key_id);

    const after = await runIntent();
    assert.equal(after.attestation.key_id, rotated.data.key_id, 'new receipts use the new key');

    // Historical receipt still verifies: the resolver finds the retired key by key_id.
    const historical = await app.request('/v2/receipts/' + before.intentId + '/verify');
    assert.equal(historical.data.verification.ok, true);
    assert.equal(historical.data.verification.checks.server_attestation, true);

    // A scoped key cannot rotate or revoke server keys.
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['trust:read', 'trust:execute'] } });
    assert.equal((await app.request('/v2/server-keys/rotate', { key: minted.data.key, body: {} })).status, 403);

    // Revoke the retired key: receipts signed by it no longer verify.
    const revoked = await app.request('/v2/server-keys/' + firstKey + '/revoke', { body: {} });
    assert.equal(revoked.status, 200);
    const afterRevoke = await app.request('/v2/receipts/' + before.intentId + '/verify');
    assert.equal(afterRevoke.data.verification.checks.server_attestation, false);
    assert.equal(afterRevoke.data.verification.ok, false);
    // The newer receipt (signed by the still-active key) is unaffected.
    const stillGood = await app.request('/v2/receipts/' + after.intentId + '/verify');
    assert.equal(stillGood.data.verification.ok, true);
  } finally { await app.close(); }
});

test('export carries the public key of the key that signed that receipt', async () => {
  const app = await startApp({ config: { allowProofExport: true } });
  try {
    const source = await app.request('/v1/sources',
      { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents',
      { body: { name: 'export', public_key: publicKey.export({ format: 'jwk' }) } });
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
    await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    const signedBy = app.keyring.activeKeyId();
    await app.request('/v2/server-keys/rotate', { body: {} });
    const exported = await app.request('/v2/receipts/' + admitted.data.id + '/export');
    assert.equal(exported.status, 200);
    assert.equal(exported.data.server_key_id, signedBy);
    assert.equal(hash('signer-key', exported.data.server_public_key), signedBy);
  } finally { await app.close(); }
});
