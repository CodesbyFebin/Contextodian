import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startApp } from './support/fixture.mjs';
import { verifyAuditExport } from '../src/audit.js';

const verifier = fileURLToPath(new URL('../../cli/verify-audit.mjs', import.meta.url));
const runCli = args => new Promise(resolve => execFile(process.execPath, [verifier, ...args],
  (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr })));

async function makeEvents(app) {
  await app.request('/v1/sources',
    { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
  const created = await app.request('/v1/context', { body: { task: 'Retry with backoff' } });
  assert.equal(created.status, 200);
}

test('RC7: two retained anchors with different hashes at the same seq are equivocation', async () => {
  const app = await startApp();
  try {
    await makeEvents(app);
    const checkpoint = (await app.request('/v2/audit/checkpoint', { body: {} })).data;
    const exported = (await app.request('/v2/audit/export')).data;
    const signer = app.keyring.activeSigner();
    const anchor1 = { checkpoint, public_key: signer.publicKeyJwk, pin: signer.keyId };
    // A second observer's anchor: same tenant and seq, different hash (a split view),
    // validly signed by the same server key.
    const fork = signer.attestCheckpoint({ tenant_id: 'default', seq: checkpoint.payload.seq,
      hash: 'f'.repeat(64), at: new Date().toISOString() });
    const anchor2 = { checkpoint: fork, public_key: signer.publicKeyJwk, pin: signer.keyId };

    const single = verifyAuditExport(exported, signer.publicKeyJwk, { retained: [anchor1] });
    assert.equal(single.ok, true, JSON.stringify(single.checks));
    assert.equal(single.checks.no_equivocation, true);
    assert.equal(single.anchors, 1);

    const equivocation = verifyAuditExport(exported, signer.publicKeyJwk, { retained: [anchor1, anchor2] });
    assert.equal(equivocation.checks.no_equivocation, false);
    assert.equal(equivocation.ok, false);
    assert.equal(equivocation.anchors, 2);

    // Anchors from different times (different seqs, one a prefix of the other) agree.
    const later = (await app.request('/v2/audit/checkpoint', { body: {} })).data;
    const exported2 = (await app.request('/v2/audit/export')).data;
    const anchor3 = { checkpoint: later, public_key: signer.publicKeyJwk, pin: signer.keyId };
    const consistent = verifyAuditExport(exported2, signer.publicKeyJwk, { retained: [anchor1, anchor3] });
    assert.equal(consistent.checks.no_equivocation, true);
    assert.equal(consistent.ok, true, JSON.stringify(consistent.checks));

    // The CLI accepts several anchor files and exits non-zero on equivocation.
    const dir = mkdtempSync(join(tmpdir(), 'contextodian-equivocation-'));
    const exportFile = join(dir, 'export.json');
    const a1 = join(dir, 'anchor1.json');
    const a2 = join(dir, 'anchor2.json');
    writeFileSync(exportFile, JSON.stringify(exported));
    writeFileSync(a1, JSON.stringify(anchor1));
    writeFileSync(a2, JSON.stringify(anchor2));
    const ok = await runCli([exportFile, signer.keyId, a1]);
    assert.equal(ok.code, 0, ok.stderr);
    assert.equal(JSON.parse(ok.stdout).checks.no_equivocation, true);
    const split = await runCli([exportFile, signer.keyId, a1, a2]);
    assert.notEqual(split.code, 0);
    assert.equal(JSON.parse(split.stdout).checks.no_equivocation, false);
    assert.equal(JSON.parse(split.stdout).anchors, 2);
  } finally { await app.close(); }
});
