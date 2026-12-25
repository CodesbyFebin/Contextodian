#!/usr/bin/env node
// Offline verification of a Contextodian audit export.
//
//   node cli/verify-audit.mjs audit-export.json PINNED_SERVER_KEY_SHA256 [RETAINED_CHECKPOINT.json]
//
// Checks the signed checkpoint against the pinned server key fingerprint, the
// tenant-bound hash chain, and that the exported log still reaches the checkpoint
// (a truncated or rewritten tail is detected).
//
// Pass a checkpoint JSON file you kept from an earlier run to also detect a rollback:
// the exported log must still contain that checkpoint's event and must not end before it.
import { readFileSync } from 'node:fs';
import { verifyAuditExport } from '../backend/src/audit.js';
import { hash } from '../backend/src/trust/protocol.js';

const [filename, pin, retainedFile] = process.argv.slice(2);
if (!filename || !/^[a-f0-9]{64}$/.test(pin || '')) {
  console.error('Usage: node cli/verify-audit.mjs audit-export.json PINNED_SERVER_KEY_SHA256 [RETAINED_CHECKPOINT.json]');
  process.exit(2);
}
try {
  const exported = JSON.parse(readFileSync(filename, 'utf8'));
  if (exported.protocol !== 'contextodian/audit-export/v1') throw Error('Unsupported audit export');
  if (!exported.checkpoint || !exported.server_public_key)
    throw Error('The export has no signed checkpoint to verify against');
  const fingerprint = hash('signer-key', exported.server_public_key);
  if (fingerprint !== pin) throw Error('Server public key does not match the independently pinned fingerprint');
  const retained = retainedFile ? JSON.parse(readFileSync(retainedFile, 'utf8')) : null;
  const result = verifyAuditExport(exported, exported.server_public_key, { retained });
  console.log(JSON.stringify({ fingerprint, tenant_id: exported.tenant_id,
    checkpoint_seq: exported.checkpoint.payload.seq, head_seq: exported.head?.seq ?? null,
    retained_checkpoint_seq: retained?.payload?.seq ?? null, ...result }, null, 2));
  if (!result.ok) process.exitCode = 1;
} catch (error) {
  console.error('Audit verification failed:', error.message);
  process.exitCode = 1;
}
