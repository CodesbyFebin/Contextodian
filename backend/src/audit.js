import { createPublicKey, randomUUID, verify as verifySignature } from 'node:crypto';
import { canonical, hash } from './trust/protocol.js';

// RC4/RC5 AuditVault: a per-tenant, append-only, hash-chained audit log.
//
// RC5: appends are serialized per tenant (tx.auditLockHead takes a row lock on the
// tenant's head in PostgreSQL; the JSON store serializes transactions), the sequence is
// the table's primary key, and every v2 hash binds the tenant id, the event id and a
// version tag. RC4 events (no version) keep their v1 hash and still verify.
//
// Signed checkpoints (Ed25519 by the server key) let an independent verifier detect a
// rewritten or truncated tail against a checkpoint it retained.
export const AUDIT_GENESIS = '0'.repeat(64);
export const AUDIT_HASH_VERSION = 2;
export const CHECKPOINT_PROTOCOL = 'contextodian/audit-checkpoint/v1';

export function auditHash(event, tenantId) {
  if (event.version === AUDIT_HASH_VERSION)
    return hash('audit-v2', { v: 2, tenant_id: tenantId, id: event.id, seq: event.seq, at: event.at,
      actor: event.actor, action: event.action, subject: event.subject ?? null,
      detail: event.detail ?? null, prev_hash: event.prev_hash });
  return hash('audit', { seq: event.seq, at: event.at, actor: event.actor, action: event.action,
    subject: event.subject ?? null, detail: event.detail ?? null, prev_hash: event.prev_hash });
}

export async function appendAudit(tx, tenant, { actor, action, subject = null, detail = null }) {
  const head = await tx.auditLockHead(tenant);
  const event = { id: randomUUID(), version: AUDIT_HASH_VERSION, seq: Number(head.seq) + 1,
    at: new Date().toISOString(), actor, action, subject, detail: detail === undefined ? null : detail,
    prev_hash: head.hash };
  event.hash = auditHash(event, tenant);
  await tx.auditInsert(tenant, event);
  return event;
}

// Verifies a contiguous page of events. fromSeq is the expected first sequence number;
// for a page that does not start at 1 the caller cannot know the previous hash, so the
// first event's prev_hash is only checked when the page starts at genesis.
export function verifyAuditChain(events, tenantId, { fromSeq = 1 } = {}) {
  const sorted = [...events].sort((a, b) => a.seq - b.seq);
  let prev = fromSeq === 1 ? AUDIT_GENESIS : null;
  let expected = fromSeq;
  for (const event of sorted) {
    if (Number(event.seq) !== expected)
      return { ok: false, reason: 'sequence gap at seq ' + event.seq, count: sorted.length };
    if (prev !== null && event.prev_hash !== prev)
      return { ok: false, reason: 'chain break at seq ' + event.seq, count: sorted.length };
    if (event.hash !== auditHash(event, tenantId))
      return { ok: false, reason: 'hash mismatch at seq ' + event.seq, count: sorted.length };
    prev = event.hash;
    expected += 1;
  }
  return { ok: true, count: sorted.length, head: prev, next_seq: expected };
}

export function verifyCheckpoint(checkpoint, publicJwk) {
  try {
    if (!checkpoint || checkpoint.protocol !== CHECKPOINT_PROTOCOL || checkpoint.alg !== 'Ed25519') return false;
    if (!publicJwk || checkpoint.key_id !== hash('signer-key', publicJwk)) return false;
    if (!checkpoint.payload || checkpoint.payload.protocol !== CHECKPOINT_PROTOCOL) return false;
    if (checkpoint.payload.key_id !== checkpoint.key_id) return false;
    if (typeof checkpoint.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(checkpoint.signature)) return false;
    return verifySignature(null, Buffer.from(CHECKPOINT_PROTOCOL + '\n' + canonical(checkpoint.payload)),
      createPublicKey({ key: publicJwk, format: 'jwk' }), Buffer.from(checkpoint.signature, 'base64url'));
  } catch { return false; }
}

// An export is a page of events plus the newest signed checkpoint. Verifying it checks:
//  - the checkpoint signature against the pinned server key;
//  - that the checkpoint belongs to this tenant;
//  - the hash chain of the exported events (tenant-bound v2 hashes);
//  - that the checkpoint's seq/hash matches the exported chain (a truncated or rewritten
//    tail no longer reaches the checkpoint).
export function verifyAuditExport(exported, publicJwk, { retained = null } = {}) {
  const checks = {};
  checks.protocol = exported?.protocol === 'contextodian/audit-export/v1';
  checks.checkpoint_signature = verifyCheckpoint(exported?.checkpoint ?? null, publicJwk);
  checks.checkpoint_tenant = !!exported?.checkpoint &&
    exported.checkpoint.payload.tenant_id === exported.tenant_id;
  const events = exported?.events ?? [];
  const chain = verifyAuditChain(events, exported?.tenant_id, { fromSeq: exported?.from_seq ?? 1 });
  checks.chain = chain.ok;
  checks.chain_reason = chain.reason ?? null;
  if (exported?.checkpoint) {
    const { seq, hash: checkpointHash } = exported.checkpoint.payload;
    const atSeq = events.find(e => Number(e.seq) === Number(seq));
    checks.checkpoint_in_export = !!atSeq && atSeq.hash === checkpointHash;
    // Tail deletion: the log ends before the checkpoint that was issued for it.
    checks.no_tail_deletion = Number(exported.head?.seq ?? 0) >= Number(seq);
  } else {
    checks.checkpoint_in_export = null;
    checks.no_tail_deletion = null;
  }
  if (retained) {
    // RC6: an independently retained checkpoint. The exported log must still contain the
    // event that checkpoint commits to, and its head must not be behind the checkpoint:
    // a rollback to an earlier state (or a rewritten history) fails here.
    checks.retained_checkpoint_signature = verifyCheckpoint(retained, publicJwk);
    checks.retained_checkpoint_tenant = retained?.payload?.tenant_id === exported?.tenant_id;
    const atSeq = events.find(e => Number(e.seq) === Number(retained?.payload?.seq));
    checks.retained_checkpoint_in_chain = !!atSeq && atSeq.hash === retained.payload.hash;
    checks.no_rollback = Number(exported?.head?.seq ?? 0) >= Number(retained?.payload?.seq ?? 0);
  }
  const ok = Object.values(checks).every(v => v === true || v === null);
  return { ok, checks };
}
