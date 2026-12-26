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
  if (!Array.isArray(events) || !Number.isSafeInteger(fromSeq) || fromSeq < 1)
    return { ok: false, reason: 'invalid page', count: 0 };
  const sorted = events;
  let prev = fromSeq === 1 ? AUDIT_GENESIS : null;
  let expected = fromSeq;
  for (const event of sorted) {
    if (!event || ![undefined, 1, 2].includes(event.version) || !Number.isSafeInteger(event.seq) || event.seq !== expected)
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
// A full export is required for independent verification. A page is not evidence
// of the prefix, and an unsigned head alone cannot prove freshness.
const digestShape = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const validHead = value => value && Number.isSafeInteger(value.seq) && value.seq >= 0 && digestShape(value.hash);
function checkpointInChain(checkpoint, tenant, events) {
  const payload = checkpoint?.payload;
  return !!(validHead(payload) && payload.tenant_id === tenant &&
    (payload.seq === 0 ? payload.hash === AUDIT_GENESIS : events[payload.seq - 1]?.hash === payload.hash));
}

export function verifyAuditExport(exported, publicJwk, { retained } = {}) {
  try {
    const events = exported?.events;
    const tenant = exported?.tenant_id;
    const chain = verifyAuditChain(events, tenant);
    const checkpoint = exported?.checkpoint;
    const full = exported?.from_seq === 1 && Array.isArray(events);
    const checks = {
      protocol: exported?.protocol === 'contextodian/audit-export/v1',
      full_export: full,
      tenant: typeof tenant === 'string' && tenant.length > 0,
      checkpoint_signature: verifyCheckpoint(checkpoint, publicJwk),
      checkpoint_tenant: checkpoint?.payload?.tenant_id === tenant,
      chain: chain.ok,
      chain_reason: chain.reason ?? null,
      checkpoint_in_export: full && checkpointInChain(checkpoint, tenant, events),
      no_tail_deletion: full && validHead(checkpoint?.payload) && events.length >= checkpoint.payload.seq,
      head_matches: full && validHead(exported.head) && exported.head.seq === events.length &&
        exported.head.hash === (events.at(-1)?.hash ?? AUDIT_GENESIS)
    };
    let anchors = 0;
    if (retained !== undefined && retained !== null) {
      // One anchor or several. Trust the locally retained checkpoints and their
      // independently pinned keys, not a key or floor selected by the server being audited.
      const list = (Array.isArray(retained) ? retained : [retained]).map(anchor =>
        anchor?.protocol === CHECKPOINT_PROTOCOL
          ? { checkpoint: anchor, public_key: publicJwk, pin: hash('signer-key', publicJwk) } : anchor);
      anchors = list.length;
      checks.retained_signature = anchors > 0 && list.every(a => verifyCheckpoint(a?.checkpoint, a?.public_key));
      checks.retained_pin = anchors > 0 && list.every(a => digestShape(a?.pin) &&
        hash('signer-key', a.public_key) === a.pin);
      checks.retained_prefix = full && anchors > 0 && list.every(a => checkpointInChain(a?.checkpoint, tenant, events));
      checks.retained_checkpoint_in_chain = checks.retained_prefix;
      checks.no_rollback = full && anchors > 0 &&
        list.every(a => validHead(a?.checkpoint?.payload) && events.length >= a.checkpoint.payload.seq);
      checks.no_checkpoint_rollback = anchors > 0 && list.every(a =>
        validHead(checkpoint?.payload) && validHead(a?.checkpoint?.payload) &&
        checkpoint.payload.seq >= a.checkpoint.payload.seq);
      // RC7: two retained anchors that commit to different hashes at the same sequence
      // number are evidence of equivocation: the server showed two different histories.
      checks.no_equivocation = anchors > 0 && list.every(a => list.every(b =>
        a?.checkpoint?.payload?.seq !== b?.checkpoint?.payload?.seq ||
        a?.checkpoint?.payload?.hash === b?.checkpoint?.payload?.hash));
    }
    const ok = Object.values(checks).every(v => v === true || v === null);
    return { ok, rollback_protected: ok && retained !== undefined && retained !== null, anchors, checks };
  } catch {
    return { ok: false, rollback_protected: false, checks: { malformed_export: true } };
  }
}
