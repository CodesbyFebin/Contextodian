import { randomUUID } from 'node:crypto';
import { hash } from './trust/protocol.js';

// RC4 AuditVault: a per-tenant, append-only, hash-chained audit log.
// Each event commits to the previous event's hash, so editing or removing an event
// breaks the chain and verifyAuditChain reports it. Events are written in the same
// store transaction as the action they describe.
export const AUDIT_GENESIS = '0'.repeat(64);

export function auditHash(event) {
  return hash('audit', { seq: event.seq, at: event.at, actor: event.actor, action: event.action,
    subject: event.subject ?? null, detail: event.detail ?? null, prev_hash: event.prev_hash });
}

export async function appendAudit(tx, tenant, { actor, action, subject = null, detail = null }) {
  const existing = await tx.list(tenant, 'audit_events');
  const last = existing.reduce((a, b) => (b.seq > a.seq ? b : a), { seq: 0, hash: AUDIT_GENESIS });
  const event = { id: randomUUID(), seq: last.seq + 1, at: new Date().toISOString(), actor,
    action, subject, detail: detail === undefined ? null : detail, prev_hash: last.hash };
  event.hash = auditHash(event);
  await tx.insert(tenant, 'audit_events', event);
  return event;
}

export function verifyAuditChain(events) {
  const sorted = [...events].sort((a, b) => a.seq - b.seq);
  let prev = AUDIT_GENESIS;
  for (const [index, event] of sorted.entries()) {
    if (event.seq !== index + 1) return { ok: false, reason: 'sequence gap at seq ' + event.seq, count: sorted.length };
    if (event.prev_hash !== prev) return { ok: false, reason: 'chain break at seq ' + event.seq, count: sorted.length };
    if (event.hash !== auditHash(event)) return { ok: false, reason: 'hash mismatch at seq ' + event.seq, count: sorted.length };
    prev = event.hash;
  }
  return { ok: true, count: sorted.length, head: prev };
}
