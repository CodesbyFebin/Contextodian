import { randomUUID } from 'node:crypto';
import { checkExecutionBinding, createTrustEngine, outputDigest, promptHash } from './protocol.js';
import { httpError } from '../http-error.js';

// RC3 durable execution state machine.
//
// An intent's model execution moves through explicit phases stored on the intent row:
//
//   claimed  -> the worker has reserved the execution but has not contacted the provider
//   sending  -> the request may be in flight at the provider
//   (done)   -> execution_result recorded and attested
//
// A claim carries a fencing token and a lease. A worker whose lease expired and whose
// claim was taken over fails the token check on write and changes nothing. A claim left
// in `sending` when its lease expires, or any timeout/5xx/reset after the request was
// sent, becomes `ambiguous`: the provider may have executed, so no automatic retry is
// allowed. An operator reconciles it explicitly (POST .../executions/reconcile).
export const EXECUTION_LEASE_MS = 30000;

// Moving a claim to 'ambiguous' also rotates its token, so a worker still holding the old
// token cannot write an execution afterwards.
const ambiguousClaim = (claim, reason, at) => ({ ...claim, token: 'ambiguous-' + randomUUID(),
  phase: 'ambiguous', ambiguous_at: new Date(at).toISOString(), reason });

const view = async (tx, tenant, record) => ({
  sources: await tx.getSourcesByIds(tenant, record.snapshots.map(s => s.id)),
  trust_agents: await tx.listAgents(tenant), intents: [record], proofs: []
});

export async function claimExecution({ store, keyring, maxTokens, leaseMs = EXECUTION_LEASE_MS,
  tenant, intentId, request, now = Date.now }) {
  const outcome = await store.transaction(async tx => {
    const record = await tx.getIntent(tenant, intentId, { forUpdate: true });
    if (!record || record.state !== 'VERIFIED')
      return { error: httpError(403, 'Only verified context may be injected') };
    const mismatch = checkExecutionBinding(record.intent, request);
    if (mismatch) return { error: httpError(403, mismatch) };
    const engine = createTrustEngine(await view(tx, tenant, record),
      { maxTokens, tenantId: tenant, serverKeyResolver: id => keyring.publicKeyFor(id) });
    if (!engine.verify(record.id).verification.ok)
      return { error: httpError(403, 'Context integrity is no longer verified') };
    if (record.execution_result)
      return { error: httpError(409, 'Execution already recorded for this intent') };
    const at = now();
    const previous = record.execution_claim;
    if (previous) {
      if (previous.phase === 'ambiguous')
        return { error: httpError(409, 'Execution outcome is ambiguous; reconcile before retrying') };
      if ((previous.lease_expires_at ?? 0) > at)
        return { error: httpError(409, 'Execution already claimed for this intent') };
      if (previous.phase === 'sending') {
        // The previous worker may have reached the provider: never retry automatically.
        record.execution_claim = ambiguousClaim(previous, 'lease expired while a request may have been in flight', at);
        await tx.saveIntent(tenant, record);
        return { error: httpError(409, 'Execution outcome is ambiguous; reconcile before retrying') };
      }
      // phase 'claimed' with an expired lease: the worker crashed before contacting the provider.
      record.execution_recoveries = [...(record.execution_recoveries ?? []),
        { at: new Date(at).toISOString(), previous_token: previous.token, reason: 'lease expired before sending' }];
    }
    const token = randomUUID();
    record.execution_claim = { token, phase: 'claimed', claimed_at: new Date(at).toISOString(),
      lease_expires_at: at + leaseMs, model: request.model, prompt_hash: promptHash(request.prompt),
      max_output_tokens: request.max_output_tokens, attempt: (previous?.attempt ?? 0) + 1 };
    await tx.saveIntent(tenant, record);
    return { token, context: record.result.pack.context };
  });
  if (outcome.error) throw outcome.error;
  return outcome;
}

// Records that the worker is about to contact the provider. Returns false when the
// claim was superseded (stale worker), in which case the worker must not call the provider.
export async function markSending({ store, leaseMs = EXECUTION_LEASE_MS, tenant, intentId, token, now = Date.now }) {
  return store.transaction(async tx => {
    const record = await tx.getIntent(tenant, intentId, { forUpdate: true });
    if (!record?.execution_claim || record.execution_claim.token !== token) return false;
    record.execution_claim.phase = 'sending';
    record.execution_claim.lease_expires_at = now() + leaseMs;
    await tx.saveIntent(tenant, record);
    return true;
  });
}

// Writes the recorded execution. A worker holding a superseded token writes nothing.
export async function finalizeExecution({ store, keyring, tenant, intentId, token, request,
  answer, done, now = Date.now }) {
  return store.transaction(async tx => {
    const record = await tx.getIntent(tenant, intentId, { forUpdate: true });
    if (!record) return { error: httpError(404, 'Unknown intent') };
    if (!record.execution_claim || record.execution_claim.token !== token)
      return { error: httpError(409, 'Execution claim was superseded by another worker') };
    const execution = { model: request.model, prompt_hash: promptHash(request.prompt),
      max_output_tokens: request.max_output_tokens, output_digest: outputDigest(answer), done,
      completed_at: new Date(now()).toISOString() };
    execution.attestation = keyring.activeSigner().attestExecution(record, execution);
    record.execution_result = execution;
    delete record.execution_claim;
    await tx.saveIntent(tenant, record);
    return { execution };
  });
}

// 'not_sent' releases the claim (the request never reached the provider, so a retry is safe).
// 'ambiguous' keeps the intent blocked: the provider may have executed the request.
export async function releaseExecution({ store, tenant, intentId, token, outcome, reason }) {
  return store.transaction(async tx => {
    const record = await tx.getIntent(tenant, intentId, { forUpdate: true });
    if (!record?.execution_claim || record.execution_claim.token !== token) return { released: false };
    if (outcome === 'not_sent') {
      delete record.execution_claim;
    } else {
      record.execution_claim = ambiguousClaim(record.execution_claim, reason ?? 'upstream outcome unknown', Date.now());
    }
    await tx.saveIntent(tenant, record);
    return { released: true, outcome };
  });
}

// Operator reconciliation: only an explicit "the provider did not complete this" clears an
// ambiguous claim. Nothing here can mark an execution as completed on the provider's behalf.
export async function reconcileExecution({ store, tenant, intentId, actor, outcome, note }) {
  return store.transaction(async tx => {
    const record = await tx.getIntent(tenant, intentId, { forUpdate: true });
    if (!record) return { error: httpError(404, 'Unknown intent') };
    if (record.execution_result) return { error: httpError(409, 'Execution already recorded for this intent') };
    if (!record.execution_claim) return { error: httpError(409, 'No execution claim to reconcile') };
    if (outcome !== 'failed')
      return { error: httpError(400, 'Only outcome "failed" (provider did not complete) can be reconciled; a completed execution cannot be reconstructed') };
    record.execution_reconciliations = [...(record.execution_reconciliations ?? []),
      { at: new Date().toISOString(), by: actor, outcome: 'failed', note: typeof note === 'string' ? note.slice(0, 500) : null,
        claim_token: record.execution_claim.token, claim_phase: record.execution_claim.phase }];
    delete record.execution_claim;
    await tx.saveIntent(tenant, record);
    return { intent_id: record.id, reconciled: true, outcome: 'failed', retry_allowed: true };
  });
}

// An error is 'not_sent' only when it proves the request never reached the provider
// (connection refused, DNS failure, or the provider rejected it with a 4xx).
// Everything else - timeouts, aborted requests, resets, 5xx, unreadable responses -
// is ambiguous: the provider may have executed.
export function classifyUpstreamFailure(error) {
  if (error?.name === 'AbortError' || error?.name === 'TimeoutError') return 'ambiguous';
  const code = error?.cause?.code ?? error?.code;
  if (['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH'].includes(code)) return 'not_sent';
  if (Number.isInteger(error?.upstream_status)) return error.upstream_status >= 500 ? 'ambiguous' : 'not_sent';
  if (error?.status === 400 || error?.status === 403 || error?.status === 404) return 'not_sent';
  return 'ambiguous';
}
