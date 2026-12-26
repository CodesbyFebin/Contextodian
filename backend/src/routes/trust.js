import { createTrustEngine } from '../trust/protocol.js';
import { reconcileExecution } from '../trust/execution.js';
import { appendAudit, verifyAuditChain } from '../audit.js';
import { requireScope } from '../auth.js';
import { asyncRoute, httpError } from '../http-error.js';

// RC1: trust state is read and written through the store. An intent, its replay claim
// and its state transitions only become visible after the enclosing transaction commits.
// RC2: receipts are verified with the key that signed them (keyring lookup by key_id),
// so rotation keeps historical receipts verifiable and revocation stops them verifying.
export function registerTrustRoutes(app, { store, keyring, config }) {
  const maxTokens = config.maxTokens ?? 4000;
  const trustOptions = tenant => ({
    maxTokens, tenantId: tenant,
    serverSigner: keyring.activeSigner(),
    serverKeyResolver: keyId => keyring.publicKeyFor(keyId)
  });

  async function tenantView(tx, tenant, record) {
    return {
      sources: record ? await tx.getSourcesByIds(tenant, record.snapshots.map(s => s.id)) : [],
      trust_agents: await tx.listAgents(tenant),
      intents: record ? [record] : [],
      proofs: []
    };
  }

  app.get('/v2/agents', requireScope('trust:read'), asyncRoute(async (req, res) => {
    const agents = await store.transaction(tx => tx.listAgents(req.principal.tenant));
    res.json(agents.map(({ id, name, public_key, created_at }) => ({ id, name, public_key, created_at })));
  }));

  app.post('/v2/agents', requireScope('trust:agents'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const agent = await store.transaction(async tx => {
      const view = { sources: [], trust_agents: await tx.listAgents(tenant), intents: [], proofs: [] };
      const engine = createTrustEngine(view, trustOptions(tenant));
      return tx.insertAgent(tenant, engine.registerAgent(req.body));
    });
    res.json(agent);
  }));

  app.post('/v2/intents', requireScope('trust:admit'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const body = req.body || {};
    const result = await store.transaction(async tx => {
      const sourceIds = Array.isArray(body.intent?.source_ids)
        ? body.intent.source_ids.filter(id => typeof id === 'string') : [];
      const view = { sources: await tx.getSourcesByIds(tenant, sourceIds),
        trust_agents: await tx.listAgents(tenant), intents: [], proofs: [] };
      const engine = createTrustEngine(view, trustOptions(tenant));
      const admitted = engine.admit(body);
      // The nonce is claimed by the same commit that stores the intent; a duplicate
      // admission fails here and rolls the whole transaction back.
      await tx.insertIntent(tenant, view.intents.at(-1));
      await appendAudit(tx, tenant, { actor: req.principal.subject, action: 'intent.admitted',
        subject: admitted.id, detail: { intent_hash: admitted.intent_hash } });
      return admitted;
    });
    res.json(result);
  }));

  app.post('/v2/context', requireScope('trust:execute'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const intentId = req.body?.intent_id;
    if (typeof intentId !== 'string') throw httpError(400, 'Valid intent_id required');
    const outcome = await store.transaction(async tx => {
      const record = await tx.getIntent(tenant, intentId, { forUpdate: true });
      if (!record) throw httpError(404, 'Unknown intent');
      const initialState = record.state;
      const view = await tenantView(tx, tenant, record);
      const engine = createTrustEngine(view, trustOptions(tenant));
      try {
        const result = engine.execute({ intent_id: intentId });
        await tx.saveIntent(tenant, view.intents[0]);
        await appendAudit(tx, tenant, { actor: req.principal.subject, action: 'intent.executed',
          subject: intentId, detail: { state: result.state } });
        return { result };
      } catch (error) {
        // A denial (expired intent, changed source) is still recorded before the error surfaces.
        if (view.intents[0].state !== initialState) await tx.saveIntent(tenant, view.intents[0]);
        return { error };
      }
    });
    if (outcome.error) throw outcome.error;
    res.json(outcome.result);
  }));

  app.get('/v2/receipts', requireScope('trust:read'), asyncRoute(async (req, res) => {
    const intents = await store.transaction(tx => tx.listIntents(req.principal.tenant));
    res.json(intents.filter(x => x.proof)
      .map(({ id, proof, attestation, execution_result }) => ({ id, proof, signed: !!attestation,
        execution: execution_result ? { model: execution_result.model, completed_at: execution_result.completed_at } : null })));
  }));

  app.get('/v2/receipts/:id/verify', requireScope('trust:read'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const verification = await store.transaction(async tx => {
      const record = await tx.getIntent(tenant, req.params.id);
      if (!record) throw httpError(404, 'Unknown intent');
      const view = await tenantView(tx, tenant, record);
      return createTrustEngine(view, trustOptions(tenant)).verify(record.id);
    });
    res.json(verification);
  }));

  // RC3: an ambiguous execution claim blocks retries until an operator confirms that the
  // provider did not complete the request. Nothing can mark an execution completed on the
  // provider's behalf.
  app.post('/v2/receipts/:id/executions/reconcile', requireScope('executions:reconcile'), asyncRoute(async (req, res) => {
    const { outcome, evidence, note } = req.body || {};
    const result = await reconcileExecution({ store, tenant: req.principal.tenant,
      intentId: req.params.id, actor: req.principal.subject, outcome, evidence, note });
    if (result.error) throw result.error;
    res.json(result);
  }));

  app.get('/v2/receipts/:id/export', requireScope('trust:read'), asyncRoute(async (req, res) => {
    if (!config.allowProofExport)
      throw httpError(403, 'Sensitive proof export disabled by configuration');
    const tenant = req.principal.tenant;
    const { record, agent } = await store.transaction(async tx => {
      const record = await tx.getIntent(tenant, req.params.id);
      if (!record) throw httpError(404, 'Unknown receipt');
      const agent = (await tx.listAgents(tenant)).find(x => x.id === record.intent.agent_id);
      if (!agent) throw httpError(404, 'Unknown signer');
      return { record, agent };
    });
    // The export carries the public key of the key that signed this receipt, so an
    // offline verifier can check it even after the server has rotated its active key.
    const receiptKeyId = record.attestation?.key_id ?? null;
    res.json({
      protocol: 'contextodian/proof-export/v1',
      signer_public_key: agent.public_key,
      server_public_key: receiptKeyId ? keyring.publicKeyFor(receiptKeyId) : keyring.activeSigner().publicKeyJwk,
      server_key_id: receiptKeyId ?? keyring.activeKeyId(),
      record
    });
  }));

  // RC2 key lifecycle: one active signing key; rotated keys stay in the registry for
  // historical verification; revoked keys verify nothing.
  app.get('/v2/server-key', requireScope('trust:read'), asyncRoute(async (_req, res) => {
    const active = keyring.activeSigner();
    res.json({ algorithm: 'Ed25519', key_id: active.keyId, public_key: active.publicKeyJwk,
      signed_receipts: true, keys: keyring.list() });
  }));

  app.post('/v2/server-keys/rotate', requireScope('keys:manage'), asyncRoute(async (req, res) => {
    const rotated = keyring.rotate();
    await store.transaction(tx => appendAudit(tx, req.principal.tenant, { actor: req.principal.subject,
      action: 'server_key.rotated', subject: rotated.key_id, detail: { previous_key_id: rotated.previous_key_id } }));
    res.json({ ...rotated, active_key_id: rotated.key_id });
  }));

  app.post('/v2/server-keys/:keyId/revoke', requireScope('keys:manage'), asyncRoute(async (req, res) => {
    if (!/^[0-9a-f]{64}$/.test(req.params.keyId)) throw httpError(400, 'Valid key id required');
    const revoked = keyring.revoke(req.params.keyId);
    await store.transaction(tx => appendAudit(tx, req.principal.tenant, { actor: req.principal.subject,
      action: 'server_key.revoked', subject: req.params.keyId }));
    res.json(revoked);
  }));

  // RC5 AuditVault: paginated, tenant-bound, hash-chained audit log.
  app.get('/v2/audit', requireScope('trust:read'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const after = Math.max(0, Number.parseInt(req.query.after ?? '0', 10) || 0);
    const limit = Math.min(500, Math.max(1, Number.parseInt(req.query.limit ?? '100', 10) || 100));
    const { events, head } = await store.transaction(async tx => ({
      events: await tx.auditList(tenant, { after, limit }),
      head: await tx.auditHead(tenant)
    }));
    res.json({ events, head, chain: verifyAuditChain(events, tenant, { fromSeq: after + 1 }),
      next_after: events.length ? Number(events.at(-1).seq) : after, has_more: events.length === limit });
  }));

  // Signed checkpoint of the current chain head: an independent verifier that keeps this
  // JSON can detect a rewritten or truncated tail later.
  app.post('/v2/audit/checkpoint', requireScope('keys:manage'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const checkpoint = await store.transaction(async tx => {
      const head = await tx.auditLockHead(tenant);
      const signed = keyring.activeSigner().attestCheckpoint({ tenant_id: tenant, seq: head.seq,
        hash: head.hash, at: new Date().toISOString() });
      await tx.auditInsertCheckpoint(tenant, signed);
      await appendAudit(tx, tenant, { actor: req.principal.subject, action: 'audit.checkpoint.created',
        subject: signed.id, detail: { seq: head.seq, hash: head.hash, key_id: signed.key_id } });
      return signed;
    });
    res.json(checkpoint);
  }));

  app.get('/v2/audit/checkpoints', requireScope('trust:read'), asyncRoute(async (req, res) => {
    res.json(await store.transaction(tx => tx.auditListCheckpoints(req.principal.tenant)));
  }));

  // Paginated audit export for offline verification with cli/verify-audit.mjs.
  app.get('/v2/audit/export', requireScope('trust:read'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const after = Math.max(0, Number.parseInt(req.query.after ?? '0', 10) || 0);
    const limit = Math.min(1000, Math.max(1, Number.parseInt(req.query.limit ?? '1000', 10) || 1000));
    const payload = await store.transaction(async tx => {
      const head = await tx.auditLockHead(tenant);
      const events = await tx.auditList(tenant, { after, limit });
      const checkpoints = await tx.auditListCheckpoints(tenant);
      // The newest checkpoint is always exported: a head behind it is the tail-deletion signal.
      const checkpoint = checkpoints.at(-1) ?? null;
      return { protocol: 'contextodian/audit-export/v1', tenant_id: tenant, from_seq: after + 1,
        events, head, checkpoint };
    });
    payload.server_public_key = payload.checkpoint ? keyring.publicKeyFor(payload.checkpoint.key_id) : null;
    res.json(payload);
  }));
}
