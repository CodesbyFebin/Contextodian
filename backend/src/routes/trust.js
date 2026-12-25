import { createTrustEngine } from '../trust/protocol.js';
import { requireScope } from '../auth.js';
import { asyncRoute, httpError } from '../http-error.js';

// RC1: trust state is read and written through the store. An intent, its replay claim
// and its state transitions only become visible after the enclosing transaction commits.
export function registerTrustRoutes(app, { store, serverSigner, config }) {
  const maxTokens = config.maxTokens ?? 4000;
  const trustOptions = tenant => ({ maxTokens, tenantId: tenant, serverSigner,
    serverPublicKey: serverSigner?.publicKeyJwk ?? null });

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
      .map(({ id, proof, attestation }) => ({ id, proof, signed: !!attestation })));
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
    res.json({
      protocol: 'contextodian/proof-export/v1',
      signer_public_key: agent.public_key,
      server_public_key: serverSigner?.publicKeyJwk ?? null,
      server_key_id: serverSigner?.keyId ?? null,
      record
    });
  }));

  app.get('/v2/server-key', requireScope('trust:read'), asyncRoute(async (_req, res) => {
    res.json({ algorithm: 'Ed25519', key_id: serverSigner?.keyId ?? null,
      public_key: serverSigner?.publicKeyJwk ?? null, signed_receipts: !!serverSigner });
  }));
}
