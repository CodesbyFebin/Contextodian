import express from 'express';
import { traceRequests } from './telemetry.js';
import cors from 'cors';
import { randomUUID } from 'node:crypto';
import { optimizeModelContext } from './services/model-context.js';
import { countTokensForModelDetailed } from './services/tokenizer.js';
import { createMetrics } from './metrics.js';
import { engineerContext } from './services/context-engine.js';
import { registerTrustRoutes } from './routes/trust.js';
import { registerOllamaRoutes } from './routes/ollama.js';
import { requireScope, validateKeyRequest, buildApiKeyRecord } from './auth.js';
import { asyncRoute, httpError } from './http-error.js';

export function createContextodianApp({ store, auth, keyring, config = {} }) {
  const app = express();
  app.disable('x-powered-by');
  app.use(traceRequests);
  const metrics = createMetrics();
  app.use(metrics.middleware());
  app.use(cors({ origin: config.frontendUrl || 'http://localhost:5173' }));
  app.use(express.json({ limit: '2mb' }));

  // RC6 ContextTrace: Prometheus text metrics for the authenticated caller.
  app.get('/metrics', auth.middleware(), requireScope('trust:read'), (_req, res) => {
    res.type('text/plain; version=0.0.4').send(metrics.render());
  });

  app.get('/health', (_req, res) => res.json({
    status: 'ok', version: config.version || '3.0.0-rc2',
    trust_protocol: 'v2-signed-receipts', storage: store.kind,
    signed_receipts: true, active_server_key: keyring.activeKeyId()
  }));

  // Every /v1 and /v2 route requires a resolved principal: either the workspace key
  // (tenant owner, all scopes) or a scoped per-tenant API key.
  app.use(['/v1', '/v2'], auth.middleware());

  const collections = {
    sources: ['sources:read', 'sources:write'],
    agents: ['agents:read', 'agents:write'],
    marketplace: ['marketplace:read', 'marketplace:write']
  };
  for (const [group, [readScope, writeScope]] of Object.entries(collections)) {
    app.get('/v1/' + group, requireScope(readScope), asyncRoute(async (req, res) => {
      res.json(await store.transaction(tx => tx.list(req.principal.tenant, group)));
    }));
    app.post('/v1/' + group, requireScope(writeScope), asyncRoute(async (req, res) => {
      const tenant = req.principal.tenant;
      const { name, text, model, run_id } = req.body || {};
      if (typeof name !== 'string' || !name.trim() || name.length > 200)
        throw httpError(400, 'Valid name required');
      const item = { id: randomUUID(), name: name.trim(), created_at: new Date().toISOString() };
      if (group === 'sources') {
        if (typeof text !== 'string' || !text.trim() || text.length > 500000)
          throw httpError(400, 'Valid source text required (max 500k characters)');
        item.text = text;
      } else if (group === 'agents') {
        item.model = String(model || '').slice(0, 200);
        item.status = 'registered, not connected';
      }
      const stored = await store.transaction(async tx => {
        if (group !== 'marketplace') return tx.insert(tenant, group, item);
        const run = await tx.get(tenant, 'runs', run_id);
        if (!run) throw httpError(400, 'Valid run_id required');
        return tx.insert(tenant, 'marketplace', { ...item, pack: run.pack });
      });
      res.status(201).json(stored);
    }));
    app.delete('/v1/' + group + '/:id', requireScope(writeScope), asyncRoute(async (req, res) => {
      const removed = await store.transaction(tx => tx.remove(req.principal.tenant, group, req.params.id));
      if (!removed) throw httpError(404, 'Not found');
      res.json({ ok: true });
    }));
  }

  function engineerRun(tenantSources, body) {
    let result;
    try { result = (body.tokenizer_model === undefined ? engineerContext : optimizeModelContext)({
      model: body.tokenizer_model,
      task: body.task,
      sources: body.sources ?? tenantSources,
      maxTokens: body.max_tokens ?? 500
    }); } catch (error) {
      if (body.tokenizer_model !== undefined) throw httpError(400, error.message);
      throw error;
    }
    return { id: randomUUID(), created_at: new Date().toISOString(), ...result };
  }

  app.post('/v1/context', requireScope('context:engineer'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const item = await store.transaction(async tx => {
      const run = engineerRun(await tx.list(tenant, 'sources'), req.body || {});
      return tx.insert(tenant, 'runs', run);
    });
    res.json(item);
  }));

  app.post('/v1/context/optimize', requireScope('context:engineer'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const item = await store.transaction(async tx => {
      const run = engineerRun(await tx.list(tenant, 'sources'), req.body || {});
      return tx.insert(tenant, 'runs', run);
    });
    res.json(item);
  }));

  app.post('/v1/factory/run', requireScope('context:engineer'), asyncRoute(async (req, res) => {
    const tenant = req.principal.tenant;
    const { tasks, ...rest } = req.body || {};
    if (!Array.isArray(tasks) || tasks.length < 1 || tasks.length > 50 ||
        tasks.some(t => typeof t !== 'string' || !t.trim()))
      throw httpError(400, 'Provide 1–50 nonempty tasks');
    const results = await store.transaction(async tx => {
      const sources = rest.sources ?? await tx.list(tenant, 'sources');
      const items = tasks.map(task => engineerRun(sources, { ...rest, task }));
      for (const item of items) await tx.insert(tenant, 'runs', item);
      return items;
    });
    res.json({ results });
  }));

  app.post('/v1/tokens/count', requireScope('context:engineer'), asyncRoute(async (req, res) => {
    const { text, model } = req.body || {};
    if (typeof text !== 'string' || text.length > 500000)
      throw httpError(400, 'Valid text required (max 500k characters)');
    res.json({ text_tokens: countTokensForModelDetailed(text, model), model: model ?? null });
  }));

  app.get('/v1/runs', requireScope('runs:read'), asyncRoute(async (req, res) => {
    res.json(await store.transaction(tx => tx.list(req.principal.tenant, 'runs')));
  }));

  app.get('/v1/billing/usage', requireScope('usage:read'), asyncRoute(async (req, res) => {
    const runs = await store.transaction(tx => tx.list(req.principal.tenant, 'runs'));
    res.json({
      runs: runs.length,
      estimated_input_tokens: runs.reduce((n, x) => n + x.before.tokens, 0),
      estimated_context_tokens: runs.reduce((n, x) => n + x.after.tokens, 0),
      billing: 'not configured'
    });
  }));

  // RC1 scoped keys: the workspace key mints per-tenant keys; plaintext is returned once.
  app.post('/v1/api-keys', requireScope('keys:manage'), asyncRoute(async (req, res) => {
    const { tenant, subject, scopes } = validateKeyRequest(req.body || {});
    const { key, record } = buildApiKeyRecord({ tenant, subject, scopes });
    const stored = await store.transaction(tx => tx.insertApiKey(tenant, record));
    res.status(201).json({ id: stored.id, key, tenant_id: tenant, subject, scopes,
      created_at: stored.created_at, note: 'Shown once. Only the SHA-256 hash is stored.' });
  }));

  // The workspace key may name another tenant with ?tenant=; a scoped key only sees its own.
  function keyTenant(req) {
    if (req.query.tenant === undefined) return req.principal.tenant;
    if (req.principal.kind !== 'workspace') throw httpError(403, 'Only the workspace key may address another tenant');
    return String(req.query.tenant);
  }

  app.get('/v1/api-keys', requireScope('keys:manage'), asyncRoute(async (req, res) => {
    const keys = await store.transaction(tx => tx.listApiKeys(keyTenant(req)));
    res.json(keys.map(({ key_hash, ...rest }) => rest));
  }));

  app.delete('/v1/api-keys/:id', requireScope('keys:manage'), asyncRoute(async (req, res) => {
    const revoked = await store.transaction(tx => tx.revokeApiKey(keyTenant(req), req.params.id));
    if (!revoked) throw httpError(404, 'Not found');
    res.json({ ok: true });
  }));

  registerTrustRoutes(app, { store, keyring, config });
  registerOllamaRoutes(app, { store, keyring, config });

  // Internal errors never echo their message or stack to a client.
  app.use((error, _req, res, _next) => {
    const status = Number(error.status) || 500;
    if (status >= 500) console.error('Contextodian request failed:', error.message);
    res.status(status).json({ error: status >= 500 ? 'Internal server error' : error.message });
  });
  return app;
}
