import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { httpError } from '../http-error.js';

const { Pool } = pg;
const MIGRATION = fileURLToPath(new URL('./migrations/001_init.sql', import.meta.url));

// PostgreSQL store. Each call runs inside a transaction on one pooled client;
// the same repository API as the JSON store, with tenant_id in every predicate.
export async function createPgStore({ connectionString, poolMax = 10 }) {
  if (!connectionString) throw Error('DATABASE_URL is required for the PostgreSQL store');
  const pool = new Pool({ connectionString, max: poolMax });
  pool.on('error', error => console.error('postgres pool error:', error.message));
  await pool.query(readFileSync(MIGRATION, 'utf8'));

  function makeTx(client) {
    const rows = async (sql, params) => (await client.query(sql, params)).rows;
    return {
      list: async (tenant, collection) => (await rows(
        `SELECT doc FROM contextodian_records
          WHERE tenant_id = $1 AND collection = $2 ORDER BY created_at, id`, [tenant, collection]
      )).map(r => r.doc),
      get: async (tenant, collection, id) => (await rows(
        `SELECT doc FROM contextodian_records WHERE tenant_id = $1 AND collection = $2 AND id = $3`,
        [tenant, collection, id]
      ))[0]?.doc ?? null,
      insert: async (tenant, collection, doc) => {
        const inserted = await rows(
          `INSERT INTO contextodian_records (tenant_id, collection, id, doc) VALUES ($1, $2, $3, $4)
           ON CONFLICT DO NOTHING RETURNING doc`, [tenant, collection, doc.id, JSON.stringify(doc)]
        );
        if (!inserted.length) throw httpError(409, 'Record already exists');
        return inserted[0].doc;
      },
      remove: async (tenant, collection, id) => (await rows(
        `DELETE FROM contextodian_records WHERE tenant_id = $1 AND collection = $2 AND id = $3 RETURNING id`,
        [tenant, collection, id]
      )).length > 0,
      getSourcesByIds: async (tenant, ids) => (await rows(
        `SELECT doc FROM contextodian_records
          WHERE tenant_id = $1 AND collection = 'sources' AND id = ANY($2::text[])`, [tenant, ids]
      )).map(r => r.doc),
      listAgents: async tenant => (await rows(
        `SELECT doc FROM contextodian_records
          WHERE tenant_id = $1 AND collection = 'trust_agents' ORDER BY created_at, id`, [tenant]
      )).map(r => r.doc),
      insertAgent: async (tenant, agent) => {
        const inserted = await rows(
          `INSERT INTO contextodian_records (tenant_id, collection, id, doc) VALUES ($1, 'trust_agents', $2, $3)
           ON CONFLICT DO NOTHING RETURNING doc`, [tenant, agent.id, JSON.stringify(agent)]
        );
        if (!inserted.length) throw httpError(409, 'Agent already exists');
        return inserted[0].doc;
      },
      insertIntent: async (tenant, record) => {
        const inserted = await rows(
          `INSERT INTO contextodian_intents (tenant_id, id, agent_id, state, nonce, admitted_at, doc)
           VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING RETURNING doc`,
          [tenant, record.id, record.intent.agent_id, record.state, record.intent.nonce,
            record.admitted_at, JSON.stringify(record)]
        );
        if (!inserted.length) {
          const exists = await rows(
            `SELECT 1 FROM contextodian_intents WHERE tenant_id = $1 AND id = $2`, [tenant, record.id]);
          throw httpError(409, exists.length ? 'Intent already exists' : 'Replay detected');
        }
        return inserted[0].doc;
      },
      getIntent: async (tenant, id, { forUpdate = false } = {}) => (await rows(
        `SELECT doc FROM contextodian_intents WHERE tenant_id = $1 AND id = $2` + (forUpdate ? ' FOR UPDATE' : ''),
        [tenant, id]
      ))[0]?.doc ?? null,
      saveIntent: async (tenant, record) => {
        const updated = await rows(
          `UPDATE contextodian_intents SET doc = $3, state = $4, updated_at = now()
            WHERE tenant_id = $1 AND id = $2 RETURNING id`,
          [tenant, record.id, JSON.stringify(record), record.state]
        );
        if (!updated.length) throw httpError(404, 'Unknown intent');
      },
      listIntents: async tenant => (await rows(
        `SELECT doc FROM contextodian_intents WHERE tenant_id = $1 ORDER BY admitted_at, id`, [tenant]
      )).map(r => r.doc),
      insertApiKey: async (tenant, key) => {
        const inserted = await rows(
          `INSERT INTO contextodian_api_keys (key_hash, id, tenant_id, subject, scopes, created_at)
           VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING
           RETURNING key_hash, id, tenant_id, subject, scopes, created_at, revoked_at`,
          [key.key_hash, key.id, tenant, key.subject, key.scopes, key.created_at]
        );
        if (!inserted.length) throw httpError(409, 'API key already exists');
        return inserted[0];
      },
      listApiKeys: async tenant => rows(
        `SELECT key_hash, id, tenant_id, subject, scopes, created_at, revoked_at
           FROM contextodian_api_keys WHERE tenant_id = $1 ORDER BY created_at, id`, [tenant]),
      revokeApiKey: async (tenant, id) => (await rows(
        `UPDATE contextodian_api_keys SET revoked_at = now()
          WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING id`, [tenant, id]
      )).length > 0
    };
  }

  async function transaction(work) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const result = await work(makeTx(client));
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch {}
      throw error;
    } finally {
      client.release();
    }
  }

  return {
    kind: 'postgres',
    transaction,
    findApiKeyByHash: async hash => {
      const result = await pool.query(
        `SELECT key_hash, id, tenant_id, subject, scopes, created_at, revoked_at
           FROM contextodian_api_keys WHERE key_hash = $1 AND revoked_at IS NULL`, [hash]);
      return result.rows[0] ?? null;
    },
    close: async () => { await pool.end(); }
  };
}
