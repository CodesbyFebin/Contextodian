import pg from 'pg';
import { httpError } from '../http-error.js';
import { checkRuntimePrivileges } from './pg-roles.js';
import { AUDIT_GENESIS } from '../audit.js';

const { Pool } = pg;

// PostgreSQL store. Each call runs inside a transaction on one pooled client; the same
// repository API as the JSON store, with tenant_id in every predicate AND a
// transaction-local RLS setting (contextodian.tenant_id) enforced by the database.
//
// RC3: this connection never applies migrations. Migrations and role grants run with the
// owner role through src/migrate.js. With validatePrivileges the store refuses to start
// when the runtime role could bypass row-level security.
export async function createPgStore({ connectionString, poolMax = 10, validatePrivileges = false }) {
  if (!connectionString) throw Error('DATABASE_URL is required for the PostgreSQL store');
  const pool = new Pool({ connectionString, max: poolMax });
  pool.on('error', error => console.error('postgres pool error:', error.message));
  if (validatePrivileges) {
    let check;
    try { check = await checkRuntimePrivileges(pool); }
    catch (error) { await pool.end(); throw Error('Database privilege check failed: ' + error.message); }
    if (!check.ok) { await pool.end(); throw Error('Database privilege check failed: ' + check.reason); }
  }

  function makeTx(client) {
    // The tenant setting is transaction-local and is set before every statement, so a
    // pooled connection can never carry one tenant's setting into another tenant's query.
    const rows = async (tenant, sql, params) => {
      await client.query("SELECT set_config('contextodian.tenant_id', $1, true)", [tenant]);
      return (await client.query(sql, params)).rows;
    };
    return {
      list: async (tenant, collection) => (await rows(tenant,
        `SELECT doc FROM contextodian_records
          WHERE tenant_id = $1 AND collection = $2 ORDER BY created_at, id`, [tenant, collection]
      )).map(r => r.doc),
      get: async (tenant, collection, id) => (await rows(tenant,
        `SELECT doc FROM contextodian_records WHERE tenant_id = $1 AND collection = $2 AND id = $3`,
        [tenant, collection, id]
      ))[0]?.doc ?? null,
      insert: async (tenant, collection, doc) => {
        const inserted = await rows(tenant,
          `INSERT INTO contextodian_records (tenant_id, collection, id, doc) VALUES ($1, $2, $3, $4)
           ON CONFLICT DO NOTHING RETURNING doc`, [tenant, collection, doc.id, JSON.stringify(doc)]
        );
        if (!inserted.length) throw httpError(409, 'Record already exists');
        return inserted[0].doc;
      },
      remove: async (tenant, collection, id) => (await rows(tenant,
        `DELETE FROM contextodian_records WHERE tenant_id = $1 AND collection = $2 AND id = $3 RETURNING id`,
        [tenant, collection, id]
      )).length > 0,
      getSourcesByIds: async (tenant, ids) => (await rows(tenant,
        `SELECT doc FROM contextodian_records
          WHERE tenant_id = $1 AND collection = 'sources' AND id = ANY($2::text[])`, [tenant, ids]
      )).map(r => r.doc),
      listAgents: async tenant => (await rows(tenant,
        `SELECT doc FROM contextodian_records
          WHERE tenant_id = $1 AND collection = 'trust_agents' ORDER BY created_at, id`, [tenant]
      )).map(r => r.doc),
      insertAgent: async (tenant, agent) => {
        const inserted = await rows(tenant,
          `INSERT INTO contextodian_records (tenant_id, collection, id, doc) VALUES ($1, 'trust_agents', $2, $3)
           ON CONFLICT DO NOTHING RETURNING doc`, [tenant, agent.id, JSON.stringify(agent)]
        );
        if (!inserted.length) throw httpError(409, 'Agent already exists');
        return inserted[0].doc;
      },
      insertIntent: async (tenant, record) => {
        const inserted = await rows(tenant,
          `INSERT INTO contextodian_intents (tenant_id, id, agent_id, state, nonce, admitted_at, doc)
           VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING RETURNING doc`,
          [tenant, record.id, record.intent.agent_id, record.state, record.intent.nonce,
            record.admitted_at, JSON.stringify(record)]
        );
        if (!inserted.length) {
          const exists = await rows(tenant,
            `SELECT 1 FROM contextodian_intents WHERE tenant_id = $1 AND id = $2`, [tenant, record.id]);
          throw httpError(409, exists.length ? 'Intent already exists' : 'Replay detected');
        }
        return inserted[0].doc;
      },
      getIntent: async (tenant, id, { forUpdate = false } = {}) => (await rows(tenant,
        `SELECT doc FROM contextodian_intents WHERE tenant_id = $1 AND id = $2` + (forUpdate ? ' FOR UPDATE' : ''),
        [tenant, id]
      ))[0]?.doc ?? null,
      saveIntent: async (tenant, record) => {
        const updated = await rows(tenant,
          `UPDATE contextodian_intents SET doc = $3, state = $4, updated_at = now()
            WHERE tenant_id = $1 AND id = $2 RETURNING id`,
          [tenant, record.id, JSON.stringify(record), record.state]
        );
        if (!updated.length) throw httpError(404, 'Unknown intent');
      },
      listIntents: async tenant => (await rows(tenant,
        `SELECT doc FROM contextodian_intents WHERE tenant_id = $1 ORDER BY admitted_at, id`, [tenant]
      )).map(r => r.doc),
      insertApiKey: async (tenant, key) => {
        const inserted = await rows(tenant,
          `INSERT INTO contextodian_api_keys (key_hash, id, tenant_id, subject, scopes, created_at)
           VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING
           RETURNING key_hash, id, tenant_id, subject, scopes, created_at, revoked_at`,
          [key.key_hash, key.id, tenant, key.subject, key.scopes, key.created_at]
        );
        if (!inserted.length) throw httpError(409, 'API key already exists');
        return inserted[0];
      },
      listApiKeys: async tenant => rows(tenant,
        `SELECT key_hash, id, tenant_id, subject, scopes, created_at, revoked_at
           FROM contextodian_api_keys WHERE tenant_id = $1 ORDER BY created_at, id`, [tenant]),
      // RC5 AuditVault: the per-tenant head row is locked FOR UPDATE, so concurrent
      // appends take distinct sequence numbers; PRIMARY KEY (tenant_id, seq) backs it up.
      auditLockHead: async tenant => {
        await client.query("SELECT set_config('contextodian.tenant_id', $1, true)", [tenant]);
        await client.query(
          `INSERT INTO contextodian_audit_heads (tenant_id, seq, hash) VALUES ($1, 0, $2)
           ON CONFLICT (tenant_id) DO NOTHING`, [tenant, AUDIT_GENESIS]);
        const head = (await client.query(
          `SELECT seq, hash FROM contextodian_audit_heads WHERE tenant_id = $1 FOR UPDATE`, [tenant])).rows[0];
        return { seq: Number(head.seq), hash: head.hash };
      },
      auditHead: async tenant => {
        const head = (await rows(tenant,
          `SELECT seq, hash FROM contextodian_audit_heads WHERE tenant_id = $1`, [tenant]))[0];
        return head ? { seq: Number(head.seq), hash: head.hash } : { seq: 0, hash: AUDIT_GENESIS };
      },
      auditInsert: async (tenant, event) => {
        const inserted = await rows(tenant,
          `INSERT INTO contextodian_audit_events
             (tenant_id, seq, id, at, actor, action, subject, prev_hash, hash, doc)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (tenant_id, seq) DO NOTHING RETURNING seq`,
          [tenant, event.seq, event.id, event.at, event.actor, event.action, event.subject,
            event.prev_hash, event.hash, JSON.stringify(event)]);
        if (!inserted.length) throw httpError(409, 'Audit sequence conflict');
        await rows(tenant,
          `UPDATE contextodian_audit_heads SET seq = $2, hash = $3, updated_at = now() WHERE tenant_id = $1`,
          [tenant, event.seq, event.hash]);
        return event;
      },
      auditList: async (tenant, { after = 0, limit = 100 } = {}) => (await rows(tenant,
        `SELECT doc FROM contextodian_audit_events
          WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT $3`, [tenant, after, limit])).map(r => r.doc),
      auditInsertCheckpoint: async (tenant, checkpoint) => {
        const doc = { id: checkpoint.id, ...checkpoint };
        await rows(tenant,
          `INSERT INTO contextodian_audit_checkpoints (id, tenant_id, seq, hash, key_id, created_at, doc)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [doc.id, tenant, checkpoint.payload.seq, checkpoint.payload.hash, checkpoint.key_id,
            checkpoint.at, JSON.stringify(doc)]);
        return doc;
      },
      auditListCheckpoints: async tenant => (await rows(tenant,
        `SELECT doc FROM contextodian_audit_checkpoints WHERE tenant_id = $1 ORDER BY seq, created_at`,
        [tenant])).map(r => r.doc),
      revokeApiKey: async (tenant, id) => (await rows(tenant,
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
    // The caller presents a key hash, not a tenant, so this runs before tenant context
    // exists. RLS allows exactly the row whose hash is set in this transaction.
    findApiKeyByHash: async hash => {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('contextodian.api_key_hash', $1, true)", [hash]);
        const result = await client.query(
          `SELECT key_hash, id, tenant_id, subject, scopes, created_at, revoked_at
             FROM contextodian_api_keys WHERE key_hash = $1 AND revoked_at IS NULL`, [hash]);
        await client.query('COMMIT');
        return result.rows[0] ?? null;
      } catch (error) {
        try { await client.query('ROLLBACK'); } catch {}
        throw error;
      } finally { client.release(); }
    },
    close: async () => { await pool.end(); }
  };
}
