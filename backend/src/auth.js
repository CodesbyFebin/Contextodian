import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { httpError } from './http-error.js';

// RC1 scoped authorization. The workspace key from CONTEXTODIAN_API_KEY stays the
// full-access tenant owner; every other caller presents a per-tenant API key whose
// plaintext is shown once and stored only as a SHA-256 hash.
export const SCOPES = [
  'sources:read', 'sources:write',
  'agents:read', 'agents:write',
  'marketplace:read', 'marketplace:write',
  'context:engineer', 'runs:read', 'usage:read',
  'trust:agents', 'trust:admit', 'trust:execute', 'trust:read',
  'executions:reconcile', 'keys:manage'
];
const TENANT = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/;
const KEY_PREFIX = 'cdo_';

export const hashApiKey = key => createHash('sha256').update('contextodian/api-key/v1\n' + key).digest('hex');
export const generateApiKey = () => KEY_PREFIX + randomBytes(32).toString('base64url');

const sha256 = value => createHash('sha256').update(value).digest();

export function createAuth({ workspaceKey, workspaceTenant = 'default', store, rateLimitPerMinute = 120 }) {
  if (typeof workspaceKey !== 'string' || workspaceKey.length < 24)
    throw Error('A workspace key of at least 24 characters is required');
  const workspaceDigest = sha256(workspaceKey);
  const windows = new Map();

  async function authenticate(req) {
    const header = req.get('authorization') || '';
    const match = /^Bearer (\S+)$/.exec(header);
    if (!match) return null;
    const token = match[1];
    if (timingSafeEqual(sha256(token), workspaceDigest))
      return { subject: 'workspace-admin', tenant: workspaceTenant, scopes: ['*'], kind: 'workspace' };
    const record = await store.findApiKeyByHash(hashApiKey(token));
    if (!record) return null;
    return { subject: record.subject, tenant: record.tenant_id, scopes: record.scopes,
      kind: 'api-key', key_id: record.id };
  }

  function withinRateLimit(principal) {
    const bucketKey = principal.kind === 'api-key' ? 'key:' + principal.key_id : 'workspace:' + principal.tenant;
    const now = Date.now();
    const bucket = windows.get(bucketKey);
    if (!bucket || now - bucket.start >= 60000) { windows.set(bucketKey, { start: now, count: 1 }); return true; }
    bucket.count += 1;
    return bucket.count <= rateLimitPerMinute;
  }

  function middleware() {
    return async (req, res, next) => {
      try {
        const principal = await authenticate(req);
        if (!principal) return res.status(401).json({ error: 'Unauthorized' });
        if (!withinRateLimit(principal)) return res.status(429).json({ error: 'Rate limit exceeded' });
        req.principal = principal;
        next();
      } catch (error) { next(error); }
    };
  }

  return { authenticate, middleware };
}

export function requireScope(scope) {
  return (req, res, next) => {
    const principal = req.principal;
    if (!principal) return res.status(401).json({ error: 'Unauthorized' });
    if (!principal.scopes.includes('*') && !principal.scopes.includes(scope))
      return res.status(403).json({ error: 'Insufficient scope: ' + scope });
    next();
  };
}

export function validateKeyRequest(body = {}) {
  const { tenant, subject, scopes } = body;
  if (typeof tenant !== 'string' || !TENANT.test(tenant)) throw httpError(400, 'Valid tenant required');
  if (typeof subject !== 'string' || !subject.trim() || subject.length > 200)
    throw httpError(400, 'Valid subject required');
  if (!Array.isArray(scopes) || !scopes.length || scopes.some(s => !SCOPES.includes(s)))
    throw httpError(400, 'Valid scopes required: ' + SCOPES.join(', '));
  return { tenant, subject: subject.trim(), scopes: [...new Set(scopes)] };
}

export function buildApiKeyRecord({ tenant, subject, scopes }) {
  const key = generateApiKey();
  return {
    key,
    record: {
      id: randomUUID(), key_hash: hashApiKey(key), key_prefix: key.slice(0, 8),
      tenant_id: tenant, subject, scopes, created_at: new Date().toISOString(), revoked_at: null
    }
  };
}
