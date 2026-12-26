import test from 'node:test';
import assert from 'node:assert/strict';
import { startApp } from './support/fixture.mjs';

test('metrics endpoint exposes counters and durations after requests', async () => {
  const app = await startApp();
  try {
    const created = await app.request('/v1/sources', { body: { name: 'doc', text: 'Retry with backoff.' } });
    assert.equal(created.status, 201);
    const response = await fetch(app.base + '/metrics',
      { headers: { Authorization: 'Bearer ' + app.workspaceKey } });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type') ?? '', /text\/plain/);
    const text = await response.text();
    assert.match(text, /http_requests_total\{method="POST",route="\/v1\/sources",status="201"\} 1/);
    assert.match(text, /http_request_duration_ms_count\{route="\/v1\/sources"\} 1/);
    assert.match(text, /http_request_duration_ms_max\{route="\/v1\/sources"\} [0-9.]+/);
    assert.match(text, /process_uptime_seconds [0-9.]+/);
    // No credentials: refused.
    assert.equal((await fetch(app.base + '/metrics')).status, 401);
    // A scoped key without trust:read is refused.
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read'] } });
    assert.equal((await fetch(app.base + '/metrics',
      { headers: { Authorization: 'Bearer ' + minted.data.key } })).status, 403);
  } finally { await app.close(); }
});
