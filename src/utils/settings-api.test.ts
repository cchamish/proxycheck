import test from 'node:test';
import assert from 'node:assert/strict';
import { buildChangeSet, describeApiError, postJson } from './settings-api';

test('buildChangeSet skips blank edits, trims values and lets clears win', () => {
  const changes = buildChangeSet({ A_KEY: '  abc ', B_KEY: '   ', C_KEY: 'new' }, new Set(['C_KEY', 'D_KEY']));
  assert.deepEqual(changes, { A_KEY: 'abc', C_KEY: null, D_KEY: null });
  assert.deepEqual(buildChangeSet({}, new Set()), {});
});

test('describeApiError prefers the server message and explains 403', () => {
  assert.equal(describeApiError(400, { message: 'Bad value' }), 'Bad value');
  assert.match(describeApiError(403, null), /permission/);
  assert.equal(describeApiError(503, {}), 'Request failed (HTTP 503).');
});

test('postJson sends the CSRF token and reports network failures without throwing', async () => {
  const originalFetch = globalThis.fetch;
  const originalDocument = (globalThis as { document?: unknown }).document;
  let seen: RequestInit | undefined;
  (globalThis as { document?: unknown }).document = { cookie: 'csrftoken=tok123' };
  globalThis.fetch = (async (_url: string, init?: RequestInit) => {
    seen = init;
    return new Response(JSON.stringify({ error: 'forbidden', message: 'Denied' }), { status: 403 });
  }) as typeof fetch;
  try {
    const res = await postJson('/api/v1/settings/global/', { values: { X: '1' } });
    assert.equal(res.ok, false);
    assert.equal(res.status, 403);
    assert.equal(res.message, 'Denied');
    const sentHeaders = (seen?.headers ?? {}) as Record<string, string>;
    assert.equal(sentHeaders['X-CSRFToken'], 'tok123');
    assert.equal(seen?.credentials, 'same-origin');
    globalThis.fetch = (async () => {
      throw new TypeError('offline');
    }) as typeof fetch;
    const failed = await postJson('/api/v1/settings/personal/', {});
    assert.equal(failed.status, 0);
    assert.match(failed.message, /Network error/);
  } finally {
    globalThis.fetch = originalFetch;
    (globalThis as { document?: unknown }).document = originalDocument;
  }
});
