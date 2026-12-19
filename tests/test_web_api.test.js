import { afterEach, expect, test } from 'bun:test';

const originalFetch = globalThis.fetch;
const originalLocation = globalThis.location;
const originalWebSocket = globalThis.WebSocket;
const originalWindow = globalThis.window;
const originalDocument = globalThis.document;
afterEach(() => {
  globalThis.fetch = originalFetch;
  globalThis.location = originalLocation;
  globalThis.WebSocket = originalWebSocket;
  globalThis.window = originalWindow;
  globalThis.document = originalDocument;
});

test('browser requests bind to the inspected vault generation and reload on stale context', async () => {
  let reloaded = false;
  globalThis.location = { reload: () => { reloaded = true; } };
  const requests = [];
  const responses = [
    new Response(JSON.stringify({ context: 'generation-a', unlocked: true })),
    new Response(JSON.stringify({ ok: true })),
    new Response(JSON.stringify({ contextChanged: true, error: 'Vault changed' }), { status: 409 }),
  ];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return responses.shift();
  };
  const api = await import('../web/public/src/api.js?t=1');
  await api.fetchStatus();
  await api.updateEntry(1, { title: 'Synthetic', revision: 'synthetic-revision' });
  expect(requests[1].options.headers.get('X-Lockfast-Context')).toBe('generation-a');
  expect(requests[1].options.credentials).toBe('same-origin');
  await expect(api.deleteEntry(1)).rejects.toThrow('Vault changed');
  expect(reloaded).toBe(true);
});

test('passive reads append ?passive=1, logout hits /api/auth/logout, and WS 4401 invokes onAuthExpired without reconnect', async () => {
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return new Response(JSON.stringify({ ok: true }));
  };
  const api = await import('../web/public/src/api.js?t=2');
  await api.fetchTotp(7, true);
  await api.fetchEntries('bank', true);
  await api.logoutSession();
  expect(requests[0].url).toBe('/api/entries/7/totp?passive=1');
  expect(requests[1].url).toBe('/api/entries?q=bank&passive=1');
  expect(requests[2].url).toBe('/api/auth/logout');

  let authExpiredCount = 0;
  let connectCount = 0;
  const listeners = {};
  globalThis.location = { protocol: 'http:', host: '127.0.0.1:8094' };
  globalThis.document = { hidden: false, addEventListener: () => {} };
  globalThis.window = { addEventListener: () => {} };
  globalThis.WebSocket = class FakeWs {
    constructor() {
      connectCount++;
      this.readyState = 1;
    }
    addEventListener(ev, fn) { listeners[ev] = fn; }
    close() {}
  };
  globalThis.WebSocket.OPEN = 1;
  const client = api.createPresenceClient({ onAuthExpired: () => { authExpiredCount++; } });
  client.connect();
  expect(connectCount).toBe(1);
  listeners.close?.({ code: 4401 });
  expect(authExpiredCount).toBe(1);
});

test('P4 helpers update context in-place on scope transitions and send multi-target bulk & transfer payloads', async () => {
  let reloaded = false;
  globalThis.location = { reload: () => { reloaded = true; } };
  const requests = [];
  const responses = [
    new Response(JSON.stringify({ context: 'gen-init', unlocked: true })),
    new Response(JSON.stringify({ ok: true, context: 'gen-scope-col', scope: { type: 'collection', targetId: 'col-1', activeVaultUuid: '11111111-1111-4111-8111-111111111111' } })),
    new Response(JSON.stringify({ ok: true, affected: 2 })),
    new Response(JSON.stringify({ ok: true, copiedItems: 1, deletedSourceItems: 1 })),
  ];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return responses.shift();
  };
  const api = await import('../web/public/src/api.js?t=3');
  await api.fetchStatus();
  await api.selectScope('collection', 'col-1', '11111111-1111-4111-8111-111111111111');
  expect(reloaded).toBe(false);
  expect(requests[1].url).toBe('/api/scope');
  expect(JSON.parse(requests[1].options.body)).toEqual({
    type: 'collection',
    targetId: 'col-1',
    activeVaultUuid: '11111111-1111-4111-8111-111111111111',
  });

  await api.bulkEntries('favorite', [
    { vaultUuid: '11111111-1111-4111-8111-111111111111', id: 1 },
    { vaultUuid: '22222222-2222-4222-8222-222222222222', id: 3 },
  ]);
  expect(requests[2].options.headers.get('X-Lockfast-Context')).toBe('gen-scope-col');
  expect(JSON.parse(requests[2].options.body)).toEqual({
    action: 'favorite',
    targets: [
      { vaultUuid: '11111111-1111-4111-8111-111111111111', id: 1 },
      { vaultUuid: '22222222-2222-4222-8222-222222222222', id: 3 },
    ],
    folder: '',
  });

  await api.transferEntries({
    kind: 'move',
    srcVaultUuid: '11111111-1111-4111-8111-111111111111',
    dstVaultUuid: '22222222-2222-4222-8222-222222222222',
    itemIds: [1],
  });
  expect(requests[3].url).toBe('/api/entries/transfer');
  expect(JSON.parse(requests[3].options.body).kind).toBe('move');
});
