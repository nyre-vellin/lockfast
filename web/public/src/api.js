const XRW_HEADER = { 'X-Requested-With': 'lockfast-web' };

// Bind this document to a single worker generation. A new generation gets a new DOM,
// so pending editors and callbacks cannot inherit another vault's authority.
let vaultContext = '';
function contextChanged() {
  location.reload();
  throw new Error('Vault changed. Reloading.');
}

const TRANSITION_CONTEXT_URLS = new Set([
  '/api/scope',
  '/api/vaults/unlock',
  '/api/vaults/lock',
  '/api/registry/reset',
]);

async function requestJson(url, opts = {}) {
  const isForm = opts.body instanceof FormData;
  const headers = new Headers(opts.headers || {});
  if (vaultContext) headers.set('X-Lockfast-Context', vaultContext);
  headers.set('X-Requested-With', 'lockfast-web');
  if (opts.body && !isForm && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, {
    ...opts,
    headers,
    credentials: 'same-origin',
  });

  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (data?.contextChanged) contextChanged();
  if (res.ok && data?.context) {
    if (TRANSITION_CONTEXT_URLS.has(url.split('?')[0])) {
      vaultContext = data.context;
    } else if (url === '/api/status') {
      if (vaultContext && vaultContext !== data.context) contextChanged();
      vaultContext = data.context;
    }
  }
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data || {};
}

export function authenticate(token) {
  return requestJson('/api/auth', {
    method: 'POST',
    headers: {
      ...XRW_HEADER,
      'x-lockfast-token': token,
    },
    body: '{}',
  });
}

export function logoutSession() {
  return requestJson('/api/auth/logout', { method: 'POST', body: '{}' });
}

export function fetchStatus() {
  return requestJson('/api/status');
}

export function fetchSchema() {
  return requestJson('/api/schema');
}

function appendVaultParam(url, vaultUuid, params = new URLSearchParams()) {
  if (vaultUuid) params.set('vaultUuid', vaultUuid);
  const qs = params.toString();
  return `${url}${qs ? `?${qs}` : ''}`;
}

export function migrateVaultV4(password, vaultUuid = '') {
  return requestJson('/api/migrate', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password }),
  });
}

export function unlockVault(password, vaultUuid = '') {
  return requestJson('/api/unlock', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password }),
  });
}

export function createVault(password, vaultUuid = '') {
  return requestJson('/api/create', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password }),
  });
}

export function lockVault() {
  return requestJson('/api/lock', { method: 'POST', body: '{}' });
}

export function clearClipboard() {
  return requestJson('/api/clipboard/clear', { method: 'POST', body: '{}' });
}

export function fetchEntries(query = '', passive = false, vaultUuid = '') {
  const params = new URLSearchParams();
  if (query) params.set('q', query);
  if (passive) params.set('passive', '1');
  if (vaultUuid) params.set('vaultUuid', vaultUuid);
  const qs = params.toString();
  return requestJson(`/api/entries${qs ? `?${qs}` : ''}`);
}

export function inspectEntry(id, vaultUuid = '') {
  return requestJson(appendVaultParam(`/api/entries/${encodeURIComponent(id)}`, vaultUuid));
}

export function createEntry(payload) {
  return requestJson('/api/entries', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function updateEntry(id, payload) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export function deleteEntry(id, vaultUuid = '') {
  return requestJson(appendVaultParam(`/api/entries/${encodeURIComponent(id)}`, vaultUuid), {
    method: 'DELETE',
  });
}

export function duplicateEntry(id, vaultUuid = '') {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/duplicate`, {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { vaultUuid } : {}),
  });
}

export function patchEntryMeta(id, payload) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/meta`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
}

export function bulkEntries(action, idsOrTargets, folder = '', vaultUuid = '') {
  const isMulti =
    Array.isArray(idsOrTargets) &&
    idsOrTargets.length > 0 &&
    typeof idsOrTargets[0] === 'object' &&
    idsOrTargets[0] !== null;
  const payload = isMulti
    ? { action, targets: idsOrTargets, folder }
    : { action, ids: idsOrTargets, folder, ...(vaultUuid ? { vaultUuid } : {}) };
  return requestJson('/api/entries/bulk', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function transferEntries(payload) {
  return requestJson('/api/entries/transfer', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function emptyTrash(vaultUuid = '') {
  return requestJson('/api/trash/empty', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { vaultUuid } : {}),
  });
}

export function revealField(id, field, vaultUuid = '') {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/reveal`, {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { field, vaultUuid } : { field }),
  });
}

export function fetchTotp(id, passive = false, vaultUuid = '') {
  const params = new URLSearchParams();
  if (passive) params.set('passive', '1');
  if (vaultUuid) params.set('vaultUuid', vaultUuid);
  const qs = params.toString();
  return requestJson(`/api/entries/${encodeURIComponent(id)}/totp${qs ? `?${qs}` : ''}`);
}

export function previewTotp(totp) {
  return requestJson('/api/totp/preview', {
    method: 'POST',
    body: JSON.stringify({ totp }),
  });
}

export function copyField(id, field, vaultUuid = '') {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/copy`, {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { field, vaultUuid } : { field }),
  });
}

export function fetchAudit(vaultUuid = '') {
  return requestJson(appendVaultParam('/api/audit', vaultUuid));
}

export function fetchAllTotp(vaultUuid = '') {
  return requestJson(appendVaultParam('/api/totp-all', vaultUuid));
}

export function generateSecret(payload) {
  return requestJson('/api/generate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function importVault(formData) {
  return requestJson('/api/import', {
    method: 'POST',
    body: formData,
  });
}

export async function exportVault(format, password, confirmPlaintextExport = false, vaultUuid = '') {
  const res = await fetch('/api/export', {
    method: 'POST',
    headers: {
      ...XRW_HEADER,
      'X-Lockfast-Context': vaultContext,
      'Content-Type': 'application/json',
    },
    credentials: 'same-origin',
    body: JSON.stringify({
      format,
      password,
      confirmPlaintextExport,
      ...(vaultUuid ? { vaultUuid } : {}),
    }),
  });

  if (!res.ok) {
    let msg = `Export failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.error) msg = data.error;
    } catch {}
    throw new Error(msg);
  }

  const blob = await res.blob();
  const disp = res.headers.get('Content-Disposition') || '';
  const match = disp.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : `lockfast-export.${format}`;
  const exported = Number(res.headers.get('X-Lockfast-Exported') || 0);
  const elapsedUs = Number(res.headers.get('X-Lockfast-Elapsed-Us') || 0);
  return { blob, filename, exported, elapsedUs };
}

export function fetchKeyslots(vaultUuid = '') {
  return requestJson(appendVaultParam('/api/keyslots', vaultUuid));
}

export function createKeyslot(payload) {
  return requestJson('/api/keyslots', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function revokeKeyslot(id, vaultUuid = '') {
  return requestJson(appendVaultParam(`/api/keyslots/${encodeURIComponent(id)}`, vaultUuid), {
    method: 'DELETE',
  });
}

export function rotateDek(password, vaultUuid = '') {
  return requestJson('/api/emergency/rotate-dek', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password }),
  });
}

export function recoverVault(shares, newPassword, vaultUuid = '') {
  return requestJson('/api/emergency/recover', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { shares, newPassword, vaultUuid } : { shares, newPassword }),
  });
}

export function updateSettings(payload) {
  return requestJson('/api/settings', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function changeMasterPassword(currentPassword, newPassword, vaultUuid = '') {
  return requestJson('/api/change-master', {
    method: 'POST',
    body: JSON.stringify(
      vaultUuid ? { currentPassword, newPassword, vaultUuid } : { currentPassword, newPassword }
    ),
  });
}

export function fetchVaults() {
  return requestJson('/api/vaults');
}

export function createNamedVault(name, password, opts = {}) {
  return requestJson('/api/vaults', {
    method: 'POST',
    body: JSON.stringify({ name, password, ...opts }),
  });
}

export function enrollVault(path, namespaceId = '') {
  return requestJson('/api/vaults/enroll', {
    method: 'POST',
    body: JSON.stringify(namespaceId ? { path, namespaceId } : { path }),
  });
}

export function switchVault(target) {
  const body =
    target && typeof target === 'object'
      ? target
      : /^[0-9a-f-]{36}$/i.test(String(target || ''))
        ? { vaultUuid: target }
        : { filename: target };
  return requestJson('/api/vaults/switch', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function unlockSpecificVault(vaultUuid, password) {
  return requestJson('/api/vaults/unlock', {
    method: 'POST',
    body: JSON.stringify({ vaultUuid, password }),
  });
}

export function lockSpecificVault(vaultUuid = '') {
  return requestJson('/api/vaults/lock', {
    method: 'POST',
    body: JSON.stringify(vaultUuid ? { vaultUuid } : {}),
  });
}

export function renameVault(vaultUuid, displayName, icon = '', color = '') {
  return requestJson('/api/vaults/rename', {
    method: 'POST',
    body: JSON.stringify({ vaultUuid, displayName, icon, color }),
  });
}

export function assignVaultNamespace(vaultUuid, namespaceId) {
  return requestJson('/api/vaults/assign-namespace', {
    method: 'POST',
    body: JSON.stringify({ vaultUuid, namespaceId }),
  });
}

export function removeVault(vaultUuid, deleteFile = false) {
  return requestJson(`/api/vaults/${encodeURIComponent(vaultUuid)}${deleteFile ? '?deleteFile=1' : ''}`, {
    method: 'DELETE',
  });
}

export function fetchNamespaces() {
  return requestJson('/api/namespaces');
}

export function createNamespace(name, kind = 'local') {
  return requestJson('/api/namespaces', {
    method: 'POST',
    body: JSON.stringify({ name, kind }),
  });
}

export function renameNamespace(id, name, kind) {
  return requestJson(`/api/namespaces/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(kind ? { name, kind } : { name }),
  });
}

export function deleteNamespace(id, reassignTo = '') {
  const qs = reassignTo ? `?reassignTo=${encodeURIComponent(reassignTo)}` : '';
  return requestJson(`/api/namespaces/${encodeURIComponent(id)}${qs}`, {
    method: 'DELETE',
  });
}

export function fetchCollections() {
  return requestJson('/api/collections');
}

export function saveCollection(payload) {
  return requestJson('/api/collections', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function deleteCollection(id) {
  return requestJson(`/api/collections/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function selectScope(type, targetId = '', activeVaultUuid = '') {
  return requestJson('/api/scope', {
    method: 'POST',
    body: JSON.stringify({ type, targetId, activeVaultUuid }),
  });
}

export function fetchJournal() {
  return requestJson('/api/journal');
}

export function resumeJournal(opId) {
  return requestJson(`/api/journal/${encodeURIComponent(opId)}/resume`, {
    method: 'POST',
    body: '{}',
  });
}

export function discardJournal(opId) {
  return requestJson(`/api/journal/${encodeURIComponent(opId)}`, {
    method: 'DELETE',
  });
}

export function resetRegistry() {
  return requestJson('/api/registry/reset', {
    method: 'POST',
    body: '{}',
  });
}

export function fetchPrefs(vaultUuid = '') {
  return requestJson(appendVaultParam('/api/prefs', vaultUuid));
}

export function savePrefs(prefs) {
  return requestJson('/api/prefs', {
    method: 'POST',
    body: JSON.stringify(prefs),
  });
}

export function createPresenceClient({ onSync, onAuthExpired } = {}) {
  let ws = null;
  let reconnectTimer = null;
  let byeSent = false;

  function sendByeOnHide() {
    if (byeSent) return;
    byeSent = true;
    try {
      if (typeof navigator.sendBeacon === 'function') {
        const ok = navigator.sendBeacon('/__webapp_bye', new Blob(['{}'], { type: 'application/json' }));
        if (ok) return;
      }
    } catch {}
    try {
      fetch('/__webapp_bye', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'X-Requested-With': 'lockfast-web',
        },
        body: '{}',
        keepalive: true,
        credentials: 'same-origin',
      }).catch(() => {});
    } catch {}
  }

  function connect() {
    byeSent = false;
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    try {
      ws = new WebSocket(`${proto}${location.host}/__webapp_ws`);
      ws.addEventListener('open', () => {
        if (reconnectTimer) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
      });
      ws.addEventListener('message', (evt) => {
        if (typeof onSync !== 'function' || !evt?.data) return;
        try {
          const msg = JSON.parse(String(evt.data));
          onSync(msg);
        } catch {}
      });
      ws.addEventListener('close', (evt) => {
        ws = null;
        if (evt?.code === 4401) {
          onAuthExpired?.();
          return;
        }
        if (!document.hidden && !reconnectTimer) {
          reconnectTimer = setTimeout(() => {
            reconnectTimer = null;
            connect();
          }, 1500);
        }
      });
    } catch {}
  }

  window.addEventListener('pagehide', () => {
    sendByeOnHide();
    if (ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.close(1000, 'pagehide');
      } catch {}
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      byeSent = false;
      if (!ws || ws.readyState === WebSocket.CLOSED) {
        connect();
      }
    }
  });

  return { connect };
}
