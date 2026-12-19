const XRW_HEADER = { 'X-Requested-With': 'lockfast-web' };

// Bind this document to a single worker generation. A new generation gets a new DOM,
// so pending editors and callbacks cannot inherit another vault's authority.
let vaultContext = '';
function contextChanged() {
  location.reload();
  throw new Error('Vault changed. Reloading.');
}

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
  if (res.ok && url === '/api/status' && data?.context) {
    if (vaultContext && vaultContext !== data.context) contextChanged();
    vaultContext = data.context;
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

export function migrateVaultV4(password) {
  return requestJson('/api/migrate', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function unlockVault(password) {
  return requestJson('/api/unlock', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function createVault(password) {
  return requestJson('/api/create', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function lockVault() {
  return requestJson('/api/lock', { method: 'POST', body: '{}' });
}

export function clearClipboard() {
  return requestJson('/api/clipboard/clear', { method: 'POST', body: '{}' });
}

export function fetchEntries(query = '', passive = false) {
  const params = new URLSearchParams();
  if (query) params.set('q', query);
  if (passive) params.set('passive', '1');
  const qs = params.toString();
  return requestJson(`/api/entries${qs ? `?${qs}` : ''}`);
}

export function inspectEntry(id) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}`);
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

export function deleteEntry(id) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function duplicateEntry(id) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/duplicate`, {
    method: 'POST',
    body: '{}',
  });
}

export function patchEntryMeta(id, payload) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/meta`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
}

export function bulkEntries(action, ids, folder = '') {
  return requestJson('/api/entries/bulk', {
    method: 'POST',
    body: JSON.stringify({ action, ids, folder }),
  });
}

export function emptyTrash() {
  return requestJson('/api/trash/empty', {
    method: 'POST',
    body: '{}',
  });
}

export function revealField(id, field) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/reveal`, {
    method: 'POST',
    body: JSON.stringify({ field }),
  });
}

export function fetchTotp(id, passive = false) {
  const qs = passive ? '?passive=1' : '';
  return requestJson(`/api/entries/${encodeURIComponent(id)}/totp${qs}`);
}

export function previewTotp(totp) {
  return requestJson('/api/totp/preview', {
    method: 'POST',
    body: JSON.stringify({ totp }),
  });
}

export function copyField(id, field) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/copy`, {
    method: 'POST',
    body: JSON.stringify({ field }),
  });
}

export function fetchAudit() {
  return requestJson('/api/audit');
}

export function fetchAllTotp() {
  return requestJson('/api/totp-all');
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

export async function exportVault(format, password, confirmPlaintextExport = false) {
  const res = await fetch('/api/export', {
    method: 'POST',
    headers: {
      ...XRW_HEADER,
      'X-Lockfast-Context': vaultContext,
      'Content-Type': 'application/json',
    },
    credentials: 'same-origin',
    body: JSON.stringify({ format, password, confirmPlaintextExport }),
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

export function fetchKeyslots() {
  return requestJson('/api/keyslots');
}

export function createKeyslot(payload) {
  return requestJson('/api/keyslots', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function revokeKeyslot(id) {
  return requestJson(`/api/keyslots/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function rotateDek(password) {
  return requestJson('/api/emergency/rotate-dek', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function recoverVault(shares, newPassword) {
  return requestJson('/api/emergency/recover', {
    method: 'POST',
    body: JSON.stringify({ shares, newPassword }),
  });
}

export function updateSettings(payload) {
  return requestJson('/api/settings', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function changeMasterPassword(currentPassword, newPassword) {
  return requestJson('/api/change-master', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  });
}

export function fetchVaults() {
  return requestJson('/api/vaults');
}

export function createNamedVault(name, password) {
  return requestJson('/api/vaults', {
    method: 'POST',
    body: JSON.stringify({ name, password }),
  });
}

export function switchVault(filename) {
  return requestJson('/api/vaults/switch', {
    method: 'POST',
    body: JSON.stringify({ filename }),
  });
}

export function fetchPrefs() {
  return requestJson('/api/prefs');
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
