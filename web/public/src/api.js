import { setState } from './state.js';

function ensureFetchLater() {
  globalThis.fetchLater ??= function fetchLater(url, init = {}) {
    let timeoutHandle;
    let activated = false;
    function sendNow() {
      if (!(init.signal && init.signal.aborted)) {
        if ('keepalive' in Request.prototype || init.method !== 'POST' || init.headers) {
          fetch(url, Object.assign({}, init, { keepalive: true })).catch(() => {});
          activated = true;
        } else {
          activated = navigator.sendBeacon(url, init.body);
        }
      }
      destroy();
    }
    function destroy() {
      document.removeEventListener('visibilitychange', sendNow);
      clearTimeout(timeoutHandle);
    }
    if (document.visibilityState === 'hidden') {
      queueMicrotask(sendNow);
    } else {
      document.addEventListener('visibilitychange', sendNow);
      if (typeof init.activateAfter === 'number' && init.activateAfter >= 0) {
        timeoutHandle = setTimeout(sendNow, init.activateAfter);
      }
    }
    if (init.signal) init.signal.addEventListener('abort', destroy);
    return { get activated() { return activated; } };
  };
}

export function touchActivity() {
  setState({ idleLastActivity: Date.now() });
}

export async function apiFetch(url, options = {}) {
  touchActivity();
  const headers = Object.assign(
    { 'X-Requested-With': 'lockfast-web' },
    options.headers || {},
  );
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(url, Object.assign({}, options, {
    credentials: 'same-origin',
    headers,
  }));
  const data = await res.json().catch(() => ({}));
  if (typeof data.elapsedUs === 'number' && !Number.isNaN(data.elapsedUs)) {
    setState({ lastLatencyUs: data.elapsedUs });
  }
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data;
}

export function authenticateToken(token) {
  return apiFetch('/api/auth', {
    method: 'POST',
    headers: { 'X-Lockfast-Token': token },
    body: '{}',
  });
}

export function fetchStatus() {
  return apiFetch('/api/status');
}

export function createVault(password) {
  return apiFetch('/api/create', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function unlockVault(password) {
  return apiFetch('/api/unlock', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function lockVault() {
  return apiFetch('/api/lock', { method: 'POST', body: '{}' });
}

export function fetchEntries() {
  return apiFetch('/api/entries');
}

export function fetchEntry(id) {
  return apiFetch(`/api/entries/${id}`);
}

export function createEntry(payload) {
  return apiFetch('/api/entries', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function updateEntry(id, payload) {
  return apiFetch(`/api/entries/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export function deleteEntry(id) {
  return apiFetch(`/api/entries/${id}`, { method: 'DELETE' });
}

export function revealEntryField(id, field) {
  return apiFetch(`/api/entries/${id}/reveal`, {
    method: 'POST',
    body: JSON.stringify({ field }),
  });
}

export function fetchEntryTotp(id) {
  return apiFetch(`/api/entries/${id}/totp`);
}

export function copyEntryField(id, field) {
  return apiFetch(`/api/entries/${id}/copy`, {
    method: 'POST',
    body: JSON.stringify({ field }),
  });
}

export function clearClipboard() {
  return apiFetch('/api/clipboard/clear', { method: 'POST', body: '{}' });
}

export function fetchAudit() {
  return apiFetch('/api/audit');
}

export function fetchAllTotp() {
  return apiFetch('/api/totp-all');
}

export function generateSecret(payload) {
  return apiFetch('/api/generate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function importVault(formData) {
  return apiFetch('/api/import', {
    method: 'POST',
    body: formData,
  });
}

export async function exportVault(format, password) {
  touchActivity();
  const res = await fetch('/api/export', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'lockfast-web',
    },
    body: JSON.stringify({ format, password }),
  });
  const elapsedHdr = Number(res.headers.get('x-lockfast-elapsed-us'));
  if (!Number.isNaN(elapsedHdr) && elapsedHdr > 0) {
    setState({ lastLatencyUs: elapsedHdr });
  }
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || `Export failed (${res.status})`);
  }
  const disp = res.headers.get('content-disposition') || '';
  const fnMatch = disp.match(/filename="([^"]+)"/);
  const filename = fnMatch ? fnMatch[1] : `lockfast-export-${format}`;
  const exportedCount = res.headers.get('x-lockfast-exported') || '?';
  const blob = await res.blob();
  return { blob, filename, exportedCount };
}

export function fetchKeyslots() {
  return apiFetch('/api/keyslots');
}

export function createKeyslot(payload) {
  return apiFetch('/api/keyslots', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function revokeKeyslot(id) {
  return apiFetch(`/api/keyslots/${id}`, { method: 'DELETE' });
}

export function rotateDek(password) {
  return apiFetch('/api/emergency/rotate-dek', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}

export function recoverVault(shares, newPassword) {
  return apiFetch('/api/emergency/recover', {
    method: 'POST',
    body: JSON.stringify({ shares, newPassword }),
  });
}

export function updateSettings(payload) {
  return apiFetch('/api/settings', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function changeMasterPassword(currentPassword, newPassword) {
  return apiFetch('/api/change-master', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  });
}

export function createPresenceClient() {
  ensureFetchLater();
  let ws = null;
  let reconnectTimer = null;
  let byeController = null;

  function scheduleBye() {
    if (byeController) byeController.abort();
    byeController = new AbortController();
    try {
      globalThis.fetchLater('/__webapp_bye', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'X-Requested-With': 'lockfast-web',
        },
        body: '{}',
        signal: byeController.signal,
      });
    } catch {}
  }

  function connect() {
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    try {
      ws = new WebSocket(`${proto}${location.host}/__webapp_ws`);
      ws.addEventListener('open', () => {
        if (reconnectTimer) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        scheduleBye();
      });
      ws.addEventListener('close', () => {
        ws = null;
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
    if (ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.close(1000, 'pagehide');
      } catch {}
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && (!ws || ws.readyState === WebSocket.CLOSED)) {
      connect();
    }
  });

  return { connect };
}
