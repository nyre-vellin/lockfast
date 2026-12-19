// web/public/src/api.js
var XRW_HEADER = { "X-Requested-With": "lockfast-web" };
var vaultContext = "";
function contextChanged() {
  location.reload();
  throw new Error("Vault changed. Reloading.");
}
var TRANSITION_CONTEXT_URLS = new Set([
  "/api/scope",
  "/api/vaults/unlock",
  "/api/vaults/lock",
  "/api/registry/reset"
]);
async function requestJson(url, opts = {}) {
  const isForm = opts.body instanceof FormData;
  const headers = new Headers(opts.headers || {});
  if (vaultContext)
    headers.set("X-Lockfast-Context", vaultContext);
  headers.set("X-Requested-With", "lockfast-web");
  if (opts.body && !isForm && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(url, {
    ...opts,
    headers,
    credentials: "same-origin"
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
  if (data?.contextChanged)
    contextChanged();
  if (res.ok && data?.context) {
    if (TRANSITION_CONTEXT_URLS.has(url.split("?")[0])) {
      vaultContext = data.context;
    } else if (url === "/api/status") {
      if (vaultContext && vaultContext !== data.context)
        contextChanged();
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
function authenticate(token) {
  return requestJson("/api/auth", {
    method: "POST",
    headers: {
      ...XRW_HEADER,
      "x-lockfast-token": token
    },
    body: "{}"
  });
}
function fetchStatus() {
  return requestJson("/api/status");
}
function appendVaultParam(url, vaultUuid, params = new URLSearchParams) {
  if (vaultUuid)
    params.set("vaultUuid", vaultUuid);
  const qs = params.toString();
  return `${url}${qs ? `?${qs}` : ""}`;
}
function unlockVault(password, vaultUuid = "") {
  return requestJson("/api/unlock", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password })
  });
}
function createVault(password, vaultUuid = "") {
  return requestJson("/api/create", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password })
  });
}
function lockVault() {
  return requestJson("/api/lock", { method: "POST", body: "{}" });
}
function clearClipboard() {
  return requestJson("/api/clipboard/clear", { method: "POST", body: "{}" });
}
function fetchEntries(query = "", passive = false, vaultUuid = "") {
  const params = new URLSearchParams;
  if (query)
    params.set("q", query);
  if (passive)
    params.set("passive", "1");
  if (vaultUuid)
    params.set("vaultUuid", vaultUuid);
  const qs = params.toString();
  return requestJson(`/api/entries${qs ? `?${qs}` : ""}`);
}
function inspectEntry(id, vaultUuid = "") {
  return requestJson(appendVaultParam(`/api/entries/${encodeURIComponent(id)}`, vaultUuid));
}
function createEntry(payload) {
  return requestJson("/api/entries", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function updateEntry(id, payload) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(payload)
  });
}
function deleteEntry(id, vaultUuid = "") {
  return requestJson(appendVaultParam(`/api/entries/${encodeURIComponent(id)}`, vaultUuid), {
    method: "DELETE"
  });
}
function duplicateEntry(id, vaultUuid = "") {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/duplicate`, {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { vaultUuid } : {})
  });
}
function patchEntryMeta(id, payload) {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/meta`, {
    method: "PATCH",
    body: JSON.stringify(payload)
  });
}
function bulkEntries(action, idsOrTargets, folder = "", vaultUuid = "") {
  const isMulti = Array.isArray(idsOrTargets) && idsOrTargets.length > 0 && typeof idsOrTargets[0] === "object" && idsOrTargets[0] !== null;
  const payload = isMulti ? { action, targets: idsOrTargets, folder } : { action, ids: idsOrTargets, folder, ...vaultUuid ? { vaultUuid } : {} };
  return requestJson("/api/entries/bulk", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function transferEntries(payload) {
  return requestJson("/api/entries/transfer", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function emptyTrash(vaultUuid = "") {
  return requestJson("/api/trash/empty", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { vaultUuid } : {})
  });
}
function revealField(id, field, vaultUuid = "") {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/reveal`, {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { field, vaultUuid } : { field })
  });
}
function fetchTotp(id, passive = false, vaultUuid = "") {
  const params = new URLSearchParams;
  if (passive)
    params.set("passive", "1");
  if (vaultUuid)
    params.set("vaultUuid", vaultUuid);
  const qs = params.toString();
  return requestJson(`/api/entries/${encodeURIComponent(id)}/totp${qs ? `?${qs}` : ""}`);
}
function previewTotp(totp) {
  return requestJson("/api/totp/preview", {
    method: "POST",
    body: JSON.stringify({ totp })
  });
}
function copyField(id, field, vaultUuid = "") {
  return requestJson(`/api/entries/${encodeURIComponent(id)}/copy`, {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { field, vaultUuid } : { field })
  });
}
function fetchAudit(vaultUuid = "") {
  return requestJson(appendVaultParam("/api/audit", vaultUuid));
}
function fetchAllTotp(vaultUuid = "") {
  return requestJson(appendVaultParam("/api/totp-all", vaultUuid));
}
function generateSecret(payload) {
  return requestJson("/api/generate", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function importVault(formData) {
  return requestJson("/api/import", {
    method: "POST",
    body: formData
  });
}
async function exportVault(format, password, confirmPlaintextExport = false, vaultUuid = "") {
  const res = await fetch("/api/export", {
    method: "POST",
    headers: {
      ...XRW_HEADER,
      "X-Lockfast-Context": vaultContext,
      "Content-Type": "application/json"
    },
    credentials: "same-origin",
    body: JSON.stringify({
      format,
      password,
      confirmPlaintextExport,
      ...vaultUuid ? { vaultUuid } : {}
    })
  });
  if (!res.ok) {
    let msg = `Export failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.error)
        msg = data.error;
    } catch {}
    throw new Error(msg);
  }
  const blob = await res.blob();
  const disp = res.headers.get("Content-Disposition") || "";
  const match = disp.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : `lockfast-export.${format}`;
  const exported = Number(res.headers.get("X-Lockfast-Exported") || 0);
  const elapsedUs = Number(res.headers.get("X-Lockfast-Elapsed-Us") || 0);
  return { blob, filename, exported, elapsedUs };
}
function fetchKeyslots(vaultUuid = "") {
  return requestJson(appendVaultParam("/api/keyslots", vaultUuid));
}
function createKeyslot(payload) {
  return requestJson("/api/keyslots", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function revokeKeyslot(id, vaultUuid = "") {
  return requestJson(appendVaultParam(`/api/keyslots/${encodeURIComponent(id)}`, vaultUuid), {
    method: "DELETE"
  });
}
function rotateDek(password, vaultUuid = "") {
  return requestJson("/api/emergency/rotate-dek", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { password, vaultUuid } : { password })
  });
}
function recoverVault(shares, newPassword, vaultUuid = "") {
  return requestJson("/api/emergency/recover", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { shares, newPassword, vaultUuid } : { shares, newPassword })
  });
}
function updateSettings(payload) {
  return requestJson("/api/settings", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function changeMasterPassword(currentPassword, newPassword, vaultUuid = "") {
  return requestJson("/api/change-master", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { currentPassword, newPassword, vaultUuid } : { currentPassword, newPassword })
  });
}
function fetchVaults() {
  return requestJson("/api/vaults");
}
function createNamedVault(name, password, opts = {}) {
  return requestJson("/api/vaults", {
    method: "POST",
    body: JSON.stringify({ name, password, ...opts })
  });
}
function enrollVault(path, namespaceId = "") {
  return requestJson("/api/vaults/enroll", {
    method: "POST",
    body: JSON.stringify(namespaceId ? { path, namespaceId } : { path })
  });
}
function switchVault(target) {
  const body = target && typeof target === "object" ? target : /^[0-9a-f-]{36}$/i.test(String(target || "")) ? { vaultUuid: target } : { filename: target };
  return requestJson("/api/vaults/switch", {
    method: "POST",
    body: JSON.stringify(body)
  });
}
function unlockSpecificVault(vaultUuid, password) {
  return requestJson("/api/vaults/unlock", {
    method: "POST",
    body: JSON.stringify({ vaultUuid, password })
  });
}
function lockSpecificVault(vaultUuid = "") {
  return requestJson("/api/vaults/lock", {
    method: "POST",
    body: JSON.stringify(vaultUuid ? { vaultUuid } : {})
  });
}
function renameVault(vaultUuid, displayName, icon = "", color = "") {
  return requestJson("/api/vaults/rename", {
    method: "POST",
    body: JSON.stringify({ vaultUuid, displayName, icon, color })
  });
}
function assignVaultNamespace(vaultUuid, namespaceId) {
  return requestJson("/api/vaults/assign-namespace", {
    method: "POST",
    body: JSON.stringify({ vaultUuid, namespaceId })
  });
}
function removeVault(vaultUuid, deleteFile = false) {
  return requestJson(`/api/vaults/${encodeURIComponent(vaultUuid)}${deleteFile ? "?deleteFile=1" : ""}`, {
    method: "DELETE"
  });
}
function createNamespace(name, kind = "local") {
  return requestJson("/api/namespaces", {
    method: "POST",
    body: JSON.stringify({ name, kind })
  });
}
function renameNamespace(id, name, kind) {
  return requestJson(`/api/namespaces/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(kind ? { name, kind } : { name })
  });
}
function deleteNamespace(id, reassignTo = "") {
  const qs = reassignTo ? `?reassignTo=${encodeURIComponent(reassignTo)}` : "";
  return requestJson(`/api/namespaces/${encodeURIComponent(id)}${qs}`, {
    method: "DELETE"
  });
}
function saveCollection(payload) {
  return requestJson("/api/collections", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function deleteCollection(id) {
  return requestJson(`/api/collections/${encodeURIComponent(id)}`, {
    method: "DELETE"
  });
}
function selectScope(type, targetId = "", activeVaultUuid = "") {
  return requestJson("/api/scope", {
    method: "POST",
    body: JSON.stringify({ type, targetId, activeVaultUuid })
  });
}
function fetchJournal() {
  return requestJson("/api/journal");
}
function resumeJournal(opId) {
  return requestJson(`/api/journal/${encodeURIComponent(opId)}/resume`, {
    method: "POST",
    body: "{}"
  });
}
function discardJournal(opId) {
  return requestJson(`/api/journal/${encodeURIComponent(opId)}`, {
    method: "DELETE"
  });
}
function resetRegistry() {
  return requestJson("/api/registry/reset", {
    method: "POST",
    body: "{}"
  });
}
function savePrefs(prefs) {
  return requestJson("/api/prefs", {
    method: "POST",
    body: JSON.stringify(prefs)
  });
}
function createPresenceClient({ onSync, onAuthExpired } = {}) {
  let ws = null;
  let reconnectTimer = null;
  let byeSent = false;
  function sendByeOnHide() {
    if (byeSent)
      return;
    byeSent = true;
    try {
      if (typeof navigator.sendBeacon === "function") {
        const ok = navigator.sendBeacon("/__webapp_bye", new Blob(["{}"], { type: "application/json" }));
        if (ok)
          return;
      }
    } catch {}
    try {
      fetch("/__webapp_bye", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "X-Requested-With": "lockfast-web"
        },
        body: "{}",
        keepalive: true,
        credentials: "same-origin"
      }).catch(() => {});
    } catch {}
  }
  function connect() {
    byeSent = false;
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    try {
      ws = new WebSocket(`${proto}${location.host}/__webapp_ws`);
      ws.addEventListener("open", () => {
        if (reconnectTimer) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
      });
      ws.addEventListener("message", (evt) => {
        if (typeof onSync !== "function" || !evt?.data)
          return;
        try {
          const msg = JSON.parse(String(evt.data));
          onSync(msg);
        } catch {}
      });
      ws.addEventListener("close", (evt) => {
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
  window.addEventListener("pagehide", () => {
    sendByeOnHide();
    if (ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.close(1000, "pagehide");
      } catch {}
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      byeSent = false;
      if (!ws || ws.readyState === WebSocket.CLOSED) {
        connect();
      }
    }
  });
  return { connect };
}

// web/public/src/schema_data.js
var CANONICAL_SCHEMA = Object.freeze({
  schemaVersion: 4,
  limits: {
    title: 127,
    username: 127,
    url: 255,
    folder: 127,
    collection: 255,
    password: 255,
    notes: 511,
    totp: 255,
    longNotes: 65536,
    extMeta: 65536,
    extSec: 131072,
    sections: 24,
    fieldsPerSection: 32,
    sectionTitle: 256,
    fieldLabel: 256,
    fieldValue: 8192,
    tags: 32,
    tagLength: 160,
    extraUrls: 16,
    pwHistory: 20
  },
  fieldTypes: [
    "text",
    "concealed",
    "url",
    "totp",
    "email",
    "date",
    "monthYear",
    "phone",
    "address",
    "sshKey",
    "reference"
  ],
  categories: [
    {
      id: "login",
      label: "Login",
      plural: "Logins",
      icon: "key",
      primaryUserLabel: "Username",
      primaryUserPlaceholder: "alice@example.com",
      primarySecretLabel: "Password",
      hasUrl: true,
      hasTotp: true,
      defaultSections: []
    },
    {
      id: "note",
      label: "Secure Note",
      plural: "Secure Notes",
      icon: "note",
      primaryUserLabel: "Subtitle",
      primaryUserPlaceholder: "Optional label or owner",
      primarySecretLabel: "Recovery Secret",
      hasUrl: false,
      hasTotp: false,
      defaultSections: []
    },
    {
      id: "card",
      label: "Credit Card",
      plural: "Credit Cards",
      icon: "card",
      primaryUserLabel: "Cardholder Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "PIN / Card Secret",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Card Details",
          fields: [
            {
              label: "Cardholder Name",
              type: "text",
              value: ""
            },
            {
              label: "Type",
              type: "text",
              value: ""
            },
            {
              label: "Number",
              type: "concealed",
              value: ""
            },
            {
              label: "Verification Number",
              type: "concealed",
              value: ""
            },
            {
              label: "Expiry Date",
              type: "monthYear",
              value: ""
            },
            {
              label: "Valid From",
              type: "monthYear",
              value: ""
            },
            {
              label: "Issuing Bank",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "identity",
      label: "Identity",
      plural: "Identities",
      icon: "user",
      primaryUserLabel: "Full Name / Email",
      primaryUserPlaceholder: "alice@example.com",
      primarySecretLabel: "National ID / SSN",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Identification",
          fields: [
            {
              label: "First Name",
              type: "text",
              value: ""
            },
            {
              label: "Middle Name",
              type: "text",
              value: ""
            },
            {
              label: "Last Name",
              type: "text",
              value: ""
            },
            {
              label: "Birth Date",
              type: "date",
              value: ""
            },
            {
              label: "Email",
              type: "email",
              value: ""
            },
            {
              label: "Phone",
              type: "phone",
              value: ""
            },
            {
              label: "Address",
              type: "address",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "passkey",
      label: "Passkey",
      plural: "Passkeys",
      icon: "passkey",
      primaryUserLabel: "Account / User",
      primaryUserPlaceholder: "alice@example.com",
      primarySecretLabel: "Backup Secret",
      hasUrl: true,
      hasTotp: true,
      defaultSections: []
    },
    {
      id: "ssh",
      label: "SSH Key",
      plural: "SSH Keys",
      icon: "terminal",
      primaryUserLabel: "Host / Account",
      primaryUserPlaceholder: "git@github.com",
      primarySecretLabel: "Key Passphrase",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "SSH Key Material",
          fields: [
            {
              label: "Public Key",
              type: "text",
              value: ""
            },
            {
              label: "Private Key",
              type: "sshKey",
              value: ""
            },
            {
              label: "Fingerprint",
              type: "text",
              value: ""
            },
            {
              label: "Key Type",
              type: "text",
              value: "ed25519"
            }
          ]
        }
      ]
    },
    {
      id: "api",
      label: "API Credential",
      plural: "API Credentials",
      icon: "code",
      primaryUserLabel: "Key / Client ID",
      primaryUserPlaceholder: "pk_live_...",
      primarySecretLabel: "API Token / Secret",
      hasUrl: true,
      hasTotp: true,
      defaultSections: [
        {
          title: "API Configuration",
          fields: [
            {
              label: "Environment / Type",
              type: "text",
              value: ""
            },
            {
              label: "Endpoint URL",
              type: "url",
              value: ""
            },
            {
              label: "Filename / Client Secret",
              type: "concealed",
              value: ""
            },
            {
              label: "Valid From",
              type: "date",
              value: ""
            },
            {
              label: "Expires",
              type: "date",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "license",
      label: "Software License",
      plural: "Software Licenses",
      icon: "award",
      primaryUserLabel: "Licensed To",
      primaryUserPlaceholder: "alice@example.com",
      primarySecretLabel: "License Key",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "License Details",
          fields: [
            {
              label: "Version",
              type: "text",
              value: ""
            },
            {
              label: "Registered Email",
              type: "email",
              value: ""
            },
            {
              label: "Company",
              type: "text",
              value: ""
            },
            {
              label: "Order Number",
              type: "text",
              value: ""
            },
            {
              label: "Purchase Date",
              type: "date",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "wifi",
      label: "Wireless Router",
      plural: "Wireless Routers",
      icon: "wifi",
      primaryUserLabel: "Network Name (SSID)",
      primaryUserPlaceholder: "Studio-5G",
      primarySecretLabel: "Wi-Fi Password",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Router Config",
          fields: [
            {
              label: "Base Station Name",
              type: "text",
              value: ""
            },
            {
              label: "Base Station Password",
              type: "concealed",
              value: ""
            },
            {
              label: "Security Type",
              type: "text",
              value: "WPA3-Personal"
            },
            {
              label: "Router IP",
              type: "text",
              value: "192.168.1.1"
            },
            {
              label: "Attached Storage Password",
              type: "concealed",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "bank",
      label: "Bank Account",
      plural: "Bank Accounts",
      icon: "bank",
      primaryUserLabel: "Bank / Owner",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "Account PIN / Code",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Account Details",
          fields: [
            {
              label: "Bank Name",
              type: "text",
              value: ""
            },
            {
              label: "Account Type",
              type: "text",
              value: "Checking"
            },
            {
              label: "Routing Number",
              type: "text",
              value: ""
            },
            {
              label: "Account Number",
              type: "concealed",
              value: ""
            },
            {
              label: "IBAN",
              type: "concealed",
              value: ""
            },
            {
              label: "SWIFT Code",
              type: "text",
              value: ""
            },
            {
              label: "Branch Phone",
              type: "phone",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "password",
      label: "Password",
      plural: "Passwords",
      icon: "key",
      primaryUserLabel: "Account / Context",
      primaryUserPlaceholder: "Optional label",
      primarySecretLabel: "Password",
      hasUrl: true,
      hasTotp: true,
      defaultSections: []
    },
    {
      id: "document",
      label: "Document",
      plural: "Documents",
      icon: "file",
      primaryUserLabel: "Owner / Reference",
      primaryUserPlaceholder: "Document owner",
      primarySecretLabel: "Access Passcode",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Document Metadata",
          fields: [
            {
              label: "Document Identifier",
              type: "text",
              value: ""
            },
            {
              label: "Issuing Authority",
              type: "text",
              value: ""
            },
            {
              label: "File Reference",
              type: "reference",
              value: ""
            },
            {
              label: "SHA-256 Digest",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "crypto_wallet",
      label: "Crypto Wallet",
      plural: "Crypto Wallets",
      icon: "vault",
      primaryUserLabel: "Wallet Name / Address",
      primaryUserPlaceholder: "0x...",
      primarySecretLabel: "Wallet PIN",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Wallet Details",
          fields: [
            {
              label: "Recovery Phrase",
              type: "concealed",
              value: ""
            },
            {
              label: "Wallet Password",
              type: "concealed",
              value: ""
            },
            {
              label: "Wallet Address",
              type: "text",
              value: ""
            },
            {
              label: "Network / Chain",
              type: "text",
              value: ""
            },
            {
              label: "Derivation Path",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "database",
      label: "Database",
      plural: "Databases",
      icon: "database",
      primaryUserLabel: "Username",
      primaryUserPlaceholder: "db_admin",
      primarySecretLabel: "Password",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Database Connection",
          fields: [
            {
              label: "Database Type",
              type: "text",
              value: "PostgreSQL"
            },
            {
              label: "Server",
              type: "text",
              value: ""
            },
            {
              label: "Port",
              type: "text",
              value: "5432"
            },
            {
              label: "Database Name",
              type: "text",
              value: ""
            },
            {
              label: "SID / Schema",
              type: "text",
              value: ""
            },
            {
              label: "Connection Options",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "driver_license",
      label: "Driver License",
      plural: "Driver Licenses",
      icon: "card",
      primaryUserLabel: "Full Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "License Number",
      hasUrl: false,
      hasTotp: false,
      defaultSections: [
        {
          title: "License Card",
          fields: [
            {
              label: "Full Name",
              type: "text",
              value: ""
            },
            {
              label: "Address",
              type: "address",
              value: ""
            },
            {
              label: "Birth Date",
              type: "date",
              value: ""
            },
            {
              label: "Sex",
              type: "text",
              value: ""
            },
            {
              label: "Height",
              type: "text",
              value: ""
            },
            {
              label: "Number",
              type: "concealed",
              value: ""
            },
            {
              label: "Conditions / Restrictions",
              type: "text",
              value: ""
            },
            {
              label: "State / Country",
              type: "text",
              value: ""
            },
            {
              label: "Issued On",
              type: "date",
              value: ""
            },
            {
              label: "Expires",
              type: "monthYear",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "email_account",
      label: "Email Account",
      plural: "Email Accounts",
      icon: "mail",
      primaryUserLabel: "Email Address",
      primaryUserPlaceholder: "alice@example.com",
      primarySecretLabel: "Password",
      hasUrl: true,
      hasTotp: true,
      defaultSections: [
        {
          title: "Mail Server Configuration",
          fields: [
            {
              label: "Type",
              type: "text",
              value: "IMAP"
            },
            {
              label: "IMAP/POP Server",
              type: "text",
              value: ""
            },
            {
              label: "Port",
              type: "text",
              value: "993"
            },
            {
              label: "SMTP Server",
              type: "text",
              value: ""
            },
            {
              label: "SMTP Port",
              type: "text",
              value: "465"
            },
            {
              label: "SMTP Username",
              type: "text",
              value: ""
            },
            {
              label: "SMTP Password",
              type: "concealed",
              value: ""
            },
            {
              label: "Provider Support URL",
              type: "url",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "medical_record",
      label: "Medical Record",
      plural: "Medical Records",
      icon: "shield",
      primaryUserLabel: "Patient Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "Health ID / Secret",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Patient & Care Details",
          fields: [
            {
              label: "Date",
              type: "date",
              value: ""
            },
            {
              label: "Location",
              type: "text",
              value: ""
            },
            {
              label: "Healthcare Professional",
              type: "text",
              value: ""
            },
            {
              label: "Patient Identifier",
              type: "concealed",
              value: ""
            },
            {
              label: "Reason / Condition",
              type: "text",
              value: ""
            },
            {
              label: "Medication / Dosage",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "membership",
      label: "Membership",
      plural: "Memberships",
      icon: "user",
      primaryUserLabel: "Member Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "Member PIN",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Membership Info",
          fields: [
            {
              label: "Group / Organization",
              type: "text",
              value: ""
            },
            {
              label: "Telephone",
              type: "phone",
              value: ""
            },
            {
              label: "Member Name",
              type: "text",
              value: ""
            },
            {
              label: "Member Since",
              type: "monthYear",
              value: ""
            },
            {
              label: "Expires",
              type: "monthYear",
              value: ""
            },
            {
              label: "Membership ID",
              type: "text",
              value: ""
            },
            {
              label: "PIN",
              type: "concealed",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "outdoor_license",
      label: "Outdoor License",
      plural: "Outdoor Licenses",
      icon: "award",
      primaryUserLabel: "Holder Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "Permit Secret",
      hasUrl: false,
      hasTotp: false,
      defaultSections: [
        {
          title: "License Details",
          fields: [
            {
              label: "Name",
              type: "text",
              value: ""
            },
            {
              label: "License Number",
              type: "text",
              value: ""
            },
            {
              label: "Approved Wildlife",
              type: "text",
              value: ""
            },
            {
              label: "Maximum Quantity",
              type: "text",
              value: ""
            },
            {
              label: "Valid From",
              type: "date",
              value: ""
            },
            {
              label: "Expires",
              type: "date",
              value: ""
            },
            {
              label: "State / Country",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "passport",
      label: "Passport",
      plural: "Passports",
      icon: "globe",
      primaryUserLabel: "Full Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "Passport Number",
      hasUrl: false,
      hasTotp: false,
      defaultSections: [
        {
          title: "Passport Data",
          fields: [
            {
              label: "Type",
              type: "text",
              value: "P"
            },
            {
              label: "Issuing Country",
              type: "text",
              value: ""
            },
            {
              label: "Passport Number",
              type: "concealed",
              value: ""
            },
            {
              label: "Full Name",
              type: "text",
              value: ""
            },
            {
              label: "Nationality",
              type: "text",
              value: ""
            },
            {
              label: "Birth Date",
              type: "date",
              value: ""
            },
            {
              label: "Birth Place",
              type: "text",
              value: ""
            },
            {
              label: "Issued On",
              type: "date",
              value: ""
            },
            {
              label: "Expires On",
              type: "date",
              value: ""
            },
            {
              label: "Issuing Authority",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "reward_program",
      label: "Reward Program",
      plural: "Reward Programs",
      icon: "star",
      primaryUserLabel: "Member Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "PIN / Passcode",
      hasUrl: true,
      hasTotp: false,
      defaultSections: [
        {
          title: "Program Details",
          fields: [
            {
              label: "Company Name",
              type: "text",
              value: ""
            },
            {
              label: "Member Name",
              type: "text",
              value: ""
            },
            {
              label: "Membership ID",
              type: "text",
              value: ""
            },
            {
              label: "PIN",
              type: "concealed",
              value: ""
            },
            {
              label: "Additional Number",
              type: "text",
              value: ""
            },
            {
              label: "Customer Service Phone",
              type: "phone",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "server",
      label: "Server",
      plural: "Servers",
      icon: "terminal",
      primaryUserLabel: "Admin Username",
      primaryUserPlaceholder: "root",
      primarySecretLabel: "Admin Password",
      hasUrl: true,
      hasTotp: true,
      defaultSections: [
        {
          title: "Server Details",
          fields: [
            {
              label: "Hostname / IP",
              type: "text",
              value: ""
            },
            {
              label: "Admin Console URL",
              type: "url",
              value: ""
            },
            {
              label: "Admin Username",
              type: "text",
              value: ""
            },
            {
              label: "Admin Console Password",
              type: "concealed",
              value: ""
            },
            {
              label: "Hosting Provider",
              type: "text",
              value: ""
            },
            {
              label: "Support URL",
              type: "url",
              value: ""
            },
            {
              label: "Operating System",
              type: "text",
              value: ""
            }
          ]
        }
      ]
    },
    {
      id: "ssn",
      label: "Social Security Number",
      plural: "Social Security Numbers",
      icon: "shield",
      primaryUserLabel: "Full Name",
      primaryUserPlaceholder: "Alice Mercer",
      primarySecretLabel: "SSN",
      hasUrl: false,
      hasTotp: false,
      defaultSections: [
        {
          title: "SSN Details",
          fields: [
            {
              label: "Full Name",
              type: "text",
              value: ""
            },
            {
              label: "Number",
              type: "concealed",
              value: ""
            }
          ]
        }
      ]
    }
  ],
  lifecycleStates: [
    "active",
    "archived",
    "trashed"
  ],
  queryOperators: [
    "status:",
    "type:",
    "tag:",
    "folder:",
    "vault:",
    "fav:",
    "is:",
    "has:"
  ],
  generatorPolicy: {
    randomMin: 8,
    randomMax: 128,
    randomDefault: 22,
    passphraseMinWords: 3,
    passphraseMaxWords: 12,
    passphraseDefaultWords: 4,
    pinMin: 4,
    pinMax: 24,
    pinDefault: 6
  }
});

// web/public/src/categories.js
var CANONICAL_LIMITS = Object.freeze({ ...CANONICAL_SCHEMA.limits });
var FIELD_TYPES = Object.freeze([...CANONICAL_SCHEMA.fieldTypes]);
var ITEM_CATEGORIES = CANONICAL_SCHEMA.categories;
var CATEGORY_ALIASES = Object.freeze({
  secure_note: "note",
  securenote: "note",
  credit_card: "card",
  creditcard: "card",
  ssh_key: "ssh",
  sshkey: "ssh",
  api_credential: "api",
  apicredential: "api",
  software_license: "license",
  softwarelicense: "license",
  wireless_router: "wifi",
  wirelessrouter: "wifi",
  router: "wifi",
  bank_account: "bank",
  bankaccount: "bank",
  wallet: "crypto_wallet",
  crypto: "crypto_wallet",
  driver: "driver_license",
  drivers_license: "driver_license",
  email: "email_account",
  medical: "medical_record",
  outdoor: "outdoor_license",
  reward: "reward_program",
  social_security_number: "ssn"
});
var CATEGORY_MAP = new Map(ITEM_CATEGORIES.map((c) => [c.id, c]));
function normalizeItemType(raw) {
  if (typeof raw !== "string")
    return "login";
  const clean = raw.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!clean)
    return "login";
  if (CATEGORY_MAP.has(clean))
    return clean;
  return CATEGORY_ALIASES[clean] || "login";
}
function getCategoryMeta(typeId) {
  return CATEGORY_MAP.get(typeId) || CATEGORY_MAP.get(normalizeItemType(typeId)) || CATEGORY_MAP.get("login");
}
function inferEntryType(entry) {
  if (!entry)
    return "login";
  if (typeof entry.itemType === "string" && entry.itemType.trim()) {
    const clean = entry.itemType.trim().toLowerCase().replace(/[\s-]+/g, "_");
    if (CATEGORY_MAP.has(clean))
      return clean;
    if (CATEGORY_ALIASES[clean])
      return CATEGORY_ALIASES[clean];
  }
  if (entry.hasPasskey || entry.passkeyPresent)
    return "passkey";
  if (!entry.url && !entry.username && !entry.hasPassword && !entry.hasTotp && entry.notesPreview) {
    return "note";
  }
  return "login";
}
function cloneTemplateSections(typeId) {
  const cat = getCategoryMeta(typeId);
  return (cat.defaultSections || []).map((sec) => ({
    title: sec.title,
    fields: (sec.fields || []).map((f) => ({ ...f }))
  }));
}

// web/public/src/dom.js
var SVG_NS = "http://www.w3.org/2000/svg";
var ALLOWED_SVG_TAGS = new Set([
  "svg",
  "g",
  "path",
  "circle",
  "rect",
  "line",
  "polyline",
  "polygon",
  "use"
]);
var ALLOWED_SVG_ATTRS = new Set([
  "class",
  "viewbox",
  "fill",
  "stroke",
  "stroke-width",
  "stroke-linecap",
  "stroke-linejoin",
  "stroke-dasharray",
  "stroke-dashoffset",
  "d",
  "cx",
  "cy",
  "r",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "rx",
  "ry",
  "width",
  "height",
  "points",
  "transform",
  "opacity",
  "href",
  "aria-hidden",
  "aria-label",
  "role",
  "shaperendering",
  "shape-rendering",
  "focusable"
]);
function byId(id) {
  return document.getElementById(id);
}
function clear(node) {
  if (!node)
    return node;
  node.replaceChildren();
  return node;
}
function mount(parent, ...children) {
  if (!parent)
    return parent;
  const nodes = [];
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false)
      continue;
    nodes.push(ch instanceof Node ? ch : document.createTextNode(String(ch)));
  }
  parent.replaceChildren(...nodes);
  return parent;
}
function el(tag, props = null, ...children) {
  const node = document.createElement(tag);
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (val == null || val === false)
        continue;
      if (key === "className" || key === "class") {
        node.className = String(val);
      } else if (key === "textContent") {
        node.textContent = String(val);
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv != null)
            node.dataset[dk] = String(dv);
        }
      } else if (key === "style" && typeof val === "object") {
        Object.assign(node.style, val);
      } else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (val === true) {
        node.setAttribute(key, "");
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false)
      continue;
    node.appendChild(ch instanceof Node ? ch : document.createTextNode(String(ch)));
  }
  return node;
}
function svgEl(tag, props = null, ...children) {
  const cleanTag = String(tag).toLowerCase();
  if (!ALLOWED_SVG_TAGS.has(cleanTag)) {
    throw new Error(`Disallowed SVG tag: ${tag}`);
  }
  const node = document.createElementNS(SVG_NS, cleanTag);
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (val == null || val === false)
        continue;
      const lower = key.toLowerCase();
      if (!ALLOWED_SVG_ATTRS.has(lower))
        continue;
      const attrName = lower === "shaperendering" ? "shape-rendering" : key;
      node.setAttribute(attrName, String(val));
    }
  }
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false)
      continue;
    if (ch instanceof SVGElement)
      node.appendChild(ch);
  }
  return node;
}
var cachedAnchorSupport = null;
function supportsAnchorPositioning() {
  if (cachedAnchorSupport == null) {
    try {
      cachedAnchorSupport = Boolean(globalThis.CSS && typeof CSS.supports === "function" && CSS.supports("position-area: block-end"));
    } catch {
      cachedAnchorSupport = false;
    }
  }
  return cachedAnchorSupport;
}
function positionAnchoredPopover(anchorEl, popoverEl, opts = {}) {
  if (!popoverEl)
    return;
  const align = opts.align || "end";
  const offset = Number(opts.offset ?? 6);
  const point = opts.point || null;
  if (!point && supportsAnchorPositioning() && opts.useCssAnchor) {
    popoverEl.style.left = "";
    popoverEl.style.top = "";
    popoverEl.style.right = "";
    popoverEl.style.bottom = "";
    return;
  }
  requestAnimationFrame(() => {
    const pw = popoverEl.offsetWidth || 220;
    const ph = popoverEl.offsetHeight || 200;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = 12;
    let top = 12;
    if (point) {
      left = Math.min(point.x, vw - pw - 10);
      top = point.y + ph + 10 > vh ? Math.max(10, point.y - ph) : point.y;
    } else if (anchorEl) {
      const r = anchorEl.getBoundingClientRect();
      left = align === "start" ? r.left : r.right - pw;
      left = Math.max(10, Math.min(left, vw - pw - 10));
      const belowTop = r.bottom + offset;
      const aboveTop = r.top - ph - offset;
      top = belowTop + ph <= vh - 10 || aboveTop < 10 ? Math.min(belowTop, vh - ph - 10) : aboveTop;
    }
    popoverEl.style.margin = "0";
    popoverEl.style.inset = "auto";
    popoverEl.style.position = "fixed";
    popoverEl.style.left = `${Math.round(Math.max(8, left))}px`;
    popoverEl.style.top = `${Math.round(Math.max(8, top))}px`;
  });
}
var announceClearTimer = null;
function ariaNotify(message, priority = "polite") {
  const targetId = priority === "assertive" ? "sr-live-assertive" : "sr-live";
  const node = byId(targetId) || byId("sr-live");
  if (!node || !message)
    return;
  if (announceClearTimer)
    clearTimeout(announceClearTimer);
  node.textContent = "";
  requestAnimationFrame(() => {
    node.textContent = String(message);
  });
  announceClearTimer = setTimeout(() => {
    node.textContent = "";
    announceClearTimer = null;
  }, 4000);
}

// web/public/src/icons.js
var AVATAR_PALETTE = [
  ["#2563eb", "#1d4ed8"],
  ["#0ea5e9", "#0369a1"],
  ["#7c3aed", "#5b21b6"],
  ["#db2777", "#9d174d"],
  ["#ea580c", "#c2410c"],
  ["#059669", "#047857"],
  ["#0891b2", "#155e75"],
  ["#4f46e5", "#3730a3"],
  ["#d97706", "#b45309"],
  ["#e11d48", "#be123c"],
  ["#0284c7", "#075985"],
  ["#16a34a", "#15803d"]
];
var CATEGORY_COLORS = {
  note: ["#f59e0b", "#d97706"],
  card: ["#2563eb", "#1e40af"],
  identity: ["#7c3aed", "#5b21b6"],
  passkey: ["#0891b2", "#0e7490"],
  ssh: ["#334155", "#0f172a"],
  api: ["#059669", "#047857"],
  license: ["#db2777", "#9d174d"],
  wifi: ["#0284c7", "#0369a1"],
  bank: ["#0d9488", "#115e59"],
  password: ["#4f46e5", "#3730a3"],
  document: ["#d97706", "#b45309"],
  crypto_wallet: ["#ea580c", "#c2410c"],
  database: ["#0f766e", "#115e59"],
  driver_license: ["#2563eb", "#1d4ed8"],
  email_account: ["#0ea5e9", "#0369a1"],
  medical_record: ["#e11d48", "#be123c"],
  membership: ["#9333ea", "#7e22ce"],
  outdoor_license: ["#16a34a", "#15803d"],
  passport: ["#1d4ed8", "#1e3a8a"],
  reward_program: ["#eab308", "#ca8a04"],
  server: ["#475569", "#1e293b"],
  ssn: ["#dc2626", "#991b1b"]
};
var BRAND_RULES = [
  { match: /(^|\.)github\./i, from: "#24292e", to: "#0d1117", icon: "brand-github" },
  { match: /(^|\.)gitlab\./i, from: "#fc6d26", to: "#e24329", icon: "brand-gitlab" },
  { match: /(^|\.)google\./i, from: "#4285f4", to: "#1a73e8", icon: "brand-google" },
  { match: /(^|\.)cloudflare\./i, from: "#f48120", to: "#d95b00", icon: "brand-cloud" },
  { match: /(^|\.)aws\.amazon\./i, from: "#f59e0b", to: "#c2410c", icon: "brand-cloud" },
  { match: /(^|\.)proton\./i, from: "#6d4aff", to: "#4c2cc7", icon: "brand-proton" },
  { match: /(^|\.)tailscale\./i, from: "#2b2d3c", to: "#111827", icon: "brand-nodes" },
  { match: /(^|\.)apple\./i, from: "#374151", to: "#111827", icon: "brand-apple" },
  { match: /(^|\.)microsoft\.|live\.com$/i, from: "#0078d4", to: "#005a9e", icon: "brand-grid" },
  { match: /(^|\.)stripe\./i, from: "#635bff", to: "#4338ca", icon: "brand-card" },
  { match: /(^|\.)discord\./i, from: "#5865f2", to: "#404eed", icon: "brand-chat" },
  { match: /(^|\.)openai\.|chatgpt\./i, from: "#10a37f", to: "#047857", icon: "brand-spark" },
  { match: /(^|\.)anthropic\.|claude\.ai$/i, from: "#d97757", to: "#b45309", icon: "brand-spark" },
  { match: /(^|\.)fastmail\./i, from: "#2f65d9", to: "#1d4ed8", icon: "brand-mail" },
  { match: /(^|\.)docker\./i, from: "#0db7ed", to: "#0284c7", icon: "brand-box" }
];
var INLINE_ICONS = {
  star: [
    ["polygon", { points: "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" }]
  ],
  "star-filled": [
    ["polygon", { points: "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2", fill: "currentColor" }]
  ],
  key: [
    ["circle", { cx: "7.5", cy: "15.5", r: "4.5" }],
    ["path", { d: "m21 2-9.6 9.6M15.5 7.5l3 3M18 5l2.5 2.5" }]
  ],
  passkey: [
    ["circle", { cx: "9", cy: "7", r: "4" }],
    ["path", { d: "M3 21v-2a4 4 0 0 1 4-4h2" }],
    ["circle", { cx: "17", cy: "15", r: "2.5" }],
    ["path", { d: "M17 17.5V22h2m-2-2h1.5" }]
  ],
  note: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["polyline", { points: "14 2 14 8 20 8" }],
    ["line", { x1: "8", y1: "13", x2: "16", y2: "13" }],
    ["line", { x1: "8", y1: "17", x2: "13", y2: "17" }]
  ],
  file: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["polyline", { points: "14 2 14 8 20 8" }]
  ],
  database: [
    ["ellipse", { cx: "12", cy: "5", rx: "8", ry: "3" }],
    ["path", { d: "M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5" }],
    ["path", { d: "M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3" }]
  ],
  mail: [
    ["rect", { x: "3", y: "5", width: "18", height: "14", rx: "2" }],
    ["polyline", { points: "3 7 12 13 21 7" }]
  ],
  globe: [
    ["circle", { cx: "12", cy: "12", r: "9" }],
    ["line", { x1: "3", y1: "12", x2: "21", y2: "12" }],
    ["path", { d: "M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z" }]
  ],
  card: [
    ["rect", { x: "2", y: "5", width: "20", height: "14", rx: "2.5" }],
    ["line", { x1: "2", y1: "10", x2: "22", y2: "10" }],
    ["line", { x1: "6", y1: "15", x2: "10", y2: "15" }]
  ],
  user: [
    ["circle", { cx: "12", cy: "8", r: "4" }],
    ["path", { d: "M5 20a7 7 0 0 1 14 0" }]
  ],
  terminal: [
    ["polyline", { points: "4 17 10 11 4 5" }],
    ["line", { x1: "12", y1: "19", x2: "20", y2: "19" }]
  ],
  code: [
    ["polyline", { points: "16 18 22 12 16 6" }],
    ["polyline", { points: "8 6 2 12 8 18" }]
  ],
  award: [
    ["circle", { cx: "12", cy: "8", r: "5" }],
    ["path", { d: "M8.5 12.5 7 22l5-3 5 3-1.5-9.5" }]
  ],
  wifi: [
    ["path", { d: "M5 12.55a11 11 0 0 1 14 0" }],
    ["path", { d: "M8.53 16.11a6 6 0 0 1 6.95 0" }],
    ["circle", { cx: "12", cy: "20", r: "1", fill: "currentColor" }]
  ],
  bank: [
    ["polygon", { points: "12 3 3 8 21 8 12 3" }],
    ["line", { x1: "5", y1: "10", x2: "5", y2: "18" }],
    ["line", { x1: "10", y1: "10", x2: "10", y2: "18" }],
    ["line", { x1: "14", y1: "10", x2: "14", y2: "18" }],
    ["line", { x1: "19", y1: "10", x2: "19", y2: "18" }],
    ["line", { x1: "3", y1: "20", x2: "21", y2: "20" }]
  ],
  vault: [
    ["rect", { x: "3", y: "3", width: "18", height: "18", rx: "3" }],
    ["circle", { cx: "12", cy: "12", r: "3.5" }]
  ],
  shield: [
    ["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }]
  ],
  clock: [
    ["circle", { cx: "12", cy: "12", r: "9" }],
    ["polyline", { points: "12 7 12 12 15.5 14" }]
  ],
  archive: [
    ["rect", { x: "3", y: "4", width: "18", height: "4", rx: "1" }],
    ["path", { d: "M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8" }],
    ["line", { x1: "10", y1: "12", x2: "14", y2: "12" }]
  ],
  restore: [
    ["polyline", { points: "1 4 1 10 7 10" }],
    ["path", { d: "M3.51 15a9 9 0 1 0 2.13-9.36L1 10" }]
  ],
  duplicate: [
    ["rect", { x: "9", y: "9", width: "11", height: "11", rx: "2" }],
    ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }]
  ],
  qr: [
    ["rect", { x: "3", y: "3", width: "7", height: "7", rx: "1" }],
    ["rect", { x: "14", y: "3", width: "7", height: "7", rx: "1" }],
    ["rect", { x: "3", y: "14", width: "7", height: "7", rx: "1" }],
    ["path", { d: "M14 14h3v3h-3zM18 18h3v3h-3zM14 20h2M20 14v2" }]
  ],
  folder: [
    ["path", { d: "M3 7v11a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-7l-2-2H5a2 2 0 0 0-2 2z" }]
  ],
  tag: [
    ["path", { d: "M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z" }],
    ["circle", { cx: "7", cy: "7", r: "1.2", fill: "currentColor" }]
  ],
  bolt: [
    ["polygon", { points: "13 2 3 14 12 14 11 22 21 10 12 10 13 2" }]
  ],
  dots: [
    ["circle", { cx: "12", cy: "5", r: "1.4", fill: "currentColor" }],
    ["circle", { cx: "12", cy: "12", r: "1.4", fill: "currentColor" }],
    ["circle", { cx: "12", cy: "19", r: "1.4", fill: "currentColor" }]
  ],
  "chevron-down": [
    ["polyline", { points: "6 9 12 15 18 9" }]
  ],
  "chevron-right": [
    ["polyline", { points: "9 6 15 12 9 18" }]
  ],
  "brand-github": [
    ["path", { d: "M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21" }]
  ],
  "brand-gitlab": [
    ["polygon", { points: "12 20 3 13 6 4 9 11 15 11 18 4 21 13 12 20" }]
  ],
  "brand-google": [
    ["path", { d: "M20.5 12.2c0-.7-.1-1.4-.2-2H12v3.8h4.8c-.2 1.1-.8 2-1.7 2.6v2.2h2.8c1.6-1.5 2.6-3.7 2.6-6.6z" }],
    ["path", { d: "M12 21c2.4 0 4.5-.8 6-2.2l-2.8-2.2c-.8.5-1.8.9-3.2.9-2.4 0-4.5-1.6-5.2-3.9H3.9v2.3A9 9 0 0 0 12 21z" }],
    ["path", { d: "M6.8 13.6a5.4 5.4 0 0 1 0-3.2V8.1H3.9a9 9 0 0 0 0 7.8l2.9-2.3z" }],
    ["path", { d: "M12 6.5c1.3 0 2.5.5 3.4 1.3l2.6-2.6A9 9 0 0 0 3.9 8.1l2.9 2.3C7.5 8.1 9.6 6.5 12 6.5z" }]
  ],
  "brand-cloud": [
    ["path", { d: "M6.5 19h11a4.5 4.5 0 0 0 .9-8.9A5.5 5.5 0 0 0 7.8 9.2 3.8 3.8 0 0 0 6.5 19z" }]
  ],
  "brand-proton": [
    ["path", { d: "M6 20V5h6.5a4.5 4.5 0 0 1 0 9H6" }]
  ],
  "brand-nodes": [
    ["circle", { cx: "6", cy: "7", r: "1.6", fill: "currentColor" }],
    ["circle", { cx: "12", cy: "7", r: "1.6", fill: "currentColor" }],
    ["circle", { cx: "18", cy: "7", r: "1.6", fill: "currentColor" }],
    ["circle", { cx: "9", cy: "13", r: "1.6", fill: "currentColor" }],
    ["circle", { cx: "15", cy: "13", r: "1.6", fill: "currentColor" }],
    ["circle", { cx: "12", cy: "18", r: "1.6", fill: "currentColor" }]
  ],
  "brand-apple": [
    ["path", { d: "M16.5 12.5c0-2.1 1.7-3.1 1.8-3.2a3.9 3.9 0 0 0-3.1-1.6c-1.3-.1-2.5.8-3.2.8-.7 0-1.7-.8-2.8-.8A4.1 4.1 0 0 0 5.7 10c-1.5 2.6-.4 6.5 1.1 8.6.7 1 1.6 2.2 2.7 2.1 1.1 0 1.5-.7 2.8-.7 1.3 0 1.7.7 2.8.7 1.2 0 1.9-1 2.6-2.1.8-1.2 1.2-2.4 1.2-2.5-.1-.1-2.4-.9-2.4-3.6z" }],
    ["path", { d: "M14 5.5A3.5 3.5 0 0 0 14.8 3a3.6 3.6 0 0 0-2.4 1.2 3.3 3.3 0 0 0-.8 2.4 2.9 2.9 0 0 0 2.4-1.1z" }]
  ],
  "brand-grid": [
    ["rect", { x: "4", y: "4", width: "7", height: "7" }],
    ["rect", { x: "13", y: "4", width: "7", height: "7" }],
    ["rect", { x: "4", y: "13", width: "7", height: "7" }],
    ["rect", { x: "13", y: "13", width: "7", height: "7" }]
  ],
  "brand-card": [
    ["rect", { x: "3", y: "5", width: "18", height: "14", rx: "2.5" }],
    ["line", { x1: "3", y1: "10", x2: "21", y2: "10" }]
  ],
  "brand-chat": [
    ["path", { d: "M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" }]
  ],
  "brand-spark": [
    ["path", { d: "M12 3l1.9 5.9L20 11l-6.1 2.1L12 19l-1.9-5.9L4 11l6.1-2.1z" }]
  ],
  "brand-mail": [
    ["rect", { x: "3", y: "5", width: "18", height: "14", rx: "2" }],
    ["polyline", { points: "3 7 12 13 21 7" }]
  ],
  "brand-box": [
    ["path", { d: "M12 3 4 7.5v9L12 21l8-4.5v-9L12 3z" }],
    ["polyline", { points: "4 7.5 12 12 20 7.5" }],
    ["line", { x1: "12", y1: "12", x2: "12", y2: "21" }]
  ]
};
function hashString(str) {
  let h = 2166136261;
  const s = String(str || "");
  for (let i = 0;i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}
function safeHttpUrl(raw) {
  if (!raw || typeof raw !== "string")
    return null;
  const trimmed = raw.trim();
  if (!trimmed)
    return null;
  try {
    const u = new URL(/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`);
    if (u.protocol === "http:" || u.protocol === "https:")
      return u;
  } catch {
    return null;
  }
  return null;
}
function extractHost(url) {
  const parsed = safeHttpUrl(url);
  if (parsed)
    return parsed.hostname.replace(/^www\./, "");
  return String(url || "").replace(/^[a-zA-Z]+:\/\//, "").split("/")[0];
}
function isInsecureHttp(parsedUrl) {
  if (!parsedUrl)
    return false;
  const h = parsedUrl.hostname.toLowerCase();
  return parsedUrl.protocol === "http:" && h !== "localhost" && h !== "127.0.0.1" && h !== "::1";
}
function getSquircleAvatarData(title, url, itemType = "login") {
  const host = extractHost(url || "");
  if (itemType === "login" && host) {
    const rule = BRAND_RULES.find((r) => r.match.test(host));
    if (rule) {
      return {
        initials: "",
        from: rule.from,
        to: rule.to,
        brandIcon: rule.icon,
        brandClass: "is-brand"
      };
    }
  }
  if (itemType && itemType !== "login" && CATEGORY_COLORS[itemType]) {
    const [from, to] = CATEGORY_COLORS[itemType];
    return { initials: "", from, to, brandIcon: null, brandClass: "" };
  }
  const cleanTitle = (title || host || "?").trim();
  const words = cleanTitle.split(/[\s._-]+/).filter(Boolean);
  let initials = "?";
  if (words.length >= 2) {
    initials = (words[0][0] + words[1][0]).toUpperCase();
  } else if (words.length === 1) {
    initials = words[0].slice(0, 2).toUpperCase();
  }
  const idx = hashString((host || cleanTitle).toLowerCase()) % AVATAR_PALETTE.length;
  const [from, to] = AVATAR_PALETTE[idx];
  return { initials, from, to, brandIcon: null, brandClass: "" };
}
function applyAvatar(node, title, url, itemType = "login") {
  if (!node)
    return;
  const data = getSquircleAvatarData(title, url, itemType);
  node.style.background = `linear-gradient(135deg, ${data.from}, ${data.to})`;
  if (data.brandIcon) {
    node.replaceChildren(inlineSvgIcon(data.brandIcon, "ico avatar-glyph"));
  } else {
    node.textContent = data.initials;
  }
}
function icon(name, className = "ico") {
  if (INLINE_ICONS[name]) {
    return inlineSvgIcon(name, className);
  }
  return svgEl("svg", { class: className, "aria-hidden": "true" }, svgEl("use", { href: `#ico-${name}` }));
}
function inlineSvgIcon(name, className = "ico") {
  const shapes = INLINE_ICONS[name];
  if (!shapes) {
    return svgEl("svg", { class: className, "aria-hidden": "true" }, svgEl("use", { href: `#ico-${name}` }));
  }
  return svgEl("svg", {
    class: className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.85",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true"
  }, ...shapes.map(([tag, attrs]) => svgEl(tag, attrs)));
}

// web/public/src/format.js
function classifyChar(ch) {
  if (/[0-9]/.test(ch))
    return "num";
  if (/[a-zA-Z]/.test(ch))
    return "alpha";
  return "sym";
}
function classifyEntry(entry, auditInfo = null) {
  const type = inferEntryType(entry);
  const meta = getCategoryMeta(type);
  const hasTotp = Boolean(auditInfo?.hasTotp || entry?.hasTotp);
  const hasPasskey = Boolean(auditInfo?.hasPasskey || entry?.hasPasskey);
  const hasPassword = Boolean(auditInfo?.hasPassword || entry?.hasPassword);
  return {
    type,
    label: meta.label,
    plural: meta.plural,
    icon: meta.icon,
    hasTotp,
    hasPasskey,
    hasPassword,
    isNote: type === "note"
  };
}
function createSquircleAvatar({ entry, auditInfo = null, sizeClass = "", id = null }) {
  const cls = classifyEntry(entry, auditInfo);
  const av = getSquircleAvatarData(entry?.title, entry?.url, cls.type);
  const box = el("div", {
    className: ["squircle-avatar", sizeClass, av.brandClass].filter(Boolean).join(" "),
    id,
    "aria-hidden": "true"
  });
  box.style.background = `linear-gradient(135deg, ${av.from}, ${av.to})`;
  box.dataset.hasCustomBg = "1";
  if (av.brandIcon) {
    box.appendChild(inlineSvgIcon(av.brandIcon, "ico avatar-glyph"));
  } else if (cls.type !== "login" || !entry?.url && !entry?.title) {
    box.appendChild(icon(cls.icon, "ico avatar-glyph"));
  } else {
    box.textContent = av.initials;
  }
  return box;
}
function totpUrgencyLevel(rem, period = 30) {
  const criticalThreshold = Math.max(4, Math.round(period * 0.17));
  const warnThreshold = Math.max(8, Math.round(period * 0.34));
  if (rem <= criticalThreshold)
    return "critical";
  if (rem <= warnThreshold)
    return "warn";
  return "ok";
}
function createTotpSvgRing({
  remaining,
  period = 30,
  size = 28,
  strokeWidth = 2.6,
  urgency = "ok"
}) {
  const p = Math.max(15, Number(period || 30));
  const rem = Math.max(0, Math.min(p, Number(remaining || 0)));
  const r = (size - strokeWidth) / 2;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ * (1 - rem / p);
  const center = size / 2;
  const track = svgEl("circle", {
    class: "totp-ring-track",
    cx: String(center),
    cy: String(center),
    r: String(r),
    fill: "none",
    "stroke-width": String(strokeWidth)
  });
  const prog = svgEl("circle", {
    class: `totp-ring-progress urgency-${urgency}`,
    cx: String(center),
    cy: String(center),
    r: String(r),
    fill: "none",
    "stroke-width": String(strokeWidth),
    "stroke-linecap": "round",
    "stroke-dasharray": circ.toFixed(2),
    "stroke-dashoffset": dashOffset.toFixed(2),
    transform: `rotate(-90 ${center} ${center})`
  });
  return svgEl("svg", {
    class: "totp-ring-svg",
    width: String(size),
    height: String(size),
    viewBox: `0 0 ${size} ${size}`,
    "aria-hidden": "true"
  }, track, prog);
}
function renderColoredPassword(container, pw) {
  const str = String(pw || "");
  const frag = document.createDocumentFragment();
  for (const ch of str) {
    const kind = classifyChar(ch);
    const cls = kind === "num" ? "pw-ch-num" : kind === "sym" ? "pw-ch-sym" : "pw-ch-alpha";
    frag.appendChild(el("span", { className: cls, textContent: ch }));
  }
  container.replaceChildren(frag);
}
function estimatePasswordStrength(pw) {
  const s = String(pw || "");
  if (!s)
    return { score: 0, tier: "empty", label: "Empty", entropyBits: 0 };
  let hasL = false;
  let hasU = false;
  let hasD = false;
  let hasS = false;
  const unique = new Set;
  for (const ch of s) {
    unique.add(ch);
    if (/[a-z]/.test(ch))
      hasL = true;
    else if (/[A-Z]/.test(ch))
      hasU = true;
    else if (/[0-9]/.test(ch))
      hasD = true;
    else
      hasS = true;
  }
  const pool = (hasL ? 26 : 0) + (hasU ? 26 : 0) + (hasD ? 10 : 0) + (hasS ? 32 : 0);
  const entropyBits = pool > 0 ? Math.round(s.length * Math.log2(pool)) : 0;
  let score = Math.min(100, Math.round(entropyBits / 92 * 100));
  if (s.length < 8)
    score = Math.min(score, 32);
  else if (s.length < 11)
    score = Math.min(score, 58);
  if (unique.size <= Math.max(2, Math.floor(s.length / 4))) {
    score = Math.max(10, score - 22);
  }
  let tier = "weak";
  let label = "Weak";
  if (score >= 88) {
    tier = "excellent";
    label = "Excellent";
  } else if (score >= 70) {
    tier = "strong";
    label = "Strong";
  } else if (score >= 48) {
    tier = "fair";
    label = "Fair";
  }
  return { score, tier, label, entropyBits };
}
function formatTotpCode(code) {
  const c = String(code || "").replace(/\s+/g, "");
  if (c.length === 8)
    return `${c.slice(0, 4)} ${c.slice(4)}`;
  if (c.length === 6)
    return `${c.slice(0, 3)} ${c.slice(3)}`;
  return c || "--- ---";
}
function computeTotpRemaining(period = 30, nowMs = Date.now()) {
  const p = Math.max(15, Number(period || 30));
  const sec = Math.floor(nowMs / 1000);
  return p - sec % p;
}
function formatRelativeDate(val) {
  if (!val)
    return "";
  let tsMs = 0;
  if (typeof val === "number") {
    tsMs = val > 1000000000000 ? val : val * 1000;
  } else {
    const num = Number(val);
    if (Number.isFinite(num) && num > 0)
      tsMs = num > 1000000000000 ? num : num * 1000;
    else {
      const parsed = Date.parse(String(val).replace(" ", "T") + (String(val).includes("Z") ? "" : "Z"));
      if (Number.isFinite(parsed))
        tsMs = parsed;
    }
  }
  if (!tsMs)
    return String(val);
  const diffSec = Math.round((Date.now() - tsMs) / 1000);
  if (diffSec < 60 && diffSec >= 0)
    return "Just now";
  if (diffSec < 3600 && diffSec >= 0)
    return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400 && diffSec >= 0)
    return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 86400 * 14 && diffSec >= 0)
    return `${Math.floor(diffSec / 86400)}d ago`;
  try {
    return new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric"
    }).format(new Date(tsMs));
  } catch {
    return new Date(tsMs).toISOString().slice(0, 10);
  }
}
function appendInlineMarkdown(parent, text) {
  const src = String(text || "");
  const tokenRe = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|\[[^\]\n]+\]\([^)\s]+\))/g;
  let lastIdx = 0;
  for (const m of src.matchAll(tokenRe)) {
    const idx = m.index ?? 0;
    if (idx > lastIdx) {
      parent.appendChild(document.createTextNode(src.slice(lastIdx, idx)));
    }
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      parent.appendChild(el("code", { textContent: tok.slice(1, -1) }));
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      parent.appendChild(el("strong", { textContent: tok.slice(2, -2) }));
    } else if (tok.startsWith("*") && tok.endsWith("*")) {
      parent.appendChild(el("em", { textContent: tok.slice(1, -1) }));
    } else if (tok.startsWith("[")) {
      const mid = tok.indexOf("](");
      const label = mid > 1 ? tok.slice(1, mid) : tok;
      const hrefRaw = mid > 1 ? tok.slice(mid + 2, -1) : "";
      let parsed = null;
      try {
        const u = new URL(hrefRaw);
        if (u.protocol === "https:" || u.protocol === "http:")
          parsed = u;
      } catch {}
      if (parsed) {
        parent.appendChild(el("a", {
          href: parsed.href,
          target: "_blank",
          rel: "noopener noreferrer",
          textContent: label
        }));
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
    }
    lastIdx = idx + tok.length;
  }
  if (lastIdx < src.length) {
    parent.appendChild(document.createTextNode(src.slice(lastIdx)));
  }
}
function renderSafeMarkdown(container, rawText) {
  if (!container)
    return;
  const text = String(rawText || "").replace(/\r\n?/g, `
`);
  if (!text.trim()) {
    container.replaceChildren(el("p", { className: "muted", textContent: "(empty)" }));
    return;
  }
  const frag = document.createDocumentFragment();
  const lines = text.split(`
`);
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }
    if (line.trimStart().startsWith("```")) {
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length)
        i++;
      frag.appendChild(el("pre", null, el("code", { textContent: codeLines.join(`
`) })));
      continue;
    }
    if (/^\s*(?:---|\*\*\*|___)\s*$/.test(line)) {
      frag.appendChild(el("hr"));
      i++;
      continue;
    }
    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const tag = `h${Math.min(4, hMatch[1].length)}`;
      const h = el(tag);
      appendInlineMarkdown(h, hMatch[2].trim());
      frag.appendChild(h);
      i++;
      continue;
    }
    if (line.trimStart().startsWith(">")) {
      const bqLines = [];
      while (i < lines.length && lines[i].trimStart().startsWith(">")) {
        bqLines.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      const bq = el("blockquote");
      appendInlineMarkdown(bq, bqLines.join(" "));
      frag.appendChild(bq);
      continue;
    }
    if (/^\s*[-*+]\s+/.test(line)) {
      const ul = el("ul");
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        const li = el("li");
        appendInlineMarkdown(li, lines[i].replace(/^\s*[-*+]\s+/, ""));
        ul.appendChild(li);
        i++;
      }
      frag.appendChild(ul);
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const ol = el("ol");
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const li = el("li");
        appendInlineMarkdown(li, lines[i].replace(/^\s*\d+\.\s+/, ""));
        ol.appendChild(li);
        i++;
      }
      frag.appendChild(ol);
      continue;
    }
    const paraLines = [];
    while (i < lines.length && lines[i].trim() && !lines[i].trimStart().startsWith("```") && !/^\s*(?:---|\*\*\*|___)\s*$/.test(lines[i]) && !/^#{1,4}\s+/.test(lines[i]) && !lines[i].trimStart().startsWith(">") && !/^\s*[-*+]\s+/.test(lines[i]) && !/^\s*\d+\.\s+/.test(lines[i])) {
      paraLines.push(lines[i]);
      i++;
    }
    const p = el("p");
    paraLines.forEach((pl, idx) => {
      if (idx > 0)
        p.appendChild(el("br"));
      appendInlineMarkdown(p, pl);
    });
    frag.appendChild(p);
  }
  container.replaceChildren(frag);
}

// web/public/src/qr.js
var QR_M_SPECS = [
  [1, 16, 10, 1, 16, 0, 0, []],
  [2, 28, 16, 1, 28, 0, 0, [6, 18]],
  [3, 44, 26, 1, 44, 0, 0, [6, 22]],
  [4, 64, 18, 2, 32, 0, 0, [6, 26]],
  [5, 86, 24, 2, 43, 0, 0, [6, 30]],
  [6, 108, 16, 4, 27, 0, 0, [6, 34]],
  [7, 124, 18, 4, 31, 0, 0, [6, 22, 38]],
  [8, 154, 22, 2, 38, 2, 39, [6, 24, 42]],
  [9, 182, 22, 3, 36, 2, 37, [6, 26, 46]],
  [10, 216, 26, 4, 43, 1, 44, [6, 28, 50]]
];
var REMAINDER_BITS = [0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0];
var GF_EXP = new Uint8Array(512);
var GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0;i < 255; i++) {
    GF_EXP[i] = x;
    GF_EXP[i + 255] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 256)
      x ^= 285;
  }
})();
function gfMul(a, b) {
  if (a === 0 || b === 0)
    return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}
function rsGeneratorPoly(ecLen) {
  let poly = [1];
  for (let i = 0;i < ecLen; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0;j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}
function rsComputeEc(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const work = new Uint8Array(data.length + ecLen);
  work.set(data, 0);
  for (let i = 0;i < data.length; i++) {
    const coef = work[i];
    if (coef !== 0) {
      for (let j = 1;j < gen.length; j++) {
        work[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return work.slice(data.length);
}
function buildBitStream(bytes, spec) {
  const [, totalData] = spec;
  const ver = spec[0];
  const charCountBits = ver <= 9 ? 8 : 16;
  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1;i >= 0; i--)
      bits.push(val >>> i & 1);
  };
  pushBits(4, 4);
  pushBits(bytes.length, charCountBits);
  for (const b of bytes)
    pushBits(b, 8);
  const capBits = totalData * 8;
  const term = Math.min(4, capBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0)
    bits.push(0);
  const out = new Uint8Array(totalData);
  let byteIdx = 0;
  for (let i = 0;i < bits.length; i += 8) {
    let v = 0;
    for (let b = 0;b < 8; b++)
      v = v << 1 | bits[i + b];
    out[byteIdx++] = v;
  }
  const padBytes = [236, 17];
  let padIdx = 0;
  while (byteIdx < totalData) {
    out[byteIdx++] = padBytes[padIdx];
    padIdx ^= 1;
  }
  return out;
}
function interleaveCodewords(dataBytes, spec) {
  const [ver, , ecLen, g1B, g1D, g2B, g2D] = spec;
  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  for (let i = 0;i < g1B; i++) {
    const blk = dataBytes.slice(off, off + g1D);
    off += g1D;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecLen));
  }
  for (let i = 0;i < g2B; i++) {
    const blk = dataBytes.slice(off, off + g2D);
    off += g2D;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecLen));
  }
  const outBits = [];
  const maxD = Math.max(g1D, g2D);
  const pushByte = (byte) => {
    for (let b = 7;b >= 0; b--)
      outBits.push(byte >>> b & 1);
  };
  for (let i = 0;i < maxD; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length)
        pushByte(blk[i]);
    }
  }
  for (let i = 0;i < ecLen; i++) {
    for (const blk of ecBlocks)
      pushByte(blk[i]);
  }
  const rem = REMAINDER_BITS[ver] || 0;
  for (let i = 0;i < rem; i++)
    outBits.push(0);
  return outBits;
}
function computeFormatBits(mask) {
  const data = mask & 7;
  let rem = data << 10;
  const gen = 1335;
  for (let i = 14;i >= 10; i--) {
    if (rem >>> i & 1)
      rem ^= gen << i - 10;
  }
  return (data << 10 | rem) ^ 21522;
}
function computeVersionBits(ver) {
  if (ver < 7)
    return 0;
  let rem = ver << 12;
  const gen = 7973;
  for (let i = 17;i >= 12; i--) {
    if (rem >>> i & 1)
      rem ^= gen << i - 12;
  }
  return ver << 12 | rem;
}
function createMatrix(ver, alignCenters) {
  const size = ver * 4 + 17;
  const mod = Array.from({ length: size }, () => new Int8Array(size));
  const fixed = Array.from({ length: size }, () => new Uint8Array(size));
  const setFixed = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size)
      return;
    mod[r][c] = dark ? 1 : -1;
    fixed[r][c] = 1;
  };
  const placeFinder = (r0, c0) => {
    for (let r = -1;r <= 7; r++) {
      for (let c = -1;c <= 7; c++) {
        const rr = r0 + r;
        const cc = c0 + c;
        if (rr < 0 || cc < 0 || rr >= size || cc >= size)
          continue;
        const onOuter = r === -1 || r === 7 || c === -1 || c === 7;
        const dark = !onOuter && (r === 0 || r === 6 || c === 0 || c === 6 || r >= 2 && r <= 4 && c >= 2 && c <= 4);
        setFixed(rr, cc, dark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);
  for (const r of alignCenters) {
    for (const c of alignCenters) {
      if (r < 9 && c < 9 || r < 9 && c >= size - 8 || r >= size - 8 && c < 9)
        continue;
      for (let dr = -2;dr <= 2; dr++) {
        for (let dc = -2;dc <= 2; dc++) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || dr === 0 && dc === 0;
          setFixed(r + dr, c + dc, dark);
        }
      }
    }
  }
  for (let i = 8;i < size - 8; i++) {
    if (!fixed[6][i])
      setFixed(6, i, i % 2 === 0);
    if (!fixed[i][6])
      setFixed(i, 6, i % 2 === 0);
  }
  setFixed(size - 8, 8, true);
  for (let i = 0;i < 9; i++) {
    if (!fixed[8][i])
      setFixed(8, i, false);
    if (!fixed[i][8])
      setFixed(i, 8, false);
  }
  for (let i = 0;i < 8; i++) {
    if (!fixed[8][size - 1 - i])
      setFixed(8, size - 1 - i, false);
  }
  for (let i = 0;i < 7; i++) {
    if (!fixed[size - 1 - i][8])
      setFixed(size - 1 - i, 8, false);
  }
  if (ver >= 7) {
    const vbits = computeVersionBits(ver);
    for (let i = 0;i < 18; i++) {
      const dark = Boolean(vbits >>> i & 1);
      const r = Math.floor(i / 3);
      const c = size - 11 + i % 3;
      setFixed(r, c, dark);
      setFixed(c, r, dark);
    }
  }
  return { size, mod, fixed, setFixed };
}
var MASK_FNS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => r * c % 2 + r * c % 3 === 0,
  (r, c) => (r * c % 2 + r * c % 3) % 2 === 0,
  (r, c) => ((r + c) % 2 + r * c % 3) % 2 === 0
];
function applyDataAndMask(size, baseMod, fixed, bits, maskIdx) {
  const mat = baseMod.map((row) => new Int8Array(row));
  const maskFn = MASK_FNS[maskIdx];
  let idx = 0;
  let dir = -1;
  for (let col = size - 1;col > 0; col -= 2) {
    if (col === 6)
      col--;
    for (let step = 0;step < size; step++) {
      const r = dir === -1 ? size - 1 - step : step;
      for (let dc = 0;dc < 2; dc++) {
        const c = col - dc;
        if (fixed[r][c])
          continue;
        const bit = idx < bits.length ? bits[idx++] : 0;
        const masked = bit ^ (maskFn(r, c) ? 1 : 0);
        mat[r][c] = masked ? 1 : -1;
      }
    }
    dir = -dir;
  }
  const fmt = computeFormatBits(maskIdx);
  for (let i = 0;i <= 5; i++) {
    const bit = fmt >>> 14 - i & 1 ? 1 : -1;
    mat[8][i] = bit;
    mat[size - 1 - i][8] = bit;
  }
  mat[8][7] = fmt >>> 8 & 1 ? 1 : -1;
  mat[8][8] = fmt >>> 7 & 1 ? 1 : -1;
  mat[7][8] = fmt >>> 6 & 1 ? 1 : -1;
  for (let i = 0;i <= 5; i++)
    mat[5 - i][8] = fmt >>> 5 - i & 1 ? 1 : -1;
  for (let i = 0;i <= 7; i++)
    mat[8][size - 8 + i] = fmt >>> 7 - i & 1 ? 1 : -1;
  mat[size - 7][8] = fmt >>> 8 & 1 ? 1 : -1;
  return mat;
}
function penaltyScore(mat, size) {
  let score = 0;
  for (let r = 0;r < size; r++) {
    let runLen = 1;
    let runCol = 1;
    for (let i = 1;i < size; i++) {
      if (mat[r][i] === mat[r][i - 1])
        runLen++;
      else {
        if (runLen >= 5)
          score += 3 + (runLen - 5);
        runLen = 1;
      }
      if (mat[i][r] === mat[i - 1][r])
        runCol++;
      else {
        if (runCol >= 5)
          score += 3 + (runCol - 5);
        runCol = 1;
      }
    }
    if (runLen >= 5)
      score += 3 + (runLen - 5);
    if (runCol >= 5)
      score += 3 + (runCol - 5);
  }
  for (let r = 0;r < size - 1; r++) {
    for (let c = 0;c < size - 1; c++) {
      const v = mat[r][c];
      if (mat[r][c + 1] === v && mat[r + 1][c] === v && mat[r + 1][c + 1] === v)
        score += 3;
    }
  }
  let darkCount = 0;
  for (let r = 0;r < size; r++) {
    for (let c = 0;c < size; c++) {
      if (mat[r][c] === 1)
        darkCount++;
    }
  }
  const pct = darkCount * 100 / (size * size);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}
function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  const spec = QR_M_SPECS.find(([, totalData, , , , , ,], idx) => {
    const ver = idx + 1;
    const hdrBits = 4 + (ver <= 9 ? 8 : 16);
    const maxBytes = Math.floor((totalData * 8 - hdrBits) / 8);
    return bytes.length <= maxBytes;
  });
  if (!spec)
    return null;
  const [ver, , , , , , , align] = spec;
  const codewords = buildBitStream(bytes, spec);
  const bits = interleaveCodewords(codewords, spec);
  const { size, mod, fixed } = createMatrix(ver, align);
  let bestMat = null;
  let bestScore = Infinity;
  for (let mask = 0;mask < 8; mask++) {
    const cand = applyDataAndMask(size, mod, fixed, bits, mask);
    const sc = penaltyScore(cand, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMat = cand;
    }
  }
  return { size, matrix: bestMat };
}
function createQrSvg(text, { pixelSize = 180, label = "2FA Setup QR Code" } = {}) {
  const qr = encodeQrMatrix(text);
  if (!qr)
    return null;
  const quiet = 3;
  const dim = qr.size + quiet * 2;
  const paths = [];
  for (let r = 0;r < qr.size; r++) {
    let runStart = -1;
    for (let c = 0;c <= qr.size; c++) {
      const dark = c < qr.size && qr.matrix[r][c] === 1;
      if (dark && runStart === -1) {
        runStart = c;
      } else if (!dark && runStart !== -1) {
        paths.push(`M${runStart + quiet},${r + quiet}h${c - runStart}v1h-${c - runStart}z`);
        runStart = -1;
      }
    }
  }
  const svg = svgEl("svg", {
    class: "qr-svg",
    width: String(pixelSize),
    height: String(pixelSize),
    viewBox: `0 0 ${dim} ${dim}`,
    role: "img",
    "aria-label": label,
    shapeRendering: "crispEdges"
  });
  svg.append(svgEl("rect", { width: String(dim), height: String(dim), fill: "#ffffff" }), svgEl("path", { d: paths.join(""), fill: "#0b101b" }));
  return svg;
}

// web/public/src/state.js
function loadIdlePreference() {
  try {
    const raw = localStorage.getItem("lockfast-idle-sec");
    if (raw == null)
      return 900;
    const num = Number(raw);
    return Number.isFinite(num) && num >= 0 ? num : 900;
  } catch {
    return 900;
  }
}
function saveIdlePreference(sec) {
  try {
    localStorage.setItem("lockfast-idle-sec", String(sec));
  } catch {}
}
function loadStoredTheme() {
  try {
    const val = localStorage.getItem("lockfast-theme");
    return val === "light" || val === "dark" || val === "auto" ? val : "auto";
  } catch {
    return "auto";
  }
}
function loadDensity() {
  try {
    return localStorage.getItem("lockfast-density") === "compact" ? "compact" : "cozy";
  } catch {
    return "cozy";
  }
}
function saveDensity(density) {
  try {
    localStorage.setItem("lockfast-density", density === "compact" ? "compact" : "cozy");
  } catch {}
}
function loadCollapsedSections() {
  try {
    const raw = localStorage.getItem("lockfast-sidebar-collapsed");
    if (!raw)
      return new Set;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set;
  } catch {
    return new Set;
  }
}
function saveCollapsedSections(collapsed) {
  try {
    localStorage.setItem("lockfast-sidebar-collapsed", JSON.stringify([...collapsed]));
  } catch {}
}
function loadCollapsedTags() {
  try {
    const raw = localStorage.getItem("lockfast-collapsed-tags");
    if (!raw)
      return new Set;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set;
  } catch {
    return new Set;
  }
}
function saveCollapsedTags(collapsed) {
  try {
    localStorage.setItem("lockfast-collapsed-tags", JSON.stringify([...collapsed]));
  } catch {}
}
function consumeLegacyLocalFavorites() {
  const ids = [];
  try {
    const raw = localStorage.getItem("lockfast-favorites");
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const n of parsed) {
          if (Number.isInteger(n) && n > 0)
            ids.push(n);
        }
      }
    }
    localStorage.removeItem("lockfast-favorites");
    localStorage.removeItem("lockfast-modified-ts");
  } catch {}
  return ids;
}
var VALID_SORT_MODES = new Set(["title", "username", "modified", "strength", "recent"]);
function normalizeSortBy(val) {
  const v = String(val || "title");
  return VALID_SORT_MODES.has(v) ? v : "title";
}
function loadSortBy() {
  try {
    return normalizeSortBy(localStorage.getItem("lockfast-sort-by") || "title");
  } catch {
    return "title";
  }
}
function saveSortBy(sortBy) {
  try {
    localStorage.setItem("lockfast-sort-by", normalizeSortBy(sortBy));
  } catch {}
}
function loadSortDir() {
  try {
    return localStorage.getItem("lockfast-sort-dir") === "desc" ? "desc" : "asc";
  } catch {
    return "asc";
  }
}
function saveSortDir(dir) {
  try {
    localStorage.setItem("lockfast-sort-dir", dir === "desc" ? "desc" : "asc");
  } catch {}
}
function entryKey(entryOrId, vaultUuid = "") {
  if (entryOrId && typeof entryOrId === "object") {
    const vu = entryOrId.vaultUuid || vaultUuid || "";
    return vu ? `${vu}:${entryOrId.id}` : String(entryOrId.id);
  }
  return vaultUuid ? `${vaultUuid}:${entryOrId}` : String(entryOrId);
}
var initialState = {
  status: null,
  unlocked: false,
  initialized: false,
  activeVault: "",
  activeVaultUuid: "",
  registryStatus: "ok",
  registryError: "",
  namespaces: [],
  vaults: [],
  collections: [],
  selection: { type: "vault", targetId: "", activeVaultUuid: "" },
  activeNamespaceId: "all",
  scopeSummary: null,
  journal: [],
  prefs: {},
  entries: [],
  filteredEntries: [],
  audit: null,
  auditMap: new Map,
  selectedId: null,
  selectedVaultUuid: "",
  selectedKey: null,
  selectedIds: new Set,
  inspectedEntry: null,
  composerOpen: false,
  composerMode: "create",
  activeNav: "all",
  searchQuery: "",
  sortBy: loadSortBy(),
  sortDir: loadSortDir(),
  inspectorTab: "details",
  watchtowerFilter: "all",
  totpItems: [],
  keyslots: [],
  collapsedSections: loadCollapsedSections(),
  collapsedTags: loadCollapsedTags(),
  lastUsedFolder: "",
  theme: loadStoredTheme(),
  density: loadDensity(),
  idleTimeoutSec: loadIdlePreference(),
  lastActivityAt: Date.now(),
  sidebarOpen: false,
  paletteOpen: false
};
var state = initialState;
var subscribers = new Set;
function getState() {
  return state;
}
function setState(patchOrUpdater) {
  const prev = state;
  const patch = typeof patchOrUpdater === "function" ? patchOrUpdater(prev) : patchOrUpdater;
  if (!patch || typeof patch !== "object")
    return state;
  const changedKeys = new Set;
  const next = { ...prev };
  for (const [k, v] of Object.entries(patch)) {
    if (!Object.is(prev[k], v)) {
      next[k] = v;
      changedKeys.add(k);
    }
  }
  if (changedKeys.size === 0)
    return state;
  state = next;
  for (const sub of subscribers) {
    if (!sub.keys || sub.keys.some((k) => changedKeys.has(k))) {
      sub.fn(state, prev, changedKeys);
    }
  }
  return state;
}

// web/public/src/views/command-palette.js
function fuzzyScore(query, target) {
  const q = (query || "").trim().toLowerCase();
  if (!q)
    return 10;
  const t = (target || "").toLowerCase();
  if (!t)
    return 0;
  if (t.startsWith(q))
    return 100;
  const idx = t.indexOf(q);
  if (idx >= 0)
    return 60 - Math.min(30, idx);
  let qi = 0;
  for (let i = 0;i < t.length && qi < q.length; i++) {
    if (t[i] === q[qi])
      qi++;
  }
  return qi === q.length ? 25 : 0;
}
function initQuickAccess({
  dialog,
  getEntries,
  getAuditMap,
  getTotpMap,
  isUnlocked,
  onSelectEntry,
  onCopyEntryField,
  onAction,
  onClose
}) {
  let activeTab = "all";
  let activeIndex = 0;
  let visibleResults = [];
  const input = el("input", {
    id: "palette-input",
    type: "search",
    placeholder: "Search items, type > for commands, fav:, 2fa:, or tag:…",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    role: "combobox",
    "aria-autocomplete": "list",
    "aria-controls": "palette-results",
    "aria-expanded": "true"
  });
  const tabsWrap = el("div", { className: "qa-tabs", role: "tablist", "aria-label": "Quick Access filter" });
  const resultsList = el("div", { id: "palette-results", className: "palette-results", role: "listbox", "aria-label": "Quick Access results" });
  const tabDefs = [
    ["all", "All Items"],
    ["totp", "2FA Codes"],
    ["commands", "Commands"]
  ];
  const tabBtns = new Map;
  for (const [key, label] of tabDefs) {
    const btn = el("button", {
      type: "button",
      role: "tab",
      className: `qa-tab${activeTab === key ? " active" : ""}`,
      "aria-selected": activeTab === key ? "true" : "false",
      textContent: label,
      onClick: () => {
        activeTab = key;
        refresh();
        input.focus();
      }
    });
    tabBtns.set(key, btn);
    tabsWrap.appendChild(btn);
  }
  function buildCommandsList() {
    const unlocked = isUnlocked();
    const list = [
      { id: "cmd-theme", title: "Toggle Light / Dark Theme", sub: "Appearance · Cycles Light / Dark / System", icon: "settings", run: () => onAction("toggle-theme") },
      { id: "cmd-gen", title: "Open Password & Passphrase Generator", sub: "Tools · Generate random passwords, passphrases, or PINs", icon: "dice", run: () => onAction("open-generator") },
      { id: "cmd-help", title: "Keyboard Shortcuts", sub: "Help · View single-key and palette shortcuts", icon: "bolt", run: () => onAction("open-help") }
    ];
    if (unlocked) {
      list.unshift({ id: "cmd-new-login", title: "New Login Item", sub: "Create login · Shortcut: a", icon: "plus", run: () => onAction("new-login") }, { id: "cmd-new-note", title: "New Secure Note", sub: "Create multi-line encrypted note", icon: "note", run: () => onAction("new-note") }, { id: "cmd-wt", title: "Open Watchtower Security Audit", sub: "Check weak, reused, stale passwords & 2FA", icon: "shield", run: () => onAction("open-watchtower") }, { id: "cmd-2fa", title: "Open 2FA Verification Codes", sub: "View live authenticator codes", icon: "clock", run: () => onAction("open-totp") }, { id: "cmd-transfer", title: "Import or Export Vault (.1pux, CSV, Bitwarden, Proton)", sub: "Backup & cross-platform migration", icon: "transfer", run: () => onAction("open-transfer") }, { id: "cmd-emergency", title: "Emergency Recovery Kit & Shamir Keyslots", sub: "Manage GF(2⁸) shares or rotate DEK", icon: "lifebuoy", run: () => onAction("open-emergency") }, { id: "cmd-settings", title: "Vault Settings & Master Password", sub: "Theme, density, idle lock, diagnostics", icon: "settings", run: () => onAction("open-settings") }, { id: "cmd-lock", title: "Lock Vault Immediately", sub: "Wipe DEK from lockfast-agent & clear UI · Shortcut: L", icon: "lock", run: () => onAction("lock-vault") });
    }
    return list;
  }
  function computeResults() {
    const raw = input.value.trim();
    const isCmdPrefix = raw.startsWith(">");
    const cleanQ = isCmdPrefix ? raw.slice(1).trim() : raw;
    const lowerQ = cleanQ.toLowerCase();
    if (activeTab === "commands" || isCmdPrefix) {
      return buildCommandsList().map((c) => ({ kind: "command", score: fuzzyScore(cleanQ, `${c.title} ${c.sub}`), data: c })).filter((x) => x.score > 0).sort((a, b) => b.score - a.score);
    }
    if (!isUnlocked()) {
      return buildCommandsList().map((c) => ({ kind: "command", score: fuzzyScore(cleanQ, `${c.title} ${c.sub}`), data: c })).filter((x) => x.score > 0);
    }
    let entries = (getEntries() || []).filter((e) => !e.trashedAt && !e.archived);
    const auditMap = getAuditMap();
    const totpMap = getTotpMap();
    let effectiveQ = lowerQ;
    if (lowerQ.startsWith("fav:")) {
      entries = entries.filter((e) => e.favorite);
      effectiveQ = lowerQ.slice(4).trim();
    } else if (lowerQ.startsWith("2fa:") || activeTab === "totp") {
      entries = entries.filter((e) => auditMap?.get(entryKey(e))?.hasTotp || totpMap?.has(entryKey(e)) || auditMap?.get(e.id)?.hasTotp || totpMap?.has(e.id));
      if (lowerQ.startsWith("2fa:"))
        effectiveQ = lowerQ.slice(4).trim();
    } else if (lowerQ.startsWith("tag:")) {
      const t = lowerQ.slice(4).trim();
      entries = entries.filter((e) => Array.isArray(e.tags) && e.tags.some((tg) => tg.toLowerCase().includes(t)));
      effectiveQ = "";
    } else if (lowerQ.startsWith("folder:")) {
      const f = lowerQ.slice(7).trim();
      entries = entries.filter((e) => (e.folder || "").toLowerCase().includes(f));
      effectiveQ = "";
    }
    const out = entries.map((e) => {
      const hay = `${e.title || ""} ${e.username || ""} ${e.url || ""} ${e.folder || ""} ${(e.tags || []).join(" ")}`;
      const score = effectiveQ ? fuzzyScore(effectiveQ, hay) + (e.favorite ? 8 : 0) : e.favorite ? 30 : 10;
      return { kind: "entry", score, data: e };
    }).filter((x) => x.score > 0).sort((a, b) => b.score - a.score).slice(0, 32);
    if (cleanQ && out.length < 6) {
      const cmdMatches = buildCommandsList().map((c) => ({ kind: "command", score: fuzzyScore(cleanQ, c.title) - 10, data: c })).filter((x) => x.score > 10);
      out.push(...cmdMatches.slice(0, 4));
    }
    return out;
  }
  function renderResults() {
    clear(resultsList);
    if (visibleResults.length === 0) {
      resultsList.appendChild(el("div", { className: "palette-empty muted", textContent: "No matching vault entries or commands." }));
      input.removeAttribute("aria-activedescendant");
      return;
    }
    activeIndex = Math.max(0, Math.min(activeIndex, visibleResults.length - 1));
    const totpMap = getTotpMap();
    const auditMap = getAuditMap();
    visibleResults.forEach((item, idx) => {
      const isSelected = idx === activeIndex;
      const optId = `qa-opt-${idx}`;
      if (isSelected)
        input.setAttribute("aria-activedescendant", optId);
      if (item.kind === "command") {
        const cmd = item.data;
        resultsList.appendChild(el("div", {
          id: optId,
          role: "option",
          tabindex: "-1",
          className: `palette-row${isSelected ? " active" : ""}`,
          "aria-selected": isSelected ? "true" : "false",
          onClick: () => runResult(item)
        }, el("div", { className: "palette-cmd-icon" }, icon(cmd.icon, "ico ico-sm")), el("div", { className: "palette-row-body" }, el("strong", { textContent: cmd.title }), el("span", { className: "muted", textContent: cmd.sub })), el("span", { className: "palette-type-tag", textContent: "Command" })));
        return;
      }
      const entry = item.data;
      const k = entryKey(entry);
      const totp = totpMap?.get(k) || totpMap?.get(entry.id);
      const aud = auditMap?.get(k) || auditMap?.get(entry.id);
      const copyActions = [];
      if (entry.username) {
        copyActions.push(el("button", {
          type: "button",
          className: "qa-quick-btn",
          tabindex: -1,
          title: "Copy Username",
          onClick: (e) => {
            e.stopPropagation();
            onCopyEntryField(entry.id, "username", entry);
            close();
          }
        }, "User"));
      }
      if (aud?.hasPassword) {
        copyActions.push(el("button", {
          type: "button",
          className: "qa-quick-btn qa-primary",
          tabindex: -1,
          title: "Copy Password",
          onClick: (e) => {
            e.stopPropagation();
            onCopyEntryField(entry.id, "password", entry);
            close();
          }
        }, "Pass"));
      }
      if (totp) {
        copyActions.push(el("button", {
          type: "button",
          className: "qa-quick-btn qa-totp",
          tabindex: -1,
          title: "Copy 2FA Code",
          textContent: formatTotpCode(totp.totpCode),
          onClick: (e) => {
            e.stopPropagation();
            onCopyEntryField(entry.id, "totp", entry);
            close();
          }
        }));
      }
      resultsList.appendChild(el("div", {
        id: optId,
        role: "option",
        tabindex: "-1",
        className: `palette-row${isSelected ? " active" : ""}`,
        "aria-selected": isSelected ? "true" : "false",
        onClick: () => runResult(item)
      }, createSquircleAvatar({ entry, auditInfo: aud }), el("div", { className: "palette-row-body" }, el("strong", { textContent: entry.title || "Untitled" }), el("span", { className: "muted", textContent: entry.username || entry.url || entry.folder || "Vault Item" })), copyActions.length > 0 ? el("div", { className: "qa-row-actions" }, ...copyActions) : null));
    });
  }
  function runResult(item) {
    close();
    if (!item)
      return;
    if (item.kind === "command") {
      item.data.run();
    } else if (activeTab === "totp" || input.value.trim().toLowerCase().startsWith("2fa:")) {
      onCopyEntryField(item.data.id, "totp", item.data);
    } else {
      onSelectEntry(item.data);
    }
  }
  function refresh() {
    for (const [k, btn] of tabBtns) {
      const sel = activeTab === k;
      btn.classList.toggle("active", sel);
      btn.setAttribute("aria-selected", sel ? "true" : "false");
    }
    visibleResults = computeResults();
    renderResults();
  }
  input.addEventListener("input", () => {
    activeIndex = 0;
    refresh();
  });
  dialog.addEventListener("keydown", (e) => {
    if (e.isComposing)
      return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (visibleResults.length > 0) {
        activeIndex = (activeIndex + 1) % visibleResults.length;
        renderResults();
        resultsList.children[activeIndex]?.scrollIntoView({ block: "nearest" });
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (visibleResults.length > 0) {
        activeIndex = (activeIndex - 1 + visibleResults.length) % visibleResults.length;
        renderResults();
        resultsList.children[activeIndex]?.scrollIntoView({ block: "nearest" });
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (visibleResults[activeIndex]) {
        runResult(visibleResults[activeIndex]);
      }
    }
  });
  clear(dialog);
  mount(dialog, el("div", { className: "palette-shell" }, el("h1", { id: "palette-title", className: "visually-hidden", textContent: "Quick Access Command Palette" }), el("div", { className: "palette-search-row" }, icon("search", "ico ico-sm"), input), tabsWrap, resultsList, el("div", { className: "palette-footer muted" }, el("span", null, el("kbd", null, "↑ ↓"), " Navigate"), el("span", null, el("kbd", null, "Enter"), " Open"), el("span", null, el("kbd", null, ">"), " Commands"), el("span", null, el("kbd", null, "2fa:"), " Quick 2FA"), el("span", null, el("kbd", null, "Esc"), " Close"))));
  function open(initialMode = "all") {
    activeTab = initialMode;
    input.value = "";
    activeIndex = 0;
    refresh();
    if (!dialog.open)
      dialog.showModal();
    requestAnimationFrame(() => input.focus());
  }
  function close() {
    if (dialog.open)
      dialog.close();
    onClose?.();
  }
  dialog.addEventListener("close", () => {
    onClose?.();
  });
  return { open, close, refresh };
}

// web/public/src/views/editor.js
var FIELD_TYPE_LABELS = {
  text: "Text",
  concealed: "Concealed",
  url: "URL",
  totp: "One-time password",
  email: "Email",
  date: "Date",
  monthYear: "Month and year",
  phone: "Phone",
  address: "Address",
  sshKey: "SSH private key",
  reference: "Reference"
};
function createSectionRowUI(sectionData, onChangeCallback, availableEntries = []) {
  const titleInput = el("input", {
    type: "text",
    className: "section-title-input",
    maxlength: String(CANONICAL_LIMITS.sectionTitle || 256),
    value: sectionData.title || "Details",
    placeholder: "Section name (e.g. Recovery, Card)"
  });
  const fieldsList = el("div", { className: "composer-sec-fields" });
  function addFieldRow(fld = { label: "", type: "text", value: "" }) {
    const labelIn = el("input", {
      type: "text",
      className: "fld-label-input",
      maxlength: String(CANONICAL_LIMITS.fieldLabel || 256),
      value: fld.label || "",
      placeholder: "Field name"
    });
    const typeSel = el("select", { className: "fld-type-select", "aria-label": "Field type" }, ...FIELD_TYPES.map((value) => el("option", { value, textContent: FIELD_TYPE_LABELS[value] || value })));
    typeSel.value = FIELD_TYPES.includes(fld.type) ? fld.type : "text";
    let secretVisible = false;
    const isSecretType = (t) => t === "concealed" || t === "totp" || t === "sshKey";
    function buildValueControl(typeId, val) {
      const multi = typeId === "sshKey" || typeId === "address" || String(val || "").includes(`
`);
      if (multi) {
        const ta = el("textarea", {
          className: `fld-value-input fld-value-textarea${typeId === "sshKey" ? " mono-text" : ""}${typeId === "sshKey" && !secretVisible ? " is-secret-blur" : ""}`,
          rows: typeId === "sshKey" ? "3" : "2",
          maxlength: String(CANONICAL_LIMITS.fieldValue || 8192),
          placeholder: typeId === "sshKey" ? "-----BEGIN OPENSSH PRIVATE KEY-----" : typeId === "address" ? "Street, City, Region, Postal Code, Country" : "Value",
          autocomplete: typeId === "address" ? "street-address" : "off",
          spellcheck: typeId === "sshKey" ? "false" : "true"
        });
        ta.value = val || "";
        return ta;
      }
      const inputTypeMap = {
        email: "email",
        phone: "tel",
        url: "url",
        date: !val || /^\d{4}-\d{2}-\d{2}$/.test(String(val)) ? "date" : "text"
      };
      const resolvedType = !secretVisible && ["concealed", "totp"].includes(typeId) ? "password" : inputTypeMap[typeId] || "text";
      const placeholderMap = {
        monthYear: "MM/YYYY",
        date: "YYYY-MM-DD",
        email: "name@example.com",
        phone: "+1 555 0100",
        url: "https://example.com",
        reference: "Item UUID or choose from list",
        totp: "otpauth:// or Base32 secret"
      };
      const inputModeMap = {
        email: "email",
        phone: "tel",
        url: "url",
        monthYear: "numeric"
      };
      return el("input", {
        type: resolvedType,
        className: `fld-value-input${typeId === "sshKey" || typeId === "totp" || typeId === "reference" ? " mono-text" : ""}`,
        maxlength: String(CANONICAL_LIMITS.fieldValue || 8192),
        value: val || "",
        placeholder: placeholderMap[typeId] || "Value",
        inputmode: inputModeMap[typeId] || null,
        pattern: typeId === "monthYear" ? "^(0[1-9]|1[0-2])/[0-9]{4}$" : null,
        autocomplete: typeId === "concealed" ? "new-password" : "off",
        autocorrect: typeId === "email" || typeId === "url" || typeId === "reference" ? "off" : null,
        autocapitalize: typeId === "email" || typeId === "url" || typeId === "reference" ? "none" : null,
        spellcheck: typeId === "email" || typeId === "url" || typeId === "reference" || typeId === "totp" ? "false" : null
      });
    }
    let valInput = buildValueControl(typeSel.value, fld.value || "");
    const valWrap = el("div", { className: "composer-fld-val-wrap" });
    let refSelect = null;
    function syncRefPicker() {
      if (refSelect) {
        refSelect.remove();
        refSelect = null;
      }
      if (typeSel.value === "reference" && Array.isArray(availableEntries) && availableEntries.length > 0) {
        const refOpts = [el("option", { value: "", textContent: "Pick referenced item…" })];
        for (const it of availableEntries) {
          if (!it?.uuid)
            continue;
          refOpts.push(el("option", {
            value: it.uuid,
            textContent: `${it.title || "Untitled"}${it.vaultName ? ` [${it.vaultName}]` : ""}`
          }));
        }
        refSelect = el("select", {
          className: "fld-ref-select",
          "aria-label": "Select referenced vault item",
          onChange: () => {
            if (refSelect.value) {
              valInput.value = refSelect.value;
              onChangeCallback?.();
            }
          }
        }, ...refOpts);
        if (valInput.value)
          refSelect.value = valInput.value;
        valWrap.appendChild(refSelect);
      }
    }
    const toggleEye = el("button", {
      type: "button",
      className: "btn-icon btn-xs",
      title: "Show / Hide field value",
      "aria-pressed": "false",
      hidden: !isSecretType(typeSel.value),
      onClick: () => {
        secretVisible = !secretVisible;
        toggleEye.setAttribute("aria-pressed", secretVisible ? "true" : "false");
        if (valInput.tagName === "TEXTAREA") {
          valInput.classList.toggle("is-secret-blur", typeSel.value === "sshKey" && !secretVisible);
        } else {
          valInput.type = secretVisible || !["concealed", "totp"].includes(typeSel.value) ? "text" : "password";
        }
      }
    }, icon("eye", "ico ico-xs"));
    function refreshValueControl(keepValue = true) {
      const prevVal = keepValue ? valInput.value : "";
      const next = buildValueControl(typeSel.value, prevVal);
      valInput.replaceWith(next);
      valInput = next;
      toggleEye.hidden = !isSecretType(typeSel.value);
      syncRefPicker();
    }
    typeSel.addEventListener("change", () => {
      secretVisible = false;
      toggleEye.setAttribute("aria-pressed", "false");
      refreshValueControl(true);
      onChangeCallback?.();
    });
    valWrap.append(valInput, toggleEye);
    syncRefPicker();
    const delBtn = el("button", {
      type: "button",
      className: "btn-icon btn-xs text-danger",
      title: "Remove field",
      "aria-label": "Remove field",
      onClick: () => {
        row.remove();
        onChangeCallback?.();
      }
    }, icon("x", "ico ico-xs"));
    const row = el("div", {
      className: "composer-custom-fld",
      dataset: { fieldId: fld.id || "" }
    }, labelIn, typeSel, valWrap, delBtn);
    fieldsList.appendChild(row);
  }
  for (const f of sectionData.fields || []) {
    addFieldRow(f);
  }
  const card = el("div", { className: "composer-section-card stack" }, el("div", { className: "composer-sec-head" }, titleInput, el("div", { className: "composer-sec-head-actions" }, el("button", {
    type: "button",
    className: "btn btn-ghost btn-xs",
    onClick: () => {
      addFieldRow({ label: "", type: "text", value: "" });
      onChangeCallback?.();
    }
  }, "+ Add Field"), el("button", {
    type: "button",
    className: "btn-icon btn-xs text-danger",
    title: "Remove section",
    "aria-label": "Remove section",
    onClick: () => {
      card.remove();
      onChangeCallback?.();
    }
  }, icon("trash", "ico ico-xs")))), fieldsList);
  card._readSection = () => {
    const fields = [];
    for (const row of fieldsList.querySelectorAll(".composer-custom-fld")) {
      const fid = row.dataset.fieldId || "";
      const label = row.querySelector(".fld-label-input")?.value?.trim() || "";
      const type = row.querySelector(".fld-type-select")?.value || "text";
      const value = row.querySelector(".fld-value-input")?.value || "";
      if (label || value) {
        const obj = { label: label || "Field", type, value };
        if (fid)
          obj.id = fid;
        fields.push(obj);
      }
    }
    return {
      title: titleInput.value.trim() || "Details",
      fields
    };
  };
  return card;
}
function renderInPlaceEditor({
  container,
  mode = "create",
  entry = null,
  initialType = "login",
  availableEntries = [],
  onSave,
  onCancel,
  onGenerate,
  onPreviewTotp,
  onDirtyChange = null
}) {
  let activeType = normalizeItemType(mode === "edit" ? entry?.itemType || initialType || "login" : initialType || "login");
  let catMeta = getCategoryMeta(activeType);
  const isEdit = mode === "edit" && entry != null;
  const avatarPreview = createSquircleAvatar({
    entry: {
      title: entry?.title || "New Item",
      url: entry?.url || "",
      itemType: activeType
    },
    sizeClass: "lg"
  });
  const typeSelect = el("select", { id: "ed-item-type", className: "ed-type-select", "aria-label": "Item template category" }, ...ITEM_CATEGORIES.map((c) => el("option", { value: c.id, textContent: c.label })));
  typeSelect.value = activeType;
  const titleInput = el("input", {
    id: "ed-title",
    type: "text",
    className: "ed-title-input",
    maxlength: "127",
    required: true,
    value: entry?.title || "",
    placeholder: `${catMeta.label} name…`
  });
  const usernameInput = el("input", {
    id: "ed-username",
    type: "text",
    maxlength: "127",
    value: entry?.username || "",
    placeholder: catMeta.primaryUserPlaceholder || "alice@example.com",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false"
  });
  const usernameLabelEl = el("label", { for: "ed-username", textContent: catMeta.primaryUserLabel || "Username" });
  const pwInput = el("input", {
    id: "ed-password",
    type: "password",
    maxlength: "255",
    value: entry?.password || "",
    placeholder: isEdit ? "Password (loaded securely)" : "Enter or generate a strong password",
    autocomplete: "new-password"
  });
  const pwLabelEl = el("label", { for: "ed-password", textContent: catMeta.primarySecretLabel || "Password" });
  const pwToggleBtn = el("button", {
    type: "button",
    className: "btn btn-subtle btn-sm",
    "aria-pressed": "false",
    textContent: "Show",
    onClick: () => {
      const nextShow = pwInput.type === "password";
      pwInput.type = nextShow ? "text" : "password";
      pwToggleBtn.setAttribute("aria-pressed", nextShow ? "true" : "false");
      pwToggleBtn.textContent = nextShow ? "Hide" : "Show";
    }
  });
  const strengthBar = el("div", { id: "ed-strength-bar", className: "strength-bar" });
  const strengthText = el("span", { className: "muted ed-strength-hint", textContent: "Empty" });
  function updateStrength() {
    const info = estimatePasswordStrength(pwInput.value);
    strengthBar.style.width = `${info.score}%`;
    strengthBar.dataset.tier = info.tier;
    strengthText.textContent = info.score > 0 ? `${info.label} · ${info.entropyBits} bits` : "Optional";
  }
  pwInput.addEventListener("input", updateStrength);
  let genMode = "password";
  let genReqSeq = 0;
  let genSliderDebounce = null;
  const genPopover = el("div", {
    id: "ed-gen-popover",
    className: "inline-gen-popover popover-menu",
    popover: "auto"
  });
  const genLenSlider = el("input", {
    id: "ed-gen-len",
    type: "range",
    min: "8",
    max: "64",
    value: "24"
  });
  const genLenReadout = el("strong", { textContent: "24" });
  const genModeToggle = el("button", {
    type: "button",
    className: "btn btn-subtle btn-xs",
    textContent: "Passphrase"
  });
  async function applySequencedGen() {
    const seq = ++genReqSeq;
    const lenOrWords = genMode === "passphrase" ? Math.max(4, Math.min(8, Math.round(Number(genLenSlider.value) / 6))) : Number(genLenSlider.value);
    const pw = await onGenerate({ mode: genMode, length: lenOrWords, words: lenOrWords });
    if (seq !== genReqSeq || !pw)
      return;
    pwInput.value = pw;
    updateStrength();
  }
  genLenSlider.addEventListener("input", () => {
    genLenReadout.textContent = genLenSlider.value;
    if (genSliderDebounce)
      clearTimeout(genSliderDebounce);
    genSliderDebounce = setTimeout(() => {
      applySequencedGen();
    }, 90);
  });
  genModeToggle.addEventListener("click", async () => {
    genMode = genMode === "password" ? "passphrase" : "password";
    genModeToggle.textContent = genMode === "password" ? "Passphrase" : "Random chars";
    await applySequencedGen();
  });
  const genRefreshBtn = el("button", {
    type: "button",
    className: "btn btn-primary btn-xs",
    textContent: "Generate",
    onClick: () => void applySequencedGen()
  });
  mount(genPopover, el("div", { className: "inline-gen-head" }, el("span", { textContent: "Strong Secret" }), el("div", { className: "inline-gen-actions" }, genModeToggle, genRefreshBtn)), el("div", { className: "inline-gen-controls" }, el("label", { for: "ed-gen-len" }, "Length: ", genLenReadout), genLenSlider));
  const genTriggerBtn = el("button", {
    type: "button",
    className: "btn btn-secondary btn-sm",
    popovertarget: "ed-gen-popover",
    onClick: () => {
      if (!pwInput.value)
        applySequencedGen();
    }
  }, icon("dice", "ico ico-sm"), el("span", { textContent: "Generate" }));
  const urlsContainer = el("div", { className: "ed-urls-stack stack" });
  const primaryUrlInput = el("input", {
    id: "ed-url",
    type: "text",
    maxlength: "255",
    value: entry?.url || "",
    placeholder: "https://example.com",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false"
  });
  function addExtraUrlRow(val = "") {
    const inp = el("input", {
      type: "url",
      className: "ed-extra-url-input",
      maxlength: "255",
      value: val,
      placeholder: "https://alternate-domain.example",
      autocomplete: "off",
      autocorrect: "off",
      autocapitalize: "none",
      spellcheck: "false"
    });
    const rm = el("button", {
      type: "button",
      className: "btn-icon btn-xs text-danger",
      title: "Remove URL",
      onClick: () => {
        row.remove();
        emitDirtyState();
      }
    }, icon("x", "ico ico-xs"));
    const row = el("div", { className: "input-with-actions" }, inp, rm);
    urlsContainer.appendChild(row);
  }
  for (const u of entry?.extraUrls || []) {
    addExtraUrlRow(u);
  }
  const totpInput = el("input", {
    id: "ed-totp",
    type: "text",
    maxlength: "255",
    value: entry?.totpSpec || "",
    placeholder: "Base32 secret (JBSWY3D...) or otpauth://totp/...",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false"
  });
  const totpPreviewBadge = el("span", { className: "ed-totp-preview", hidden: true });
  let totpDebounce = null;
  let totpPreviewSeq = 0;
  async function refreshTotpPreviewNow() {
    const spec = totpInput.value.trim();
    if (!spec || typeof onPreviewTotp !== "function") {
      totpPreviewBadge.hidden = true;
      return;
    }
    const seq = ++totpPreviewSeq;
    try {
      const res = await onPreviewTotp(spec);
      if (seq !== totpPreviewSeq)
        return;
      totpPreviewBadge.hidden = false;
      totpPreviewBadge.classList.remove("is-error");
      totpPreviewBadge.textContent = `Live: ${formatTotpCode(res.totpCode)} (${res.totpRemainingSec}s)`;
    } catch {
      if (seq !== totpPreviewSeq)
        return;
      totpPreviewBadge.hidden = false;
      totpPreviewBadge.classList.add("is-error");
      totpPreviewBadge.textContent = "Invalid secret format";
    }
  }
  totpInput.addEventListener("input", () => {
    if (totpDebounce)
      clearTimeout(totpDebounce);
    if (!totpInput.value.trim()) {
      totpPreviewBadge.hidden = true;
      return;
    }
    totpDebounce = setTimeout(() => {
      refreshTotpPreviewNow();
    }, 280);
  });
  const folderInput = el("input", {
    id: "ed-folder",
    type: "text",
    maxlength: "127",
    value: entry?.folder || "",
    placeholder: "e.g. Work, Personal",
    autocomplete: "off"
  });
  folderInput.setAttribute("list", "folder-datalist");
  const collectionInput = el("input", {
    id: "ed-collection",
    type: "text",
    maxlength: "255",
    value: entry?.collection || "",
    placeholder: "e.g. Engineering, Ops",
    autocomplete: "off"
  });
  collectionInput.setAttribute("list", "collection-datalist");
  const tagsSet = new Set(Array.isArray(entry?.tags) ? entry.tags : []);
  const tagsWrap = el("div", { className: "tags-editor-chips" });
  const tagInput = el("input", {
    id: "ed-tag-input",
    type: "text",
    maxlength: "40",
    placeholder: "Add tag (Enter)…",
    autocomplete: "off"
  });
  function renderTagChips() {
    clear(tagsWrap);
    for (const tag of tagsSet) {
      tagsWrap.appendChild(el("span", { className: "tag-chip" }, el("span", { textContent: tag }), el("button", {
        type: "button",
        className: "tag-chip-rm",
        "aria-label": `Remove tag ${tag}`,
        onClick: () => {
          tagsSet.delete(tag);
          renderTagChips();
          emitDirtyState();
        }
      }, "×")));
    }
  }
  tagInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === ",") {
      e.preventDefault();
      const val = tagInput.value.replace(/,/g, "").trim();
      if (val && tagsSet.size < 32) {
        tagsSet.add(val.slice(0, 40));
        tagInput.value = "";
        renderTagChips();
        emitDirtyState();
      }
    }
  });
  renderTagChips();
  const notesByteCount = el("small", { id: "ed-notes-bytes", className: "muted" });
  const notesInput = el("textarea", {
    id: "ed-notes",
    rows: activeType === "note" ? "9" : "4",
    className: "ed-notes-textarea",
    maxlength: "65536",
    placeholder: "Multi-line private notes (supports Markdown headings, lists, code, quotes)…"
  });
  notesInput.value = entry?.notes || "";
  const updateNotesBytes = () => {
    const len = new TextEncoder().encode(notesInput.value || "").length;
    notesByteCount.textContent = `(${len.toLocaleString()} / 65,536 bytes)`;
  };
  notesInput.addEventListener("input", updateNotesBytes);
  updateNotesBytes();
  let initialSnapshot = "";
  let forceClean = false;
  function computeSnapshot() {
    const secs = [...sectionsContainer.children].map((card) => card._readSection?.() || null);
    const xUrls = [...urlsContainer.querySelectorAll(".ed-extra-url-input")].map((i) => i.value.trim());
    return JSON.stringify({
      type: typeSelect.value,
      title: titleInput.value,
      user: usernameInput.value,
      pw: pwInput.value,
      url: primaryUrlInput.value,
      xUrls,
      totp: totpInput.value,
      folder: folderInput.value,
      col: collectionInput.value,
      tags: [...tagsSet],
      tagDraft: tagInput.value,
      notes: notesInput.value,
      secs
    });
  }
  function isDirty() {
    if (forceClean || !initialSnapshot)
      return false;
    return computeSnapshot() !== initialSnapshot;
  }
  function emitDirtyState() {
    forceClean = false;
    onDirtyChange?.(isDirty());
  }
  function markClean() {
    forceClean = true;
    initialSnapshot = computeSnapshot();
    onDirtyChange?.(false);
  }
  const sectionsContainer = el("div", { className: "composer-sections-stack stack" });
  const initialSections = Array.isArray(entry?.sections) && entry.sections.length > 0 ? entry.sections : cloneTemplateSections(activeType);
  for (const s of initialSections) {
    sectionsContainer.appendChild(createSectionRowUI(s, emitDirtyState, availableEntries));
  }
  typeSelect.addEventListener("change", () => {
    activeType = typeSelect.value;
    catMeta = getCategoryMeta(activeType);
    usernameLabelEl.textContent = catMeta.primaryUserLabel || "Username";
    usernameInput.placeholder = catMeta.primaryUserPlaceholder || "";
    pwLabelEl.textContent = catMeta.primarySecretLabel || "Password";
    titleInput.placeholder = `${catMeta.label} name…`;
    notesInput.rows = activeType === "note" ? 9 : 4;
    applyAvatar(avatarPreview, titleInput.value || catMeta.label, primaryUrlInput.value, activeType);
    const hasUserTypedCustom = [...sectionsContainer.querySelectorAll(".fld-value-input")].some((i) => i.value.trim() !== "");
    if (!isEdit && !hasUserTypedCustom) {
      clear(sectionsContainer);
      for (const s of cloneTemplateSections(activeType)) {
        sectionsContainer.appendChild(createSectionRowUI(s, emitDirtyState, availableEntries));
      }
    }
    emitDirtyState();
  });
  const errorBanner = el("p", { id: "ed-error-banner", className: "form-error", role: "alert", hidden: true });
  const saveBtn = el("button", {
    type: "submit",
    id: "ed-save-btn",
    className: "btn btn-primary btn-sm",
    textContent: isEdit ? "Save Changes" : `Save ${catMeta.label}`
  });
  const cancelBtn = el("button", {
    type: "button",
    id: "ed-cancel-btn",
    className: "btn btn-ghost btn-sm",
    textContent: "Cancel",
    onClick: onCancel
  });
  const syncAvatar = () => applyAvatar(avatarPreview, titleInput.value || catMeta.label, primaryUrlInput.value, activeType);
  titleInput.addEventListener("input", syncAvatar);
  primaryUrlInput.addEventListener("input", syncAvatar);
  const toolbar = el("div", { className: "inspector-toolbar ed-toolbar" }, el("span", { className: "ed-mode-pill", textContent: isEdit ? "Editing Item" : "New Item" }), el("div", { className: "inspector-toolbar-spacer" }), cancelBtn, saveBtn);
  const form = el("form", {
    id: "in-place-editor-form",
    className: "ed-form stack",
    onSubmit: async (e) => {
      e.preventDefault();
      const extraTag = tagInput.value.replace(/,/g, "").trim();
      if (extraTag && tagsSet.size < 32)
        tagsSet.add(extraTag);
      const sections = [...sectionsContainer.children].map((card) => card._readSection?.()).filter((s) => s && (s.fields.length > 0 || s.title !== "Details"));
      const extraUrls = [...urlsContainer.querySelectorAll(".ed-extra-url-input")].map((i) => i.value.trim()).filter(Boolean);
      errorBanner.hidden = true;
      saveBtn.disabled = true;
      try {
        await onSave({
          id: entry?.id || null,
          vaultUuid: entry?.vaultUuid || "",
          mode,
          itemType: activeType,
          favorite: Boolean(entry?.favorite),
          archived: Boolean(entry?.archived),
          title: titleInput.value.trim(),
          username: usernameInput.value,
          password: pwInput.value,
          url: primaryUrlInput.value.trim(),
          extraUrls,
          totp: totpInput.value.trim(),
          folder: folderInput.value.trim(),
          collection: collectionInput.value.trim(),
          tags: [...tagsSet],
          notes: notesInput.value,
          sections
        });
        markClean();
      } catch (err) {
        errorBanner.textContent = err?.message || "Failed to save item";
        errorBanner.hidden = false;
      } finally {
        saveBtn.disabled = false;
      }
    }
  }, toolbar, el("div", { className: "ed-hero" }, avatarPreview, el("div", { className: "ed-hero-fields" }, el("div", { className: "field" }, el("label", { for: "ed-item-type", textContent: "Template Type" }), typeSelect), el("div", { className: "field" }, el("label", { for: "ed-title", textContent: "Item Title *" }), titleInput))), el("div", { className: "ed-fields-group stack" }, el("div", { className: "field" }, usernameLabelEl, usernameInput), el("div", { className: "field" }, pwLabelEl, el("div", { className: "input-with-actions" }, pwInput, pwToggleBtn, genTriggerBtn, genPopover), el("div", { className: "strength-meter-row" }, el("div", { className: "strength-meter" }, strengthBar), strengthText)), el("div", { className: "field" }, el("div", { className: "field-label-split" }, el("label", { for: "ed-totp", textContent: "Two-Factor Authentication (TOTP)" }), totpPreviewBadge), totpInput), el("div", { className: "field" }, el("div", { className: "field-label-split" }, el("label", { for: "ed-url", textContent: "Website Addresses" }), el("button", {
    type: "button",
    className: "btn-text-xs",
    onClick: () => addExtraUrlRow("")
  }, "+ Add URL")), primaryUrlInput, urlsContainer), sectionsContainer, el("div", { className: "composer-add-section-row" }, el("button", {
    type: "button",
    className: "btn btn-secondary btn-xs",
    onClick: () => {
      sectionsContainer.appendChild(createSectionRowUI({ title: "Additional Fields", fields: [{ label: "", type: "text", value: "" }] }, emitDirtyState, availableEntries));
      emitDirtyState();
    }
  }, "+ Add Section")), el("div", { className: "form-grid" }, el("div", { className: "field" }, el("label", { for: "ed-folder", textContent: "Folder" }), folderInput), el("div", { className: "field" }, el("label", { for: "ed-collection", textContent: "Collection" }), collectionInput)), el("div", { className: "field" }, el("label", { for: "ed-tag-input", textContent: "Tags" }), el("div", { className: "tags-editor-box" }, tagsWrap, tagInput)), el("div", { className: "field" }, el("label", { for: "ed-notes" }, "Notes ", notesByteCount), notesInput), entry?.hasPasskey ? el("p", { className: "info-pill", textContent: "Bound FIDO2 Passkey cryptographic material will be preserved untouched." }) : null), errorBanner);
  clear(container);
  mount(container, form);
  updateStrength();
  initialSnapshot = computeSnapshot();
  form.addEventListener("input", emitDirtyState);
  form.addEventListener("change", emitDirtyState);
  if (entry?.totpSpec)
    refreshTotpPreviewNow();
  requestAnimationFrame(() => titleInput.focus());
  return { titleInput, saveBtn, cancelBtn, errorBanner, genPopover, isDirty, markClean };
}

// web/public/src/views/inspector.js
function buildCopyBtn({ id = null, title, label = "Copy", onClick }) {
  return el("button", {
    type: "button",
    id,
    className: "btn-icon btn-xs",
    title,
    "aria-label": title,
    onClick
  }, icon("copy", "ico ico-xs"), label ? el("span", { className: "btn-label-inline", textContent: label }) : null);
}
function buildFieldRow({
  label,
  valueEl,
  subEl = null,
  actions = [],
  className = "",
  clickableCopy = null
}) {
  return el("div", { className: `field-card ${className}`.trim() }, el("div", { className: "field-card-head" }, el("span", { className: "field-card-label", textContent: label }), actions.length > 0 ? el("div", { className: "field-card-actions" }, ...actions) : null), clickableCopy ? el("button", {
    type: "button",
    className: "field-click-copy",
    title: `Click to copy ${label.toLowerCase()}`,
    onClick: (e) => clickableCopy(e.currentTarget)
  }, el("div", { className: "field-card-val" }, valueEl)) : el("div", { className: "field-card-val" }, valueEl), subEl ? el("div", { className: "field-card-sub" }, subEl) : null);
}
function updateTotpCountdownUI(refs, rem, period = null) {
  if (!refs || !refs.totpCountdownEl)
    return;
  const p = Math.max(15, Number(period || refs.totpPeriod || 30));
  const val = Math.max(0, Math.min(p, Number(rem || 0)));
  const urgency = totpUrgencyLevel(val, p);
  refs.totpCountdownEl.textContent = `${val}s`;
  refs.totpCountdownEl.className = `totp-sec-text urgency-${urgency}`;
  if (refs.totpRingArc) {
    const r = parseFloat(refs.totpRingArc.getAttribute("r") || "12");
    const circ = 2 * Math.PI * r;
    refs.totpRingArc.style.strokeDashoffset = (circ * (1 - val / p)).toFixed(2);
    refs.totpRingArc.classList.remove("urgency-ok", "urgency-warn", "urgency-critical");
    refs.totpRingArc.classList.add(`urgency-${urgency}`);
  }
}
function updateInspectorFavoriteUI(refs, isFavorite) {
  if (!refs || !refs.favBtn)
    return;
  refs.favBtn.setAttribute("aria-pressed", isFavorite ? "true" : "false");
  refs.favBtn.classList.toggle("is-favorited", Boolean(isFavorite));
  refs.favBtn.title = isFavorite ? "Remove from Favorites" : "Add to Favorites";
  const ic = refs.favBtn.querySelector(".ico");
  if (ic) {
    ic.replaceWith(inlineSvgIcon(isFavorite ? "star-filled" : "star", "ico ico-sm"));
  }
}
function renderEmptyInspector(container) {
  clear(container);
  mount(container, el("div", { className: "empty-state-inner" }, el("div", { className: "empty-glyph" }, icon("vault", "ico")), el("h2", { textContent: "Select an item to inspect" }), el("p", {
    className: "muted",
    textContent: "Browse logins, notes, cards, passkeys, and 2FA codes using arrow keys or Ctrl+K Quick Access."
  }), el("div", { className: "empty-hints" }, el("span", null, el("kbd", null, "Ctrl K"), " Quick Access"), el("span", null, el("kbd", null, "a"), " New Item"), el("span", null, el("kbd", null, "?"), " Shortcuts"))));
}
function renderInspectorView({
  container,
  entry,
  auditInfo = null,
  activeTab = "details",
  availableEntries = [],
  handlers
}) {
  const isFavorite = Boolean(entry.favorite);
  const isArchived = Boolean(entry.archived);
  const isTrashed = Number(entry.trashedAt || 0) > 0;
  const itemType = inferEntryType(entry);
  const catMeta = getCategoryMeta(itemType);
  const cls = classifyEntry(entry, auditInfo);
  const parsedUrl = safeHttpUrl(entry.url);
  const insecure = isInsecureHttp(parsedUrl);
  const favBtn = el("button", {
    type: "button",
    id: "insp-fav-btn",
    className: `btn-icon insp-fav-btn${isFavorite ? " is-favorited" : ""}`,
    "aria-label": "Toggle favorite",
    "aria-pressed": isFavorite ? "true" : "false",
    title: isFavorite ? "Remove from Favorites" : "Add to Favorites",
    onClick: handlers.onToggleFavorite
  }, inlineSvgIcon(isFavorite ? "star-filled" : "star", "ico ico-sm"));
  const moreMenu = el("div", {
    id: "insp-more-menu",
    className: "more-menu popover-menu",
    popover: "auto",
    role: "menu"
  });
  const moreBtn = el("button", {
    type: "button",
    id: "insp-more-btn",
    className: "btn-icon",
    popovertarget: "insp-more-menu",
    "aria-label": "More item actions",
    "aria-haspopup": "menu",
    onClick: (e) => {
      positionAnchoredPopover(e.currentTarget, moreMenu, { align: "end", useCssAnchor: true });
    }
  }, inlineSvgIcon("dots", "ico ico-sm"));
  const closeMenuAndRun = (fn) => () => {
    try {
      moreMenu.hidePopover();
    } catch {}
    fn?.();
  };
  moreMenu.append(el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(handlers.onDuplicate)
  }, inlineSvgIcon("duplicate", "ico ico-sm"), el("span", { textContent: "Duplicate Item" })), entry.username ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(() => handlers.onCopyField("username", null))
  }, icon("copy", "ico ico-sm"), el("span", { textContent: "Copy Username" })) : null, entry.hasPassword ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(() => handlers.onCopyField("password", null))
  }, icon("key", "ico ico-sm"), el("span", { textContent: "Copy Password" })) : null, entry.hasPassword ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(handlers.onLargeType)
  }, icon("expand", "ico ico-sm"), el("span", { textContent: "Show Large Type" })) : null, entry.hasTotp ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(handlers.onOpenQr)
  }, inlineSvgIcon("qr", "ico ico-sm"), el("span", { textContent: "Show 2FA QR Code" })) : null, el("hr", { className: "menu-sep" }), !isTrashed && handlers.onTransferItem ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(() => handlers.onTransferItem(entry))
  }, icon("transfer", "ico ico-sm"), el("span", { textContent: "Copy / Move to Vault…" })) : null, !isTrashed ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(() => handlers.onToggleArchive?.(!isArchived))
  }, inlineSvgIcon("archive", "ico ico-sm"), el("span", { textContent: isArchived ? "Move out of Archive" : "Move to Archive" })) : null, isTrashed ? el("button", {
    type: "button",
    className: "menu-item",
    role: "menuitem",
    onClick: closeMenuAndRun(handlers.onRestore)
  }, inlineSvgIcon("restore", "ico ico-sm"), el("span", { textContent: "Restore Item" })) : el("button", {
    type: "button",
    className: "menu-item text-danger",
    role: "menuitem",
    onClick: closeMenuAndRun(handlers.onMoveToTrash)
  }, icon("trash", "ico ico-sm"), el("span", { textContent: "Move to Trash" })), isTrashed ? el("button", {
    type: "button",
    className: "menu-item text-danger",
    role: "menuitem",
    onClick: closeMenuAndRun(handlers.onDelete)
  }, icon("trash", "ico ico-sm"), el("span", { textContent: "Delete Permanently" })) : null);
  const trashBanner = isTrashed ? el("div", { className: "insp-status-banner is-trash" }, el("div", null, el("strong", { textContent: "In Trash" }), el("span", { className: "muted", textContent: ` · ${formatRelativeDate(entry.trashedAt)}` })), el("div", { className: "insp-banner-actions" }, el("button", { type: "button", className: "btn btn-secondary btn-xs", onClick: handlers.onRestore }, "Restore"), el("button", { type: "button", className: "btn btn-danger btn-xs", onClick: handlers.onDelete }, "Delete"))) : isArchived ? el("div", { className: "insp-status-banner is-archive" }, el("span", { textContent: "Archived item — excluded from active Watchtower score." }), el("button", { type: "button", className: "btn btn-secondary btn-xs", onClick: () => handlers.onToggleArchive?.(false) }, "Unarchive")) : null;
  const headerBar = el("div", { className: "inspector-toolbar" }, el("button", {
    type: "button",
    id: "insp-back-btn",
    className: "btn btn-ghost btn-sm mobile-back-btn",
    onClick: handlers.onBackMobile
  }, "← Back"), el("div", { className: "inspector-toolbar-spacer" }), el("div", { className: "inspector-actions-row" }, !isTrashed ? el("button", {
    type: "button",
    id: "insp-edit-btn",
    className: "btn btn-secondary btn-sm",
    onClick: handlers.onEdit,
    title: "Edit item (e)"
  }, icon("edit", "ico ico-sm"), el("span", { textContent: "Edit" })) : null, favBtn, moreBtn, moreMenu));
  const metaPills = el("div", { className: "insp-meta-pills" }, el("span", { className: "meta-pill meta-type" }, icon(catMeta.icon, "ico ico-xs"), el("span", { textContent: catMeta.label })), entry.vaultName ? el("span", { className: "meta-pill meta-vault" }, icon("vault", "ico ico-xs"), el("span", { textContent: entry.vaultName })) : null, entry.folder ? el("button", {
    type: "button",
    className: "meta-pill meta-link",
    onClick: () => handlers.onFilterView(`folder:${entry.folder}`)
  }, icon("folder", "ico ico-xs"), el("span", { textContent: entry.folder })) : null, entry.collection ? el("button", {
    type: "button",
    className: "meta-pill meta-link",
    onClick: () => handlers.onFilterView(`col:${entry.collection}`)
  }, icon("tag", "ico ico-xs"), el("span", { textContent: entry.collection })) : null, ...Array.isArray(entry.tags) ? entry.tags.map((t) => el("button", {
    type: "button",
    className: "meta-pill meta-tag meta-link",
    onClick: () => handlers.onFilterView(`tag:${t}`)
  }, icon("tag", "ico ico-xs"), el("span", { textContent: t }))) : []);
  const hero = el("header", { className: "insp-hero" }, createSquircleAvatar({ entry, auditInfo, sizeClass: "lg" }), el("div", { className: "insp-hero-text" }, el("h1", { className: "insp-title", textContent: entry.title || "Untitled Item" }), entry.username ? el("p", { className: "insp-subtitle", textContent: entry.username }) : null, metaPills));
  const detailsTabBtn = el("button", {
    type: "button",
    id: "tab-details-btn",
    role: "tab",
    className: `seg-tab${activeTab === "details" ? " active" : ""}`,
    "aria-selected": activeTab === "details" ? "true" : "false",
    "aria-controls": "insp-panel-details",
    tabindex: activeTab === "details" ? "0" : "-1",
    textContent: "Details",
    onClick: () => handlers.onTabChange("details")
  });
  const securityTabBtn = el("button", {
    type: "button",
    id: "tab-security-btn",
    role: "tab",
    className: `seg-tab${activeTab === "security" ? " active" : ""}`,
    "aria-selected": activeTab === "security" ? "true" : "false",
    "aria-controls": "insp-panel-security",
    tabindex: activeTab === "security" ? "0" : "-1",
    textContent: "Security",
    onClick: () => handlers.onTabChange("security")
  });
  const tabsBar = el("div", {
    className: "insp-tabs",
    role: "tablist",
    "aria-label": "Item sections",
    onKeydown: (e) => {
      if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
        e.preventDefault();
        const next = activeTab === "details" ? "security" : "details";
        handlers.onTabChange(next);
        (next === "details" ? detailsTabBtn : securityTabBtn).focus();
      }
    }
  }, detailsTabBtn, securityTabBtn);
  const refs = {
    favBtn,
    passwordEl: null,
    revealPwBtn: null,
    pwRevealed: false,
    notesEl: null,
    revealNotesBtn: null,
    notesRevealed: false,
    totpCodeEl: null,
    totpCountdownEl: null,
    totpRingArc: null,
    totpPeriod: Number(entry.totpPeriodSec || 30),
    totpSecretEl: null,
    revealTotpSecretBtn: null,
    totpSecretRevealed: false,
    detailsPanel: null,
    securityPanel: null,
    detailsTabBtn,
    securityTabBtn
  };
  const detailBlocks = [];
  if (entry.username) {
    const copyUserBtn = buildCopyBtn({
      id: "insp-copy-user-btn",
      title: "Copy username",
      label: "Copy",
      onClick: () => handlers.onCopyField("username", copyUserBtn)
    });
    detailBlocks.push(buildFieldRow({
      label: catMeta.primaryUserLabel || "Username",
      valueEl: el("span", { className: "mono-text selectable", textContent: entry.username }),
      actions: [copyUserBtn],
      clickableCopy: (btn) => handlers.onCopyField("username", copyUserBtn || btn)
    }));
  }
  if (entry.hasPassword) {
    const dots = "•".repeat(Math.min(Math.max(entry.passwordLen || 12, 8), 22));
    const pwEl = el("div", { id: "insp-pw-value", className: "mono-text pw-display is-masked", textContent: dots });
    const revealBtn = el("button", {
      type: "button",
      id: "insp-reveal-pw-btn",
      className: "btn-icon btn-xs",
      "aria-pressed": "false",
      title: "Reveal or hide password",
      onClick: handlers.onToggleRevealPw
    }, icon("eye", "ico ico-xs"), el("span", { className: "btn-label-inline", textContent: "Show" }));
    const largeBtn = el("button", {
      type: "button",
      id: "insp-large-type-btn",
      className: "btn-icon btn-xs",
      title: "Large Type character view",
      onClick: handlers.onLargeType
    }, icon("expand", "ico ico-xs"));
    const copyPwBtn = buildCopyBtn({
      id: "insp-copy-pw-btn",
      title: "Copy password (Ctrl+C)",
      label: "Copy",
      onClick: () => handlers.onCopyField("password", copyPwBtn)
    });
    refs.passwordEl = pwEl;
    refs.revealPwBtn = revealBtn;
    detailBlocks.push(buildFieldRow({
      label: catMeta.primarySecretLabel || "Password",
      valueEl: pwEl,
      subEl: el("div", { className: "pw-meta-row" }, el("span", {
        className: `badge badge-${entry.strengthScore >= 70 ? "good" : entry.strengthScore >= 50 ? "warn" : "bad"}`,
        textContent: `${entry.strengthTier || "unknown"} · ${entry.entropyBits || 0} bits`
      }), auditInfo?.reused ? el("span", { className: "badge badge-bad", textContent: "Reused Password" }) : null),
      actions: [revealBtn, largeBtn, copyPwBtn]
    }));
  }
  if (entry.hasTotp) {
    const period = Math.max(15, Number(entry.totpPeriodSec || 30));
    const rem = computeTotpRemaining(period);
    const urgency = totpUrgencyLevel(rem, period);
    const ringSvg = createTotpSvgRing({ remaining: rem, period, size: 30, strokeWidth: 2.8, urgency });
    const ringArc = ringSvg.querySelector(".totp-ring-progress");
    const secText = el("span", {
      id: "insp-totp-sec",
      className: `totp-sec-text urgency-${urgency}`,
      textContent: `${rem}s`
    });
    const codeSpan = el("span", {
      id: "insp-totp-code",
      className: "totp-code mono-text",
      textContent: formatTotpCode(entry.totpCode)
    });
    const totpSecretEl = el("div", { className: "totp-secret-inline mono-text muted", hidden: true });
    const revealTotpSecretBtn = el("button", {
      type: "button",
      className: "btn-icon btn-xs",
      "aria-pressed": "false",
      title: "Reveal raw TOTP secret",
      onClick: handlers.onToggleTotpSecret
    }, el("span", { className: "btn-label-inline", textContent: "Secret" }));
    const qrBtn = el("button", {
      type: "button",
      className: "btn-icon btn-xs",
      title: "Show authenticator QR code",
      onClick: () => handlers.onOpenQr?.()
    }, inlineSvgIcon("qr", "ico ico-xs"));
    const copyTotpBtn = buildCopyBtn({
      id: "insp-copy-totp-btn",
      title: "Copy 2FA code",
      label: "Copy",
      onClick: () => handlers.onCopyField("totp", copyTotpBtn)
    });
    refs.totpCodeEl = codeSpan;
    refs.totpCountdownEl = secText;
    refs.totpRingArc = ringArc;
    refs.totpSecretEl = totpSecretEl;
    refs.revealTotpSecretBtn = revealTotpSecretBtn;
    detailBlocks.push(buildFieldRow({
      label: `One-Time Password (${entry.totpDigits || 6}-digit · ${period}s)`,
      valueEl: el("button", {
        type: "button",
        className: "totp-display-row totp-click-copy",
        title: "Click to copy current 2FA code",
        onClick: () => handlers.onCopyField("totp", copyTotpBtn)
      }, codeSpan, el("div", { className: "totp-ring-inline" }, ringSvg, secText)),
      subEl: totpSecretEl,
      actions: [qrBtn, revealTotpSecretBtn, copyTotpBtn]
    }));
  }
  if (Array.isArray(entry.sections)) {
    entry.sections.forEach((sec, si) => {
      if (!sec?.fields?.length)
        return;
      const fieldNodes = sec.fields.map((fld, fi) => {
        const key = fld.id ? `sec:${fld.id}` : `sec:${si}:${fi}`;
        const copyFldBtn = buildCopyBtn({
          title: `Copy ${fld.label}`,
          label: "Copy",
          onClick: () => handlers.onCopyField(key, copyFldBtn)
        });
        const isSecretField = Boolean(fld.masked || fld.type === "concealed" || fld.type === "totp" || fld.type === "sshKey");
        if (isSecretField) {
          const valSpan = el("span", {
            className: "mono-text is-masked pre-wrap-text",
            textContent: "•".repeat(Math.min(Math.max(fld.valueLen || 10, 8), 20))
          });
          let shown = false;
          const toggleBtn = el("button", {
            type: "button",
            className: "btn-icon btn-xs",
            "aria-pressed": "false",
            onClick: async () => {
              if (shown) {
                shown = false;
                valSpan.textContent = "•".repeat(Math.min(Math.max(fld.valueLen || 10, 8), 20));
                valSpan.classList.add("is-masked");
                toggleBtn.setAttribute("aria-pressed", "false");
                toggleBtn.querySelector(".btn-label-inline").textContent = "Show";
                return;
              }
              const secret = await handlers.onRevealRawField?.(key);
              if (secret != null) {
                shown = true;
                valSpan.textContent = secret || "(empty)";
                valSpan.classList.remove("is-masked");
                toggleBtn.setAttribute("aria-pressed", "true");
                toggleBtn.querySelector(".btn-label-inline").textContent = "Hide";
              }
            }
          }, icon("eye", "ico ico-xs"), el("span", { className: "btn-label-inline", textContent: "Show" }));
          return buildFieldRow({
            label: fld.label || "Secret Field",
            valueEl: valSpan,
            actions: [toggleBtn, copyFldBtn]
          });
        }
        const fieldUrl = fld.type === "url" ? safeHttpUrl(fld.value) : null;
        const refMatch = fld.type === "reference" && fld.value ? availableEntries.find((it) => it?.uuid === String(fld.value).trim()) : null;
        return buildFieldRow({
          label: fld.label || "Field",
          valueEl: fieldUrl ? el("a", {
            href: fieldUrl.href,
            target: "_blank",
            rel: "noopener noreferrer",
            className: "field-url-link",
            textContent: fld.value
          }) : refMatch ? el("button", {
            type: "button",
            className: "fld-ref-link",
            title: `Open ${refMatch.title}`,
            onClick: () => handlers.onOpenReference?.(refMatch)
          }, icon(getCategoryMeta(inferEntryType(refMatch)).icon, "ico ico-xs"), el("span", { textContent: refMatch.title || refMatch.uuid })) : el("span", {
            className: `mono-text selectable${fld.type === "address" || String(fld.value || "").includes(`
`) ? " pre-wrap-text" : ""}`,
            textContent: fld.value
          }),
          actions: [copyFldBtn],
          clickableCopy: fieldUrl || refMatch ? null : (b) => handlers.onCopyField(key, copyFldBtn || b)
        });
      });
      detailBlocks.push(el("div", { className: "insp-custom-section stack" }, el("h3", { className: "section-subhead", textContent: sec.title || "Details" }), ...fieldNodes));
    });
  }
  const allUrls = [];
  if (entry.url)
    allUrls.push(entry.url);
  if (Array.isArray(entry.extraUrls)) {
    for (const u of entry.extraUrls) {
      if (u && !allUrls.includes(u))
        allUrls.push(u);
    }
  }
  allUrls.forEach((rawUrl, idx) => {
    const pUrl = safeHttpUrl(rawUrl);
    const copyUrlBtn = buildCopyBtn({
      id: idx === 0 ? "insp-copy-url-btn" : null,
      title: "Copy URL",
      label: "Copy",
      onClick: () => handlers.onCopyRawText(rawUrl, copyUrlBtn, "Website URL")
    });
    detailBlocks.push(buildFieldRow({
      label: idx === 0 ? "Website" : `Website ${idx + 1}`,
      valueEl: pUrl ? el("a", {
        href: pUrl.href,
        target: "_blank",
        rel: "noopener noreferrer",
        className: "field-url-link"
      }, el("span", { textContent: rawUrl }), icon("external", "ico ico-xs")) : el("span", { className: "mono-text", textContent: rawUrl }),
      subEl: idx === 0 && insecure ? el("span", { className: "badge badge-warn", textContent: "Unencrypted HTTP link" }) : null,
      actions: [copyUrlBtn]
    }));
  });
  if (entry.hasPasskey && entry.passkey) {
    const pk = entry.passkey;
    const pkDl = el("dl", { className: "pk-grid" });
    const pkFields = [
      ["RP ID", pk.rpId || "—"],
      ["RP Name", pk.rpName || "—"],
      ["User Name", pk.userName || "—"],
      ["Algorithm / Curve", `${pk.keyAlgorithm || "ES256"} / ${pk.keyCurve || "P-256"}`],
      ["Sign Counter", pk.counter || "0"],
      ["Discoverable", pk.discoverable || "true"],
      ["Credential ID", pk.credentialId || "—"]
    ];
    for (const [k, v] of pkFields) {
      pkDl.append(el("dt", null, k), el("dd", { className: "mono-text", textContent: v }));
    }
    detailBlocks.push(buildFieldRow({
      label: "FIDO2 / WebAuthn Passkey",
      className: "passkey-card",
      valueEl: pkDl
    }));
  }
  if (entry.hasNotes || entry.hasLongNotes) {
    const notesEl = el("div", {
      id: "insp-notes-val",
      className: "notes-display muted is-masked",
      textContent: "Protected notes hidden — click Show to decrypt."
    });
    const revealNotesBtn = el("button", {
      type: "button",
      id: "insp-reveal-notes-btn",
      className: "btn-icon btn-xs",
      "aria-pressed": "false",
      onClick: handlers.onToggleNotes
    }, icon("eye", "ico ico-xs"), el("span", { className: "btn-label-inline", textContent: "Show" }));
    const copyNotesBtn = buildCopyBtn({
      id: "insp-copy-notes-btn",
      title: "Copy notes",
      label: "Copy",
      onClick: () => handlers.onCopyField("notes", copyNotesBtn)
    });
    refs.notesEl = notesEl;
    refs.revealNotesBtn = revealNotesBtn;
    detailBlocks.push(buildFieldRow({
      label: "Notes",
      valueEl: notesEl,
      actions: [revealNotesBtn, copyNotesBtn]
    }));
  }
  if (Array.isArray(entry.pwHistory) && entry.pwHistory.length > 0) {
    const histItems = entry.pwHistory.map((h, hi) => {
      const hKey = `hist:${hi}`;
      const valSpan = el("span", { className: "mono-text is-masked", textContent: "••••••••••••" });
      let shown = false;
      const revBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        onClick: async () => {
          if (shown) {
            shown = false;
            valSpan.textContent = "••••••••••••";
            valSpan.classList.add("is-masked");
            revBtn.textContent = "Show";
            return;
          }
          const secret = await handlers.onRevealRawField?.(hKey);
          if (secret != null) {
            shown = true;
            renderColoredPassword(valSpan, secret);
            valSpan.classList.remove("is-masked");
            revBtn.textContent = "Hide";
          }
        }
      }, "Show");
      const cpBtn = buildCopyBtn({
        title: "Copy historical password",
        label: "",
        onClick: () => handlers.onCopyField(hKey, cpBtn)
      });
      return el("div", { className: "pw-hist-row" }, el("div", { className: "pw-hist-left" }, valSpan, el("span", { className: "muted pw-hist-date", textContent: formatRelativeDate(h.changedAt) || "Previous" })), el("div", { className: "pw-hist-actions" }, revBtn, cpBtn));
    });
    detailBlocks.push(el("details", { className: "field-card pw-history-details" }, el("summary", { className: "pw-history-summary" }, `Password History (${entry.pwHistory.length})`), el("div", { className: "pw-history-list" }, ...histItems)));
  }
  detailBlocks.push(el("div", { className: "insp-timestamps muted" }, entry.updatedAt ? el("span", { textContent: `Modified ${formatRelativeDate(entry.updatedAt)}` }) : null, entry.createdAt ? el("span", { textContent: `Created ${formatRelativeDate(entry.createdAt)}` }) : null, el("span", { className: "mono-text", textContent: entry.uuid ? `ID #${entry.id} · ${entry.uuid.slice(0, 8)}` : `ID #${entry.id}` })));
  const detailsPanel = el("div", {
    id: "insp-panel-details",
    className: "insp-panel stack",
    role: "tabpanel",
    "aria-labelledby": "tab-details-btn",
    hidden: activeTab !== "details"
  }, ...detailBlocks);
  const secItems = [];
  if (entry.hasPassword) {
    const score = entry.strengthScore || 0;
    const isStrong = score >= 70;
    secItems.push(el("div", { className: "sec-card" }, el("h3", { textContent: "Password Hygiene" }), el("div", { className: "sec-score-row" }, el("span", {
      className: `badge badge-${isStrong ? "good" : score >= 50 ? "warn" : "bad"}`,
      textContent: `${entry.strengthTier} (${score}/100)`
    }), el("span", { className: "muted", textContent: `${entry.entropyBits || 0} bits · ${entry.passwordLen || 0} chars` })), auditInfo?.reused ? el("p", { className: "warn-box", textContent: "This password is reused by other vault items. Generate a unique password immediately." }) : null, auditInfo?.isStale ? el("p", { className: "warn-box", textContent: `Password has not been rotated in ${auditInfo.ageDays} days.` }) : null, score < 60 || auditInfo?.reused || auditInfo?.isStale ? el("button", {
      type: "button",
      className: "btn btn-primary btn-sm",
      onClick: (e) => handlers.onQuickReplacePassword?.(entry, e.currentTarget)
    }, "Generate & Replace Password Now") : null));
  }
  if (insecure) {
    secItems.push(el("div", { className: "sec-card" }, el("h3", { textContent: "Transport Security" }), el("p", { className: "warn-box", textContent: "Saved URL uses unencrypted http://. Update it to https:// if supported." })));
  }
  if (auditInfo?.missingTwoFactor) {
    secItems.push(el("div", { className: "sec-card" }, el("h3", { textContent: "Two-Factor Authentication" }), el("p", { className: "muted", textContent: "No TOTP authenticator secret or Passkey attached to this login." }), el("button", { type: "button", className: "btn btn-secondary btn-sm", onClick: handlers.onEdit }, "Configure 2FA in Editor")));
  }
  if (secItems.length === 0) {
    secItems.push(el("div", { className: "sec-card" }, el("h3", { textContent: "No Watchtower Alerts" }), el("p", { className: "muted", textContent: "This item meets offline hygiene criteria cleanly." })));
  }
  const securityPanel = el("div", {
    id: "insp-panel-security",
    className: "insp-panel stack",
    role: "tabpanel",
    "aria-labelledby": "tab-security-btn",
    hidden: activeTab !== "security"
  }, ...secItems);
  refs.detailsPanel = detailsPanel;
  refs.securityPanel = securityPanel;
  clear(container);
  mount(container, headerBar, trashBanner, hero, tabsBar, detailsPanel, securityPanel);
  return refs;
}

// web/public/src/views/item-list.js
var chunkRenderId = 0;
function entrySubtitle(entry, categoryMeta) {
  if (entry.username && entry.url)
    return `${entry.username} · ${entry.url.replace(/^https?:\/\/(www\.)?/, "").split("/")[0]}`;
  if (entry.username)
    return entry.username;
  if (entry.url)
    return entry.url.replace(/^https?:\/\/(www\.)?/, "").split("/")[0];
  if (entry.folder)
    return entry.folder;
  return categoryMeta.label;
}
function buildEntryRow(entry, { selectedKey, selectedIds, auditInfo, activeNav, showVaultBadge, handlers }) {
  const k = handlers.keyFor(entry);
  const isSelected = selectedKey != null && selectedKey === k;
  const isChecked = selectedIds.has(k);
  const type = inferEntryType(entry);
  const catMeta = getCategoryMeta(type);
  const hasTotp = Boolean(auditInfo?.hasTotp ?? entry.hasTotp);
  const hasPasskey = Boolean(auditInfo?.hasPasskey ?? entry.hasPasskey);
  const isWeakOrReused = activeNav !== "trash" && activeNav !== "archive" && auditInfo && (auditInfo.hasPassword && auditInfo.strengthScore < 60 || auditInfo.reused);
  const badges = [];
  if (entry.favorite) {
    badges.push(el("span", { className: "row-fav-star", title: "Favorite" }, inlineSvgIcon("star-filled", "ico ico-xs")));
  }
  if (isWeakOrReused) {
    badges.push(el("span", {
      className: "row-health-dot",
      title: auditInfo.reused ? "Reused password" : "Weak password"
    }));
  }
  if (hasPasskey) {
    badges.push(el("span", { className: "row-mini-badge", title: "Passkey stored" }, icon("passkey", "ico ico-xs")));
  }
  if (hasTotp) {
    badges.push(el("span", { className: "row-mini-badge is-totp", title: "2FA configured" }, icon("clock", "ico ico-xs")));
  }
  const row = el("div", {
    className: `entry-row${isSelected ? " active" : ""}${isChecked ? " is-checked" : ""}`,
    role: "option",
    tabindex: isSelected ? "0" : "-1",
    dataset: { key: k, id: String(entry.id), vaultUuid: entry.vaultUuid || "" },
    "aria-selected": isSelected ? "true" : "false",
    onClick: (e) => {
      if (e.shiftKey || e.ctrlKey || e.metaKey) {
        e.preventDefault();
        handlers.onToggleCheck?.(k, entry, e);
        return;
      }
      handlers.onSelect(entry);
    },
    onContextmenu: (e) => {
      e.preventDefault();
      handlers.onContextMenu?.(entry, { point: { x: e.clientX, y: e.clientY } });
    }
  }, el("button", {
    type: "button",
    className: `row-select-check${isChecked ? " checked" : ""}`,
    tabindex: -1,
    "aria-hidden": "true",
    title: "Select item",
    onClick: (e) => {
      e.stopPropagation();
      handlers.onToggleCheck?.(k, entry, e);
    }
  }, isChecked ? icon("check", "ico ico-xs") : null), createSquircleAvatar({ entry, auditInfo }), el("div", { className: "entry-row-body" }, el("div", { className: "entry-row-top" }, el("span", { className: "entry-row-title", textContent: entry.title || "Untitled Item" }), type !== "login" ? el("span", { className: "row-cat-pill", textContent: catMeta.label }) : null, showVaultBadge && entry.vaultName ? el("span", { className: "row-vault-pill", textContent: entry.vaultName }) : null), el("div", { className: "entry-row-sub", textContent: entrySubtitle(entry, catMeta) })), badges.length > 0 ? el("div", { className: "entry-row-badges" }, ...badges) : null, el("button", {
    type: "button",
    className: "row-quick-copy-btn",
    tabindex: -1,
    "aria-hidden": "true",
    title: "Copy primary credential",
    onClick: (e) => {
      e.stopPropagation();
      handlers.onQuickCopy(entry);
    }
  }, icon("copy", "ico ico-xs")), el("button", {
    type: "button",
    className: "row-more-btn",
    tabindex: -1,
    "aria-hidden": "true",
    title: "Item actions",
    onClick: (e) => {
      e.stopPropagation();
      handlers.onContextMenu?.(entry, { anchorEl: e.currentTarget });
    }
  }, inlineSvgIcon("dots", "ico ico-xs")));
  return row;
}
function initListHeader({
  container,
  sortBy,
  sortDir = "asc",
  onSortChange,
  onSortDirChange,
  onClearFilter,
  onEmptyTrash
}) {
  const countNum = el("strong", { id: "item-count-badge", textContent: "0" });
  const countUnit = el("span", { id: "item-count-unit", textContent: "items" });
  const activeViewTitle = el("span", { id: "list-view-name", className: "muted", textContent: "All Items" });
  const filterChipText = el("span", { id: "list-filter-label", textContent: "Filtered" });
  const filterChip = el("button", {
    type: "button",
    id: "clear-list-filter-btn",
    className: "filter-chip",
    hidden: true,
    title: "Reset view & search",
    onClick: onClearFilter
  }, filterChipText, icon("x", "ico ico-xs"));
  const emptyTrashBtn = el("button", {
    type: "button",
    id: "empty-trash-btn",
    className: "btn btn-danger btn-xs",
    hidden: true,
    onClick: () => onEmptyTrash?.()
  }, "Empty Trash");
  const sortSelect = el("select", {
    id: "sort-select",
    className: "sort-select",
    "aria-label": "Sort items by",
    onChange: (e) => onSortChange(e.target.value)
  }, el("option", { value: "title", textContent: "Name" }), el("option", { value: "username", textContent: "Username" }), el("option", { value: "modified", textContent: "Modified" }), el("option", { value: "strength", textContent: "Strength" }));
  sortSelect.value = sortBy || "title";
  const sortDirBtn = el("button", {
    type: "button",
    id: "sort-dir-btn",
    className: "btn-icon btn-xs sort-dir-btn",
    title: sortDir === "desc" ? "Descending order" : "Ascending order",
    "aria-label": sortDir === "desc" ? "Sort descending" : "Sort ascending",
    textContent: sortDir === "desc" ? "↓" : "↑",
    onClick: () => onSortDirChange?.()
  });
  clear(container);
  mount(container, el("div", { className: "list-header" }, el("div", { className: "list-count-row" }, countNum, " ", countUnit, " · ", activeViewTitle, filterChip), el("div", { className: "list-controls-row" }, emptyTrashBtn, sortSelect, sortDirBtn)));
  return { countNum, countUnit, activeViewTitle, filterChip, filterChipText, sortSelect, sortDirBtn, emptyTrashBtn };
}
function updateListHeader(refs, { count, activeView, activeViewLabel, searchQuery, sortBy, sortDir }) {
  refs.countNum.textContent = String(count);
  refs.countUnit.textContent = count === 1 ? "item" : "items";
  refs.activeViewTitle.textContent = activeViewLabel;
  refs.sortSelect.value = sortBy || "title";
  if (refs.sortDirBtn) {
    const desc = sortDir === "desc";
    refs.sortDirBtn.textContent = desc ? "↓" : "↑";
    refs.sortDirBtn.title = desc ? "Sort descending (toggle)" : "Sort ascending (toggle)";
    refs.sortDirBtn.setAttribute("aria-label", desc ? "Descending sort" : "Ascending sort");
  }
  if (refs.emptyTrashBtn) {
    refs.emptyTrashBtn.hidden = !(activeView === "trash" && count > 0);
  }
  const hasFilter = activeView !== "all" || Boolean(searchQuery);
  refs.filterChip.hidden = !hasFilter;
  if (hasFilter) {
    refs.filterChipText.textContent = searchQuery ? `Search: "${searchQuery}"` : activeViewLabel;
  }
}
function renderBulkActionBar({
  container,
  selectedIds,
  filteredEntries,
  activeNav,
  keyFor,
  onSelectAll,
  onClearSelection,
  onBulkAction
}) {
  if (!container)
    return;
  const handlersKey = keyFor || ((e) => e.vaultUuid ? `${e.vaultUuid}:${e.id}` : String(e.id));
  const count = selectedIds.size;
  if (count === 0) {
    container.hidden = true;
    clear(container);
    return;
  }
  container.hidden = false;
  const allSelected = filteredEntries.length > 0 && filteredEntries.every((e) => selectedIds.has(handlersKey(e)));
  const actions = [];
  if (activeNav === "trash") {
    actions.push(el("button", { type: "button", className: "btn btn-secondary btn-xs", onClick: () => onBulkAction("restore") }, "Restore"), el("button", { type: "button", className: "btn btn-danger btn-xs", onClick: () => onBulkAction("delete") }, "Delete"));
  } else {
    actions.push(el("button", { type: "button", className: "btn btn-ghost btn-xs", onClick: () => onBulkAction("favorite") }, "Favorite"), el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      onClick: () => onBulkAction(activeNav === "archive" ? "unarchive" : "archive")
    }, activeNav === "archive" ? "Unarchive" : "Archive"), el("button", { type: "button", className: "btn btn-secondary btn-xs", onClick: () => onBulkAction("transfer") }, "Copy / Move…"), el("button", { type: "button", className: "btn btn-danger btn-xs", onClick: () => onBulkAction("trash") }, "Trash"));
  }
  mount(container, el("div", { className: "bulk-bar" }, el("span", { className: "bulk-count", textContent: `${count} selected` }), el("button", {
    type: "button",
    className: "btn-text-xs",
    onClick: () => allSelected ? onClearSelection() : onSelectAll(),
    textContent: allSelected ? "Deselect" : "Select All"
  }), el("div", { className: "bulk-actions" }, ...actions), el("button", {
    type: "button",
    className: "btn-icon btn-xs",
    "aria-label": "Clear selection",
    onClick: onClearSelection
  }, icon("x", "ico ico-xs"))));
}
function renderItemList({
  container,
  entries,
  totalVaultCount,
  selectedId,
  selectedKey = null,
  selectedIds = new Set,
  activeNav,
  searchQuery,
  auditCache,
  showVaultBadge = false,
  handlers
}) {
  const keyFor = handlers.keyFor || ((e) => e.vaultUuid ? `${e.vaultUuid}:${e.id}` : String(e.id));
  const useSelectedKey = selectedKey ?? (selectedId != null ? String(selectedId) : null);
  const myRender = ++chunkRenderId;
  clear(container);
  if (entries.length === 0) {
    if (totalVaultCount === 0 && activeNav === "all" && !searchQuery) {
      mount(container, el("div", { className: "empty-list-card" }, icon("vault", "ico"), el("h3", { textContent: "Your vault is empty" }), el("p", { className: "muted", textContent: "Add your first item, login, card, or import an existing 1Password / Bitwarden backup." }), el("div", { className: "empty-list-actions" }, el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: handlers.onNewItem }, "New Item"), el("button", { type: "button", className: "btn btn-secondary btn-sm", onClick: handlers.onOpenImport }, "Import"))));
    } else {
      const emptyLabel = activeNav === "trash" ? "Trash is empty" : activeNav === "archive" ? "No archived items" : "No matching items";
      mount(container, el("div", { className: "empty-list-card" }, icon(activeNav === "trash" ? "trash" : activeNav === "archive" ? "archive" : "search", "ico"), el("h3", { textContent: emptyLabel }), el("p", {
        className: "muted",
        textContent: searchQuery ? `Nothing matched "${searchQuery}".` : "Items you add or filter here will appear in this list."
      }), activeNav !== "all" || searchQuery ? el("button", { type: "button", className: "btn btn-secondary btn-sm", onClick: handlers.onClearFilter }, "Show All Items") : null));
    }
    return;
  }
  const rowOpts = (entry) => ({
    selectedKey: useSelectedKey,
    selectedIds,
    auditInfo: auditCache?.get(keyFor(entry)) || auditCache?.get(entry.id) || null,
    activeNav,
    showVaultBadge,
    handlers: { ...handlers, keyFor }
  });
  const FIRST_BATCH = 80;
  const CHUNK_SIZE = 120;
  const firstFrag = document.createDocumentFragment();
  const initialEnd = Math.min(entries.length, FIRST_BATCH);
  for (let i = 0;i < initialEnd; i++) {
    firstFrag.appendChild(buildEntryRow(entries[i], rowOpts(entries[i])));
  }
  container.appendChild(firstFrag);
  if (entries.length > FIRST_BATCH) {
    let offset = FIRST_BATCH;
    const pump = () => {
      if (myRender !== chunkRenderId)
        return;
      const frag = document.createDocumentFragment();
      const end = Math.min(entries.length, offset + CHUNK_SIZE);
      for (let i = offset;i < end; i++) {
        frag.appendChild(buildEntryRow(entries[i], rowOpts(entries[i])));
      }
      container.appendChild(frag);
      offset = end;
      if (offset < entries.length) {
        requestAnimationFrame(pump);
      }
    };
    requestAnimationFrame(pump);
  }
}
function syncSelectedRow(container, selectedKeyOrId) {
  if (!container)
    return;
  const prev = container.querySelector(".entry-row.active");
  if (prev) {
    prev.classList.remove("active");
    prev.setAttribute("aria-selected", "false");
    prev.setAttribute("tabindex", "-1");
  }
  if (selectedKeyOrId != null) {
    const sk = String(selectedKeyOrId);
    const next = container.querySelector(`.entry-row[data-key="${CSS.escape(sk)}"]`) || container.querySelector(`.entry-row[data-id="${CSS.escape(sk)}"]`);
    if (next) {
      next.classList.add("active");
      next.setAttribute("aria-selected", "true");
      next.setAttribute("tabindex", "0");
    }
  }
}

// web/public/src/views/lock-screen.js
function attachCapsLockWarning(input, hintEl) {
  if (!input || !hintEl)
    return;
  const check = (e) => {
    const caps = typeof e.getModifierState === "function" && e.getModifierState("CapsLock");
    hintEl.hidden = !caps;
  };
  input.addEventListener("keydown", check);
  input.addEventListener("keyup", check);
  input.addEventListener("blur", () => {
    hintEl.hidden = true;
  });
}
function buildBrandBanner(subtitleText) {
  return el("div", { className: "gate-brand" }, el("div", { className: "gate-logo-squircle", "aria-hidden": "true" }, icon("vault", "ico")), el("div", null, el("h1", { className: "gate-title", textContent: "Lockfast" }), el("p", { className: "muted gate-subtitle", textContent: subtitleText })));
}
function triggerUnlockShake(refs) {
  if (!refs || !refs.unlockCard)
    return;
  refs.unlockCard.classList.remove("animate-shake");
  refs.unlockCard.offsetWidth;
  refs.unlockCard.classList.add("animate-shake");
}
function renderLockScreen({ container, handlers }) {
  const webTokenInput = el("input", {
    id: "web-token-input",
    type: "password",
    required: true,
    autocomplete: "off",
    placeholder: "Paste LOCKFAST_WEB_TOKEN (>= 32 chars)"
  });
  const authError = el("p", { id: "auth-error", className: "form-error", role: "alert", hidden: true });
  const authSubmitBtn = el("button", {
    type: "submit",
    id: "auth-submit-btn",
    className: "btn btn-primary btn-block",
    textContent: "Authenticate Browser"
  });
  const authCard = el("section", { id: "auth-card", className: "gate-card", hidden: true, "aria-labelledby": "auth-heading" }, buildBrandBanner("C11 XChaCha20-Poly1305 encrypted vault"), el("h2", { id: "auth-heading", className: "gate-heading", textContent: "Local Session Verification" }), el("p", { className: "muted", textContent: "Enter the single-user local web access token generated for this server session." }), el("form", {
    id: "auth-form",
    className: "stack",
    onSubmit: async (e) => {
      e.preventDefault();
      authError.hidden = true;
      authSubmitBtn.disabled = true;
      try {
        await handlers.onAuthenticate(webTokenInput.value.trim());
      } catch (err) {
        authError.textContent = err?.message || "Authentication failed";
        authError.hidden = false;
      } finally {
        authSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { for: "web-token-input", textContent: "Local Access Token" }), webTokenInput), authError, authSubmitBtn));
  const createPassword = el("input", {
    id: "create-password",
    type: "password",
    required: true,
    minlength: "8",
    maxlength: "255",
    autocomplete: "new-password",
    placeholder: "Minimum 8 characters"
  });
  const createConfirm = el("input", {
    id: "create-password-confirm",
    type: "password",
    required: true,
    minlength: "8",
    maxlength: "255",
    autocomplete: "new-password",
    placeholder: "Re-enter master password"
  });
  const createStrengthBar = el("div", { id: "create-strength-bar", className: "strength-bar" });
  const createStrengthLabel = el("span", { className: "muted", textContent: "Enter at least 8 characters" });
  const createError = el("p", { id: "create-error", className: "form-error", role: "alert", hidden: true });
  const createSubmitBtn = el("button", {
    type: "submit",
    id: "create-submit-btn",
    className: "btn btn-primary btn-block",
    textContent: "Create Encrypted Vault"
  });
  createPassword.addEventListener("input", () => {
    const info = estimatePasswordStrength(createPassword.value);
    createStrengthBar.style.width = `${info.score}%`;
    createStrengthBar.dataset.tier = info.tier;
    createStrengthLabel.textContent = info.score > 0 ? `${info.label} · ${info.entropyBits} bits` : "Enter at least 8 characters";
  });
  const createCard = el("section", { id: "create-card", className: "gate-card", hidden: true, "aria-labelledby": "create-heading" }, buildBrandBanner("Initialize your local encrypted SQLite vault"), el("h2", { id: "create-heading", className: "gate-heading", textContent: "Create Master Password" }), el("p", { className: "muted", textContent: "Derives an Argon2id KEK wrapping a random 256-bit DEK cached inside locked agent memory." }), el("form", {
    id: "create-form",
    className: "stack",
    onSubmit: async (e) => {
      e.preventDefault();
      createError.hidden = true;
      if (createPassword.value !== createConfirm.value) {
        createError.textContent = "Passwords do not match";
        createError.hidden = false;
        return;
      }
      createSubmitBtn.disabled = true;
      try {
        await handlers.onCreateVault(createPassword.value);
      } catch (err) {
        createError.textContent = err?.message || "Failed to create vault";
        createError.hidden = false;
      } finally {
        createSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { for: "create-password", textContent: "Master Password" }), createPassword, el("div", { className: "strength-meter", "aria-hidden": "true" }, createStrengthBar), createStrengthLabel), el("div", { className: "field" }, el("label", { for: "create-password-confirm", textContent: "Confirm Master Password" }), createConfirm), createError, createSubmitBtn));
  const vaultSelectWrap = el("div", { id: "gate-vault-picker", className: "gate-vault-picker", hidden: true });
  const vaultSelect = el("select", {
    id: "gate-vault-select",
    className: "gate-vault-select",
    "aria-label": "Select vault to unlock",
    onChange: async (e) => {
      await handlers.onSwitchVaultGate?.(e.target.value);
    }
  });
  vaultSelectWrap.appendChild(vaultSelect);
  const unlockSubtitle = el("p", { id: "unlock-subtitle", className: "muted", textContent: "Enter your Master Password to unlock" });
  const masterPassword = el("input", {
    id: "master-password",
    type: "password",
    required: true,
    autocomplete: "current-password",
    placeholder: "Master password"
  });
  const capsLockHint = el("span", { className: "capslock-hint", hidden: true, textContent: "Caps Lock is on" });
  attachCapsLockWarning(masterPassword, capsLockHint);
  const unlockSubmitBtn = el("button", {
    type: "submit",
    id: "unlock-submit-btn",
    className: "btn btn-primary unlock-arrow-btn",
    "aria-label": "Unlock vault",
    title: "Unlock vault"
  }, icon("unlock", "ico ico-sm"));
  const unlockError = el("p", { id: "unlock-error", className: "form-error", role: "alert", hidden: true });
  const recoverPanel = el("div", { id: "recover-panel", className: "recover-box", hidden: true });
  const recoverShares = el("textarea", {
    id: "recover-shares-input",
    rows: "4",
    placeholder: `LFRK-1-...
-or-
LFSS-1-2of3-...
LFSS-2-2of3-...`,
    spellcheck: "false"
  });
  const recoverNewPw = el("input", {
    id: "recover-new-pw",
    type: "password",
    minlength: "8",
    maxlength: "255",
    required: true,
    autocomplete: "new-password",
    placeholder: "New Master Password (>= 8 chars)"
  });
  const recoverConfirmPw = el("input", {
    id: "recover-confirm-pw",
    type: "password",
    minlength: "8",
    maxlength: "255",
    required: true,
    autocomplete: "new-password",
    placeholder: "Confirm New Master Password"
  });
  const recoverError = el("p", { id: "recover-error", className: "form-error", role: "alert", hidden: true });
  const recoverSubmitBtn = el("button", {
    type: "submit",
    id: "recover-submit-btn",
    className: "btn btn-secondary btn-sm",
    textContent: "Recover & Reset Master Password"
  });
  const recoverToggleBtn = el("button", {
    type: "button",
    id: "toggle-recover-btn",
    className: "btn-text",
    "aria-expanded": "false",
    textContent: "Recover with Emergency Key or Shamir Shares",
    onClick: () => {
      const open = recoverPanel.hidden;
      recoverPanel.hidden = !open;
      recoverToggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
      if (open)
        recoverShares.focus();
    }
  });
  mount(recoverPanel, el("form", {
    id: "recover-form",
    className: "stack",
    onSubmit: async (e) => {
      e.preventDefault();
      recoverError.hidden = true;
      if (recoverNewPw.value !== recoverConfirmPw.value) {
        recoverError.textContent = "New passwords do not match";
        recoverError.hidden = false;
        return;
      }
      const shares = recoverShares.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (shares.length === 0) {
        recoverError.textContent = "Paste your Emergency Recovery Key or Shamir shares (one per line)";
        recoverError.hidden = false;
        return;
      }
      recoverSubmitBtn.disabled = true;
      try {
        await handlers.onRecoverVault(shares, recoverNewPw.value);
      } catch (err) {
        recoverError.textContent = err?.message || "Recovery failed";
        recoverError.hidden = false;
      } finally {
        recoverSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { for: "recover-shares-input", textContent: "Emergency Key (LFRK-...) or M Shamir Shares" }), recoverShares), el("div", { className: "field" }, el("label", { for: "recover-new-pw", textContent: "New Master Password" }), recoverNewPw), el("div", { className: "field" }, el("label", { for: "recover-confirm-pw", textContent: "Confirm New Master Password" }), recoverConfirmPw), recoverError, recoverSubmitBtn));
  const registryBanner = el("div", { id: "gate-registry-banner", className: "warn-box stack", hidden: true }, el("strong", { id: "gate-registry-title", textContent: "Vault registry requires attention" }), el("p", { id: "gate-registry-msg", className: "muted", textContent: "" }), el("button", {
    type: "button",
    id: "gate-registry-reset-btn",
    className: "btn btn-danger btn-sm",
    textContent: "Reset Corrupted Registry",
    onClick: async () => {
      await handlers.onResetRegistry?.();
    }
  }));
  const agentBadge = el("span", { id: "unlock-agent-badge", className: "gate-chip", textContent: "Agent: —" });
  const versionBadge = el("span", { id: "unlock-version-badge", className: "gate-chip muted", textContent: "Lockfast C11" });
  const unlockCard = el("section", { id: "unlock-card", className: "gate-card gate-card-unlock", hidden: true, "aria-labelledby": "unlock-heading" }, buildBrandBanner("XChaCha20-Poly1305 · Argon2id · Safe Local Bridge"), registryBanner, vaultSelectWrap, el("h2", { id: "unlock-heading", className: "gate-heading", textContent: "Unlock Vault" }), unlockSubtitle, el("form", {
    id: "unlock-form",
    className: "stack",
    onSubmit: async (e) => {
      e.preventDefault();
      unlockError.hidden = true;
      unlockSubmitBtn.disabled = true;
      try {
        await handlers.onUnlockVault(masterPassword.value);
      } catch (err) {
        unlockError.textContent = err?.message || "Unlock failed";
        unlockError.hidden = false;
        triggerUnlockShake({ unlockCard });
        masterPassword.select();
      } finally {
        unlockSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { for: "master-password", className: "visually-hidden", textContent: "Master Password" }), el("div", { className: "unlock-input-group" }, masterPassword, unlockSubmitBtn), capsLockHint), unlockError), el("div", { className: "gate-foot" }, recoverToggleBtn, recoverPanel), el("div", { className: "gate-badges" }, agentBadge, versionBadge));
  clear(container);
  mount(container, authCard, createCard, unlockCard);
  return {
    authCard,
    authForm: authCard.querySelector("#auth-form"),
    webTokenInput,
    authError,
    createCard,
    createForm: createCard.querySelector("#create-form"),
    createPassword,
    createConfirm,
    createError,
    unlockCard,
    unlockForm: unlockCard.querySelector("#unlock-form"),
    vaultSelectWrap,
    vaultSelect,
    masterPassword,
    unlockError,
    unlockSubtitle,
    registryBanner,
    registryTitle: registryBanner.querySelector("#gate-registry-title"),
    registryMsg: registryBanner.querySelector("#gate-registry-msg"),
    agentBadge,
    versionBadge,
    recoverPanel,
    recoverToggleBtn,
    recoverError
  };
}

// web/public/src/views/sidebar.js
function computeSidebarStats(entries, auditSummary) {
  const nonTrashed = [];
  let activeCount = 0;
  let favCount = 0;
  let archiveCount = 0;
  let trashCount = 0;
  const catCounts = new Map;
  const folderCounts = new Map;
  const colCounts = new Map;
  const tagCounts = new Map;
  const tagItemKeys = new Map;
  for (const e of entries) {
    if (Number(e.trashedAt || 0) > 0) {
      trashCount++;
      continue;
    }
    nonTrashed.push(e);
    if (e.archived) {
      archiveCount++;
      continue;
    }
    activeCount++;
    if (e.favorite)
      favCount++;
    const type = inferEntryType(e);
    catCounts.set(type, (catCounts.get(type) || 0) + 1);
    if (e.folder)
      folderCounts.set(e.folder, (folderCounts.get(e.folder) || 0) + 1);
    if (e.collection)
      colCounts.set(e.collection, (colCounts.get(e.collection) || 0) + 1);
    const eKey = `${e.vaultUuid || "default"}:${e.id}`;
    if (Array.isArray(e.tags)) {
      for (const rawT of e.tags) {
        const t = String(rawT || "").trim();
        if (!t)
          continue;
        tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
        const segs = t.split("/").filter(Boolean).slice(0, 8);
        let acc = "";
        for (const seg of segs) {
          acc = acc ? `${acc}/${seg}` : seg;
          if (!tagItemKeys.has(acc))
            tagItemKeys.set(acc, new Set);
          tagItemKeys.get(acc).add(eKey);
        }
      }
    }
  }
  const tagRoot = { children: new Map };
  for (const [fullPath, keysSet] of tagItemKeys.entries()) {
    const parts = fullPath.split("/");
    let cur = tagRoot;
    let curPath = "";
    for (const part of parts) {
      curPath = curPath ? `${curPath}/${part}` : part;
      if (!cur.children.has(part)) {
        cur.children.set(part, {
          name: part,
          fullPath: curPath,
          count: 0,
          children: new Map
        });
      }
      cur = cur.children.get(part);
      if (curPath === fullPath) {
        cur.count = keysSet.size;
      }
    }
  }
  let watchtowerAlerts = 0;
  if (auditSummary) {
    watchtowerAlerts = Number(auditSummary.weakCount || 0) + Number(auditSummary.reusedGroupCount || 0) + Number(auditSummary.insecureUrlCount || 0) + Number(auditSummary.staleCount || 0);
  }
  return {
    all: activeCount,
    favorites: favCount,
    archive: archiveCount,
    trash: trashCount,
    totp: Number(auditSummary?.totpCount || 0),
    watchtowerAlerts,
    catCounts,
    folders: [...folderCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    collections: [...colCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    tags: [...tagCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    tagRoot
  };
}
function buildNavItem({
  viewKey,
  iconName,
  label,
  countId = null,
  countVal = null,
  badgeVal = null,
  activeView,
  onSelect
}) {
  const isActive = activeView === viewKey;
  const hideCount = countVal == null;
  const ic = icon(iconName, "ico nav-ico");
  return el("button", {
    type: "button",
    className: `nav-item${isActive ? " active" : ""}`,
    dataset: { view: viewKey },
    "aria-current": isActive ? "page" : null,
    onClick: () => onSelect(viewKey)
  }, ic, el("span", { className: "nav-label", textContent: label }), el("span", {
    id: countId,
    className: "nav-count",
    hidden: hideCount || viewKey === "trash" && countVal === 0,
    textContent: countVal != null ? String(countVal) : ""
  }), badgeVal != null && badgeVal > 0 ? el("span", {
    id: countId ? `${countId}-alert` : null,
    className: "nav-alert-badge",
    textContent: String(badgeVal),
    title: `${badgeVal} Watchtower security recommendations`
  }) : null);
}
function buildCollapsibleSection({ id, title, isCollapsed, onToggle, children }) {
  return el("section", { className: `nav-section${isCollapsed ? " collapsed" : ""}` }, el("button", {
    type: "button",
    className: "nav-section-head",
    "aria-expanded": isCollapsed ? "false" : "true",
    onClick: () => onToggle(id)
  }, inlineSvgIcon("chevron-down", "ico ico-xs nav-chevron"), el("span", { textContent: title })), el("div", { className: "nav-section-body", hidden: isCollapsed }, ...children));
}
function formatVaultDisplayName(filename) {
  if (!filename)
    return "Personal Vault";
  const base = String(filename).replace(/\.db$/i, "");
  if (base === "vault")
    return "Personal Vault";
  return base.charAt(0).toUpperCase() + base.slice(1);
}
function renderSidebar({ container, state, handlers }) {
  const savedScroll = container.scrollTop;
  const stats = computeSidebarStats(state.entries, state.audit?.summary);
  const {
    activeNav,
    collapsedSections,
    activeVault,
    activeVaultUuid,
    vaults = [],
    namespaces = [],
    collections = [],
    selection = { type: "vault", targetId: "", activeVaultUuid: "" },
    activeNamespaceId = "all",
    journal = []
  } = state;
  const unlockedVaults = vaults.filter((v) => v.unlocked);
  const activeVaultObj = vaults.find((v) => v.uuid === activeVaultUuid) || vaults.find((v) => v.active) || vaults.find((v) => v.filename === activeVault);
  const activeCollection = selection?.type === "collection" ? collections.find((c) => c.id === selection.targetId) : null;
  let switchTitle = "Personal Vault";
  let switchSub = activeVault || "Lockfast C11";
  if (selection?.type === "all") {
    switchTitle = "All Vaults";
    switchSub = `${unlockedVaults.length}/${vaults.length} unlocked`;
  } else if (activeCollection) {
    switchTitle = activeCollection.name;
    switchSub = `Collection · ${activeCollection.vaultUuids?.length || 0} vaults`;
  } else if (activeVaultObj) {
    switchTitle = activeVaultObj.unlocked ? activeVaultObj.displayName || formatVaultDisplayName(activeVaultObj.filename) : `Locked (${activeVaultObj.filename})`;
    switchSub = activeVaultObj.filename || "Lockfast C11";
  } else {
    switchTitle = formatVaultDisplayName(activeVault);
  }
  const vaultBtn = el("button", {
    type: "button",
    id: "vault-switcher-btn",
    className: "vault-switcher-btn",
    popovertarget: "vault-switcher-popover",
    "aria-haspopup": "menu",
    "aria-expanded": "false",
    title: "Switch vault scope or create vaults",
    onClick: (e) => handlers.onOpenVaultSwitcher?.(e.currentTarget)
  }, el("div", { className: "brand-mark" }, el("span", { className: "brand-squircle" }, icon("vault", "ico"))), el("div", { className: "brand-meta" }, el("span", { className: "brand-name", textContent: switchTitle }), el("span", {
    className: "brand-sub",
    textContent: switchSub
  })), inlineSvgIcon("chevron-down", "ico ico-xs vault-caret"));
  const visibleVaults = activeNamespaceId && activeNamespaceId !== "all" ? vaults.filter((v) => v.namespaceId === activeNamespaceId) : vaults;
  const scopeChildren = [];
  if (namespaces.length > 0) {
    scopeChildren.push(el("select", {
      id: "sidebar-ns-select",
      className: "sidebar-ns-select",
      "aria-label": "Filter vaults by account namespace",
      onChange: (e) => handlers.onSelectNamespace?.(e.target.value)
    }, el("option", { value: "all", textContent: `All Accounts (${vaults.length})`, selected: activeNamespaceId === "all" }), ...namespaces.map((ns) => el("option", {
      value: ns.id,
      textContent: `${ns.name} (${ns.kind})`,
      selected: activeNamespaceId === ns.id
    }))));
  }
  scopeChildren.push(el("button", {
    type: "button",
    className: `nav-item${selection?.type === "all" ? " active" : ""}`,
    dataset: { scopeType: "all" },
    onClick: () => handlers.onSelectScope?.("all", "")
  }, icon("vault", "ico nav-ico"), el("span", { className: "nav-label", textContent: "All Vaults" }), el("span", { className: "nav-count", textContent: `${unlockedVaults.length}/${vaults.length}` })));
  for (const col of collections) {
    const isSel = selection?.type === "collection" && selection.targetId === col.id;
    scopeChildren.push(el("div", { className: "scope-row" }, el("button", {
      type: "button",
      className: `nav-item scope-main-btn${isSel ? " active" : ""}`,
      dataset: { scopeType: "collection", targetId: col.id },
      onClick: () => handlers.onSelectScope?.("collection", col.id)
    }, icon("tag", "ico nav-ico"), el("span", { className: "nav-label", textContent: col.name }), el("span", { className: "nav-count", textContent: String(col.vaultUuids?.length || 0) })), el("button", {
      type: "button",
      className: "btn-icon btn-xs",
      title: `Edit collection "${col.name}"`,
      "aria-label": `Edit collection ${col.name}`,
      onClick: () => handlers.onOpenCollectionDialog?.(col)
    }, icon("edit", "ico ico-xs"))));
  }
  for (const v of visibleVaults) {
    const isSel = selection?.type === "vault" && selection.targetId === v.uuid;
    const label = v.unlocked ? v.displayName || formatVaultDisplayName(v.filename) : `Locked (${v.filename})`;
    const stateTag = v.state === "unlocked" ? String(v.entryCount ?? 0) : v.state === "missing" || v.state === "offline" || v.state === "corrupt" ? v.state : "locked";
    scopeChildren.push(el("div", { className: "scope-row" }, el("button", {
      type: "button",
      className: `nav-item scope-main-btn${isSel ? " active" : ""}`,
      dataset: { scopeType: "vault", vaultUuid: v.uuid },
      onClick: () => handlers.onSelectScope?.("vault", v.uuid)
    }, icon(v.unlocked ? "vault" : "lock", "ico nav-ico"), el("span", { className: "nav-label", textContent: label }), el("span", { className: `nav-count scope-state-${v.state}`, textContent: stateTag })), v.state === "locked" ? el("button", {
      type: "button",
      className: "btn-icon btn-xs",
      title: `Unlock ${v.filename}`,
      "aria-label": `Unlock ${v.filename}`,
      onClick: () => handlers.onPromptUnlockVault?.(v)
    }, icon("unlock", "ico ico-xs")) : v.unlocked && unlockedVaults.length > 1 ? el("button", {
      type: "button",
      className: "btn-icon btn-xs",
      title: `Lock ${label}`,
      "aria-label": `Lock ${label}`,
      onClick: () => handlers.onLockSingleVault?.(v.uuid)
    }, icon("lock", "ico ico-xs")) : null));
  }
  scopeChildren.push(el("div", { className: "scope-actions-bar" }, el("button", {
    type: "button",
    id: "new-collection-btn",
    className: "btn-text-xs",
    onClick: () => handlers.onOpenCollectionDialog?.(null)
  }, "+ Collection"), el("button", {
    type: "button",
    id: "manage-vaults-btn",
    className: "btn-text-xs",
    onClick: () => handlers.onOpenVaultManager?.()
  }, journal.length > 0 ? `Manage (${journal.length} pending)` : "Manage Vaults…")));
  const scopesBlock = buildCollapsibleSection({
    id: "vaults",
    title: "Vaults & Collections",
    isCollapsed: collapsedSections.has("vaults"),
    onToggle: handlers.onToggleSection,
    children: scopeChildren
  });
  const primaryBlock = el("div", { className: "nav-group" }, buildNavItem({
    viewKey: "all",
    iconName: "vault",
    label: "All Items",
    countId: "nav-count-all",
    countVal: stats.all,
    activeView: activeNav,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "favorites",
    iconName: "star",
    label: "Favorites",
    countId: "nav-count-favorites",
    countVal: stats.favorites,
    activeView: activeNav,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "watchtower",
    iconName: "shield",
    label: "Watchtower",
    countId: "nav-count-watchtower",
    countVal: null,
    badgeVal: stats.watchtowerAlerts,
    activeView: activeNav,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "totp",
    iconName: "clock",
    label: "2FA Codes",
    countId: "nav-count-totp",
    countVal: stats.totp,
    activeView: activeNav,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "archive",
    iconName: "archive",
    label: "Archive",
    countId: "nav-count-archive",
    countVal: stats.archive,
    activeView: activeNav,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "trash",
    iconName: "trash",
    label: "Trash",
    countId: "nav-count-trash",
    countVal: stats.trash,
    activeView: activeNav,
    onSelect: handlers.onSelectView
  }));
  const coreCatSet = new Set(["login", "note", "card", "identity", "passkey"]);
  const categoryItems = ITEM_CATEGORIES.filter((c) => coreCatSet.has(c.id) || (stats.catCounts.get(c.id) || 0) > 0).map((c) => {
    const cnt = stats.catCounts.get(c.id) || 0;
    return buildNavItem({
      viewKey: `cat:${c.id}`,
      iconName: c.icon,
      label: c.plural,
      countVal: cnt,
      activeView: activeNav,
      onSelect: handlers.onSelectView
    });
  });
  const categoriesBlock = buildCollapsibleSection({
    id: "categories",
    title: "Categories",
    isCollapsed: collapsedSections.has("categories"),
    onToggle: handlers.onToggleSection,
    children: categoryItems
  });
  const collapsedTags = state.collapsedTags || new Set;
  const tagRows = [];
  function appendTagTreeRows(nodeMap, depth) {
    const sorted = [...nodeMap.values()].sort((a, b) => a.name.localeCompare(b.name));
    for (const node of sorted) {
      const hasChildren = node.children.size > 0;
      const isNodeCollapsed = collapsedTags.has(node.fullPath);
      const navItem = buildNavItem({
        viewKey: `tag:${node.fullPath}`,
        iconName: "tag",
        label: node.name,
        countVal: node.count,
        activeView: activeNav,
        onSelect: handlers.onSelectView
      });
      navItem.classList.add("nav-tag-btn");
      navItem.title = node.fullPath;
      const row = el("div", { className: "nav-tag-row", style: { "--tag-depth": String(depth) } }, hasChildren ? el("button", {
        type: "button",
        className: "nav-tree-toggle",
        "aria-expanded": isNodeCollapsed ? "false" : "true",
        "aria-label": `${isNodeCollapsed ? "Expand" : "Collapse"} tag ${node.fullPath}`,
        onClick: (ev) => {
          ev.stopPropagation();
          handlers.onToggleTagNode?.(node.fullPath);
        }
      }, el("span", { "aria-hidden": "true", textContent: isNodeCollapsed ? "▸" : "▾" })) : el("span", { className: "nav-tree-spacer", "aria-hidden": "true" }), navItem);
      tagRows.push(row);
      if (hasChildren && !isNodeCollapsed) {
        appendTagTreeRows(node.children, depth + 1);
      }
    }
  }
  appendTagTreeRows(stats.tagRoot.children, 0);
  const tagsBlock = tagRows.length > 0 ? buildCollapsibleSection({
    id: "tags",
    title: "Tags",
    isCollapsed: collapsedSections.has("tags"),
    onToggle: handlers.onToggleSection,
    children: tagRows
  }) : null;
  const foldersBlock = stats.folders.length > 0 ? buildCollapsibleSection({
    id: "folders",
    title: "Folders",
    isCollapsed: collapsedSections.has("folders"),
    onToggle: handlers.onToggleSection,
    children: stats.folders.map(([name, cnt]) => buildNavItem({
      viewKey: `folder:${name}`,
      iconName: "folder",
      label: name,
      countVal: cnt,
      activeView: activeNav,
      onSelect: handlers.onSelectView
    }))
  }) : null;
  const collectionsBlock = stats.collections.length > 0 ? buildCollapsibleSection({
    id: "collections",
    title: "Collections",
    isCollapsed: collapsedSections.has("collections"),
    onToggle: handlers.onToggleSection,
    children: stats.collections.map(([name, cnt]) => buildNavItem({
      viewKey: `col:${name}`,
      iconName: "tag",
      label: name,
      countVal: cnt,
      activeView: activeNav,
      onSelect: handlers.onSelectView
    }))
  }) : null;
  const utilsBlock = el("div", { className: "nav-group nav-utilities" }, el("span", { className: "nav-util-label", textContent: "Tools & Vault" }), el("button", { type: "button", id: "nav-gen-btn", className: "utility-item", onClick: handlers.onOpenGenerator }, icon("dice", "ico nav-ico"), el("span", { textContent: "Generator" })), el("button", { type: "button", id: "nav-transfer-btn", className: "utility-item", onClick: handlers.onOpenTransfer }, icon("transfer", "ico nav-ico"), el("span", { textContent: "Import & Export" })), el("button", { type: "button", id: "nav-emergency-btn", className: "utility-item", onClick: handlers.onOpenEmergency }, icon("lifebuoy", "ico nav-ico"), el("span", { textContent: "Emergency Kit" })), el("button", { type: "button", id: "nav-settings-btn", className: "utility-item", onClick: handlers.onOpenSettings }, icon("settings", "ico nav-ico"), el("span", { textContent: "Settings" })));
  const sidebarHeader = el("div", { className: "sidebar-header" }, vaultBtn, el("button", {
    type: "button",
    id: "close-sidebar-btn",
    className: "btn-icon mobile-close-btn",
    "aria-label": "Close sidebar",
    onClick: handlers.onCloseMobile
  }, icon("x", "ico ico-sm")));
  const footer = el("div", { className: "sidebar-footer" }, el("span", { className: "engine-chip", textContent: "C11 · XChaCha20" }), el("button", {
    type: "button",
    id: "help-shortcuts-btn",
    className: "btn-text-xs",
    onClick: handlers.onOpenHelp,
    title: "Keyboard shortcuts (?)"
  }, "Shortcuts ?"));
  clear(container);
  mount(container, sidebarHeader, el("nav", { className: "sidebar-nav", "aria-label": "Vault collections" }, scopesBlock, primaryBlock, categoriesBlock, tagsBlock, foldersBlock, collectionsBlock, utilsBlock), footer);
  container.scrollTop = savedScroll;
  return {
    folders: stats.folders,
    collections: stats.collections,
    tags: stats.tags
  };
}

// web/public/src/views/totp-grid.js
function flashTotpCardCopied(cardEl) {
  if (!cardEl)
    return;
  const badge = cardEl.querySelector(".totp-card-copied");
  if (!badge)
    return;
  badge.hidden = false;
  setTimeout(() => {
    badge.hidden = true;
  }, 1500);
}
function updateTotpGridTimers(gridContainer, items) {
  if (!gridContainer || !items?.length)
    return;
  const nowMs = Date.now();
  const byId = new Map(items.map((it) => [entryKey(it), it]));
  for (const card of gridContainer.querySelectorAll(".totp-card")) {
    const item = byId.get(card.dataset.key || card.dataset.id);
    if (!item)
      continue;
    const period = Math.max(15, Number(item.totpPeriodSec || 30));
    const rem = computeTotpRemaining(period, nowMs);
    const urgency = totpUrgencyLevel(rem, period);
    const numEl = card.querySelector(".totp-card-sec");
    if (numEl)
      numEl.textContent = `${rem}s`;
    const arc = card.querySelector(".totp-ring-progress");
    if (arc) {
      const r = parseFloat(arc.getAttribute("r") || "12");
      const circ = 2 * Math.PI * r;
      arc.style.strokeDashoffset = (circ * (1 - rem / period)).toFixed(2);
      arc.classList.remove("urgency-ok", "urgency-warn", "urgency-critical");
      arc.classList.add(`urgency-${urgency}`);
    }
    const copyBtn = card.querySelector(".totp-card-copy-area");
    if (copyBtn) {
      copyBtn.setAttribute("aria-label", `${item.title}, code ${formatTotpCode(item.totpCode)}, ${rem} seconds remaining. Click to copy.`);
    }
  }
}
function renderTotpGridView({ container, items, searchQuery, onFilterInput, handlers }) {
  const cleanSearch = (searchQuery || "").trim().toLowerCase();
  const visible = cleanSearch ? items.filter((it) => (it.title || "").toLowerCase().includes(cleanSearch) || (it.username || "").toLowerCase().includes(cleanSearch) || (it.folder || "").toLowerCase().includes(cleanSearch)) : items;
  const searchInput = el("input", {
    type: "search",
    id: "totp-view-search",
    className: "totp-filter-input",
    value: searchQuery || "",
    placeholder: "Filter authenticator codes…",
    "aria-label": "Filter 2FA codes",
    onInput: (e) => onFilterInput?.(e.target.value)
  });
  const header = el("header", { className: "dash-header" }, el("div", null, el("h1", { id: "totp-view-heading", className: "dash-title", textContent: "2FA Verification Codes" }), el("p", {
    className: "muted",
    textContent: "Live RFC 6238 tokens across 30s and custom periods. Click any card to copy."
  })), el("div", { className: "totp-header-actions" }, searchInput, el("button", {
    type: "button",
    className: "btn btn-secondary btn-sm",
    onClick: handlers.onRefresh
  }, "Refresh")));
  if (visible.length === 0) {
    clear(container);
    mount(container, header, el("div", { className: "empty-list-card dash-empty" }, icon("clock", "ico"), el("h3", { textContent: cleanSearch ? "No matching 2FA codes" : "No 2FA secrets stored yet" }), el("p", {
      className: "muted",
      textContent: cleanSearch ? `No TOTP items match "${searchQuery}".` : "Add a TOTP secret or otpauth:// URI to any vault item to track live codes here."
    }), cleanSearch ? el("button", { type: "button", className: "btn btn-secondary btn-sm", onClick: handlers.onClearSearch }, "Show All Codes") : null));
    return { grid: null };
  }
  const nowMs = Date.now();
  const cards = visible.map((item) => {
    const period = Math.max(15, Number(item.totpPeriodSec || 30));
    const rem = computeTotpRemaining(period, nowMs);
    const urgency = totpUrgencyLevel(rem, period);
    const formattedCode = formatTotpCode(item.totpCode);
    const k = entryKey(item);
    const cardEl = el("div", {
      className: "totp-card",
      dataset: { key: k, id: String(item.id), vaultUuid: item.vaultUuid || "" }
    });
    const copyBtn = el("button", {
      type: "button",
      className: "totp-card-copy-area",
      "aria-label": `${item.title}, code ${formattedCode}, ${rem} seconds remaining. Click to copy.`,
      onClick: () => handlers.onCopyCode(item.id, cardEl, item)
    }, el("div", { className: "totp-card-top" }, createSquircleAvatar({ entry: item }), el("div", { className: "totp-card-meta" }, el("div", { className: "totp-card-title", textContent: item.title || "Untitled" }), el("div", { className: "totp-card-sub", textContent: item.username || item.folder || "Authenticator" })), el("div", { className: "totp-ring-wrap" }, createTotpSvgRing({ remaining: rem, period, size: 32, strokeWidth: 2.8, urgency }), el("span", { className: "totp-card-sec", textContent: `${rem}s` }))), el("div", { className: "totp-card-code-row" }, el("span", { className: "totp-card-code mono-text", textContent: formattedCode }), el("span", { className: "totp-card-copied", hidden: true, textContent: "Copied" })));
    const footRow = el("div", { className: "totp-card-foot" }, el("span", { className: "muted", textContent: `${item.totpDigits || 6}-digit · ${period}s` }), el("div", { className: "totp-card-foot-btns" }, el("button", {
      type: "button",
      className: "btn-text-xs",
      onClick: () => handlers.onInspectItem(item)
    }, "Inspect")));
    cardEl.append(copyBtn, footRow);
    return cardEl;
  });
  const grid = el("div", { className: "totp-cards-grid" }, ...cards);
  clear(container);
  mount(container, header, grid);
  return { grid };
}

// web/public/src/views/watchtower.js
function scoreTierColor(score) {
  if (score >= 85)
    return "good";
  if (score >= 60)
    return "fair";
  return "bad";
}
function buildScoreGauge(score) {
  const s = Math.max(0, Math.min(100, Number(score || 0)));
  const r = 46;
  const circ = 2 * Math.PI * r;
  const dash = circ * (1 - s / 100);
  const tier = scoreTierColor(s);
  const svg = svgEl("svg", { class: "wt-gauge-svg", width: "112", height: "112", viewBox: "0 0 112 112", "aria-hidden": "true" }, svgEl("circle", { class: "wt-gauge-track", cx: "56", cy: "56", r: String(r), fill: "none", "stroke-width": "9" }), svgEl("circle", {
    class: `wt-gauge-fill tier-${tier}`,
    cx: "56",
    cy: "56",
    r: String(r),
    fill: "none",
    "stroke-width": "9",
    "stroke-linecap": "round",
    "stroke-dasharray": circ.toFixed(2),
    "stroke-dashoffset": dash.toFixed(2),
    transform: "rotate(-90 56 56)"
  }));
  return el("div", { className: "wt-gauge" }, svg, el("div", { className: "wt-gauge-center" }, el("strong", { textContent: String(s) }), el("span", { textContent: "Score" })));
}
function buildStatCard({ key, label, count, hint, activeFilter, tone, onSelect }) {
  return el("button", {
    type: "button",
    className: `wt-metric-card tone-${tone}${activeFilter === key ? " active" : ""}`,
    "aria-pressed": activeFilter === key ? "true" : "false",
    onClick: () => onSelect(activeFilter === key ? "all" : key)
  }, el("span", { className: "wt-metric-count", textContent: String(count) }), el("strong", { className: "wt-metric-label", textContent: label }), el("span", { className: "wt-metric-hint", textContent: hint }));
}
function buildFindingRow(entry, item, reasonLabel, badges, { showQuickFix, onInspectItem, onQuickReplace }) {
  return el("div", { className: "wt-finding-row" }, el("button", {
    type: "button",
    className: "wt-finding-main",
    onClick: () => onInspectItem(entry)
  }, createSquircleAvatar({ entry, auditInfo: item }), el("div", { className: "wt-finding-body" }, el("strong", { textContent: entry.title || "Untitled" }), el("span", { className: "muted", textContent: entry.username || entry.url || reasonLabel })), el("div", { className: "wt-finding-tags" }, ...badges)), showQuickFix && onQuickReplace ? el("button", {
    type: "button",
    className: "btn btn-secondary btn-xs wt-fix-btn",
    title: "Generate unique strong password and update item",
    onClick: (e) => onQuickReplace(entry, e.currentTarget)
  }, "Generate & Replace") : null);
}
function buildFindingContent({
  auditCache,
  allEntries,
  wtFilter,
  onInspectItem,
  onQuickReplacePassword
}) {
  const entryMap = new Map(allEntries.map((e) => [entryKey(e), e]));
  const items = auditCache?.items || [];
  const nodes = [];
  const showReusedGroups = wtFilter === "all" || wtFilter === "reused";
  if (showReusedGroups) {
    const groups = new Map;
    for (const item of items) {
      if (item.archived || !item.reused || !item.reuseTag)
        continue;
      const entry = entryMap.get(entryKey(item)) || allEntries.find((e) => e.id === item.id);
      if (!entry)
        continue;
      if (!groups.has(item.reuseTag))
        groups.set(item.reuseTag, []);
      groups.get(item.reuseTag).push({ entry, item });
    }
    if (groups.size > 0) {
      let groupIdx = 1;
      for (const [, members] of groups) {
        if (members.length < 2)
          continue;
        nodes.push(el("div", { className: "wt-reuse-group" }, el("div", { className: "wt-reuse-head" }, el("span", { className: "badge badge-bad", textContent: `Reused Cluster #${groupIdx++}` }), el("span", {
          className: "muted",
          textContent: `${members.length} items share the exact same password`
        })), el("div", { className: "wt-reuse-list" }, ...members.map(({ entry, item }) => buildFindingRow(entry, item, "Shared password", [
          item.strengthScore < 60 ? el("span", { className: "badge badge-bad", textContent: `${item.strengthScore}%` }) : null
        ], {
          showQuickFix: true,
          onInspectItem,
          onQuickReplace: onQuickReplacePassword
        })))));
      }
    }
  }
  for (const item of items) {
    if (item.archived)
      continue;
    const entry = entryMap.get(entryKey(item)) || allEntries.find((e) => e.id === item.id);
    if (!entry)
      continue;
    const isWeak = item.hasPassword && item.strengthScore < 60;
    const isReused = Boolean(item.reused);
    const isStale = Boolean(item.isStale);
    const isHttp = Boolean(item.insecureHttp);
    const isNo2fa = Boolean(item.missingTwoFactor);
    if (wtFilter === "reused")
      continue;
    if (wtFilter === "weak" && !isWeak)
      continue;
    if (wtFilter === "stale" && !isStale)
      continue;
    if (wtFilter === "http" && !isHttp)
      continue;
    if (wtFilter === "mfa" && !isNo2fa)
      continue;
    if (wtFilter === "all" && !(isWeak || isStale || isHttp || isNo2fa))
      continue;
    const badges = [];
    if (isWeak)
      badges.push(el("span", { className: "badge badge-bad", textContent: `Weak ${item.strengthScore}%` }));
    if (isStale)
      badges.push(el("span", { className: "badge badge-warn", textContent: `${item.ageDays}d old` }));
    if (isHttp)
      badges.push(el("span", { className: "badge badge-warn", textContent: "HTTP" }));
    if (isNo2fa)
      badges.push(el("span", { className: "badge badge-muted", textContent: "No saved OTP or passkey" }));
    nodes.push(buildFindingRow(entry, item, formatRelativeDate(entry.updatedAt || entry.createdAt), badges, {
      showQuickFix: isWeak || isStale,
      onInspectItem,
      onQuickReplace: onQuickReplacePassword
    }));
  }
  return nodes;
}
function renderWatchtowerView({
  container,
  auditCache,
  allEntries,
  wtFilter,
  handlers
}) {
  const sum = auditCache?.summary || {};
  const filterTabs = [
    ["all", "All Recommendations"],
    ["weak", `Weak (${sum.weakCount || 0})`],
    ["reused", `Reused (${sum.reusedGroupCount || 0} groups)`],
    ["stale", `Aged > 1 Yr (${sum.staleCount || 0})`],
    ["http", `HTTP (${sum.insecureUrlCount || 0})`],
    ["mfa", `No saved OTP or passkey (${sum.missing2faCount || 0})`]
  ];
  const tabBar = el("div", { className: "wt-filter-pills", role: "tablist", "aria-label": "Watchtower finding filter" }, ...filterTabs.map(([k, lbl]) => el("button", {
    type: "button",
    role: "tab",
    className: `wt-pill${wtFilter === k ? " active" : ""}`,
    "aria-selected": wtFilter === k ? "true" : "false",
    dataset: { wtFilter: k },
    textContent: lbl,
    onClick: () => handlers.onFilterChange(k)
  })));
  const findings = buildFindingContent({
    auditCache,
    allEntries,
    wtFilter,
    onInspectItem: handlers.onInspectItem,
    onQuickReplacePassword: handlers.onQuickReplacePassword
  });
  const findingsWrap = el("div", { id: "wt-findings-list", className: "wt-findings-list" }, findings.length > 0 ? findings : el("div", { className: "empty-list-card dash-empty" }, icon("shield", "ico"), el("h3", { textContent: "No issues in this Watchtower category" }), el("p", {
    className: "muted",
    textContent: "All checked items in your vault meet offline strength and hygiene rules."
  })));
  clear(container);
  mount(container, el("header", { className: "dash-header" }, el("div", null, el("h1", { id: "wt-heading", className: "dash-title", textContent: "Watchtower Security Audit" }), el("p", {
    className: "muted",
    textContent: "100% offline evaluation in locked C11 memory — zero external breach-API leaks."
  })), el("button", { type: "button", className: "btn btn-secondary btn-sm", onClick: () => handlers.onRefresh?.() }, "Re-scan Vault")), el("div", { className: "wt-hero-card" }, buildScoreGauge(sum.healthScore), el("div", { className: "wt-metrics-grid" }, buildStatCard({
    key: "weak",
    label: "Weak Passwords",
    count: sum.weakCount || 0,
    hint: "Under 60% entropy score",
    activeFilter: wtFilter,
    tone: (sum.weakCount || 0) > 0 ? "bad" : "good",
    onSelect: handlers.onFilterChange
  }), buildStatCard({
    key: "reused",
    label: "Reused Passwords",
    count: sum.reusedEntryCount || 0,
    hint: `${sum.reusedGroupCount || 0} shared cluster(s)`,
    activeFilter: wtFilter,
    tone: (sum.reusedEntryCount || 0) > 0 ? "bad" : "good",
    onSelect: handlers.onFilterChange
  }), buildStatCard({
    key: "stale",
    label: "Items unchanged over a year",
    count: sum.staleCount || 0,
    hint: "Over 365 days old",
    activeFilter: wtFilter,
    tone: (sum.staleCount || 0) > 0 ? "warn" : "good",
    onSelect: handlers.onFilterChange
  }), buildStatCard({
    key: "http",
    label: "Unsecured HTTP",
    count: sum.insecureUrlCount || 0,
    hint: "Non-HTTPS login URL",
    activeFilter: wtFilter,
    tone: (sum.insecureUrlCount || 0) > 0 ? "warn" : "good",
    onSelect: handlers.onFilterChange
  }), buildStatCard({
    key: "mfa",
    label: "No saved OTP or passkey",
    count: sum.missing2faCount || 0,
    hint: "No TOTP or Passkey",
    activeFilter: wtFilter,
    tone: (sum.missing2faCount || 0) > 0 ? "muted" : "good",
    onSelect: handlers.onFilterChange
  }))), tabBar, findingsWrap);
  return { findingsContainer: findingsWrap };
}
function updateWatchtowerFindings({
  listContainer,
  auditCache,
  allEntries,
  wtFilter,
  onInspectItem,
  onQuickReplacePassword
}) {
  if (!listContainer)
    return;
  const findings = buildFindingContent({
    auditCache,
    allEntries,
    wtFilter,
    onInspectItem,
    onQuickReplacePassword
  });
  clear(listContainer);
  if (findings.length > 0) {
    mount(listContainer, ...findings);
  } else {
    mount(listContainer, el("div", { className: "empty-list-card dash-empty" }, icon("shield", "ico"), el("h3", { textContent: "No issues in this Watchtower category" }), el("p", { className: "muted", textContent: "All items in this category are clean." })));
  }
}

// web/public/src/app.js
var els = {
  gateShell: byId("gate-shell"),
  vaultShell: byId("vault-shell"),
  sidebarScrim: byId("sidebar-scrim"),
  sidebar: byId("sidebar"),
  openSidebarBtn: byId("open-sidebar-btn"),
  topbarViewTitle: byId("topbar-view-title"),
  searchForm: byId("search-form"),
  searchQuery: byId("search-query"),
  clearSearchBtn: byId("clear-search-btn"),
  openPaletteBtn: byId("open-palette-btn"),
  clipboardPill: byId("clipboard-pill"),
  clipboardSec: byId("clipboard-sec"),
  clearClipboardBtn: byId("clear-clipboard-btn"),
  idlePill: byId("idle-pill"),
  idleRem: byId("idle-rem"),
  latencyText: byId("c11-latency-text"),
  addEntryBtn: byId("add-entry-btn"),
  addMenuTrigger: byId("add-menu-trigger"),
  addTypeMenu: byId("add-type-menu"),
  lockBtn: byId("lock-btn"),
  listPane: byId("list-pane"),
  scopeStatusBanner: byId("scope-status-banner"),
  listHeaderSlot: byId("list-header-slot"),
  bulkActionSlot: byId("bulk-action-slot"),
  entriesList: byId("entries-list"),
  detailPane: byId("detail-pane"),
  inspectorEmpty: byId("inspector-empty"),
  inspectorCard: byId("inspector-card"),
  editorCard: byId("editor-card"),
  watchtowerView: byId("watchtower-view"),
  totpView: byId("totp-view"),
  folderDatalist: byId("folder-datalist"),
  collectionDatalist: byId("collection-datalist"),
  toastRegion: byId("toast-region"),
  vaultSwitcherPopover: byId("vault-switcher-popover"),
  rowContextMenu: byId("row-context-menu"),
  paletteDialog: byId("palette-dialog"),
  largeTypeDialog: byId("large-type-dialog"),
  largeTypeGrid: byId("large-type-grid"),
  deleteDialog: byId("delete-dialog"),
  deleteEntryName: byId("delete-entry-name"),
  deleteDialogCopy: byId("delete-dialog-copy"),
  deleteError: byId("delete-error"),
  confirmDeleteBtn: byId("confirm-delete-btn"),
  genDialog: byId("gen-dialog"),
  genColoredOutput: byId("gen-colored-output"),
  genEntropyPill: byId("gen-entropy-pill"),
  genLatencyPill: byId("gen-latency-pill"),
  genPwLen: byId("gen-pw-len"),
  genPwLenVal: byId("gen-pw-len-val"),
  genOptUpper: byId("gen-opt-upper"),
  genOptLower: byId("gen-opt-lower"),
  genOptDigits: byId("gen-opt-digits"),
  genOptSymbols: byId("gen-opt-symbols"),
  genOptNoAmbig: byId("gen-opt-noambig"),
  genOptsPassword: byId("gen-opts-password"),
  genOptsPassphrase: byId("gen-opts-passphrase"),
  genPpWords: byId("gen-pp-words"),
  genPpWordsVal: byId("gen-pp-words-val"),
  genPpSep: byId("gen-pp-sep"),
  genPpCap: byId("gen-pp-cap"),
  genPpNum: byId("gen-pp-num"),
  genOptsPin: byId("gen-opts-pin"),
  genPinLen: byId("gen-pin-len"),
  genPinLenVal: byId("gen-pin-len-val"),
  genHistoryList: byId("gen-history-list"),
  genError: byId("gen-error"),
  genRegenerateBtn: byId("gen-regenerate-btn"),
  genCopyBtn: byId("gen-copy-btn"),
  transferDialog: byId("transfer-dialog"),
  exportForm: byId("export-form"),
  exportFormat: byId("export-format"),
  exportPwField: byId("export-pw-field"),
  exportPassword: byId("export-password"),
  exportPlaintextWarn: byId("export-plaintext-warn"),
  exportConsentWrap: byId("export-consent-wrap"),
  exportConsent: byId("export-plaintext-consent"),
  exportError: byId("export-error"),
  exportSubmitBtn: byId("export-submit-btn"),
  importForm: byId("import-form"),
  importFile: byId("import-file"),
  importFormat: byId("import-format"),
  importPassword: byId("import-password"),
  importResult: byId("import-result"),
  importError: byId("import-error"),
  importSubmitBtn: byId("import-submit-btn"),
  emergencyDialog: byId("emergency-dialog"),
  emergencyError: byId("emergency-error"),
  keyslotsTbody: byId("keyslots-tbody"),
  keyslotCreateForm: byId("keyslot-create-form"),
  ksLabel: byId("ks-label"),
  ksScheme: byId("ks-scheme"),
  ksCustomRow: byId("ks-custom-row"),
  ksThreshold: byId("ks-threshold"),
  ksShares: byId("ks-shares"),
  ksCreateBtn: byId("ks-create-btn"),
  ksGeneratedBox: byId("ks-generated-box"),
  ksGeneratedTitle: byId("ks-generated-title"),
  ksPrintBtn: byId("ks-print-btn"),
  ksSecretsList: byId("ks-secrets-list"),
  rotateDekForm: byId("rotate-dek-form"),
  rotateDekPw: byId("rotate-dek-pw"),
  rotateDekBtn: byId("rotate-dek-btn"),
  qrDialog: byId("qr-dialog"),
  qrDialogSub: byId("qr-dialog-sub"),
  qrCodeStage: byId("qr-code-stage"),
  qrCopyUriBtn: byId("qr-copy-uri-btn"),
  vaultCreateDialog: byId("vault-create-dialog"),
  vaultCreateForm: byId("vault-create-form"),
  vaultCreateName: byId("vault-create-name"),
  vaultCreateNs: byId("vault-create-ns"),
  vaultCreatePw: byId("vault-create-pw"),
  vaultCreateConfirm: byId("vault-create-confirm"),
  vaultCreateError: byId("vault-create-error"),
  vaultUnlockDialog: byId("vault-unlock-dialog"),
  vaultUnlockForm: byId("vault-unlock-form"),
  vaultUnlockSub: byId("vault-unlock-sub"),
  vaultUnlockPw: byId("vault-unlock-pw"),
  vaultUnlockError: byId("vault-unlock-error"),
  collectionDialog: byId("collection-dialog"),
  collectionForm: byId("collection-form"),
  collectionEditId: byId("collection-edit-id"),
  collectionEditName: byId("collection-edit-name"),
  collectionVaultsList: byId("collection-vaults-list"),
  collectionError: byId("collection-error"),
  collectionDeleteBtn: byId("collection-delete-btn"),
  transferItemDialog: byId("transfer-item-dialog"),
  transferItemForm: byId("transfer-item-form"),
  xferItemSummary: byId("xfer-item-summary"),
  xferItemKind: byId("xfer-item-kind"),
  xferItemDst: byId("xfer-item-dst"),
  xferItemError: byId("xfer-item-error"),
  xferItemSubmit: byId("xfer-item-submit"),
  vaultManageDialog: byId("vault-manage-dialog"),
  vaultManageError: byId("vault-manage-error"),
  vmNewVaultBtn: byId("vm-new-vault-btn"),
  vmVaultsList: byId("vm-vaults-list"),
  vmEnrollForm: byId("vm-enroll-form"),
  vmEnrollPath: byId("vm-enroll-path"),
  vmEnrollNs: byId("vm-enroll-ns"),
  vmNsList: byId("vm-ns-list"),
  vmNsForm: byId("vm-ns-form"),
  vmNsName: byId("vm-ns-name"),
  vmNsKind: byId("vm-ns-kind"),
  vmJournalSec: byId("vm-journal-sec"),
  vmJournalList: byId("vm-journal-list"),
  settingsDialog: byId("settings-dialog"),
  settingsError: byId("settings-error"),
  autoLockToggle: byId("auto-lock-toggle"),
  idleLockSelect: byId("idle-lock-select"),
  masterForm: byId("master-form"),
  curMasterPw: byId("cur-master-pw"),
  newMasterPw: byId("new-master-pw"),
  confirmMasterPw: byId("confirm-master-pw"),
  masterFormError: byId("master-form-error"),
  masterSaveBtn: byId("master-save-btn"),
  engineDiagGrid: byId("engine-diag-grid"),
  unsavedDialog: byId("unsaved-dialog"),
  unsavedKeepBtn: byId("unsaved-keep-btn"),
  unsavedStayBtn: byId("unsaved-stay-btn"),
  unsavedDiscardBtn: byId("unsaved-discard-btn"),
  helpDialog: byId("help-dialog"),
  printKitArea: byId("print-kit-area")
};
var gateRefs = null;
var listHeaderRefs = null;
var inspectorRefs = null;
var editorCtrl = null;
var pendingUnsavedAction = null;
var watchtowerRefs = null;
var totpGridRefs = null;
var paletteApi = null;
var clipTimer = null;
var clipRemainingSec = 0;
var activeClipboardToast = null;
var secretAutoHideTimer = null;
var totpTimer = null;
var idleTimer = null;
var largeTypeTimer = null;
var searchDebounceTimer = null;
var inspectSeq = 0;
var pendingUnlockVaultUuid = "";
var pendingTransferItems = [];
var pendingDeleteTarget = null;
function activeTargetVaultUuid() {
  const st = getState();
  return st.inspectedEntry?.vaultUuid || st.selectedVaultUuid || st.activeVaultUuid || "";
}
function getSelectedEntryRecord() {
  const st = getState();
  if (st.inspectedEntry)
    return st.inspectedEntry;
  if (st.selectedKey) {
    const byKey = st.entries.find((e) => entryKey(e) === st.selectedKey);
    if (byKey)
      return byKey;
  }
  return st.entries.find((e) => e.id === st.selectedId) || null;
}
function vaultLabelForState(v) {
  if (!v)
    return "Vault";
  return v.unlocked ? v.displayName || v.filename.replace(/\.db$/i, "") : `Locked (${v.filename})`;
}
var genMode = "password";
var genHistory = [];
var lastGeneratedSecret = "";
var currentQrUri = "";
var totpFilterQuery = "";
var totpLastStep = new Map;
var pendingDeleteMode = "permanent";
var pendingDeleteId = null;
function updateLatency(us) {
  if (typeof us !== "number" || !Number.isFinite(us) || us <= 0)
    return;
  els.latencyText.textContent = us < 1000 ? `${Math.round(us)}µs` : `${(us / 1000).toFixed(1)}ms`;
}
function showDialogError(node, msg) {
  if (!node)
    return;
  if (!msg) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.textContent = String(msg);
  node.hidden = false;
}
function applyThemePreference(pref) {
  const mode = pref === "light" || pref === "dark" ? pref : "auto";
  document.documentElement.dataset.theme = mode;
  try {
    localStorage.setItem("lockfast-theme", mode);
  } catch {}
  setState({ theme: mode });
  document.querySelectorAll(".theme-opt").forEach((btn) => {
    const target = btn.dataset.themeVal === "system" ? "auto" : btn.dataset.themeVal;
    btn.setAttribute("aria-pressed", target === mode ? "true" : "false");
  });
}
function applyDensityPreference(density) {
  const d = density === "compact" ? "compact" : "cozy";
  document.documentElement.dataset.density = d;
  saveDensity(d);
  setState({ density: d });
  document.querySelectorAll(".density-opt").forEach((btn) => {
    btn.setAttribute("aria-pressed", btn.dataset.densityVal === d ? "true" : "false");
  });
}
function syncSliderVisual(slider) {
  if (!slider)
    return;
  const min = Number(slider.min || 0);
  const max = Number(slider.max || 100);
  const val = Number(slider.value || min);
  const pct = max > min ? (val - min) * 100 / (max - min) : 0;
  slider.style.setProperty("--val-pct", `${pct.toFixed(1)}%`);
}
function setWorkspacePaneMode(mode) {
  const showList = mode !== "watchtower" && mode !== "totp";
  els.listPane.hidden = !showList;
  els.inspectorEmpty.hidden = mode !== "empty";
  els.inspectorCard.hidden = mode !== "inspector";
  els.editorCard.hidden = mode !== "editor";
  els.watchtowerView.hidden = mode !== "watchtower";
  els.totpView.hidden = mode !== "totp";
}
function syncToastRegionPopover() {
  if (!els.toastRegion)
    return;
  const hasToasts = els.toastRegion.childElementCount > 0;
  try {
    if (hasToasts) {
      if (els.toastRegion.matches(":popover-open")) {
        els.toastRegion.hidePopover();
      }
      els.toastRegion.showPopover();
    } else if (els.toastRegion.matches(":popover-open")) {
      els.toastRegion.hidePopover();
    }
  } catch {}
}
function dismissToastNode(toast) {
  if (!toast || !toast.parentNode)
    return;
  if (toast === activeClipboardToast)
    activeClipboardToast = null;
  toast.remove();
  syncToastRegionPopover();
}
function dismissActiveClipboardToast() {
  if (activeClipboardToast)
    dismissToastNode(activeClipboardToast);
}
function showToast(message, kind = "info", durationMs = 4200, opts = {}) {
  if (!message)
    return;
  const clipTotal = Number(opts.clipboardSec || 0);
  const subText = opts.sub || "";
  ariaNotify(clipTotal > 0 ? `${message} Clears in ${clipTotal} seconds.` : message, kind === "error" ? "assertive" : "polite");
  if (clipTotal > 0)
    dismissActiveClipboardToast();
  while (els.toastRegion.childElementCount >= 3) {
    dismissToastNode(els.toastRegion.firstElementChild);
  }
  const toast = el("div", { className: `toast ${kind}` });
  const body = el("div", { className: "toast-body" }, el("div", { className: "toast-title", textContent: message }), subText ? el("div", { className: "toast-sub muted", textContent: subText }) : null);
  toast.appendChild(body);
  let timerId = null;
  const closeNow = () => {
    if (timerId) {
      clearTimeout(timerId);
      timerId = null;
    }
    dismissToastNode(toast);
  };
  if (clipTotal > 0) {
    toast.classList.add("toast-clipboard");
    const countdownSpan = el("span", { className: "toast-countdown", textContent: `Clears in ${clipTotal}s` });
    const barFill = el("div", { className: "toast-progress-fill" });
    barFill.style.width = "100%";
    body.appendChild(countdownSpan);
    toast.append(el("button", { type: "button", className: "toast-action-btn", textContent: "Clear", onClick: () => void clearClipboardNow() }), el("button", { type: "button", className: "toast-dismiss", "aria-label": "Dismiss", textContent: "×", onClick: closeNow }), el("div", { className: "toast-progress", "aria-hidden": "true" }, barFill));
    toast._countdownEl = countdownSpan;
    toast._progressFill = barFill;
    toast._totalSec = clipTotal;
    activeClipboardToast = toast;
  } else {
    toast.appendChild(el("button", { type: "button", className: "toast-dismiss", "aria-label": "Dismiss", textContent: "×", onClick: closeNow }));
  }
  els.toastRegion.appendChild(toast);
  syncToastRegionPopover();
  const life = clipTotal > 0 ? clipTotal * 1000 + 800 : durationMs;
  if (life > 0) {
    timerId = setTimeout(closeNow, life);
    toast._timerId = timerId;
  }
}
async function clearClipboardNow() {
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  clipRemainingSec = 0;
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  try {
    await navigator.clipboard?.writeText?.("");
  } catch {}
  try {
    const res = await clearClipboard();
    updateLatency(res.elapsedUs);
    showToast("Clipboard cleared cleanly.", "info", 2500);
  } catch {
    showToast("Cleared active clipboard session.", "info", 2500);
  }
}
function startClipboardCountdown(sec = 30) {
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  clipRemainingSec = sec;
  els.clipboardSec.textContent = `${clipRemainingSec}s`;
  els.clipboardPill.hidden = false;
  clipTimer = setInterval(() => {
    clipRemainingSec -= 1;
    if (clipRemainingSec <= 0) {
      clearInterval(clipTimer);
      clipTimer = null;
      els.clipboardPill.hidden = true;
      dismissActiveClipboardToast();
      return;
    }
    els.clipboardSec.textContent = `${clipRemainingSec}s`;
    if (activeClipboardToast?._countdownEl) {
      activeClipboardToast._countdownEl.textContent = `Clears in ${clipRemainingSec}s`;
      if (activeClipboardToast._progressFill) {
        const pct = Math.max(0, Math.min(100, clipRemainingSec / activeClipboardToast._totalSec * 100));
        activeClipboardToast._progressFill.style.width = `${pct.toFixed(1)}%`;
      }
    }
  }, 1000);
}
async function fallbackBrowserCopy(text, label) {
  try {
    if (navigator.clipboard && window.isSecureContext !== false) {
      await navigator.clipboard.writeText(text);
      startClipboardCountdown(30);
      showToast(`Copied ${label} via browser clipboard.`, "success", 30000, { clipboardSec: 30 });
      return true;
    }
  } catch {}
  return false;
}
function reportCopyButton(button, ok) {
  if (!button)
    return;
  const orig = button.dataset.origLabel || button.textContent || "Copy";
  if (!button.dataset.origLabel)
    button.dataset.origLabel = orig;
  const span = button.querySelector(".btn-label-inline");
  if (span)
    span.textContent = ok ? "Copied" : "Failed";
  else if (!button.querySelector(".ico"))
    button.textContent = ok ? "Copied" : "Failed";
  button.classList.toggle("is-copied", ok);
  setTimeout(() => {
    button.classList.remove("is-copied");
    if (span)
      span.textContent = "Copy";
    else if (!button.querySelector(".ico"))
      button.textContent = orig;
  }, 1300);
}
function clearInspectorSecrets() {
  if (secretAutoHideTimer) {
    clearTimeout(secretAutoHideTimer);
    secretAutoHideTimer = null;
  }
  if (inspectorRefs) {
    if (inspectorRefs.passwordEl) {
      inspectorRefs.passwordEl.textContent = "••••••••••••";
      inspectorRefs.passwordEl.classList.add("is-masked");
      inspectorRefs.pwRevealed = false;
    }
    if (inspectorRefs.notesEl) {
      inspectorRefs.notesEl.textContent = "Protected notes hidden — click Show to decrypt.";
      inspectorRefs.notesEl.classList.add("is-masked", "muted");
      inspectorRefs.notesRevealed = false;
    }
    if (inspectorRefs.totpSecretEl) {
      inspectorRefs.totpSecretEl.textContent = "";
      inspectorRefs.totpSecretEl.hidden = true;
      inspectorRefs.totpSecretRevealed = false;
    }
  }
  if (els.largeTypeDialog.open)
    els.largeTypeDialog.close();
  clear(els.largeTypeGrid);
  if (els.qrDialog.open)
    els.qrDialog.close();
  clear(els.qrCodeStage);
  currentQrUri = "";
  if (byId("ed-password"))
    byId("ed-password").value = "";
}
function clearAllInMemorySecrets() {
  clearInspectorSecrets();
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  if (totpTimer) {
    clearInterval(totpTimer);
    totpTimer = null;
  }
  lastGeneratedSecret = "";
  genHistory = [];
  if (els.genColoredOutput)
    els.genColoredOutput.textContent = "";
  renderGenHistory();
  byId("detail-pane")?.querySelectorAll("input, textarea").forEach((node) => {
    if ("value" in node)
      node.value = "";
  });
  document.querySelectorAll("dialog[open]").forEach((dlg) => {
    if (dlg !== els.helpDialog)
      dlg.close();
  });
  [
    gateRefs?.masterPassword,
    gateRefs?.createPassword,
    gateRefs?.createConfirm,
    els.curMasterPw,
    els.newMasterPw,
    els.confirmMasterPw,
    els.exportPassword,
    els.importPassword,
    els.rotateDekPw,
    els.vaultCreatePw,
    els.vaultCreateConfirm
  ].forEach((node) => {
    if (node)
      node.value = "";
  });
}
function scheduleSecretAutoHide() {
  if (secretAutoHideTimer)
    clearTimeout(secretAutoHideTimer);
  secretAutoHideTimer = setTimeout(() => {
    secretAutoHideTimer = null;
    if (inspectorRefs?.pwRevealed)
      toggleRevealPassword(true);
    if (inspectorRefs?.totpSecretRevealed)
      toggleRevealTotpSecret(true);
  }, 30000);
}
function startIdleTimer() {
  if (idleTimer)
    clearInterval(idleTimer);
  setState({ lastActivityAt: Date.now() });
  const tick = () => {
    const { unlocked, idleTimeoutSec, lastActivityAt } = getState();
    if (!unlocked || !idleTimeoutSec || idleTimeoutSec <= 0) {
      els.idlePill.hidden = true;
      return;
    }
    const elapsedSec = Math.floor((Date.now() - lastActivityAt) / 1000);
    const rem = Math.max(0, idleTimeoutSec - elapsedSec);
    if (rem <= 0) {
      lockVaultNow("Vault auto-locked after browser inactivity timeout.");
      return;
    }
    if (rem <= 120) {
      const m = Math.floor(rem / 60);
      const s = String(rem % 60).padStart(2, "0");
      els.idleRem.textContent = `${m}:${s}`;
      els.idlePill.hidden = false;
    } else {
      els.idlePill.hidden = true;
    }
  };
  tick();
  idleTimer = setInterval(tick, 1000);
}
function stopIdleTimer() {
  if (idleTimer) {
    clearInterval(idleTimer);
    idleTimer = null;
  }
  els.idlePill.hidden = true;
}
async function persistVaultPrefs(patch) {
  const cur = getState().prefs || {};
  const next = { ...cur, ...patch };
  setState({ prefs: next });
  if (!getState().unlocked)
    return;
  try {
    await savePrefs(next);
  } catch {}
}
function applyVaultPrefs(prefs) {
  if (!prefs || typeof prefs !== "object")
    return;
  const patch = { prefs };
  if (prefs.sortBy) {
    patch.sortBy = normalizeSortBy(prefs.sortBy);
    saveSortBy(patch.sortBy);
  }
  if (prefs.sortDir === "asc" || prefs.sortDir === "desc") {
    patch.sortDir = prefs.sortDir;
    saveSortDir(prefs.sortDir);
  }
  if (prefs.density === "compact" || prefs.density === "cozy") {
    applyDensityPreference(prefs.density);
  }
  if (typeof prefs.idleTimeoutSec === "number" && prefs.idleTimeoutSec >= 0) {
    patch.idleTimeoutSec = prefs.idleTimeoutSec;
    saveIdlePreference(prefs.idleTimeoutSec);
  }
  setState(patch);
}
function renderScopeStatusBanner() {
  const box = els.scopeStatusBanner;
  if (!box)
    return;
  clear(box);
  const { registryStatus, registryError, vaults = [], scopeSummary, selection, journal = [] } = getState();
  const blocks = [];
  if (registryStatus && registryStatus !== "ok") {
    blocks.push(el("div", { className: "scope-alert is-danger" }, el("span", { textContent: registryError || "Vault registry is corrupt or unsafe." }), el("button", {
      type: "button",
      className: "btn btn-danger btn-xs",
      onClick: async () => {
        if (!confirm("Reset corrupted vault registry? Your vault .db files stay on disk and can be re-enrolled."))
          return;
        try {
          await resetRegistry();
          await refreshState();
          showToast("Vault registry reset cleanly.", "success");
        } catch (err) {
          showToast(err.message || "Failed resetting registry", "error");
        }
      }
    }, "Reset Registry")));
  }
  if (scopeSummary && (scopeSummary.lockedCount > 0 || scopeSummary.missingCount > 0 || scopeSummary.offlineCount > 0 || scopeSummary.corruptCount > 0)) {
    const affected = vaults.filter((v) => v.inScope && !v.unlocked);
    const msgs = [];
    if (scopeSummary.lockedCount > 0)
      msgs.push(`${scopeSummary.lockedCount} locked`);
    if (scopeSummary.missingCount > 0)
      msgs.push(`${scopeSummary.missingCount} missing`);
    if (scopeSummary.offlineCount > 0)
      msgs.push(`${scopeSummary.offlineCount} offline`);
    if (scopeSummary.corruptCount > 0)
      msgs.push(`${scopeSummary.corruptCount} corrupt`);
    const btns = affected.filter((v) => v.state === "locked").map((v) => el("button", {
      type: "button",
      className: "btn btn-secondary btn-xs",
      onClick: () => openUnlockVaultDialog(v)
    }, `Unlock ${v.filename}`));
    blocks.push(el("div", { className: "scope-alert is-warn" }, el("span", { textContent: `Scope (${selection?.type || "vault"}): ${msgs.join(", ")} vault(s) unavailable.` }), btns.length > 0 ? el("div", { className: "scope-alert-actions" }, ...btns) : null));
  }
  if (journal.length > 0) {
    blocks.push(el("div", { className: "scope-alert is-info" }, el("span", { textContent: `${journal.length} pending cross-vault transfer operation(s) can be resumed.` }), el("button", {
      type: "button",
      className: "btn btn-secondary btn-xs",
      onClick: () => void openVaultManageDialog()
    }, "Review Journal")));
  }
  if (blocks.length === 0) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  mount(box, ...blocks);
}
async function openVaultSwitcherMenu(anchorEl) {
  const pop = els.vaultSwitcherPopover;
  clear(pop);
  pop.appendChild(el("div", { className: "menu-loading muted", textContent: "Loading vaults…" }));
  try {
    pop.showPopover();
  } catch {}
  positionAnchoredPopover(anchorEl, pop, { align: "start", useCssAnchor: false });
  try {
    const res = await fetchVaults();
    const vaults = res.vaults || [];
    const namespaces = res.namespaces || [];
    const collections = res.collections || [];
    const selection = res.selection || getState().selection;
    setState({
      vaults,
      namespaces,
      collections,
      selection,
      activeVault: res.activeVault || "",
      activeVaultUuid: res.activeVaultUuid || ""
    });
    clear(pop);
    pop.appendChild(el("button", {
      type: "button",
      className: `menu-item${selection?.type === "all" ? " active" : ""}`,
      role: "menuitem",
      onClick: async () => {
        try {
          pop.hidePopover();
        } catch {}
        await handleSelectScope("all", "");
      }
    }, icon("vault", "ico ico-sm"), el("div", { className: "vault-menu-label" }, el("strong", { textContent: "All Vaults" }), el("span", { className: "muted", textContent: `${vaults.filter((v) => v.unlocked).length}/${vaults.length} unlocked` }))));
    for (const col of collections) {
      const isColSel = selection?.type === "collection" && selection.targetId === col.id;
      pop.appendChild(el("button", {
        type: "button",
        className: `menu-item${isColSel ? " active" : ""}`,
        role: "menuitem",
        onClick: async () => {
          try {
            pop.hidePopover();
          } catch {}
          await handleSelectScope("collection", col.id);
        }
      }, icon("tag", "ico ico-sm"), el("div", { className: "vault-menu-label" }, el("strong", { textContent: col.name }), el("span", { className: "muted", textContent: `Collection · ${col.vaultUuids?.length || 0} vaults` }))));
    }
    if (vaults.length > 0)
      pop.appendChild(el("hr", { className: "menu-sep" }));
    for (const v of vaults) {
      const displayName = v.unlocked ? v.displayName || (v.filename === "vault.db" ? "Personal Vault" : v.filename.replace(/\.db$/i, "")) : `Locked (${v.filename})`;
      const isSel = selection?.type === "vault" && selection.targetId === v.uuid;
      pop.appendChild(el("button", {
        type: "button",
        className: `menu-item${isSel ? " active" : ""}`,
        role: "menuitem",
        onClick: async () => {
          try {
            pop.hidePopover();
          } catch {}
          await handleSelectScope("vault", v.uuid);
        }
      }, icon(isSel ? "check" : v.unlocked ? "vault" : "lock", "ico ico-sm"), el("div", { className: "vault-menu-label" }, el("strong", { textContent: displayName }), el("span", { className: "muted", textContent: `${v.filename} · ${v.state}` }))));
    }
    pop.append(el("hr", { className: "menu-sep" }), el("button", {
      type: "button",
      className: "menu-item",
      role: "menuitem",
      onClick: () => {
        try {
          pop.hidePopover();
        } catch {}
        openCreateVaultDialog();
      }
    }, icon("plus", "ico ico-sm"), el("span", { textContent: "New Encrypted Vault…" })), el("button", {
      type: "button",
      className: "menu-item",
      role: "menuitem",
      onClick: () => {
        try {
          pop.hidePopover();
        } catch {}
        openVaultManageDialog();
      }
    }, icon("settings", "ico ico-sm"), el("span", { textContent: "Manage Vaults, Accounts & Journal…" })));
    positionAnchoredPopover(anchorEl, pop, { align: "start", useCssAnchor: false });
  } catch (err) {
    clear(pop);
    pop.appendChild(el("p", { className: "form-error", textContent: err.message }));
  }
}
async function handleSelectScope(type, targetId) {
  try {
    closeMobileSidebar(false);
    clearAllInMemorySecrets();
    const res = await selectScope(type, targetId, "");
    updateLatency(res.elapsedUs);
    setState({
      status: res,
      selection: res.selection || { type, targetId, activeVaultUuid: res.activeVaultUuid || "" },
      activeVault: res.activeVault || "",
      activeVaultUuid: res.activeVaultUuid || "",
      namespaces: res.namespaces || getState().namespaces,
      collections: res.collections || getState().collections,
      unlocked: Boolean(res.unlocked),
      initialized: Boolean(res.initialized),
      entries: [],
      filteredEntries: [],
      selectedId: null,
      selectedVaultUuid: "",
      selectedKey: null,
      selectedIds: new Set,
      inspectedEntry: null,
      audit: null,
      auditMap: new Map,
      composerOpen: false
    });
    await refreshState();
  } catch (err) {
    showToast(err.message || "Failed switching scope", "error");
  }
}
async function handleSwitchVault(target) {
  try {
    closeMobileSidebar(false);
    clearAllInMemorySecrets();
    const res = await switchVault(target);
    updateLatency(res.elapsedUs);
    setState({
      status: res,
      activeVault: res.activeVault || "",
      activeVaultUuid: res.activeVaultUuid || "",
      selection: res.selection || getState().selection,
      unlocked: Boolean(res.unlocked),
      initialized: Boolean(res.initialized),
      entries: [],
      filteredEntries: [],
      selectedId: null,
      selectedVaultUuid: "",
      selectedKey: null,
      selectedIds: new Set,
      inspectedEntry: null,
      audit: null,
      auditMap: new Map,
      composerOpen: false
    });
    await refreshState();
    showToast(`Switched vault`, "info");
  } catch (err) {
    showToast(err.message || "Failed switching vault", "error");
  }
}
function openCreateVaultDialog() {
  showDialogError(els.vaultCreateError, "");
  els.vaultCreateForm.reset();
  if (els.vaultCreateNs) {
    clear(els.vaultCreateNs);
    for (const ns of getState().namespaces || []) {
      els.vaultCreateNs.appendChild(el("option", {
        value: ns.id,
        textContent: `${ns.name} (${ns.kind})`,
        selected: getState().activeNamespaceId === ns.id
      }));
    }
  }
  els.vaultCreateDialog.showModal();
  requestAnimationFrame(() => els.vaultCreateName.focus());
}
function openUnlockVaultDialog(vaultObj) {
  if (!vaultObj)
    return;
  pendingUnlockVaultUuid = vaultObj.uuid;
  els.vaultUnlockSub.textContent = `Enter master password for ${vaultObj.filename}`;
  showDialogError(els.vaultUnlockError, "");
  els.vaultUnlockForm.reset();
  els.vaultUnlockDialog.showModal();
  requestAnimationFrame(() => els.vaultUnlockPw.focus());
}
async function handleLockSingleVault(vaultUuid) {
  try {
    clearAllInMemorySecrets();
    await lockSpecificVault(vaultUuid);
    await refreshState();
    showToast("Vault locked.", "info");
  } catch (err) {
    showToast(err.message || "Failed locking vault", "error");
  }
}
function openCollectionDialog(col = null) {
  showDialogError(els.collectionError, "");
  els.collectionEditId.value = col?.id || "";
  els.collectionEditName.value = col?.name || "";
  els.collectionDeleteBtn.hidden = !col?.id;
  clear(els.collectionVaultsList);
  const memberSet = new Set(col?.vaultUuids || []);
  for (const v of getState().vaults || []) {
    const label = vaultLabelForState(v);
    const cb = el("input", {
      type: "checkbox",
      value: v.uuid,
      checked: memberSet.has(v.uuid)
    });
    els.collectionVaultsList.appendChild(el("label", { className: "coll-vault-opt" }, cb, el("span", { textContent: `${label} (${v.filename})` })));
  }
  els.collectionDialog.showModal();
  requestAnimationFrame(() => els.collectionEditName.focus());
}
function openTransferItemDialog(items) {
  pendingTransferItems = (items || []).filter((it) => it && it.id && it.vaultUuid);
  if (pendingTransferItems.length === 0) {
    showToast("Select unlocked item(s) with valid source vault first.", "error");
    return;
  }
  showDialogError(els.xferItemError, "");
  const srcSet = new Set(pendingTransferItems.map((it) => it.vaultUuid));
  const unlockedDsts = (getState().vaults || []).filter((v) => v.unlocked && !(srcSet.size === 1 && srcSet.has(v.uuid)));
  clear(els.xferItemDst);
  for (const v of unlockedDsts) {
    els.xferItemDst.appendChild(el("option", {
      value: v.uuid,
      textContent: `${vaultLabelForState(v)} (${v.filename})`
    }));
  }
  if (unlockedDsts.length === 0) {
    els.xferItemDst.appendChild(el("option", { value: "", textContent: "Unlock another destination vault first" }));
  }
  els.xferItemSubmit.disabled = unlockedDsts.length === 0;
  els.xferItemSummary.textContent = pendingTransferItems.length === 1 ? `Transfer "${pendingTransferItems[0].title || "Untitled"}"` : `Transfer ${pendingTransferItems.length} selected item(s)`;
  els.transferItemDialog.showModal();
}
async function renderVaultManagerLists() {
  const vaultsRes = await fetchVaults().catch(() => null);
  const journalRes = await fetchJournal().catch(() => ({ journal: [] }));
  const vaults = vaultsRes?.vaults || getState().vaults || [];
  const namespaces = vaultsRes?.namespaces || getState().namespaces || [];
  const journal = journalRes?.journal || [];
  if (vaultsRes?.ok) {
    setState({ vaults, namespaces, collections: vaultsRes.collections || getState().collections, journal });
  } else {
    setState({ journal });
  }
  clear(els.vmVaultsList);
  for (const v of vaults) {
    const label = vaultLabelForState(v);
    const nsSel = el("select", {
      className: "vm-ns-select",
      "aria-label": `Namespace for ${label}`,
      onChange: async (e) => {
        try {
          await assignVaultNamespace(v.uuid, e.target.value);
          await renderVaultManagerLists();
          await refreshState();
        } catch (err) {
          showDialogError(els.vaultManageError, err.message);
        }
      }
    }, ...namespaces.map((ns) => el("option", { value: ns.id, textContent: ns.name, selected: ns.id === v.namespaceId })));
    const rowBtns = [
      v.unlocked ? el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        onClick: async () => {
          const nextName = prompt("New encrypted vault display name:", v.displayName || label);
          if (!nextName || !nextName.trim())
            return;
          try {
            await renameVault(v.uuid, nextName.trim());
            await renderVaultManagerLists();
            await refreshState();
          } catch (err) {
            showDialogError(els.vaultManageError, err.message);
          }
        }
      }, "Rename") : el("button", {
        type: "button",
        className: "btn btn-secondary btn-xs",
        onClick: () => {
          els.vaultManageDialog.close();
          openUnlockVaultDialog(v);
        }
      }, "Unlock"),
      v.unlocked && vaults.filter((x) => x.unlocked).length > 1 ? el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        onClick: async () => {
          await handleLockSingleVault(v.uuid);
          await renderVaultManagerLists();
        }
      }, "Lock") : null,
      vaults.length > 1 ? el("button", {
        type: "button",
        className: "btn btn-danger btn-xs",
        onClick: async () => {
          if (!confirm(`Remove "${label}" (${v.filename}) from registry? File remains on disk unless deleted manually.`))
            return;
          try {
            await removeVault(v.uuid, false);
            await renderVaultManagerLists();
            await refreshState();
          } catch (err) {
            showDialogError(els.vaultManageError, err.message);
          }
        }
      }, "Unenroll") : null
    ].filter(Boolean);
    els.vmVaultsList.appendChild(el("div", { className: "vm-row" }, el("div", { className: "vm-row-meta" }, el("strong", { textContent: label }), el("span", { className: "muted", textContent: `${v.filename} · ${v.state}` })), nsSel, el("div", { className: "vm-row-actions" }, ...rowBtns)));
  }
  clear(els.vmEnrollNs);
  for (const ns of namespaces) {
    els.vmEnrollNs.appendChild(el("option", { value: ns.id, textContent: ns.name }));
  }
  clear(els.vmNsList);
  for (const ns of namespaces) {
    els.vmNsList.appendChild(el("div", { className: "vm-row" }, el("div", { className: "vm-row-meta" }, el("strong", { textContent: ns.name }), el("span", { className: "muted", textContent: ns.kind })), el("div", { className: "vm-row-actions" }, el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      onClick: async () => {
        const nn = prompt("Rename namespace:", ns.name);
        if (!nn || !nn.trim())
          return;
        try {
          await renameNamespace(ns.id, nn.trim(), ns.kind);
          await renderVaultManagerLists();
          await refreshState();
        } catch (err) {
          showDialogError(els.vaultManageError, err.message);
        }
      }
    }, "Rename"), namespaces.length > 1 ? el("button", {
      type: "button",
      className: "btn btn-danger btn-xs",
      onClick: async () => {
        try {
          await deleteNamespace(ns.id);
          await renderVaultManagerLists();
          await refreshState();
        } catch (err) {
          showDialogError(els.vaultManageError, err.message);
        }
      }
    }, "Delete") : null)));
  }
  els.vmJournalSec.hidden = journal.length === 0;
  clear(els.vmJournalList);
  for (const op of journal) {
    els.vmJournalList.appendChild(el("div", { className: "vm-row" }, el("div", { className: "vm-row-meta" }, el("strong", { textContent: `${op.kind.toUpperCase()} (${op.completedItems}/${op.totalItems})` }), el("span", { className: "muted mono-text", textContent: op.opId })), el("div", { className: "vm-row-actions" }, el("button", {
      type: "button",
      className: "btn btn-primary btn-xs",
      onClick: async () => {
        try {
          await resumeJournal(op.opId);
          await renderVaultManagerLists();
          await refreshState();
          showToast("Resumed transfer completed.", "success");
        } catch (err) {
          showDialogError(els.vaultManageError, err.message);
        }
      }
    }, "Resume"), el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      onClick: async () => {
        try {
          await discardJournal(op.opId);
          await renderVaultManagerLists();
          renderScopeStatusBanner();
        } catch (err) {
          showDialogError(els.vaultManageError, err.message);
        }
      }
    }, "Discard"))));
  }
}
async function openVaultManageDialog() {
  showDialogError(els.vaultManageError, "");
  els.vaultManageDialog.showModal();
  await renderVaultManagerLists();
}
function syncMobileSidebarInert() {
  const isCompact = window.matchMedia("(max-width: 980px)").matches;
  const open = getState().sidebarOpen;
  if (els.sidebar) {
    els.sidebar.classList.toggle("open", isCompact && open);
    els.sidebar.inert = isCompact ? !open : false;
  }
  const frame = els.vaultShell?.querySelector(".workspace-frame");
  if (frame) {
    frame.inert = isCompact && open;
  }
  if (els.sidebarScrim) {
    els.sidebarScrim.hidden = !(isCompact && open);
  }
  if (els.openSidebarBtn) {
    els.openSidebarBtn.setAttribute("aria-expanded", isCompact && open ? "true" : "false");
  }
}
function closeMobileSidebar(restoreFocus = false) {
  setState({ sidebarOpen: false });
  syncMobileSidebarInert();
  if (restoreFocus && els.openSidebarBtn)
    els.openSidebarBtn.focus();
}
function viewDisplayName(view) {
  if (view === "all")
    return "All Items";
  if (view === "favorites")
    return "Favorites";
  if (view === "watchtower")
    return "Watchtower";
  if (view === "totp")
    return "2FA Verification Codes";
  if (view === "archive")
    return "Archive";
  if (view === "trash")
    return "Trash";
  if (view.startsWith("cat:"))
    return getCategoryMeta(view.slice(4)).plural;
  if (view.startsWith("folder:"))
    return view.slice(7);
  if (view.startsWith("col:"))
    return view.slice(4);
  if (view.startsWith("tag:"))
    return `#${view.slice(4)}`;
  return "All Items";
}
function updateSidebarNavigation() {
  const state = getState();
  const res = renderSidebar({
    container: els.sidebar,
    state,
    handlers: {
      onSelectView: (v) => void switchView(v),
      onToggleSection: (id) => {
        const next = new Set(getState().collapsedSections);
        if (next.has(id))
          next.delete(id);
        else
          next.add(id);
        saveCollapsedSections(next);
        setState({ collapsedSections: next });
        updateSidebarNavigation();
      },
      onToggleTagNode: (tagPath) => {
        const next = new Set(getState().collapsedTags);
        if (next.has(tagPath))
          next.delete(tagPath);
        else
          next.add(tagPath);
        saveCollapsedTags(next);
        setState({ collapsedTags: next });
        updateSidebarNavigation();
      },
      onOpenVaultSwitcher: (btn) => void openVaultSwitcherMenu(btn),
      onSelectScope: (t, tid) => void handleSelectScope(t, tid),
      onSelectNamespace: (nsId) => {
        setState({ activeNamespaceId: nsId || "all" });
        updateSidebarNavigation();
      },
      onPromptUnlockVault: (v) => openUnlockVaultDialog(v),
      onLockSingleVault: (vu) => void handleLockSingleVault(vu),
      onOpenCollectionDialog: (c) => openCollectionDialog(c),
      onOpenVaultManager: () => void openVaultManageDialog(),
      onOpenGenerator: openGeneratorDialog,
      onOpenTransfer: () => openTransferDialog("export"),
      onOpenEmergency: openEmergencyDialog,
      onOpenSettings: openSettingsDialog,
      onOpenHelp: () => els.helpDialog.showModal(),
      onCloseMobile: () => closeMobileSidebar(true)
    }
  });
  clear(els.folderDatalist);
  for (const [name] of res.folders)
    els.folderDatalist.appendChild(el("option", { value: name }));
  clear(els.collectionDatalist);
  for (const [name] of res.collections)
    els.collectionDatalist.appendChild(el("option", { value: name }));
}
function applyFilters() {
  const { entries, activeNav, searchQuery, sortBy, sortDir, auditMap } = getState();
  const q = (searchQuery || "").trim().toLowerCase();
  const matches = entries.filter((e) => {
    const trashed = Number(e.trashedAt || 0) > 0;
    const archived = Boolean(e.archived);
    if (activeNav === "trash") {
      if (!trashed)
        return false;
    } else {
      if (trashed)
        return false;
      if (activeNav === "archive") {
        if (!archived)
          return false;
      } else if (archived) {
        return false;
      }
    }
    if (activeNav === "favorites" && !e.favorite)
      return false;
    if (activeNav.startsWith("cat:") && inferEntryType(e) !== activeNav.slice(4))
      return false;
    if (activeNav.startsWith("folder:") && (e.folder || "") !== activeNav.slice(7))
      return false;
    if (activeNav.startsWith("col:") && (e.collection || "") !== activeNav.slice(4))
      return false;
    if (activeNav.startsWith("tag:")) {
      const targetTag = activeNav.slice(4);
      const prefix = `${targetTag}/`;
      if (!(Array.isArray(e.tags) && e.tags.some((t) => t === targetTag || String(t).startsWith(prefix)))) {
        return false;
      }
    }
    if (q) {
      if (q.startsWith("vault:")) {
        const vf = q.slice(6).trim();
        const vn = (e.vaultName || "").toLowerCase();
        const vu = (e.vaultUuid || "").toLowerCase();
        if (!vf || vn !== vf && vu !== vf && !vn.includes(vf))
          return false;
      } else {
        const hay = `${e.title || ""} ${e.username || ""} ${e.url || ""} ${e.folder || ""} ${e.collection || ""} ${e.vaultName || ""} ${(e.tags || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q))
          return false;
      }
    }
    return true;
  });
  const dirMul = sortDir === "desc" ? -1 : 1;
  matches.sort((a, b) => {
    let cmp = 0;
    if (sortBy === "username") {
      cmp = (a.username || "").localeCompare(b.username || "", undefined, { sensitivity: "base" });
    } else if (sortBy === "modified" || sortBy === "recent") {
      cmp = Number(a.updatedAt || 0) - Number(b.updatedAt || 0);
    } else if (sortBy === "strength") {
      const sa = auditMap.get(entryKey(a))?.strengthScore ?? -1;
      const sb = auditMap.get(entryKey(b))?.strengthScore ?? -1;
      cmp = sa - sb;
    } else {
      cmp = (a.title || "").localeCompare(b.title || "", undefined, { sensitivity: "base" });
    }
    if (cmp !== 0)
      return cmp * dirMul;
    return a.id - b.id;
  });
  setState({ filteredEntries: matches });
}
function renderBulkToolbarNow() {
  const { selectedIds, filteredEntries, activeNav } = getState();
  renderBulkActionBar({
    container: els.bulkActionSlot,
    selectedIds,
    filteredEntries,
    activeNav,
    keyFor: entryKey,
    onSelectAll: () => {
      setState({ selectedIds: new Set(getState().filteredEntries.map((e) => entryKey(e))) });
      renderEntriesList();
      renderBulkToolbarNow();
    },
    onClearSelection: () => {
      setState({ selectedIds: new Set });
      renderEntriesList();
      renderBulkToolbarNow();
    },
    onBulkAction: (action) => void runBulkAction(action)
  });
}
async function runBulkAction(action) {
  const selKeys = getState().selectedIds;
  const targets = getState().entries.filter((e) => selKeys.has(entryKey(e)));
  if (targets.length === 0)
    return;
  if (action === "transfer") {
    openTransferItemDialog(targets);
    return;
  }
  if (action === "delete") {
    const confirmed = confirm(`Permanently delete ${targets.length} item(s) from vault? This cannot be undone.`);
    if (!confirmed)
      return;
  }
  try {
    const uniqueVaults = new Set(targets.map((t) => t.vaultUuid || activeTargetVaultUuid()));
    const res = uniqueVaults.size <= 1 ? await bulkEntries(action, targets.map((t) => t.id), "", targets[0].vaultUuid || activeTargetVaultUuid()) : await bulkEntries(action, targets.map((t) => ({ vaultUuid: t.vaultUuid || activeTargetVaultUuid(), id: t.id })));
    updateLatency(res.elapsedUs);
    setState({ selectedIds: new Set });
    await loadEntries(true);
    ensureAuditLoaded(true);
    showToast(`${action}: updated ${res.affected} item(s).`, "success");
  } catch (err) {
    showToast(err.message || "Bulk action failed", "error");
  }
}
async function emptyTrashNow() {
  const trashCount = getState().entries.filter((e) => Number(e.trashedAt || 0) > 0).length;
  if (trashCount === 0)
    return;
  if (!confirm(`Permanently erase all ${trashCount} trashed item(s)? This cannot be undone.`))
    return;
  try {
    const res = await emptyTrash();
    updateLatency(res.elapsedUs);
    await loadEntries(false);
    ensureAuditLoaded(true);
    showToast(`Emptied trash (${res.deleted} erased).`, "success");
  } catch (err) {
    showToast(err.message || "Failed to empty trash", "error");
  }
}
function openRowContextMenu(entry, targetOpts) {
  const menu = els.rowContextMenu;
  const vu = entry.vaultUuid || activeTargetVaultUuid();
  const aud = getState().auditMap.get(entryKey(entry)) || getState().auditMap.get(entry.id);
  const isTrashed = Number(entry.trashedAt || 0) > 0;
  const closeAndRun = (fn) => () => {
    try {
      menu.hidePopover();
    } catch {}
    fn();
  };
  clear(menu);
  mount(menu, el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => selectEntry(entry)) }, icon("eye", "ico ico-sm"), el("span", { textContent: "Inspect" })), !isTrashed ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(async () => {
    await selectEntry(entry);
    await openInPlaceEditor("edit", getState().inspectedEntry);
  }) }, icon("edit", "ico ico-sm"), el("span", { textContent: "Edit Item" })) : null, entry.username ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => copySpecificEntryField(entry.id, "username", null, vu)) }, icon("copy", "ico ico-sm"), el("span", { textContent: "Copy Username" })) : null, el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => copySpecificEntryField(entry.id, "password", null, vu)) }, icon("key", "ico ico-sm"), el("span", { textContent: "Copy Password" })), aud?.hasTotp ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => copySpecificEntryField(entry.id, "totp", null, vu)) }, icon("clock", "ico ico-sm"), el("span", { textContent: "Copy 2FA Code" })) : null, el("hr", { className: "menu-sep" }), !isTrashed ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => toggleFavoriteForId(entry.id, !entry.favorite, vu)) }, inlineSvgIcon(entry.favorite ? "star-filled" : "star", "ico ico-sm"), el("span", { textContent: entry.favorite ? "Remove Favorite" : "Add to Favorites" })) : null, !isTrashed ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => duplicateEntryById(entry.id, vu)) }, inlineSvgIcon("duplicate", "ico ico-sm"), el("span", { textContent: "Duplicate Item" })) : null, !isTrashed ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => openTransferItemDialog([{ ...entry, vaultUuid: vu }])) }, icon("transfer", "ico ico-sm"), el("span", { textContent: "Copy / Move to Vault…" })) : null, !isTrashed ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => setEntryArchived(entry.id, !entry.archived, vu)) }, inlineSvgIcon("archive", "ico ico-sm"), el("span", { textContent: entry.archived ? "Unarchive" : "Archive" })) : null, isTrashed ? el("button", { type: "button", className: "menu-item", role: "menuitem", onClick: closeAndRun(() => restoreEntryById(entry.id, vu)) }, inlineSvgIcon("restore", "ico ico-sm"), el("span", { textContent: "Restore" })) : null, el("button", {
    type: "button",
    className: "menu-item text-danger",
    role: "menuitem",
    onClick: closeAndRun(() => isTrashed ? promptDeletePermanent(entry) : moveEntryToTrash(entry.id, vu))
  }, icon("trash", "ico ico-sm"), el("span", { textContent: isTrashed ? "Delete Permanently" : "Move to Trash" })));
  try {
    menu.showPopover();
  } catch {}
  positionAnchoredPopover(targetOpts?.anchorEl || null, menu, {
    align: "end",
    point: targetOpts?.point || null
  });
}
function renderEntriesList() {
  const { filteredEntries, entries, selectedId, selectedKey, selectedIds, activeNav, searchQuery, auditMap, sortBy, sortDir, selection } = getState();
  const showVaultBadge = selection?.type === "all" || selection?.type === "collection";
  updateListHeader(listHeaderRefs, {
    count: filteredEntries.length,
    activeView: activeNav,
    activeViewLabel: viewDisplayName(activeNav),
    searchQuery,
    sortBy,
    sortDir
  });
  renderBulkToolbarNow();
  renderItemList({
    container: els.entriesList,
    entries: filteredEntries,
    totalVaultCount: entries.length,
    selectedId,
    selectedKey,
    selectedIds,
    activeNav,
    searchQuery,
    auditCache: auditMap,
    showVaultBadge,
    handlers: {
      keyFor: entryKey,
      onSelect: (entry) => guardUnsavedEditor(() => void selectEntry(entry)),
      onToggleCheck: (k) => {
        const next = new Set(getState().selectedIds);
        if (next.has(k))
          next.delete(k);
        else
          next.add(k);
        setState({ selectedIds: next });
        renderEntriesList();
      },
      onQuickCopy: (entry) => void copySpecificEntryField(entry.id, "password", null, entry.vaultUuid),
      onContextMenu: (entry, opts) => openRowContextMenu(entry, opts),
      onClearFilter: handleClearListFilter,
      onNewItem: () => openInPlaceEditor("create", null, "login"),
      onOpenImport: () => openTransferDialog("import")
    }
  });
}
function handleClearListFilter() {
  els.searchQuery.value = "";
  els.clearSearchBtn.hidden = true;
  setState({ searchQuery: "" });
  switchView("all");
}
async function switchView(view, opts = {}) {
  if (!opts.bypassUnsavedGuard && getState().composerOpen && editorCtrl?.isDirty?.()) {
    guardUnsavedEditor(() => void switchView(view, { ...opts, bypassUnsavedGuard: true }));
    return;
  }
  editorCtrl?.markClean?.();
  editorCtrl = null;
  const prevNav = getState().activeNav;
  setState({ activeNav: view, composerOpen: false, selectedIds: new Set });
  closeMobileSidebar(false);
  const label = viewDisplayName(view);
  els.topbarViewTitle.textContent = label;
  els.searchQuery.placeholder = `Search ${label}…`;
  updateSidebarNavigation();
  if (view === "watchtower") {
    setWorkspacePaneMode("watchtower");
    clearInspectorSecrets();
    await loadWatchtower(Boolean(opts.force));
    return;
  }
  if (view === "totp") {
    setWorkspacePaneMode("totp");
    clearInspectorSecrets();
    await loadTotpDashboard();
    return;
  }
  applyFilters();
  renderEntriesList();
  const { filteredEntries, selectedKey, inspectedEntry } = getState();
  if (filteredEntries.length > 0) {
    const match = selectedKey && filteredEntries.find((e) => entryKey(e) === selectedKey);
    const target = match || filteredEntries[0];
    const targetKey = entryKey(target);
    const needsFetch = !match || !inspectedEntry || entryKey(inspectedEntry) !== targetKey || prevNav === "watchtower" || prevNav === "totp";
    if (needsFetch) {
      await selectEntry(target);
    } else {
      setWorkspacePaneMode("inspector");
    }
  } else {
    setState({ selectedId: null, selectedVaultUuid: "", selectedKey: null, inspectedEntry: null });
    renderInspector(null);
  }
}
async function selectEntry(entryOrId, optVaultUuid = "") {
  const id = typeof entryOrId === "object" ? entryOrId.id : entryOrId;
  const vu = (typeof entryOrId === "object" ? entryOrId.vaultUuid : optVaultUuid) || activeTargetVaultUuid();
  const k = entryKey({ id, vaultUuid: vu });
  const seq = ++inspectSeq;
  setState({ selectedId: id, selectedVaultUuid: vu, selectedKey: k, composerOpen: false });
  syncSelectedRow(els.entriesList, k);
  els.detailPane.classList.add("mobile-active");
  try {
    const res = await inspectEntry(id, vu);
    if (seq !== inspectSeq)
      return;
    updateLatency(res.elapsedUs);
    const fullEntry = { ...res.entry, vaultUuid: res.entry.vaultUuid || vu };
    if (!fullEntry.vaultName && fullEntry.vaultUuid) {
      const vObj = (getState().vaults || []).find((x) => x.uuid === fullEntry.vaultUuid);
      if (vObj)
        fullEntry.vaultName = vaultLabelForState(vObj);
    }
    setState({ inspectedEntry: fullEntry });
    renderInspector(fullEntry);
  } catch (err) {
    if (seq !== inspectSeq)
      return;
    if (err.status === 423) {
      await refreshState();
      return;
    }
    showToast(err.message || "Failed loading item", "error");
  }
}
function renderInspector(entry) {
  clearInspectorSecrets();
  if (!entry) {
    setWorkspacePaneMode("empty");
    renderEmptyInspector(els.inspectorEmpty);
    return;
  }
  const { auditMap, inspectorTab } = getState();
  const vu = entry.vaultUuid || activeTargetVaultUuid();
  const auditInfo = auditMap.get(entryKey(entry)) || auditMap.get(entry.id) || null;
  setWorkspacePaneMode("inspector");
  inspectorRefs = renderInspectorView({
    container: els.inspectorCard,
    entry,
    auditInfo,
    activeTab: inspectorTab,
    availableEntries: getState().entries,
    handlers: {
      onBackMobile: () => els.detailPane.classList.remove("mobile-active"),
      onOpenReference: (target) => {
        if (target && typeof target === "object") {
          guardUnsavedEditor(() => void selectEntry(target));
        }
      },
      onEdit: () => void openInPlaceEditor("edit", entry),
      onToggleFavorite: () => void toggleFavoriteForId(entry.id, !entry.favorite, vu),
      onDuplicate: () => void duplicateEntryById(entry.id, vu),
      onTransferItem: (ent) => openTransferItemDialog([{ ...ent, vaultUuid: vu }]),
      onToggleArchive: (arch) => void setEntryArchived(entry.id, arch, vu),
      onMoveToTrash: () => void moveEntryToTrash(entry.id, vu),
      onRestore: () => void restoreEntryById(entry.id, vu),
      onDelete: () => promptDeletePermanent(entry),
      onLargeType: () => void openLargeTypeModal(),
      onOpenQr: () => void openQrModal(entry),
      onCopyField: (field, btn) => void copySpecificEntryField(entry.id, field, btn, vu),
      onCopyRawText: (text, btn, lbl) => void copyRawText(text, btn, lbl),
      onRevealRawField: async (field) => {
        try {
          const r = await revealField(entry.id, field, vu);
          updateLatency(r.elapsedUs);
          scheduleSecretAutoHide();
          return r.value ?? "";
        } catch (err) {
          showToast(err.message || "Reveal failed", "error");
          return null;
        }
      },
      onFilterView: (v) => void switchView(v),
      onTabChange: (tab) => {
        setState({ inspectorTab: tab });
        if (inspectorRefs?.detailsPanel && inspectorRefs?.securityPanel) {
          inspectorRefs.detailsPanel.hidden = tab !== "details";
          inspectorRefs.securityPanel.hidden = tab !== "security";
          inspectorRefs.detailsTabBtn?.classList.toggle("active", tab === "details");
          inspectorRefs.detailsTabBtn?.setAttribute("aria-selected", tab === "details" ? "true" : "false");
          inspectorRefs.securityTabBtn?.classList.toggle("active", tab === "security");
          inspectorRefs.securityTabBtn?.setAttribute("aria-selected", tab === "security" ? "true" : "false");
        }
      },
      onToggleRevealPw: () => void toggleRevealPassword(),
      onToggleTotpSecret: () => void toggleRevealTotpSecret(),
      onToggleNotes: () => void toggleRevealNotes(),
      onQuickReplacePassword: (ent, btn) => void quickReplacePassword(ent, btn)
    }
  });
  if (entry.hasTotp) {
    startTotpCountdown();
  } else if (totpTimer) {
    clearInterval(totpTimer);
    totpTimer = null;
  }
}
async function copyRawText(text, btn, label) {
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(text);
    }
    reportCopyButton(btn, true);
    showToast(`Copied ${label} to browser clipboard.`, "success");
  } catch {
    reportCopyButton(btn, false);
    showToast(`Clipboard blocked — select and copy manually.`, "error");
  }
}
async function copySpecificEntryField(entryId, field, btn, optVaultUuid = "") {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await copyField(entryId, field, vu);
    updateLatency(res.elapsedUs);
    reportCopyButton(btn, true);
    startClipboardCountdown(30);
    showToast(res.message || "Copied to system clipboard.", "success", 30000, { clipboardSec: 30 });
  } catch (err) {
    try {
      const fKey = field === "totp" ? "totp" : field;
      const valRes = fKey === "totp" ? await fetchTotp(entryId, false, vu).then((t) => ({ value: t.totpCode })) : await revealField(entryId, fKey, vu);
      if (valRes?.value && await fallbackBrowserCopy(valRes.value, field)) {
        reportCopyButton(btn, true);
        return;
      }
    } catch {}
    reportCopyButton(btn, false);
    showToast(err.message || "Copy failed", "error");
  }
}
async function toggleRevealPassword(forceHide = false) {
  const entry = getState().inspectedEntry;
  if (!entry || !inspectorRefs?.passwordEl)
    return;
  if (forceHide || inspectorRefs.pwRevealed) {
    inspectorRefs.passwordEl.textContent = "•".repeat(Math.min(Math.max(entry.passwordLen || 12, 8), 22));
    inspectorRefs.passwordEl.classList.add("is-masked");
    inspectorRefs.pwRevealed = false;
    inspectorRefs.revealPwBtn?.setAttribute("aria-pressed", "false");
    const lbl = inspectorRefs.revealPwBtn?.querySelector(".btn-label-inline");
    if (lbl)
      lbl.textContent = "Show";
    return;
  }
  try {
    const res = await revealField(entry.id, "password", entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    renderColoredPassword(inspectorRefs.passwordEl, res.value || "");
    inspectorRefs.passwordEl.classList.remove("is-masked");
    inspectorRefs.pwRevealed = true;
    inspectorRefs.revealPwBtn?.setAttribute("aria-pressed", "true");
    const lbl = inspectorRefs.revealPwBtn?.querySelector(".btn-label-inline");
    if (lbl)
      lbl.textContent = "Hide";
    scheduleSecretAutoHide();
  } catch (err) {
    showToast(err.message || "Failed to reveal password", "error");
  }
}
async function toggleRevealNotes(forceHide = false) {
  const entry = getState().inspectedEntry;
  if (!entry || !inspectorRefs?.notesEl)
    return;
  if (forceHide || inspectorRefs.notesRevealed) {
    inspectorRefs.notesEl.replaceChildren();
    inspectorRefs.notesEl.textContent = "Protected notes hidden — click Show to decrypt.";
    inspectorRefs.notesEl.classList.remove("notes-md");
    inspectorRefs.notesEl.classList.add("is-masked", "muted");
    inspectorRefs.notesRevealed = false;
    inspectorRefs.revealNotesBtn?.setAttribute("aria-pressed", "false");
    const lbl = inspectorRefs.revealNotesBtn?.querySelector(".btn-label-inline");
    if (lbl)
      lbl.textContent = "Show";
    ariaNotify("Notes hidden");
    return;
  }
  try {
    const res = await revealField(entry.id, "notes", entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    inspectorRefs.notesEl.classList.remove("is-masked", "muted");
    inspectorRefs.notesEl.classList.add("notes-md");
    renderSafeMarkdown(inspectorRefs.notesEl, res.value || "");
    inspectorRefs.notesRevealed = true;
    inspectorRefs.revealNotesBtn?.setAttribute("aria-pressed", "true");
    const lbl = inspectorRefs.revealNotesBtn?.querySelector(".btn-label-inline");
    if (lbl)
      lbl.textContent = "Hide";
    ariaNotify("Encrypted notes revealed cleanly");
  } catch (err) {
    showToast(err.message || "Failed to reveal notes", "error");
  }
}
async function toggleRevealTotpSecret(forceHide = false) {
  const entry = getState().inspectedEntry;
  if (!entry || !inspectorRefs?.totpSecretEl)
    return;
  if (forceHide || inspectorRefs.totpSecretRevealed) {
    inspectorRefs.totpSecretEl.textContent = "";
    inspectorRefs.totpSecretEl.hidden = true;
    inspectorRefs.totpSecretRevealed = false;
    inspectorRefs.revealTotpSecretBtn?.setAttribute("aria-pressed", "false");
    return;
  }
  try {
    const res = await revealField(entry.id, "totpSpec", entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    inspectorRefs.totpSecretEl.textContent = res.value || "";
    inspectorRefs.totpSecretEl.hidden = false;
    inspectorRefs.totpSecretRevealed = true;
    inspectorRefs.revealTotpSecretBtn?.setAttribute("aria-pressed", "true");
    scheduleSecretAutoHide();
  } catch (err) {
    showToast(err.message || "Failed to reveal TOTP secret", "error");
  }
}
async function openLargeTypeModal() {
  const entry = getState().inspectedEntry;
  if (!entry)
    return;
  try {
    const res = await revealField(entry.id, "password", entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    const pw = res.value || "";
    clear(els.largeTypeGrid);
    Array.from(pw).forEach((ch, idx) => {
      let cls = "lt-letter";
      let disp = ch;
      let title = `Character ${idx + 1}`;
      if (ch === " ") {
        cls = "lt-space";
        disp = "␣";
        title = `Space at position ${idx + 1}`;
      } else if (/[0-9]/.test(ch)) {
        cls = "lt-digit";
        title = `Digit at position ${idx + 1}`;
      } else if (/[^a-zA-Z0-9]/.test(ch)) {
        cls = "lt-sym";
        title = `Symbol at position ${idx + 1}`;
      }
      els.largeTypeGrid.appendChild(el("div", { className: `lt-cell ${cls}`, title }, el("span", { className: "lt-char", textContent: disp }), el("span", { className: "lt-idx", textContent: String(idx + 1) })));
    });
    if (largeTypeTimer)
      clearTimeout(largeTypeTimer);
    els.largeTypeDialog.showModal();
    largeTypeTimer = setTimeout(() => {
      if (els.largeTypeDialog.open)
        els.largeTypeDialog.close();
      clear(els.largeTypeGrid);
    }, 20000);
  } catch (err) {
    showToast(err.message || "Failed to reveal password", "error");
  }
}
async function openQrModal(entry) {
  if (!entry)
    return;
  try {
    const res = await revealField(entry.id, "totpUri", entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    const uri = res.value || "";
    if (!uri) {
      showToast("No TOTP URI available for this item", "error");
      return;
    }
    currentQrUri = uri;
    clear(els.qrCodeStage);
    const svg = createQrSvg(uri, { pixelSize: 204, label: `2FA QR Code for ${entry.title}` });
    if (svg) {
      els.qrCodeStage.appendChild(svg);
    } else {
      els.qrCodeStage.appendChild(el("p", { className: "muted", textContent: "URI too long for QR Version 10; copy URI below instead." }));
    }
    els.qrDialogSub.textContent = `${entry.title || "Account"} · ${entry.username || ""}`;
    els.qrDialog.showModal();
  } catch (err) {
    showToast(err.message || "Failed to build 2FA QR", "error");
  }
}
function startTotpCountdown() {
  if (totpTimer)
    clearInterval(totpTimer);
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasTotp)
    return;
  const period = Math.max(15, Number(entry.totpPeriodSec || 30));
  let prevRem = computeTotpRemaining(period);
  updateTotpCountdownUI(inspectorRefs, prevRem, period);
  totpTimer = setInterval(async () => {
    const cur = getState().inspectedEntry;
    if (!cur || !cur.hasTotp || getState().composerOpen || getState().activeNav !== "all" && els.inspectorCard.hidden) {
      return;
    }
    const p = Math.max(15, Number(cur.totpPeriodSec || 30));
    const rem = computeTotpRemaining(p);
    updateTotpCountdownUI(inspectorRefs, rem, p);
    if (rem > prevRem) {
      try {
        const res = await fetchTotp(cur.id, true, cur.vaultUuid || activeTargetVaultUuid());
        cur.totpCode = res.totpCode;
        cur.totpPeriodSec = res.totpPeriodSec || p;
        cur.totpDigits = res.totpDigits || cur.totpDigits;
        if (inspectorRefs?.totpCodeEl) {
          inspectorRefs.totpCodeEl.textContent = formatTotpCode(res.totpCode);
        }
        updateTotpCountdownUI(inspectorRefs, computeTotpRemaining(cur.totpPeriodSec), cur.totpPeriodSec);
      } catch {}
    }
    prevRem = rem;
  }, 500);
}
async function toggleFavoriteForId(id, fav, optVaultUuid = "") {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await patchEntryMeta(id, { favorite: fav, ...vu ? { vaultUuid: vu } : {} });
    updateLatency(res.elapsedUs);
    const cur = getState().inspectedEntry;
    if (cur && cur.id === id && (!vu || cur.vaultUuid === vu)) {
      cur.favorite = fav;
      updateInspectorFavoriteUI(inspectorRefs, fav);
    }
    await loadEntries(true);
    showToast(fav ? "Added to Favorites" : "Removed from Favorites", "info", 2200);
  } catch (err) {
    showToast(err.message || "Failed updating favorite", "error");
  }
}
async function setEntryArchived(id, archived, optVaultUuid = "") {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await patchEntryMeta(id, { archived, ...vu ? { vaultUuid: vu } : {} });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    ensureAuditLoaded(true);
    showToast(archived ? "Moved to Archive" : "Restored from Archive", "success");
  } catch (err) {
    showToast(err.message || "Failed updating archive state", "error");
  }
}
async function moveEntryToTrash(id, optVaultUuid = "") {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await patchEntryMeta(id, { trashed: true, favorite: false, ...vu ? { vaultUuid: vu } : {} });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    ensureAuditLoaded(true);
    showToast("Moved item to Trash", "info");
  } catch (err) {
    showToast(err.message || "Failed moving item to Trash", "error");
  }
}
async function restoreEntryById(id, optVaultUuid = "") {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await patchEntryMeta(id, { trashed: false, ...vu ? { vaultUuid: vu } : {} });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    ensureAuditLoaded(true);
    showToast("Restored item from Trash", "success");
  } catch (err) {
    showToast(err.message || "Failed restoring item", "error");
  }
}
async function duplicateEntryById(id, optVaultUuid = "") {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await duplicateEntry(id, vu);
    updateLatency(res.elapsedUs);
    await loadEntries(false);
    if (res.id)
      await selectEntry(res.id, res.vaultUuid || vu);
    ensureAuditLoaded(true);
    showToast("Item duplicated cleanly inside encrypted vault.", "success");
  } catch (err) {
    showToast(err.message || "Failed to duplicate item", "error");
  }
}
function promptDeletePermanent(entry) {
  if (!entry)
    return;
  pendingDeleteMode = "permanent";
  pendingDeleteId = entry.id;
  pendingDeleteTarget = { id: entry.id, vaultUuid: entry.vaultUuid || activeTargetVaultUuid() };
  els.deleteEntryName.textContent = entry.title || "this item";
  showDialogError(els.deleteError, "");
  els.deleteDialog.showModal();
}
function guardUnsavedEditor(proceedFn) {
  if (!getState().composerOpen || !editorCtrl?.isDirty?.()) {
    proceedFn?.();
    return;
  }
  pendingUnsavedAction = proceedFn;
  els.unsavedDialog?.showModal();
}
async function openInPlaceEditor(mode = "edit", sourceEntry = null, initialType = "login") {
  if (getState().composerOpen && editorCtrl?.isDirty?.()) {
    guardUnsavedEditor(() => {
      editorCtrl?.markClean?.();
      editorCtrl = null;
      openInPlaceEditor(mode, sourceEntry, initialType);
    });
    return;
  }
  const { activeNav } = getState();
  if (activeNav === "watchtower" || activeNav === "totp") {
    setState({ activeNav: "all" });
    updateSidebarNavigation();
    applyFilters();
    renderEntriesList();
  }
  let prefill = null;
  if (mode === "edit" && sourceEntry) {
    const vu = sourceEntry.vaultUuid || activeTargetVaultUuid();
    try {
      const secrets = await revealField(sourceEntry.id, "all-edit", vu);
      updateLatency(secrets.elapsedUs);
      prefill = {
        ...sourceEntry,
        vaultUuid: vu,
        password: secrets.password || "",
        notes: secrets.notes || "",
        totpSpec: secrets.totpSpec || "",
        sections: Array.isArray(secrets.sections) ? secrets.sections : sourceEntry.sections || []
      };
    } catch (err) {
      showToast(err.message || "Failed loading secrets for editing", "error");
      return;
    }
  } else {
    const folder = activeNav.startsWith("folder:") ? activeNav.slice(7) : getState().lastUsedFolder || "";
    const collection = activeNav.startsWith("col:") ? activeNav.slice(4) : "";
    const tags = activeNav.startsWith("tag:") ? [activeNav.slice(4)] : [];
    const unlockedV = (getState().vaults || []).find((v) => v.uuid === getState().activeVaultUuid && v.unlocked) || (getState().vaults || []).find((v) => v.unlocked);
    prefill = {
      vaultUuid: unlockedV?.uuid || activeTargetVaultUuid(),
      itemType: initialType,
      folder,
      collection,
      tags,
      favorite: activeNav === "favorites"
    };
  }
  setState({ composerOpen: true, composerMode: mode });
  setWorkspacePaneMode("editor");
  editorCtrl = renderInPlaceEditor({
    container: els.editorCard,
    mode,
    entry: prefill,
    initialType,
    availableEntries: getState().entries,
    onSave: async (data) => await saveInPlaceEditor({ ...data, revision: prefill.revision, vaultUuid: data.vaultUuid || prefill.vaultUuid }),
    onCancel: () => guardUnsavedEditor(cancelInPlaceEdit),
    onGenerate: async ({ mode: gm, length, words }) => {
      const res = await generateSecret({
        mode: gm || "password",
        length: length || 24,
        words: words || 5,
        separator: "-",
        upper: true,
        lower: true,
        digits: true,
        symbols: true
      });
      updateLatency(res.elapsedUs);
      return res.password || "";
    },
    onPreviewTotp: async (spec) => await previewTotp(spec)
  });
}
async function saveInPlaceEditor(data) {
  if (!data.title)
    throw new Error("Title is required");
  if (data.folder)
    setState({ lastUsedFolder: data.folder });
  const vu = data.vaultUuid || activeTargetVaultUuid();
  if (data.mode === "edit" && data.id) {
    const res = await updateEntry(data.id, {
      vaultUuid: vu || undefined,
      revision: data.revision,
      title: data.title,
      username: data.username,
      url: data.url,
      extraUrls: data.extraUrls,
      folder: data.folder,
      collection: data.collection,
      itemType: data.itemType,
      favorite: data.favorite,
      archived: data.archived,
      tags: data.tags,
      sections: data.sections,
      passwordMode: data.password ? "set" : "clear",
      password: data.password || "",
      notes: data.notes,
      totpMode: data.totp ? "set" : "clear",
      totp: data.totp || ""
    });
    updateLatency(res.elapsedUs);
    setState({ composerOpen: false });
    await loadEntries(true);
    await selectEntry(data.id, res.vaultUuid || vu);
    ensureAuditLoaded(true);
    showToast("Item updated in encrypted vault.", "success");
    return;
  }
  const res = await createEntry({
    vaultUuid: vu || undefined,
    title: data.title,
    username: data.username,
    url: data.url,
    extraUrls: data.extraUrls,
    folder: data.folder,
    collection: data.collection,
    itemType: data.itemType,
    favorite: data.favorite,
    archived: data.archived,
    tags: data.tags,
    sections: data.sections,
    password: data.password || "",
    notes: data.notes || "",
    totp: data.totp || ""
  });
  updateLatency(res.elapsedUs);
  setState({ composerOpen: false });
  await loadEntries(false);
  if (res.id)
    await selectEntry(res.id, res.vaultUuid || vu);
  ensureAuditLoaded(true);
  showToast("Item encrypted & saved to vault.", "success");
}
function cancelInPlaceEdit() {
  editorCtrl?.markClean?.();
  editorCtrl = null;
  setState({ composerOpen: false });
  const cur = getState().inspectedEntry;
  renderInspector(cur);
}
async function quickReplacePassword(entry, btn) {
  if (!entry)
    return;
  const vu = entry.vaultUuid || activeTargetVaultUuid();
  if (btn)
    btn.disabled = true;
  try {
    if (!entry.revision)
      entry = (await inspectEntry(entry.id, vu)).entry;
    const gen = await generateSecret({
      mode: "password",
      length: 24,
      upper: true,
      lower: true,
      digits: true,
      symbols: true,
      noAmbiguous: false
    });
    const newPw = gen.password || "";
    if (!newPw)
      throw new Error("Generator returned empty secret");
    const res = await updateEntry(entry.id, {
      vaultUuid: vu || undefined,
      revision: entry.revision,
      title: entry.title,
      username: entry.username || "",
      url: entry.url || "",
      folder: entry.folder || "",
      collection: entry.collection || "",
      passwordMode: "set",
      password: newPw,
      totpMode: "keep"
    });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    await loadWatchtower(true);
    showToast(`Rotated password for "${entry.title}" (previous saved to history).`, "success");
  } catch (err) {
    showToast(err.message || "Password rotation failed", "error");
  } finally {
    if (btn)
      btn.disabled = false;
  }
}
async function loadEntries(preserveSelection = true) {
  const res = await fetchEntries();
  updateLatency(res.elapsedUs);
  const entries = (res.entries || []).map((e) => ({
    ...e,
    itemType: inferEntryType(e)
  }));
  setState({ entries, scopeSummary: res.scopeSummary || null });
  renderScopeStatusBanner();
  updateSidebarNavigation();
  applyFilters();
  renderEntriesList();
  const { activeNav, filteredEntries, selectedKey, composerOpen } = getState();
  if (activeNav === "watchtower" || activeNav === "totp" || composerOpen)
    return;
  if (filteredEntries.length > 0) {
    const match = preserveSelection && selectedKey && filteredEntries.find((e) => entryKey(e) === selectedKey);
    const target = match || filteredEntries[0];
    await selectEntry(target);
  } else {
    setState({ selectedId: null, selectedVaultUuid: "", selectedKey: null, inspectedEntry: null });
    renderInspector(null);
  }
}
async function ensureAuditLoaded(force = false) {
  const cur = getState().audit;
  if (cur && !force)
    return cur;
  try {
    const res = await fetchAudit();
    updateLatency(res.elapsedUs);
    const auditMap = new Map;
    for (const item of res.items || []) {
      auditMap.set(entryKey(item), item);
      if (!item.vaultUuid)
        auditMap.set(item.id, item);
    }
    setState({ audit: res, auditMap });
    updateSidebarNavigation();
    if (getState().activeNav !== "watchtower" && getState().activeNav !== "totp") {
      renderEntriesList();
    }
    return res;
  } catch {
    return null;
  }
}
async function loadWatchtower(force = true) {
  const audit = await ensureAuditLoaded(force);
  if (!audit)
    return;
  const { entries, watchtowerFilter } = getState();
  const inspectTarget = (entOrId) => {
    const obj = typeof entOrId === "object" ? entOrId : entries.find((x) => x.id === entOrId);
    if (obj) {
      setState({ selectedId: obj.id, selectedVaultUuid: obj.vaultUuid || "", selectedKey: entryKey(obj) });
    } else {
      setState({ selectedId: entOrId, selectedKey: entryKey(entOrId, activeTargetVaultUuid()) });
    }
    switchView("all");
  };
  watchtowerRefs = renderWatchtowerView({
    container: els.watchtowerView,
    auditCache: audit,
    allEntries: entries,
    wtFilter: watchtowerFilter,
    handlers: {
      onFilterChange: (f) => {
        setState({ watchtowerFilter: f });
        if (watchtowerRefs?.findingsContainer) {
          els.watchtowerView.querySelectorAll(".wt-pill").forEach((p) => {
            const act = p.dataset.wtFilter === f;
            p.classList.toggle("active", act);
            p.setAttribute("aria-selected", act ? "true" : "false");
          });
          els.watchtowerView.querySelectorAll(".wt-metric-card").forEach((c) => c.classList.remove("active"));
          updateWatchtowerFindings({
            listContainer: watchtowerRefs.findingsContainer,
            auditCache: getState().audit,
            allEntries: getState().entries,
            wtFilter: f,
            onInspectItem: inspectTarget,
            onQuickReplacePassword: (ent, btn) => void quickReplacePassword(ent, btn)
          });
        }
      },
      onInspectItem: inspectTarget,
      onQuickReplacePassword: (ent, btn) => void quickReplacePassword(ent, btn),
      onRefresh: () => void loadWatchtower(true)
    }
  });
}
function renderCurrentTotpGrid() {
  const items = getState().totpItems || [];
  totpGridRefs = renderTotpGridView({
    container: els.totpView,
    items,
    searchQuery: totpFilterQuery,
    onFilterInput: (q) => {
      totpFilterQuery = q;
      renderCurrentTotpGrid();
      const inp = byId("totp-view-search");
      if (inp) {
        inp.focus();
        inp.setSelectionRange(q.length, q.length);
      }
    },
    handlers: {
      onRefresh: () => void loadTotpDashboard(),
      onClearSearch: () => {
        totpFilterQuery = "";
        renderCurrentTotpGrid();
      },
      onCopyCode: async (id, cardEl, item) => {
        await copySpecificEntryField(id, "totp", null, item?.vaultUuid || activeTargetVaultUuid());
        flashTotpCardCopied(cardEl);
      },
      onInspectItem: (itemOrId) => {
        const obj = typeof itemOrId === "object" ? itemOrId : getState().entries.find((e) => e.id === itemOrId);
        if (obj) {
          setState({ selectedId: obj.id, selectedVaultUuid: obj.vaultUuid || "", selectedKey: entryKey(obj) });
        } else {
          setState({ selectedId: itemOrId, selectedKey: entryKey(itemOrId, activeTargetVaultUuid()) });
        }
        switchView("all");
      }
    }
  });
}
async function loadTotpDashboard() {
  try {
    const res = await fetchAllTotp();
    updateLatency(res.elapsedUs);
    const items = res.items || [];
    setState({ totpItems: items });
    totpLastStep.clear();
    for (const it of items) {
      totpLastStep.set(it.id, computeTotpRemaining(it.totpPeriodSec || 30));
    }
    renderCurrentTotpGrid();
    startTotpDashboardTimer();
  } catch (err) {
    showToast(err.message || "Failed loading 2FA codes", "error");
  }
}
var totpGridInterval = null;
function startTotpDashboardTimer() {
  if (totpGridInterval)
    clearInterval(totpGridInterval);
  totpGridInterval = setInterval(async () => {
    if (getState().activeNav !== "totp" || !getState().unlocked) {
      clearInterval(totpGridInterval);
      totpGridInterval = null;
      return;
    }
    const items = getState().totpItems || [];
    let needsFetch = false;
    for (const it of items) {
      const rem = computeTotpRemaining(it.totpPeriodSec || 30);
      const prev = totpLastStep.get(it.id) ?? rem;
      if (rem > prev)
        needsFetch = true;
      totpLastStep.set(it.id, rem);
    }
    if (needsFetch) {
      try {
        const res = await fetchAllTotp();
        setState({ totpItems: res.items || [] });
        renderCurrentTotpGrid();
        return;
      } catch {}
    }
    if (totpGridRefs?.grid) {
      updateTotpGridTimers(totpGridRefs.grid, getState().totpItems || []);
    }
  }, 500);
}
async function runGeneratorPreview(mode = genMode) {
  genMode = mode;
  showDialogError(els.genError, "");
  const payload = mode === "passphrase" ? {
    mode: "passphrase",
    words: Number(els.genPpWords.value || 5),
    separator: els.genPpSep.value || "-",
    cap: els.genPpCap.checked,
    includeNum: els.genPpNum.checked
  } : mode === "pin" ? { mode: "pin", length: Number(els.genPinLen.value || 6) } : {
    mode: "password",
    length: Number(els.genPwLen.value || 24),
    upper: els.genOptUpper.checked,
    lower: els.genOptLower.checked,
    digits: els.genOptDigits.checked,
    symbols: els.genOptSymbols.checked,
    noAmbiguous: els.genOptNoAmbig.checked
  };
  try {
    const res = await generateSecret(payload);
    updateLatency(res.elapsedUs);
    lastGeneratedSecret = res.password || "";
    renderColoredPassword(els.genColoredOutput, lastGeneratedSecret);
    els.genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${res.strengthTier || ""}`;
    els.genLatencyPill.textContent = res.elapsedUs ? `${res.elapsedUs}µs` : "";
    if (lastGeneratedSecret && genHistory[0] !== lastGeneratedSecret) {
      genHistory = [lastGeneratedSecret, ...genHistory].slice(0, 6);
      renderGenHistory();
    }
  } catch (err) {
    showDialogError(els.genError, err.message || "Generator failed");
  }
}
function renderGenHistory() {
  if (!els.genHistoryList)
    return;
  clear(els.genHistoryList);
  for (const secret of genHistory.slice(1)) {
    els.genHistoryList.appendChild(el("li", { className: "gen-hist-item" }, el("code", { className: "mono-text truncate", textContent: secret }), el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      textContent: "Copy",
      onClick: () => void fallbackBrowserCopy(secret, "generated secret")
    })));
  }
}
function openGeneratorDialog() {
  els.genDialog.showModal();
  [els.genPwLen, els.genPpWords, els.genPinLen].forEach(syncSliderVisual);
  runGeneratorPreview(genMode);
}
function syncExportFormatUI() {
  const fmt = els.exportFormat.value;
  const needsPw = ["lockfast", "bitwarden-enc-json", "bitwarden-org-enc-json", "proton-pgp", "proton-pgp-zip"].includes(fmt);
  els.exportPwField.hidden = !needsPw;
  els.exportPassword.required = needsPw;
  els.exportPlaintextWarn.hidden = needsPw;
  if (els.exportConsentWrap && els.exportConsent) {
    els.exportConsentWrap.hidden = needsPw;
    els.exportConsent.required = !needsPw;
    if (needsPw)
      els.exportConsent.checked = false;
  }
}
function openTransferDialog(tab = "export") {
  els.transferDialog.querySelectorAll("[data-xfer-tab]").forEach((t) => {
    const active = t.dataset.xferTab === tab;
    t.setAttribute("aria-selected", active ? "true" : "false");
    t.classList.toggle("active", active);
  });
  els.exportForm.hidden = tab !== "export";
  els.importForm.hidden = tab !== "import";
  showDialogError(els.exportError, "");
  showDialogError(els.importError, "");
  els.importResult.hidden = true;
  syncExportFormatUI();
  els.transferDialog.showModal();
}
async function refreshKeyslotsTable() {
  showDialogError(els.emergencyError, "");
  try {
    const res = await fetchKeyslots(activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    const slots = res.keyslots || [];
    setState({ keyslots: slots });
    clear(els.keyslotsTbody);
    if (slots.length === 0) {
      els.keyslotsTbody.appendChild(el("tr", null, el("td", { colspan: "5", className: "muted", textContent: "No recovery keyslots minted yet." })));
      return;
    }
    for (const sl of slots) {
      els.keyslotsTbody.appendChild(el("tr", null, el("td", null, `#${sl.id}`), el("td", null, sl.label || "Recovery Kit"), el("td", null, sl.type === 1 ? "1-of-1 Recovery Key" : `${sl.threshold}-of-${sl.shares} Shamir`), el("td", null, String(sl.createdAt || "")), el("td", null, el("button", {
        type: "button",
        className: "btn btn-danger btn-xs",
        textContent: "Revoke",
        onClick: async () => {
          try {
            await revokeKeyslot(sl.id, activeTargetVaultUuid());
            await refreshKeyslotsTable();
            showToast("Keyslot revoked.", "info");
          } catch (err) {
            showDialogError(els.emergencyError, err.message);
          }
        }
      }))));
    }
  } catch (err) {
    showDialogError(els.emergencyError, err.message || "Failed loading keyslots");
  }
}
function openEmergencyDialog() {
  els.ksGeneratedBox.hidden = true;
  showDialogError(els.emergencyError, "");
  els.emergencyDialog.showModal();
  refreshKeyslotsTable();
}
function openSettingsDialog() {
  const st = getState().status || {};
  showDialogError(els.settingsError, "");
  showDialogError(els.masterFormError, "");
  els.autoLockToggle.checked = st.autoLockOnExit !== false;
  els.idleLockSelect.value = String(getState().idleTimeoutSec ?? 900);
  applyThemePreference(getState().theme);
  applyDensityPreference(getState().density);
  clear(els.engineDiagGrid);
  const diag = [
    ["Engine", st.version || "C11"],
    ["Vault Path", st.vaultPath || "—"],
    ["Agent PID", st.agentPid ? String(st.agentPid) : "—"],
    ["Agent Idle TTL", `${st.agentIdleTimeoutSec || 0}s`],
    ["Entries", String(getState().entries.length)],
    ["Clipboard Tool", st.clipboardAvailable ? "Available" : "Browser fallback"]
  ];
  for (const [k, v] of diag) {
    els.engineDiagGrid.append(el("dt", null, k), el("dd", { className: "mono-text", textContent: v }));
  }
  els.settingsDialog.showModal();
}
function renderGateScreen() {
  gateRefs = renderLockScreen({
    container: els.gateShell,
    handlers: {
      onAuthenticate: async (token) => {
        await authenticate(token);
        await refreshState();
      },
      onCreateVault: async (password) => {
        const res = await createVault(password);
        updateLatency(res.elapsedUs);
        await refreshState();
        showToast("Encrypted vault created.", "success");
      },
      onUnlockVault: async (password) => {
        const res = await unlockVault(password);
        updateLatency(res.elapsedUs);
        await refreshState();
      },
      onRecoverVault: async (shares, newPassword) => {
        const res = await recoverVault(shares, newPassword);
        updateLatency(res.elapsedUs);
        await refreshState();
        showToast(`Recovered via "${res.matchedSlotLabel}".`, "success");
      },
      onSwitchVaultGate: async (target) => {
        await handleSwitchVault(target);
      },
      onResetRegistry: async () => {
        if (!confirm("Reset corrupted vault registry? Your vault .db files stay on disk and can be re-enrolled."))
          return;
        try {
          await resetRegistry();
          await refreshState();
          showToast("Vault registry reset.", "success");
        } catch (err) {
          showToast(err.message || "Registry reset failed", "error");
        }
      }
    }
  });
}
function showGateView(which) {
  if (!gateRefs)
    renderGateScreen();
  els.vaultShell.hidden = true;
  els.gateShell.hidden = false;
  gateRefs.authCard.hidden = which !== "auth";
  gateRefs.createCard.hidden = which !== "create";
  gateRefs.unlockCard.hidden = which !== "unlock";
  const { vaults = [], registryStatus, registryError } = getState();
  if (gateRefs.registryBanner) {
    const regBad = Boolean(registryStatus && registryStatus !== "ok");
    gateRefs.registryBanner.hidden = !(which === "unlock" && regBad);
    if (regBad) {
      gateRefs.registryMsg.textContent = registryError || "Vault registry is corrupt or unsafe.";
    }
  }
  if (which === "unlock" && vaults.length > 1) {
    gateRefs.vaultSelectWrap.hidden = false;
    clear(gateRefs.vaultSelect);
    for (const v of vaults) {
      gateRefs.vaultSelect.appendChild(el("option", {
        value: v.uuid || v.filename,
        textContent: `Locked Vault (${v.filename})`,
        selected: v.active
      }));
    }
  } else {
    gateRefs.vaultSelectWrap.hidden = true;
  }
  requestAnimationFrame(() => {
    if (which === "auth")
      gateRefs.webTokenInput.focus();
    else if (which === "create")
      gateRefs.createPassword.focus();
    else
      gateRefs.masterPassword.focus();
  });
}
async function lockVaultNow(toastMsg = "Vault locked and agent DEK wiped.") {
  clearAllInMemorySecrets();
  stopIdleTimer();
  try {
    await lockVault();
  } catch (err) {
    handleExternalLockDetected();
    showToast(err.message || "Could not confirm agent lock", "error");
    return;
  }
  setState({
    unlocked: false,
    entries: [],
    filteredEntries: [],
    selectedId: null,
    selectedVaultUuid: "",
    selectedKey: null,
    selectedIds: new Set,
    inspectedEntry: null,
    audit: null,
    auditMap: new Map,
    totpItems: [],
    composerOpen: false
  });
  await refreshState();
  if (toastMsg)
    showToast(toastMsg, "info");
}
function handleExternalLockDetected() {
  if (!getState().unlocked)
    return;
  clearAllInMemorySecrets();
  stopIdleTimer();
  setState({
    unlocked: false,
    entries: [],
    filteredEntries: [],
    selectedId: null,
    selectedVaultUuid: "",
    selectedKey: null,
    selectedIds: new Set,
    inspectedEntry: null,
    audit: null,
    auditMap: new Map,
    totpItems: [],
    composerOpen: false
  });
  showGateView("unlock");
  showToast("Vault locked externally by agent timeout or CLI.", "info");
}
async function refreshState() {
  try {
    const [statusRes, vaultsRes, journalRes] = await Promise.all([
      fetchStatus(),
      fetchVaults().catch((e) => e?.data || { vaults: [], namespaces: [], collections: [], activeVault: "" }),
      fetchJournal().catch(() => ({ journal: [] }))
    ]);
    updateLatency(statusRes.elapsedUs);
    const anyUnlocked = Boolean(statusRes.unlocked) || Number(statusRes.slotsUsed || 0) > 0;
    const regStatus = statusRes.registryStatus || vaultsRes.registryStatus || "ok";
    const regErr = statusRes.registryError || vaultsRes.registryError || "";
    setState({
      status: statusRes,
      unlocked: anyUnlocked,
      initialized: Boolean(statusRes.initialized),
      activeVault: statusRes.activeVault || vaultsRes.activeVault || "",
      activeVaultUuid: statusRes.activeVaultUuid || vaultsRes.activeVaultUuid || "",
      registryStatus: regStatus,
      registryError: regErr,
      namespaces: statusRes.namespaces || vaultsRes.namespaces || [],
      vaults: vaultsRes.vaults || [],
      collections: statusRes.collections || vaultsRes.collections || [],
      selection: statusRes.selection || vaultsRes.selection || { type: "vault", targetId: "", activeVaultUuid: statusRes.activeVaultUuid || "" },
      journal: journalRes.journal || []
    });
    if (gateRefs) {
      gateRefs.agentBadge.textContent = statusRes.agentRunning ? `Agent PID ${statusRes.agentPid}` : "Agent offline";
      gateRefs.versionBadge.textContent = statusRes.activeVault || "Lockfast C11";
    }
    if (!statusRes.initialized && (vaultsRes.vaults || []).length <= 1 && !anyUnlocked && regStatus === "ok") {
      stopIdleTimer();
      showGateView("create");
      return;
    }
    if (!anyUnlocked) {
      stopIdleTimer();
      showGateView("unlock");
      return;
    }
    els.gateShell.hidden = true;
    els.vaultShell.hidden = false;
    if (statusRes.prefs)
      applyVaultPrefs(statusRes.prefs);
    if (!listHeaderRefs) {
      listHeaderRefs = initListHeader({
        container: els.listHeaderSlot,
        sortBy: getState().sortBy,
        sortDir: getState().sortDir,
        onSortChange: (val) => {
          const next = normalizeSortBy(val);
          saveSortBy(next);
          setState({ sortBy: next });
          applyFilters();
          renderEntriesList();
          persistVaultPrefs({ sortBy: next });
        },
        onSortDirChange: () => {
          const nextDir = getState().sortDir === "desc" ? "asc" : "desc";
          saveSortDir(nextDir);
          setState({ sortDir: nextDir });
          applyFilters();
          renderEntriesList();
          persistVaultPrefs({ sortDir: nextDir });
        },
        onClearFilter: handleClearListFilter,
        onEmptyTrash: () => void emptyTrashNow()
      });
    }
    await loadEntries(true);
    const legacyFavs = consumeLegacyLocalFavorites();
    if (legacyFavs.length > 0) {
      try {
        await bulkEntries("favorite", legacyFavs);
        await loadEntries(true);
      } catch {}
    }
    startIdleTimer();
    ensureAuditLoaded(false);
    await consumeHashDirectives(true);
  } catch (err) {
    if (err.status === 401) {
      stopIdleTimer();
      showGateView("auth");
      return;
    }
    showToast(err.message || "Connection error", "error");
  }
}
async function consumeHashToken() {
  const hash = window.location.hash || "";
  if (!hash.startsWith("#"))
    return;
  const params = new URLSearchParams(hash.slice(1));
  const token = (params.get("token") || "").trim();
  if (!token)
    return;
  params.delete("token");
  const rem = params.toString();
  history.replaceState(null, "", location.pathname + location.search + (rem ? `#${rem}` : ""));
  try {
    await authenticate(token);
  } catch {}
}
async function consumeHashDirectives(triggerNav = false) {
  const hash = window.location.hash || "";
  if (!hash.startsWith("#"))
    return;
  const params = new URLSearchParams(hash.slice(1));
  const rawView = (params.get("view") || "").trim();
  const action = (params.get("action") || "").trim();
  if (!rawView && !action)
    return;
  if (!triggerNav || !getState().unlocked)
    return;
  params.delete("view");
  params.delete("action");
  const rem = params.toString();
  history.replaceState(null, "", location.pathname + location.search + (rem ? `#${rem}` : ""));
  const mappedView = rawView === "cat:passkeys" ? "cat:passkey" : rawView;
  if (mappedView === "all" || mappedView === "favorites" || mappedView === "watchtower" || mappedView === "totp" || mappedView === "archive" || mappedView === "trash" || mappedView.startsWith("cat:")) {
    await switchView(mappedView);
  }
  if (action === "generator" || action === "generate")
    openGeneratorDialog();
  else if (action === "new" || action === "new-login")
    await openInPlaceEditor("create", null, "login");
  else if (action === "new-note")
    await openInPlaceEditor("create", null, "note");
  else if (action === "import")
    openTransferDialog("import");
  else if (action === "export")
    openTransferDialog("export");
  else if (!rawView) {
    if (action === "watchtower")
      await switchView("watchtower");
    else if (action === "totp")
      await switchView("totp");
  }
}
function wireEvents() {
  window.addEventListener("resize", syncMobileSidebarInert);
  els.openSidebarBtn.addEventListener("click", () => {
    setState({ sidebarOpen: !getState().sidebarOpen });
    syncMobileSidebarInert();
  });
  els.sidebarScrim.addEventListener("click", () => closeMobileSidebar(true));
  els.searchForm.addEventListener("submit", (e) => e.preventDefault());
  els.searchQuery.addEventListener("input", () => {
    const val = els.searchQuery.value;
    els.clearSearchBtn.hidden = !val;
    setState({ searchQuery: val });
    if (searchDebounceTimer)
      clearTimeout(searchDebounceTimer);
    searchDebounceTimer = setTimeout(() => {
      if (getState().activeNav === "watchtower" || getState().activeNav === "totp") {
        switchView("all");
      } else {
        applyFilters();
        renderEntriesList();
      }
    }, 110);
  });
  els.clearSearchBtn.addEventListener("click", () => {
    els.searchQuery.value = "";
    els.clearSearchBtn.hidden = true;
    setState({ searchQuery: "" });
    applyFilters();
    renderEntriesList();
    els.searchQuery.focus();
  });
  els.openPaletteBtn.addEventListener("click", () => paletteApi?.open("all"));
  els.clearClipboardBtn.addEventListener("click", () => void clearClipboardNow());
  els.addEntryBtn.addEventListener("click", () => void openInPlaceEditor("create", null, "login"));
  els.addMenuTrigger.addEventListener("click", () => {
    positionAnchoredPopover(els.addMenuTrigger, els.addTypeMenu, { align: "end", useCssAnchor: true });
  });
  els.addTypeMenu.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-create-kind]");
    if (!btn)
      return;
    try {
      els.addTypeMenu.hidePopover();
    } catch {}
    openInPlaceEditor("create", null, btn.dataset.createKind);
  });
  els.lockBtn.addEventListener("click", () => void lockVaultNow());
  els.entriesList.addEventListener("keydown", (e) => {
    if (e.isComposing)
      return;
    const { filteredEntries, selectedKey } = getState();
    if (!filteredEntries.length)
      return;
    const curIdx = filteredEntries.findIndex((item) => entryKey(item) === selectedKey);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = filteredEntries[Math.min(filteredEntries.length - 1, Math.max(0, curIdx + 1))];
      if (next) {
        selectEntry(next);
        els.entriesList.querySelector(`.entry-row[data-key="${CSS.escape(entryKey(next))}"]`)?.focus();
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      const prev = filteredEntries[Math.max(0, curIdx - 1)];
      if (prev) {
        selectEntry(prev);
        els.entriesList.querySelector(`.entry-row[data-key="${CSS.escape(entryKey(prev))}"]`)?.focus();
      }
    }
  });
  els.confirmDeleteBtn.addEventListener("click", async () => {
    const delTarget = pendingDeleteTarget || (pendingDeleteId ? { id: pendingDeleteId, vaultUuid: activeTargetVaultUuid() } : null);
    if (!delTarget)
      return;
    els.confirmDeleteBtn.disabled = true;
    showDialogError(els.deleteError, "");
    try {
      const res = await deleteEntry(delTarget.id, delTarget.vaultUuid);
      updateLatency(res.elapsedUs);
      els.deleteDialog.close();
      await loadEntries(true);
      ensureAuditLoaded(true);
      showToast("Item permanently deleted from vault.", "info");
    } catch (err) {
      showDialogError(els.deleteError, err.message || "Delete failed");
    } finally {
      els.confirmDeleteBtn.disabled = false;
    }
  });
  document.addEventListener("click", (e) => {
    const closeTarget = e.target.closest("[data-close-dialog]");
    if (closeTarget) {
      const dlg = byId(closeTarget.dataset.closeDialog);
      if (dlg?.open)
        dlg.close();
    }
  });
  els.qrCopyUriBtn.addEventListener("click", () => {
    if (currentQrUri)
      fallbackBrowserCopy(currentQrUri, "2FA setup URI");
  });
  els.genDialog.querySelectorAll("[data-gen-mode]").forEach((tab) => {
    tab.addEventListener("click", () => {
      const m = tab.dataset.genMode;
      els.genDialog.querySelectorAll("[data-gen-mode]").forEach((b) => {
        b.setAttribute("aria-selected", b === tab ? "true" : "false");
        b.classList.toggle("active", b === tab);
      });
      els.genOptsPassword.hidden = m !== "password";
      els.genOptsPassphrase.hidden = m !== "passphrase";
      els.genOptsPin.hidden = m !== "pin";
      runGeneratorPreview(m);
    });
  });
  [
    [els.genPwLen, els.genPwLenVal],
    [els.genPpWords, els.genPpWordsVal],
    [els.genPinLen, els.genPinLenVal]
  ].forEach(([slider, valEl]) => {
    slider?.addEventListener("input", () => {
      valEl.textContent = slider.value;
      syncSliderVisual(slider);
      runGeneratorPreview(genMode);
    });
  });
  [els.genOptUpper, els.genOptLower, els.genOptDigits, els.genOptSymbols, els.genOptNoAmbig, els.genPpSep, els.genPpCap, els.genPpNum].forEach((ctrl) => ctrl?.addEventListener("change", () => void runGeneratorPreview(genMode)));
  els.genRegenerateBtn.addEventListener("click", () => void runGeneratorPreview(genMode));
  els.genCopyBtn.addEventListener("click", async () => {
    if (!lastGeneratedSecret)
      return;
    await fallbackBrowserCopy(lastGeneratedSecret, "generated password");
  });
  els.transferDialog.querySelectorAll("[data-xfer-tab]").forEach((tab) => {
    tab.addEventListener("click", () => openTransferDialog(tab.dataset.xferTab));
  });
  els.exportFormat.addEventListener("change", syncExportFormatUI);
  els.exportForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.exportError, "");
    els.exportSubmitBtn.disabled = true;
    try {
      const { blob, filename, exported, elapsedUs } = await exportVault(els.exportFormat.value, els.exportPassword.value, Boolean(els.exportConsent?.checked), activeTargetVaultUuid());
      updateLatency(elapsedUs);
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: filename });
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      els.exportPassword.value = "";
      showToast(`Exported ${exported} item(s) to ${filename}.`, "success");
    } catch (err) {
      showDialogError(els.exportError, err.message || "Export failed");
    } finally {
      els.exportSubmitBtn.disabled = false;
    }
  });
  els.importForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.importError, "");
    els.importResult.hidden = true;
    const file = els.importFile.files?.[0];
    if (!file)
      return;
    els.importSubmitBtn.disabled = true;
    try {
      const fd = new FormData;
      fd.set("file", file);
      fd.set("format", els.importFormat.value);
      const targetVu = activeTargetVaultUuid();
      if (targetVu)
        fd.set("vaultUuid", targetVu);
      if (els.importPassword.value)
        fd.set("password", els.importPassword.value);
      const res = await importVault(fd);
      updateLatency(res.elapsedUs);
      els.importPassword.value = "";
      els.importResult.textContent = `Imported ${res.imported} item(s), skipped ${res.skipped} duplicate(s) (${res.format}).`;
      els.importResult.hidden = false;
      await loadEntries(true);
      ensureAuditLoaded(true);
    } catch (err) {
      if (err.data?.needsPassword && err.data?.detectedFormat) {
        els.importFormat.value = err.data.detectedFormat;
        showDialogError(els.importError, err.data.error);
        els.importPassword.focus();
      } else {
        showDialogError(els.importError, err.message || "Import failed");
      }
    } finally {
      els.importSubmitBtn.disabled = false;
    }
  });
  els.ksScheme.addEventListener("change", () => {
    els.ksCustomRow.hidden = els.ksScheme.value !== "custom";
  });
  els.keyslotCreateForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.emergencyError, "");
    const scheme = els.ksScheme.value;
    let threshold = 2;
    let shares = 3;
    if (scheme === "recovery") {
      threshold = 1;
      shares = 1;
    } else if (scheme === "2of3") {
      threshold = 2;
      shares = 3;
    } else if (scheme === "3of5") {
      threshold = 3;
      shares = 5;
    } else {
      threshold = Number(els.ksThreshold.value || 2);
      shares = Number(els.ksShares.value || 3);
    }
    els.ksCreateBtn.disabled = true;
    try {
      const vu = activeTargetVaultUuid();
      const res = await createKeyslot({
        threshold,
        shares,
        label: els.ksLabel.value.trim(),
        ...vu ? { vaultUuid: vu } : {}
      });
      updateLatency(res.elapsedUs);
      els.ksGeneratedTitle.textContent = `${res.label} (${res.threshold}-of-${res.shares})`;
      clear(els.ksSecretsList);
      clear(els.printKitArea);
      els.printKitArea.append(el("h1", { textContent: `Lockfast Emergency Recovery Kit · ${res.label}` }), el("p", { textContent: `Scheme: ${res.threshold}-of-${res.shares} · Created ${new Date().toISOString()}` }));
      (res.secrets || []).forEach((s, idx) => {
        els.ksSecretsList.appendChild(el("div", { className: "ks-secret-row" }, el("code", { className: "mono-text", textContent: s }), el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: "Copy", onClick: () => void fallbackBrowserCopy(s, `Share #${idx + 1}`) })));
        els.printKitArea.appendChild(el("p", { className: "mono-text", textContent: `Share ${idx + 1}: ${s}` }));
      });
      els.ksGeneratedBox.hidden = false;
      els.ksLabel.value = "";
      await refreshKeyslotsTable();
    } catch (err) {
      showDialogError(els.emergencyError, err.message || "Failed minting keyslot");
    } finally {
      els.ksCreateBtn.disabled = false;
    }
  });
  els.ksPrintBtn.addEventListener("click", () => window.print());
  els.rotateDekForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.emergencyError, "");
    els.rotateDekBtn.disabled = true;
    try {
      const res = await rotateDek(els.rotateDekPw.value, activeTargetVaultUuid());
      updateLatency(res.elapsedUs);
      els.rotateDekPw.value = "";
      els.ksGeneratedBox.hidden = true;
      await refreshKeyslotsTable();
      showToast("Vault DEK rotated & old keyslots revoked.", "success");
    } catch (err) {
      showDialogError(els.emergencyError, err.message || "DEK rotation failed");
    } finally {
      els.rotateDekBtn.disabled = false;
    }
  });
  els.vaultCreateForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.vaultCreateError, "");
    if (els.vaultCreatePw.value !== els.vaultCreateConfirm.value) {
      showDialogError(els.vaultCreateError, "Passwords do not match");
      return;
    }
    const name = els.vaultCreateName.value.trim();
    const pw = els.vaultCreatePw.value;
    const nsId = els.vaultCreateNs?.value || "";
    try {
      const res = await createNamedVault(name, pw, nsId ? { namespaceId: nsId } : {});
      updateLatency(res.elapsedUs);
      els.vaultCreatePw.value = "";
      els.vaultCreateConfirm.value = "";
      els.vaultCreateDialog.close();
      await refreshState();
      showToast(`Created & unlocked vault "${res.displayName || res.filename}"`, "success");
    } catch (err) {
      showDialogError(els.vaultCreateError, err.message || "Vault creation failed");
    }
  });
  els.vaultUnlockForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.vaultUnlockError, "");
    try {
      const res = await unlockSpecificVault(pendingUnlockVaultUuid, els.vaultUnlockPw.value);
      updateLatency(res.elapsedUs);
      els.vaultUnlockPw.value = "";
      els.vaultUnlockDialog.close();
      await refreshState();
      showToast("Peer vault unlocked.", "success");
    } catch (err) {
      showDialogError(els.vaultUnlockError, err.message || "Unlock failed");
    }
  });
  els.collectionForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.collectionError, "");
    const vaultUuids = [...els.collectionVaultsList.querySelectorAll('input[type="checkbox"]:checked')].map((cb) => cb.value);
    if (vaultUuids.length === 0) {
      showDialogError(els.collectionError, "Select at least one vault for this collection.");
      return;
    }
    try {
      const res = await saveCollection({
        id: els.collectionEditId.value || undefined,
        name: els.collectionEditName.value.trim(),
        vaultUuids
      });
      els.collectionDialog.close();
      await handleSelectScope("collection", res.id);
      showToast("Collection saved.", "success");
    } catch (err) {
      showDialogError(els.collectionError, err.message || "Failed saving collection");
    }
  });
  els.collectionDeleteBtn.addEventListener("click", async () => {
    const cid = els.collectionEditId.value;
    if (!cid)
      return;
    try {
      await deleteCollection(cid);
      els.collectionDialog.close();
      await refreshState();
      showToast("Collection removed.", "info");
    } catch (err) {
      showDialogError(els.collectionError, err.message || "Failed deleting collection");
    }
  });
  els.transferItemForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.xferItemError, "");
    const dstU = els.xferItemDst.value;
    const kind = els.xferItemKind.value;
    if (!dstU || pendingTransferItems.length === 0)
      return;
    const bySrc = new Map;
    for (const it of pendingTransferItems) {
      if (it.vaultUuid === dstU)
        continue;
      if (!bySrc.has(it.vaultUuid))
        bySrc.set(it.vaultUuid, []);
      bySrc.get(it.vaultUuid).push(it.id);
    }
    if (bySrc.size === 0) {
      showDialogError(els.xferItemError, "Destination vault must differ from source vault.");
      return;
    }
    els.xferItemSubmit.disabled = true;
    try {
      let totalDone = 0;
      for (const [srcU, itemIds] of bySrc) {
        const res = await transferEntries({ kind, srcVaultUuid: srcU, dstVaultUuid: dstU, itemIds });
        totalDone += Number(res.completedItems || itemIds.length);
      }
      els.transferItemDialog.close();
      setState({ selectedIds: new Set });
      await loadEntries(true);
      ensureAuditLoaded(true);
      showToast(`${kind === "move" ? "Moved" : "Copied"} ${totalDone} item(s).`, "success");
    } catch (err) {
      showDialogError(els.xferItemError, err.message || "Transfer failed");
    } finally {
      els.xferItemSubmit.disabled = false;
    }
  });
  els.vmNewVaultBtn.addEventListener("click", () => {
    els.vaultManageDialog.close();
    openCreateVaultDialog();
  });
  els.vmEnrollForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.vaultManageError, "");
    try {
      await enrollVault(els.vmEnrollPath.value.trim(), els.vmEnrollNs.value);
      els.vmEnrollPath.value = "";
      await renderVaultManagerLists();
      await refreshState();
      showToast("Enrolled existing vault into registry.", "success");
    } catch (err) {
      showDialogError(els.vaultManageError, err.message || "Enroll failed");
    }
  });
  els.vmNsForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.vaultManageError, "");
    try {
      await createNamespace(els.vmNsName.value.trim(), els.vmNsKind.value);
      els.vmNsName.value = "";
      await renderVaultManagerLists();
      await refreshState();
      showToast("Namespace created.", "success");
    } catch (err) {
      showDialogError(els.vaultManageError, err.message || "Namespace creation failed");
    }
  });
  els.settingsDialog.querySelectorAll(".theme-opt").forEach((btn) => {
    btn.addEventListener("click", () => applyThemePreference(btn.dataset.themeVal));
  });
  els.settingsDialog.querySelectorAll(".density-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyDensityPreference(btn.dataset.densityVal);
      persistVaultPrefs({ density: btn.dataset.densityVal });
    });
  });
  els.autoLockToggle.addEventListener("change", async () => {
    try {
      await updateSettings({ autoLockOnExit: els.autoLockToggle.checked });
      setState((s) => ({ status: { ...s.status || {}, autoLockOnExit: els.autoLockToggle.checked } }));
    } catch (err) {
      showDialogError(els.settingsError, err.message);
    }
  });
  els.idleLockSelect.addEventListener("change", () => {
    const sec = Number(els.idleLockSelect.value || 0);
    saveIdlePreference(sec);
    setState({ idleTimeoutSec: sec });
    startIdleTimer();
    persistVaultPrefs({ idleTimeoutSec: sec });
  });
  els.masterForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showDialogError(els.masterFormError, "");
    if (els.newMasterPw.value !== els.confirmMasterPw.value) {
      showDialogError(els.masterFormError, "New passwords do not match");
      return;
    }
    els.masterSaveBtn.disabled = true;
    try {
      const res = await changeMasterPassword(els.curMasterPw.value, els.newMasterPw.value, activeTargetVaultUuid());
      updateLatency(res.elapsedUs);
      els.curMasterPw.value = "";
      els.newMasterPw.value = "";
      els.confirmMasterPw.value = "";
      showToast("Master password updated across Argon2id slot.", "success");
    } catch (err) {
      showDialogError(els.masterFormError, err.message || "Password change failed");
    } finally {
      els.masterSaveBtn.disabled = false;
    }
  });
  const bumpActivity = () => setState({ lastActivityAt: Date.now() });
  ["pointerdown", "keydown", "scroll"].forEach((ev) => window.addEventListener(ev, bumpActivity, { passive: true }));
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && getState().unlocked) {
      const { idleTimeoutSec, lastActivityAt } = getState();
      if (idleTimeoutSec > 0 && Date.now() - lastActivityAt >= idleTimeoutSec * 1000) {
        lockVaultNow("Vault auto-locked after browser inactivity timeout.");
        return;
      }
      fetchStatus().then((st) => {
        if (!st.unlocked)
          handleExternalLockDetected();
      }).catch(() => {});
      if (getState().activeNav === "totp")
        loadTotpDashboard();
      else if (getState().inspectedEntry?.hasTotp)
        startTotpCountdown();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.isComposing)
      return;
    const mod = e.metaKey || e.ctrlKey;
    if (mod && e.key.toLowerCase() === "k") {
      e.preventDefault();
      paletteApi?.open("all");
      return;
    }
    if (document.querySelector("dialog[open]"))
      return;
    if (!getState().unlocked)
      return;
    const tag = document.activeElement?.tagName;
    const isTyping = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || document.activeElement?.isContentEditable;
    if (isTyping) {
      if (e.key === "Escape" && document.activeElement === els.searchQuery && els.searchQuery.value) {
        els.clearSearchBtn.click();
      }
      return;
    }
    if (e.key === "/" || mod && e.key.toLowerCase() === "f") {
      e.preventDefault();
      els.searchQuery.focus();
    } else if (e.key === "?" || mod && e.key === "/") {
      e.preventDefault();
      els.helpDialog.showModal();
    } else if (e.key === "a" && !mod && !getState().composerOpen) {
      e.preventDefault();
      openInPlaceEditor("create", null, "login");
    } else if (e.key === "e" && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      openInPlaceEditor("edit", getState().inspectedEntry);
    } else if (e.key === "f" && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      toggleFavoriteForId(ent.id, !ent.favorite, ent.vaultUuid);
    } else if ((e.key === "y" || e.key === "c") && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      copySpecificEntryField(ent.id, "password", null, ent.vaultUuid);
    } else if (e.key === "u" && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      if (ent.username)
        copyRawText(ent.username, null, "Username");
    } else if (e.key === "t" && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      if (ent.hasTotp)
        copySpecificEntryField(ent.id, "totp", null, ent.vaultUuid);
    } else if (e.key === "r" && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      toggleRevealPassword();
    } else if (e.key === "v" && !mod && !e.shiftKey && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      openLargeTypeModal();
    } else if (e.key === "d" && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      if (Number(ent.trashedAt || 0) > 0)
        promptDeletePermanent(ent);
      else
        moveEntryToTrash(ent.id, ent.vaultUuid);
    } else if (e.key === "p" && !mod && !getState().composerOpen) {
      e.preventDefault();
      openGeneratorDialog();
    } else if ((e.key === "j" || e.key === "k" || e.key === "g" || e.key === "G") && !mod && !getState().composerOpen) {
      const list = getState().filteredEntries;
      if (!list || list.length === 0)
        return;
      e.preventDefault();
      const curK = getState().selectedKey;
      const curIdx = list.findIndex((item) => entryKey(item) === curK);
      let nextIdx = 0;
      if (e.key === "j")
        nextIdx = curIdx < 0 ? 0 : Math.min(list.length - 1, curIdx + 1);
      else if (e.key === "k")
        nextIdx = curIdx <= 0 ? 0 : curIdx - 1;
      else if (e.key === "G")
        nextIdx = list.length - 1;
      selectEntry(list[nextIdx]);
    } else if (e.key === "T" && !mod && e.shiftKey) {
      e.preventDefault();
      const cur = getState().theme;
      const next = cur === "dark" ? "light" : cur === "light" ? "auto" : "dark";
      applyThemePreference(next);
      persistVaultPrefs({ theme: next });
    } else if (e.key === "L" && !mod && e.shiftKey) {
      e.preventDefault();
      lockVaultNow();
    }
  });
  window.addEventListener("beforeunload", (e) => {
    if (getState().composerOpen && editorCtrl?.isDirty?.()) {
      e.preventDefault();
    }
  });
  const closeUnsavedKeep = () => {
    pendingUnsavedAction = null;
    els.unsavedDialog?.close();
  };
  els.unsavedKeepBtn?.addEventListener("click", closeUnsavedKeep);
  els.unsavedStayBtn?.addEventListener("click", closeUnsavedKeep);
  els.unsavedDiscardBtn?.addEventListener("click", () => {
    const fn = pendingUnsavedAction;
    pendingUnsavedAction = null;
    editorCtrl?.markClean?.();
    editorCtrl = null;
    els.unsavedDialog?.close();
    fn?.();
  });
}
async function bootstrap() {
  applyThemePreference(loadStoredTheme());
  applyDensityPreference(loadDensity());
  setState({
    sortBy: loadSortBy(),
    sortDir: loadSortDir(),
    idleTimeoutSec: loadIdlePreference()
  });
  syncMobileSidebarInert();
  paletteApi = initQuickAccess({
    dialog: els.paletteDialog,
    getEntries: () => getState().entries,
    getAuditMap: () => getState().auditMap,
    getTotpMap: () => new Map((getState().totpItems || []).map((t) => [entryKey(t), t])),
    isUnlocked: () => getState().unlocked,
    onSelectEntry: (entOrId) => {
      const obj = typeof entOrId === "object" ? entOrId : getSelectedEntryRecord();
      if (obj) {
        setState({ selectedId: obj.id, selectedVaultUuid: obj.vaultUuid || "", selectedKey: entryKey(obj) });
      } else {
        setState({ selectedId: entOrId });
      }
      switchView("all");
    },
    onCopyEntryField: (id, field, ent) => void copySpecificEntryField(id, field, null, ent?.vaultUuid),
    onAction: (action) => {
      if (action === "toggle-theme") {
        const cur = getState().theme;
        applyThemePreference(cur === "dark" ? "light" : cur === "light" ? "auto" : "dark");
      } else if (action === "open-generator")
        openGeneratorDialog();
      else if (action === "open-help")
        els.helpDialog.showModal();
      else if (action === "new-login")
        openInPlaceEditor("create", null, "login");
      else if (action === "new-note")
        openInPlaceEditor("create", null, "note");
      else if (action === "open-watchtower")
        switchView("watchtower");
      else if (action === "open-totp")
        switchView("totp");
      else if (action === "open-transfer")
        openTransferDialog("export");
      else if (action === "open-emergency")
        openEmergencyDialog();
      else if (action === "open-settings")
        openSettingsDialog();
      else if (action === "lock-vault")
        lockVaultNow();
    }
  });
  wireEvents();
  await consumeHashToken();
  const presence = createPresenceClient({
    onAuthExpired: () => {
      handleExternalLockDetected();
    },
    onSync: (msg) => {
      if (msg?.type !== "status")
        return;
      if (msg.unlocked === false && getState().unlocked) {
        handleExternalLockDetected();
      } else if (msg.reason === "vault-switched" || msg.unlocked === true && !getState().unlocked) {
        refreshState();
      }
    }
  });
  presence.connect();
  await refreshState();
}
bootstrap();
