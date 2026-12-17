// web/public/src/dom.js
var SVG_NS = "http://www.w3.org/2000/svg";
var BOOLEAN_PROPS = new Set([
  "disabled",
  "checked",
  "hidden",
  "required",
  "readOnly",
  "selected",
  "open",
  "multiple"
]);
function normalizeAriaAttr(key) {
  if (key.startsWith("aria-"))
    return key;
  const rest = key.slice(4);
  const kebab = rest[0].toLowerCase() + rest.slice(1).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
  return `aria-${kebab}`;
}
function appendChildSafe(frag, child) {
  if (child == null || child === false || child === true)
    return;
  if (Array.isArray(child)) {
    for (const nested of child) {
      appendChildSafe(frag, nested);
    }
    return;
  }
  if (child instanceof Node) {
    frag.appendChild(child);
    return;
  }
  frag.appendChild(document.createTextNode(String(child)));
}
function applyProps(node, props, isSvg) {
  if (!props)
    return;
  for (const [key, val] of Object.entries(props)) {
    if (val === undefined)
      continue;
    if (key === "className") {
      const cls = val ? String(val) : "";
      if (isSvg)
        node.setAttribute("class", cls);
      else
        node.className = cls;
      continue;
    }
    if (key === "dataset" && val && typeof val === "object") {
      for (const [dk, dv] of Object.entries(val)) {
        if (dv !== undefined && dv !== null) {
          node.dataset[dk] = String(dv);
        }
      }
      continue;
    }
    if (key === "style" && val && typeof val === "object") {
      for (const [sk, sv] of Object.entries(val)) {
        if (sv !== undefined && sv !== null) {
          node.style.setProperty(sk, String(sv));
        }
      }
      continue;
    }
    if (key.startsWith("on") && typeof val === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), val);
      continue;
    }
    if (!isSvg && BOOLEAN_PROPS.has(key)) {
      node[key] = Boolean(val);
      continue;
    }
    if (!isSvg && (key === "value" || key === "colSpan" || key === "rowSpan")) {
      node[key] = val ?? "";
      continue;
    }
    if (key === "htmlFor") {
      if (val !== null)
        node.setAttribute("for", String(val));
      continue;
    }
    if (key.startsWith("aria") && key.length > 4) {
      if (val !== null)
        node.setAttribute(normalizeAriaAttr(key), String(val));
      continue;
    }
    if (val === null || val === false) {
      node.removeAttribute(key);
    } else if (val === true) {
      node.setAttribute(key, "");
    } else {
      node.setAttribute(key, String(val));
    }
  }
}
function byId(id) {
  return document.getElementById(id);
}
function clear(node) {
  if (node)
    node.replaceChildren();
}
function mount(parent, ...children) {
  if (!parent)
    return parent;
  const frag = document.createDocumentFragment();
  for (const child of children) {
    appendChildSafe(frag, child);
  }
  parent.appendChild(frag);
  return parent;
}
function el(tag, props = null, ...children) {
  const node = document.createElement(tag);
  applyProps(node, props, false);
  if (children.length > 0) {
    mount(node, ...children);
  }
  return node;
}
function svgEl(tag, props = null, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  applyProps(node, props, true);
  if (children.length > 0) {
    mount(node, ...children);
  }
  return node;
}

// web/public/src/state.js
function loadIdlePreference() {
  try {
    const raw = localStorage.getItem("lockfast-idle-sec");
    if (raw !== null) {
      const n = Number(raw);
      if ([0, 60, 300, 900, 1800].includes(n))
        return n;
    }
  } catch {}
  return 300;
}
function saveIdlePreference(sec) {
  try {
    localStorage.setItem("lockfast-idle-sec", String(sec));
  } catch {}
}
function loadStoredTheme() {
  try {
    const stored = localStorage.getItem("lockfast-color-scheme");
    if (stored === "light" || stored === "dark")
      return stored;
  } catch {}
  return "system";
}
function loadCollapsedSections() {
  const defaults = { categories: false, folders: false, collections: false };
  try {
    const raw = localStorage.getItem("lockfast-sidebar-collapsed");
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        return {
          categories: Boolean(parsed.categories),
          folders: Boolean(parsed.folders),
          collections: Boolean(parsed.collections)
        };
      }
    }
  } catch {}
  return defaults;
}
function saveCollapsedSections(collapsed) {
  try {
    localStorage.setItem("lockfast-sidebar-collapsed", JSON.stringify(collapsed));
  } catch {}
}
function loadFavoriteIds() {
  try {
    const raw = localStorage.getItem("lockfast-favorites");
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.map(Number).filter(Number.isFinite);
      }
    }
  } catch {}
  return [];
}
function saveFavoriteIds(ids) {
  try {
    localStorage.setItem("lockfast-favorites", JSON.stringify(ids));
  } catch {}
}
var VALID_SORT_KEYS = new Set(["title", "updated", "created"]);
function normalizeSortBy(val) {
  if (VALID_SORT_KEYS.has(val))
    return val;
  if (val === "id-desc" || val === "id-asc")
    return "created";
  return "title";
}
function loadSortBy() {
  try {
    const raw = localStorage.getItem("lockfast-sort-by");
    if (raw)
      return normalizeSortBy(raw);
  } catch {}
  return "title";
}
function saveSortBy(sortBy) {
  try {
    localStorage.setItem("lockfast-sort-by", normalizeSortBy(sortBy));
  } catch {}
}
function loadModifiedTimestamps() {
  try {
    const raw = localStorage.getItem("lockfast-modified-ts");
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed;
      }
    }
  } catch {}
  return {};
}
function recordEntryModified(id) {
  if (!id)
    return;
  const key = String(id);
  const next = { ...state?.modifiedTimestamps || loadModifiedTimestamps(), [key]: Date.now() };
  try {
    localStorage.setItem("lockfast-modified-ts", JSON.stringify(next));
  } catch {}
  if (typeof setState === "function") {
    setState({ modifiedTimestamps: next });
  }
}
var initialState = {
  currentStatus: null,
  allEntries: [],
  filteredEntries: [],
  selectedId: null,
  inspectedEntry: null,
  activeView: "all",
  searchQuery: "",
  sortBy: loadSortBy(),
  modifiedTimestamps: loadModifiedTimestamps(),
  collapsedSections: loadCollapsedSections(),
  favoriteIds: loadFavoriteIds(),
  auditCache: null,
  wtFilter: "issues",
  totpAllItems: [],
  genMode: "password",
  currentGenerated: "",
  genHistory: [],
  totpRemaining: 0,
  totpRefreshing: false,
  clipRemSec: 0,
  idleLimitSec: loadIdlePreference(),
  idleLastActivity: Date.now(),
  lockingInProgress: false,
  lastLatencyUs: null,
  theme: loadStoredTheme()
};
var state = Object.assign({}, initialState);
var subscribers = new Set;
function getState() {
  return state;
}
function setState(patchOrUpdater) {
  const patch = typeof patchOrUpdater === "function" ? patchOrUpdater(state) : patchOrUpdater;
  if (!patch || typeof patch !== "object")
    return state;
  const changedKeys = [];
  for (const [k, v] of Object.entries(patch)) {
    if (!Object.is(state[k], v)) {
      changedKeys.push(k);
    }
  }
  if (changedKeys.length === 0)
    return state;
  state = Object.assign({}, state, patch);
  const changedSet = new Set(changedKeys);
  for (const sub of subscribers) {
    if (!sub.keys || sub.keys.some((k) => changedSet.has(k))) {
      sub.listener(state, changedSet);
    }
  }
  return state;
}
function subscribe(listener, keys = null) {
  const entry = {
    listener,
    keys: Array.isArray(keys) && keys.length > 0 ? keys : null
  };
  subscribers.add(entry);
  return () => {
    subscribers.delete(entry);
  };
}

// web/public/src/api.js
function ensureFetchLater() {
  globalThis.fetchLater ??= function fetchLater(url, init = {}) {
    let timeoutHandle;
    let activated = false;
    function sendNow() {
      if (!(init.signal && init.signal.aborted)) {
        if ("keepalive" in Request.prototype || init.method !== "POST" || init.headers) {
          fetch(url, Object.assign({}, init, { keepalive: true })).catch(() => {});
          activated = true;
        } else {
          activated = navigator.sendBeacon(url, init.body);
        }
      }
      destroy();
    }
    function destroy() {
      document.removeEventListener("visibilitychange", sendNow);
      clearTimeout(timeoutHandle);
    }
    if (document.visibilityState === "hidden") {
      queueMicrotask(sendNow);
    } else {
      document.addEventListener("visibilitychange", sendNow);
      if (typeof init.activateAfter === "number" && init.activateAfter >= 0) {
        timeoutHandle = setTimeout(sendNow, init.activateAfter);
      }
    }
    if (init.signal)
      init.signal.addEventListener("abort", destroy);
    return { get activated() {
      return activated;
    } };
  };
}
function touchActivity() {
  setState({ idleLastActivity: Date.now() });
}
async function apiFetch(url, options = {}) {
  touchActivity();
  const headers = Object.assign({ "X-Requested-With": "lockfast-web" }, options.headers || {});
  if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(url, Object.assign({}, options, {
    credentials: "same-origin",
    headers
  }));
  const data = await res.json().catch(() => ({}));
  if (typeof data.elapsedUs === "number" && !Number.isNaN(data.elapsedUs)) {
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
function authenticateToken(token) {
  return apiFetch("/api/auth", {
    method: "POST",
    headers: { "X-Lockfast-Token": token },
    body: "{}"
  });
}
function fetchStatus() {
  return apiFetch("/api/status");
}
function createVault(password) {
  return apiFetch("/api/create", {
    method: "POST",
    body: JSON.stringify({ password })
  });
}
function unlockVault(password) {
  return apiFetch("/api/unlock", {
    method: "POST",
    body: JSON.stringify({ password })
  });
}
function lockVault() {
  return apiFetch("/api/lock", { method: "POST", body: "{}" });
}
function fetchEntries() {
  return apiFetch("/api/entries");
}
function fetchEntry(id) {
  return apiFetch(`/api/entries/${id}`);
}
function createEntry(payload) {
  return apiFetch("/api/entries", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function updateEntry(id, payload) {
  return apiFetch(`/api/entries/${id}`, {
    method: "PUT",
    body: JSON.stringify(payload)
  });
}
function deleteEntry(id) {
  return apiFetch(`/api/entries/${id}`, { method: "DELETE" });
}
function revealEntryField(id, field) {
  return apiFetch(`/api/entries/${id}/reveal`, {
    method: "POST",
    body: JSON.stringify({ field })
  });
}
function fetchEntryTotp(id) {
  return apiFetch(`/api/entries/${id}/totp`);
}
function copyEntryField(id, field) {
  return apiFetch(`/api/entries/${id}/copy`, {
    method: "POST",
    body: JSON.stringify({ field })
  });
}
function clearClipboard() {
  return apiFetch("/api/clipboard/clear", { method: "POST", body: "{}" });
}
function fetchAudit() {
  return apiFetch("/api/audit");
}
function fetchAllTotp() {
  return apiFetch("/api/totp-all");
}
function generateSecret(payload) {
  return apiFetch("/api/generate", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function importVault(formData) {
  return apiFetch("/api/import", {
    method: "POST",
    body: formData
  });
}
async function exportVault(format, password) {
  touchActivity();
  const res = await fetch("/api/export", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "lockfast-web"
    },
    body: JSON.stringify({ format, password })
  });
  const elapsedHdr = Number(res.headers.get("x-lockfast-elapsed-us"));
  if (!Number.isNaN(elapsedHdr) && elapsedHdr > 0) {
    setState({ lastLatencyUs: elapsedHdr });
  }
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || `Export failed (${res.status})`);
  }
  const disp = res.headers.get("content-disposition") || "";
  const fnMatch = disp.match(/filename="([^"]+)"/);
  const filename = fnMatch ? fnMatch[1] : `lockfast-export-${format}`;
  const exportedCount = res.headers.get("x-lockfast-exported") || "?";
  const blob = await res.blob();
  return { blob, filename, exportedCount };
}
function fetchKeyslots() {
  return apiFetch("/api/keyslots");
}
function createKeyslot(payload) {
  return apiFetch("/api/keyslots", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function revokeKeyslot(id) {
  return apiFetch(`/api/keyslots/${id}`, { method: "DELETE" });
}
function rotateDek(password) {
  return apiFetch("/api/emergency/rotate-dek", {
    method: "POST",
    body: JSON.stringify({ password })
  });
}
function recoverVault(shares, newPassword) {
  return apiFetch("/api/emergency/recover", {
    method: "POST",
    body: JSON.stringify({ shares, newPassword })
  });
}
function updateSettings(payload) {
  return apiFetch("/api/settings", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
function changeMasterPassword(currentPassword, newPassword) {
  return apiFetch("/api/change-master", {
    method: "POST",
    body: JSON.stringify({ currentPassword, newPassword })
  });
}
function createPresenceClient() {
  ensureFetchLater();
  let ws = null;
  let reconnectTimer = null;
  let byeController = null;
  function scheduleBye() {
    if (byeController)
      byeController.abort();
    byeController = new AbortController;
    try {
      globalThis.fetchLater("/__webapp_bye", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "X-Requested-With": "lockfast-web"
        },
        body: "{}",
        signal: byeController.signal
      });
    } catch {}
  }
  function connect() {
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    try {
      ws = new WebSocket(`${proto}${location.host}/__webapp_ws`);
      ws.addEventListener("open", () => {
        if (reconnectTimer) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        scheduleBye();
      });
      ws.addEventListener("close", () => {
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
  window.addEventListener("pagehide", () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.close(1000, "pagehide");
      } catch {}
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && (!ws || ws.readyState === WebSocket.CLOSED)) {
      connect();
    }
  });
  return { connect };
}

// web/public/src/icons.js
var AVATAR_PALETTE = [
  ["#0572EC", "#0284C7", "#E0F2FE", "#075985"],
  ["#0F766E", "#0D9488", "#CCFBF1", "#115E59"],
  ["#4F46E5", "#6366F1", "#E0E7FF", "#3730A3"],
  ["#7C3AED", "#9333EA", "#F3E8FF", "#6B21A8"],
  ["#BE185D", "#DB2777", "#FCE7F3", "#9D174D"],
  ["#B45309", "#D97706", "#FEF3C7", "#92400E"],
  ["#0369A1", "#0891B2", "#CFFAFE", "#155E75"],
  ["#15803D", "#059669", "#DCFCE7", "#166534"],
  ["#B91C1C", "#DC2626", "#FEE2E2", "#991B1B"],
  ["#334155", "#475569", "#E2E8F0", "#1E293B"],
  ["#1D4ED8", "#2563EB", "#DBEAFE", "#1E40AF"],
  ["#6D28D9", "#7C3AED", "#EDE9FE", "#5B21B6"]
];
var INLINE_ICON_SHAPES = {
  lock: () => [
    svgEl("rect", { x: 4, y: 11, width: 16, height: 10, rx: 2.5 }),
    svgEl("path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }),
    svgEl("circle", { cx: 12, cy: 16, r: 1.2, fill: "currentColor" })
  ],
  unlock: () => [
    svgEl("rect", { x: 4, y: 11, width: 16, height: 10, rx: 2.5 }),
    svgEl("path", { d: "M8 11V7a4 4 0 0 1 7.6-1.7" })
  ],
  search: () => [
    svgEl("circle", { cx: 11, cy: 11, r: 7 }),
    svgEl("path", { d: "m20 20-3.5-3.5" })
  ],
  clock: () => [
    svgEl("circle", { cx: 12, cy: 12, r: 9 }),
    svgEl("path", { d: "M12 7v5l3 2" })
  ],
  passkey: () => [
    svgEl("circle", { cx: 9.5, cy: 7.5, r: 3.5 }),
    svgEl("path", { d: "M3 20c0-3.3 2.9-6 6.5-6 1.2 0 2.3.3 3.2.8" }),
    svgEl("circle", { cx: 17, cy: 17, r: 2.2 }),
    svgEl("path", { d: "M18.8 15.2 22 12m-1.5 1.5 1.5 1.5" })
  ],
  folder: () => [
    svgEl("path", { d: "M3 6.5A2.5 2.5 0 0 1 5.5 4H9l2 2.5h7.5A2.5 2.5 0 0 1 21 9v8.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5V6.5Z" })
  ],
  tag: () => [
    svgEl("path", { d: "M4 12V5a1 1 0 0 1 1-1h7l8 8-7 7-9-7Z" }),
    svgEl("circle", { cx: 8.5, cy: 8.5, r: 1.2, fill: "currentColor" })
  ],
  copy: () => [
    svgEl("rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }),
    svgEl("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" })
  ],
  check: () => [
    svgEl("path", { d: "m5 12.5 4.5 4.5 9.5-10" })
  ],
  shield: () => [
    svgEl("path", { d: "M12 3l7 3v5c0 5-3.2 8.8-7 10-3.8-1.2-7-5-7-10V6l7-3Z" }),
    svgEl("path", { d: "m9.5 12 1.8 1.8 3.5-3.8" })
  ],
  key: () => [
    svgEl("circle", { cx: 8, cy: 15, r: 4 }),
    svgEl("path", { d: "M11 12l8-8m-3 3l2.5 2.5M14 9l2 2" })
  ],
  star: () => [
    svgEl("path", { d: "m12 3.5 2.6 5.3 5.9.9-4.3 4.2 1 5.9L12 17l-5.2 2.8 1-5.9-4.3-4.2 5.9-.9L12 3.5Z" })
  ],
  note: () => [
    svgEl("path", { d: "M6 3h9l4 4v14H6V3Z" }),
    svgEl("path", { d: "M15 3v4h4M9 12h6M9 16h4" })
  ],
  plus: () => [
    svgEl("path", { d: "M12 5v14M5 12h14" })
  ],
  vault: () => [
    svgEl("rect", { x: 3, y: 4, width: 18, height: 16, rx: 3 }),
    svgEl("circle", { cx: 12, cy: 12, r: 3.5 }),
    svgEl("path", { d: "M12 8.5V7m0 10v-1.5M8.5 12H7m10 0h-1.5" })
  ],
  "chevron-down": () => [
    svgEl("path", { d: "m6 9 6 6 6-6" })
  ],
  "chevron-left": () => [
    svgEl("path", { d: "m15 18-6-6 6-6" })
  ],
  more: () => [
    svgEl("circle", { cx: 6, cy: 12, r: 1.5, fill: "currentColor" }),
    svgEl("circle", { cx: 12, cy: 12, r: 1.5, fill: "currentColor" }),
    svgEl("circle", { cx: 18, cy: 12, r: 1.5, fill: "currentColor" })
  ],
  edit: () => [
    svgEl("path", { d: "M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5Z" })
  ],
  trash: () => [
    svgEl("path", { d: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5" })
  ],
  eye: () => [
    svgEl("path", { d: "M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12Z" }),
    svgEl("circle", { cx: 12, cy: 12, r: 2.8 })
  ],
  "eye-off": () => [
    svgEl("path", { d: "M3 3l18 18M10.6 10.6a2.5 2.5 0 0 0 3.4 3.4M6.5 6.8C4 8.5 2 12 2 12s3.8 6.5 10 6.5c2.2 0 4.2-.7 5.8-1.7M9.9 5.3A10.7 10.7 0 0 1 12 5.5c6.2 0 10 6.5 10 6.5a15.3 15.3 0 0 1-2.8 3.6" })
  ],
  expand: () => [
    svgEl("path", { d: "M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7" })
  ],
  external: () => [
    svgEl("path", { d: "M14 4h6v6M10 14 20 4M18 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h6" })
  ],
  dice: () => [
    svgEl("rect", { x: 4, y: 4, width: 16, height: 16, rx: 3.5 }),
    svgEl("circle", { cx: 9, cy: 9, r: 1, fill: "currentColor" }),
    svgEl("circle", { cx: 15, cy: 9, r: 1, fill: "currentColor" }),
    svgEl("circle", { cx: 12, cy: 12, r: 1, fill: "currentColor" }),
    svgEl("circle", { cx: 9, cy: 15, r: 1, fill: "currentColor" }),
    svgEl("circle", { cx: 15, cy: 15, r: 1, fill: "currentColor" })
  ],
  "arrow-right": () => [
    svgEl("path", { d: "M5 12h14m-6-6 6 6-6 6" })
  ],
  refresh: () => [
    svgEl("path", { d: "M21 12a9 9 0 0 0-15.5-6.3L3 8m0-5v5h5M3 12a9 9 0 0 0 15.5 6.3L21 16m0 5v-5h-5" })
  ],
  "alert-triangle": () => [
    svgEl("path", { d: "M10.3 3.9 2.4 17.5a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" }),
    svgEl("path", { d: "M12 9v4m0 4h.01" })
  ],
  globe: () => [
    svgEl("circle", { cx: 12, cy: 12, r: 9 }),
    svgEl("path", { d: "M3.6 9h16.8M3.6 15h16.8M12 3a14.5 14.5 0 0 1 0 18M12 3a14.5 14.5 0 0 0 0 18" })
  ],
  lifebuoy: () => [
    svgEl("circle", { cx: 12, cy: 12, r: 9 }),
    svgEl("circle", { cx: 12, cy: 12, r: 3.5 }),
    svgEl("path", { d: "m6.5 6.5 3 3M14.5 14.5l3 3M17.5 6.5l-3 3M9.5 14.5l-3 3" })
  ]
};
function hashString(str) {
  const input = String(str ?? "");
  let hash = 2166136261;
  for (let i = 0;i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}
function safeHttpUrl(raw) {
  if (!raw)
    return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed;
    }
  } catch {}
  return null;
}
function extractHost(url) {
  const parsed = safeHttpUrl(url);
  return parsed ? parsed.hostname.replace(/^www\./, "") : "";
}
function isInsecureHttp(parsedUrl) {
  if (!parsedUrl || parsedUrl.protocol !== "http:")
    return false;
  const h = parsedUrl.hostname;
  return h !== "localhost" && h !== "127.0.0.1" && h !== "::1" && h !== "[::1]";
}
function getSquircleAvatarData(title, url) {
  const host = extractHost(url);
  const seedStr = (host || title || "L").toLowerCase();
  const h = hashString(seedStr);
  const palette = AVATAR_PALETTE[h % AVATAR_PALETTE.length];
  const clean = (title || host || "?").trim();
  const parts = clean.split(/[\s._/-]+/).filter(Boolean);
  let initials = clean.slice(0, 2).toUpperCase();
  if (parts.length >= 2) {
    initials = (parts[0][0] + parts[1][0]).toUpperCase();
  } else if (parts.length === 1 && parts[0].length >= 2) {
    initials = parts[0].slice(0, 2).toUpperCase();
  }
  return {
    initials: initials || "L",
    c1: palette[0],
    c2: palette[1],
    pastelBg: palette[2],
    pastelFg: palette[3]
  };
}
function icon(name, className = "ico") {
  const id = name.startsWith("ico-") ? name : `ico-${name}`;
  return svgEl("svg", { className, "aria-hidden": "true" }, svgEl("use", { href: `#${id}` }));
}
function inlineSvgIcon(name, className = "ico") {
  const factory = INLINE_ICON_SHAPES[name];
  if (!factory)
    return icon(name, className);
  return svgEl("svg", {
    className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.8",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true"
  }, factory());
}

// web/public/src/format.js
function classifyEntry(entry, auditInfo = null) {
  const hasLoginIds = Boolean(entry?.username || entry?.url);
  if (!hasLoginIds && (auditInfo?.hasPasskey || entry?.hasPasskey))
    return "passkey";
  if (!hasLoginIds)
    return "note";
  return "login";
}
function createSquircleAvatar({ entry, auditInfo = null, sizeClass = "", id = null }) {
  const kind = classifyEntry(entry, auditInfo);
  const cls = sizeClass ? `item-avatar ${sizeClass}` : "item-avatar";
  if (kind === "passkey" || kind === "note") {
    return el("div", {
      id,
      className: `${cls} item-avatar-glyph`,
      dataset: { kind },
      ariaHidden: "true"
    }, inlineSvgIcon(kind, sizeClass ? "ico" : "ico ico-sm"));
  }
  const av = getSquircleAvatarData(entry?.title, entry?.url);
  return el("div", {
    id,
    className: cls,
    dataset: { kind: "login" },
    ariaHidden: "true",
    style: {
      "--av-c1": av.c1,
      "--av-c2": av.c2,
      "--av-pastel-bg": av.pastelBg,
      "--av-pastel-fg": av.pastelFg
    }
  }, av.initials);
}
function totpUrgencyLevel(rem) {
  if (rem < 5)
    return "danger";
  if (rem < 10)
    return "warning";
  return "normal";
}
function createTotpSvgRing({
  size = 24,
  radius = 10,
  strokeWidth = 2.4,
  rem = 30,
  max = 30,
  svgId = null,
  arcId = null
}) {
  const circ = 2 * Math.PI * radius;
  const safeMax = Math.max(1, Number(max) || 30);
  const safeVal = Math.max(0, Math.min(safeMax, Number(rem || 0)));
  const offset = (circ * (1 - safeVal / safeMax)).toFixed(2);
  const arc = svgEl("circle", {
    id: arcId,
    className: "totp-svg-arc",
    cx: "12",
    cy: "12",
    r: String(radius),
    fill: "none",
    "stroke-width": String(strokeWidth),
    "stroke-linecap": "round",
    "stroke-dasharray": circ.toFixed(2),
    "stroke-dashoffset": offset
  });
  const svg = svgEl("svg", {
    id: svgId,
    className: "totp-svg-ring",
    viewBox: "0 0 24 24",
    width: String(size),
    height: String(size),
    "aria-hidden": "true"
  }, svgEl("circle", {
    className: "totp-svg-track",
    cx: "12",
    cy: "12",
    r: String(radius),
    fill: "none",
    "stroke-width": String(strokeWidth)
  }), arc);
  return { svg, arc, circ };
}
function renderColoredPassword(container, pw) {
  const spans = Array.from(pw || "", (ch) => {
    let cls = "pw-ch-sym";
    if (ch >= "0" && ch <= "9")
      cls = "pw-ch-dig";
    else if (/[\p{L}\s]/u.test(ch))
      cls = "pw-ch-let";
    return el("span", { className: cls }, ch);
  });
  container.replaceChildren(...spans);
}
function estimatePasswordStrength(pw) {
  if (!pw)
    return { score: 0, tier: "empty", bits: 0, pct: 0, color: "var(--border)" };
  let hasLower = false;
  let hasUpper = false;
  let hasDig = false;
  let hasSym = false;
  for (const ch of pw) {
    if (ch >= "a" && ch <= "z")
      hasLower = true;
    else if (ch >= "A" && ch <= "Z")
      hasUpper = true;
    else if (ch >= "0" && ch <= "9")
      hasDig = true;
    else
      hasSym = true;
  }
  const pool = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDig ? 10 : 0) + (hasSym ? 32 : 0) || 2;
  const bits = Math.round(pw.length * Math.log2(pool));
  let score = Math.min(100, Math.round(bits / 110 * 100));
  if (pw.length < 8)
    score = Math.min(score, 30);
  else if (pw.length < 12)
    score = Math.min(score, 58);
  const tier = score >= 80 ? "strong" : score >= 60 ? "good" : score >= 38 ? "fair" : "weak";
  const color = tier === "strong" ? "var(--ok)" : tier === "good" ? "var(--accent)" : tier === "fair" ? "var(--warning)" : "var(--danger)";
  return { score, tier, bits, pct: Math.max(8, score), color };
}
function formatTotpCode(code) {
  if (!code)
    return "--- ---";
  if (code.length === 6)
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8)
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

// web/public/src/views/sidebar.js
function computeSidebarStats(allEntries, auditCache, favoriteIds) {
  const favSet = new Set(favoriteIds || []);
  const folders = new Map;
  const cols = new Map;
  let loginCount = 0;
  let noteCount = 0;
  let favCount = 0;
  for (const e of allEntries) {
    if (e.folder)
      folders.set(e.folder, (folders.get(e.folder) || 0) + 1);
    if (e.collection)
      cols.set(e.collection, (cols.get(e.collection) || 0) + 1);
    if (e.username || e.url)
      loginCount += 1;
    else
      noteCount += 1;
    if (favSet.has(e.id) || (e.collection || "").toLowerCase() === "favorites") {
      favCount += 1;
    }
  }
  const summary = auditCache?.summary || null;
  const watchtowerIssues = summary ? summary.weakCount + summary.reusedEntryCount + summary.insecureUrlCount : 0;
  return {
    total: allEntries.length,
    favCount,
    loginCount,
    noteCount,
    watchtowerIssues,
    totpCount: summary ? summary.totpCount : 0,
    passkeyCount: summary ? summary.passkeyCount : 0,
    folders,
    collections: cols
  };
}
function buildNavItem({ viewKey, iconName, label, countId = null, countVal = null, badgeVal = null, activeView, onSelect }) {
  const isCurrent = activeView === viewKey;
  let trailing = null;
  if (badgeVal !== null) {
    trailing = el("span", { id: countId, className: "nav-badge", hidden: badgeVal <= 0 }, String(badgeVal));
  } else if (countVal !== null) {
    const hideCount = countId === "count-totp" || countId === "count-passkeys" || countId === "count-favorites";
    trailing = el("span", { id: countId, className: "nav-count", hidden: hideCount && countVal <= 0 }, String(countVal));
  }
  return el("button", {
    type: "button",
    className: "nav-item",
    dataset: { view: viewKey },
    ariaCurrent: isCurrent ? "page" : null,
    onClick: () => {
      onSelect(viewKey);
    }
  }, icon(iconName, "ico nav-ico"), el("span", { className: "nav-label" }, label), trailing);
}
function buildCollapsibleSection({ id, title, isCollapsed, onToggle, children }) {
  const bodyId = `sidebar-sec-${id}`;
  return el("section", { className: "nav-section", dataset: { collapsed: isCollapsed ? "true" : "false" } }, el("button", {
    type: "button",
    className: "nav-section-toggle",
    ariaExpanded: isCollapsed ? "false" : "true",
    "aria-controls": bodyId,
    onClick: () => {
      onToggle(id);
    }
  }, el("span", { className: "nav-section-label" }, title), icon("chevron-down", "ico ico-xs nav-chevron")), el("div", { id: bodyId, className: "nav-section-body", hidden: isCollapsed }, el("div", { className: "nav-group" }, ...children)));
}
function renderSidebar({ container, state, handlers }) {
  if (!container)
    return;
  const { allEntries, auditCache, activeView, collapsedSections, favoriteIds, currentStatus } = state;
  const stats = computeSidebarStats(allEntries, auditCache, favoriteIds);
  const collapsed = collapsedSections || { categories: false, folders: false, collections: false };
  const header = el("div", { className: "sidebar-header" }, el("div", { className: "sidebar-vault-id" }, el("img", { src: "/icon.svg", alt: "", width: "24", height: "24", className: "sidebar-vault-logo" }), el("div", { className: "sidebar-vault-meta" }, el("span", { className: "sidebar-title" }, "Personal Vault"), el("span", { className: "sidebar-vault-sub" }, "Lockfast C11"))), el("div", { className: "sidebar-header-right" }, el("span", { id: "sidebar-total-badge", className: "vault-count-pill", title: "Total items" }, String(stats.total)), el("button", {
    type: "button",
    id: "close-sidebar-btn",
    className: "btn-icon sidebar-close-btn",
    ariaLabel: "Close navigation sidebar",
    onClick: handlers.onCloseMobile
  }, icon("x"))));
  const primaryGroup = el("div", { className: "nav-group nav-group-primary" }, buildNavItem({
    viewKey: "all",
    iconName: "vault",
    label: "All Items",
    countId: "count-all",
    countVal: stats.total,
    activeView,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "favorites",
    iconName: "star",
    label: "Favorites",
    countId: "count-favorites",
    countVal: stats.favCount,
    activeView,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "watchtower",
    iconName: "shield",
    label: "Watchtower",
    countId: "count-watchtower",
    badgeVal: stats.watchtowerIssues,
    activeView,
    onSelect: handlers.onSelectView
  }), buildNavItem({
    viewKey: "totp",
    iconName: "clock",
    label: "2FA Codes",
    countId: "count-totp",
    countVal: stats.totpCount,
    activeView,
    onSelect: handlers.onSelectView
  }));
  const categoriesSec = buildCollapsibleSection({
    id: "categories",
    title: "Categories",
    isCollapsed: collapsed.categories,
    onToggle: handlers.onToggleSection,
    children: [
      buildNavItem({
        viewKey: "cat:logins",
        iconName: "key",
        label: "Logins",
        countId: "count-logins",
        countVal: stats.loginCount,
        activeView,
        onSelect: handlers.onSelectView
      }),
      buildNavItem({
        viewKey: "cat:passkeys",
        iconName: "passkey",
        label: "Passkeys",
        countId: "count-passkeys",
        countVal: stats.passkeyCount,
        activeView,
        onSelect: handlers.onSelectView
      }),
      buildNavItem({
        viewKey: "cat:notes",
        iconName: "note",
        label: "Secure Notes",
        countId: "count-notes",
        countVal: stats.noteCount,
        activeView,
        onSelect: handlers.onSelectView
      })
    ]
  });
  const folderEntries = Array.from(stats.folders.entries()).toSorted((a, b) => a[0].localeCompare(b[0]));
  const collectionEntries = Array.from(stats.collections.entries()).toSorted((a, b) => a[0].localeCompare(b[0]));
  const tagChildren = [];
  if (folderEntries.length === 0 && collectionEntries.length === 0) {
    tagChildren.push(el("span", { className: "nav-empty-hint" }, "No folders or collections"));
  } else {
    for (const [name, count] of folderEntries) {
      tagChildren.push(buildNavItem({
        viewKey: `folder:${name}`,
        iconName: "folder",
        label: name,
        countVal: count,
        activeView,
        onSelect: handlers.onSelectView
      }));
    }
    for (const [name, count] of collectionEntries) {
      tagChildren.push(buildNavItem({
        viewKey: `col:${name}`,
        iconName: "tag",
        label: name,
        countVal: count,
        activeView,
        onSelect: handlers.onSelectView
      }));
    }
  }
  const foldersSec = buildCollapsibleSection({
    id: "folders",
    title: "Folders & Collections",
    isCollapsed: collapsed.folders,
    onToggle: handlers.onToggleSection,
    children: tagChildren
  });
  const scrollRegion = el("div", { className: "sidebar-scroll" }, el("nav", { className: "sidebar-nav", ariaLabel: "Primary vault categories" }, primaryGroup, categoriesSec, foldersSec));
  const st = currentStatus || {};
  const utilityDock = el("div", { className: "sidebar-utility-dock" }, el("div", { className: "utility-list" }, el("button", { type: "button", id: "nav-gen-btn", className: "utility-item", onClick: handlers.onOpenGenerator }, icon("dice", "ico ico-sm nav-ico"), el("span", { className: "nav-label" }, "Generator"), el("kbd", { className: "utility-kbd" }, "p")), el("button", { type: "button", id: "nav-transfer-btn", className: "utility-item", onClick: handlers.onOpenTransfer }, icon("transfer", "ico ico-sm nav-ico"), el("span", { className: "nav-label" }, "Import & Export")), el("button", { type: "button", id: "nav-emergency-btn", className: "utility-item", onClick: handlers.onOpenEmergency }, icon("lifebuoy", "ico ico-sm nav-ico"), el("span", { className: "nav-label" }, "Emergency Kit")), el("button", { type: "button", id: "nav-settings-btn", className: "utility-item", onClick: handlers.onOpenSettings }, icon("settings", "ico ico-sm nav-ico"), el("span", { className: "nav-label" }, "Settings"))), el("div", { className: "sidebar-dock-meta" }, el("div", { className: "agent-summary" }, el("span", {
    id: "agent-dot",
    className: "agent-dot",
    dataset: { state: st.unlocked ? "unlocked" : "locked" }
  }), el("span", { id: "agent-pill", className: "agent-text" }, st.agentRunning ? `Agent ON · ${Math.round((st.agentIdleTimeoutSec || 900) / 60)}m` : st.unlocked ? "Unlocked" : "Agent OFF")), el("button", {
    type: "button",
    id: "open-help-btn",
    className: "btn-sidebar-icon",
    ariaLabel: "Keyboard shortcuts",
    title: "Shortcuts (?)",
    onClick: handlers.onOpenHelp
  }, "?")));
  clear(container);
  mount(container, header, scrollRegion, utilityDock);
  return { folders: stats.folders, collections: stats.collections };
}

// web/public/src/views/item-list.js
function buildMiniStarIcon() {
  return svgEl("svg", {
    className: "ico entry-badge-ico entry-badge-star",
    viewBox: "0 0 24 24",
    fill: "currentColor",
    "aria-hidden": "true"
  }, svgEl("path", {
    d: "m12 3.2 2.7 5.5 6 .9-4.3 4.2 1 6-5.4-2.8-5.4 2.8 1-6-4.3-4.2 6-.9L12 3.2Z"
  }));
}
function buildMiniClearIcon() {
  return svgEl("svg", {
    className: "ico ico-xs",
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "2.2",
    "stroke-linecap": "round",
    "aria-hidden": "true"
  }, svgEl("path", { d: "M6 6l12 12M18 6 6 18" }));
}
function buildSquircleAvatar(entry, aInfo) {
  const isLogin = Boolean(entry.username || entry.url);
  const isPasskeyOnly = !isLogin && Boolean(aInfo?.hasPasskey);
  const isNote = !isLogin && !isPasskeyOnly;
  if (isPasskeyOnly) {
    return el("div", {
      className: "item-avatar item-avatar-glyph",
      dataset: { kind: "passkey" },
      ariaHidden: "true"
    }, inlineSvgIcon("passkey", "ico ico-sm"));
  }
  if (isNote) {
    return el("div", {
      className: "item-avatar item-avatar-glyph",
      dataset: { kind: "note" },
      ariaHidden: "true"
    }, inlineSvgIcon("note", "ico ico-sm"));
  }
  const av = getSquircleAvatarData(entry.title, entry.url);
  return el("div", {
    className: "item-avatar",
    dataset: { kind: "login" },
    ariaHidden: "true",
    style: {
      "--av-c1": av.c1,
      "--av-c2": av.c2,
      "--av-pastel-bg": av.pastelBg,
      "--av-pastel-fg": av.pastelFg
    }
  }, av.initials);
}
function initListHeader({ container, sortBy, onSortChange, onClearFilter }) {
  if (!container)
    return null;
  const countNum = el("span", { id: "entries-count" }, "0");
  const countUnit = el("span", { id: "entries-count-unit" }, " items");
  const activeViewTitle = el("span", { id: "active-view-title", className: "visually-hidden" }, "All Items");
  const filterChipText = el("span", { id: "list-filter-label", className: "list-filter-label" }, "");
  const filterChip = el("button", {
    type: "button",
    id: "list-filter-chip",
    className: "list-filter-chip",
    hidden: true,
    ariaLabel: "Clear active filter",
    onClick: onClearFilter
  }, filterChipText, buildMiniClearIcon());
  const sortSelect = el("select", {
    id: "sort-select",
    name: "sortBy",
    className: "sort-select",
    value: sortBy || "title",
    onChange: (e) => onSortChange(e.target.value)
  }, el("option", { value: "title", selected: sortBy === "title" }, "Title"), el("option", { value: "updated", selected: sortBy === "updated" }, "Modified"), el("option", { value: "created", selected: sortBy === "created" }, "Created"));
  const header = el("div", { className: "list-header" }, el("div", { className: "list-header-left" }, el("span", { className: "list-count-text" }, countNum, countUnit), activeViewTitle, filterChip), el("div", { className: "list-header-right" }, el("label", { htmlFor: "sort-select", className: "visually-hidden" }, "Sort items"), sortSelect));
  clear(container);
  mount(container, header);
  return { countNum, countUnit, activeViewTitle, filterChip, filterChipText, sortSelect };
}
function updateListHeader(refs, { count, activeView, activeViewLabel, searchQuery, sortBy }) {
  if (!refs)
    return;
  refs.countNum.textContent = String(count);
  refs.countUnit.textContent = count === 1 ? " item" : " items";
  refs.activeViewTitle.textContent = activeViewLabel || "All Items";
  if (sortBy && refs.sortSelect.value !== sortBy) {
    refs.sortSelect.value = sortBy;
  }
  const trimmed = (searchQuery || "").trim();
  const hasFilter = activeView !== "all" || trimmed.length > 0;
  refs.filterChip.hidden = !hasFilter;
  if (hasFilter) {
    const label = trimmed ? `“${trimmed}”` : activeViewLabel.replace(/^(Folder|Collection):\s*/, "");
    refs.filterChipText.textContent = label;
    refs.filterChip.setAttribute("aria-label", `Clear filter ${label}`);
  }
}
function renderItemList({
  container,
  filteredEntries,
  allEntriesCount,
  selectedId,
  auditCache,
  favoriteIds,
  activeView,
  activeViewLabel,
  searchQuery,
  handlers
}) {
  if (!container)
    return;
  clear(container);
  if (allEntriesCount === 0) {
    mount(container, el("div", { className: "list-empty-state" }, el("div", { className: "list-empty-emblem", ariaHidden: "true" }, inlineSvgIcon("vault", "ico list-empty-ico")), el("p", { className: "list-empty-title" }, "Your vault is empty"), el("p", { className: "list-empty-copy" }, "Create a login, passkey, or secure note to get started."), el("button", {
      type: "button",
      id: "list-empty-add-btn",
      className: "btn btn-primary btn-sm",
      onClick: handlers.onNewItem
    }, inlineSvgIcon("plus", "ico ico-xs"), el("span", null, "New Item"))));
    return;
  }
  if (filteredEntries.length === 0) {
    const trimmed = (searchQuery || "").trim();
    const emptyCopy = trimmed ? `No items match “${trimmed}”.` : `No items in ${activeViewLabel || "this filter"}.`;
    mount(container, el("div", { className: "list-empty-state" }, el("div", { className: "list-empty-emblem", ariaHidden: "true" }, inlineSvgIcon("search", "ico list-empty-ico")), el("p", { className: "list-empty-title" }, "No matching items"), el("p", { className: "list-empty-copy" }, emptyCopy), el("button", {
      type: "button",
      id: "list-empty-clear-btn",
      className: "btn btn-secondary btn-sm",
      onClick: handlers.onClearFilter
    }, "Clear filter")));
    return;
  }
  const favSet = new Set(favoriteIds || []);
  const rows = filteredEntries.map((entry) => {
    const isSelected = entry.id === selectedId;
    const aInfo = auditCache?.itemsMap.get(entry.id);
    const isLogin = Boolean(entry.username || entry.url);
    const isPasskeyOnly = !isLogin && Boolean(aInfo?.hasPasskey);
    const isNote = !isLogin && !isPasskeyOnly;
    const isFavorite = favSet.has(entry.id) || (entry.collection || "").toLowerCase() === "favorites";
    const avatar = buildSquircleAvatar(entry, aInfo);
    const subtitle = entry.username || extractHost(entry.url) || entry.folder || (isPasskeyOnly ? "Passkey" : isNote ? "Secure Note" : "Login");
    const badgeIcons = [];
    if (isFavorite)
      badgeIcons.push(buildMiniStarIcon());
    if (aInfo?.hasPasskey)
      badgeIcons.push(inlineSvgIcon("passkey", "ico entry-badge-ico"));
    if (aInfo?.hasTotp)
      badgeIcons.push(inlineSvgIcon("clock", "ico entry-badge-ico"));
    const badgesNode = badgeIcons.length > 0 ? el("span", { className: "entry-row-badges", ariaHidden: "true" }, ...badgeIcons) : null;
    const btn = el("button", {
      type: "button",
      className: "entry-item-btn",
      role: "option",
      ariaSelected: isSelected ? "true" : "false",
      onClick: () => handlers.onSelect(entry.id)
    }, avatar, el("span", { className: "entry-text-col" }, el("span", { className: "entry-title" }, entry.title || `#${entry.id}`), el("span", { className: "entry-subtitle" }, subtitle)), badgesNode);
    const quickCopy = isLogin || aInfo?.hasPassword ? el("button", {
      type: "button",
      className: "entry-quick-copy",
      ariaLabel: `Copy password for ${entry.title || `#${entry.id}`}`,
      title: "Copy password",
      onClick: (ev) => {
        ev.stopPropagation();
        handlers.onQuickCopy(entry.id);
      }
    }, inlineSvgIcon("copy", "ico ico-xs")) : null;
    return el("div", {
      className: "entry-row",
      role: "none",
      dataset: {
        id: String(entry.id),
        selected: isSelected ? "true" : "false",
        hasBadges: badgeIcons.length > 0 ? "true" : "false"
      }
    }, btn, quickCopy);
  });
  mount(container, rows);
}
function syncSelectedRow(container, selectedId) {
  if (!container)
    return;
  for (const row of container.querySelectorAll(".entry-row")) {
    const isSel = Number(row.dataset.id) === selectedId;
    row.dataset.selected = isSel ? "true" : "false";
    const btn = row.querySelector(".entry-item-btn");
    if (btn)
      btn.setAttribute("aria-selected", isSel ? "true" : "false");
    if (isSel) {
      row.scrollIntoView({ block: "nearest" });
    }
  }
}

// web/public/src/views/inspector.js
var TOTP_RING_RADIUS = 9.5;
var TOTP_RING_CIRC = 2 * Math.PI * TOTP_RING_RADIUS;
function buildHeroStarIcon(isFavorite) {
  return svgEl("svg", {
    className: "ico ico-sm",
    viewBox: "0 0 24 24",
    fill: isFavorite ? "currentColor" : "none",
    stroke: "currentColor",
    "stroke-width": "1.8",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true"
  }, svgEl("path", {
    d: "m12 3.2 2.7 5.5 6 .9-4.3 4.2 1 6-5.4-2.8-5.4 2.8 1-6-4.3-4.2 6-.9L12 3.2Z"
  }));
}
function buildInspectorSquircle(entry) {
  const kind = classifyEntry(entry);
  if (kind === "passkey") {
    return el("div", {
      id: "insp-avatar",
      className: "item-avatar item-avatar-hero item-avatar-glyph",
      dataset: { kind: "passkey" },
      ariaHidden: "true"
    }, inlineSvgIcon("passkey", "ico"));
  }
  if (kind === "note") {
    return el("div", {
      id: "insp-avatar",
      className: "item-avatar item-avatar-hero item-avatar-glyph",
      dataset: { kind: "note" },
      ariaHidden: "true"
    }, inlineSvgIcon("note", "ico"));
  }
  const av = getSquircleAvatarData(entry.title, entry.url);
  return el("div", {
    id: "insp-avatar",
    className: "item-avatar item-avatar-hero",
    dataset: { kind: "login" },
    ariaHidden: "true",
    style: {
      "--av-c1": av.c1,
      "--av-c2": av.c2,
      "--av-pastel-bg": av.pastelBg,
      "--av-pastel-fg": av.pastelFg
    }
  }, av.initials);
}
function buildTotpRingSvg(rem) {
  const frac = Math.max(0, Math.min(1, Number(rem || 0) / 30));
  const offset = (TOTP_RING_CIRC * (1 - frac)).toFixed(2);
  const arc = svgEl("circle", {
    id: "insp-totp-arc",
    className: "totp-svg-arc",
    cx: "12",
    cy: "12",
    r: String(TOTP_RING_RADIUS),
    fill: "none",
    "stroke-width": "2.4",
    "stroke-linecap": "round",
    "stroke-dasharray": TOTP_RING_CIRC.toFixed(2),
    "stroke-dashoffset": offset
  });
  const svg = svgEl("svg", {
    id: "insp-totp-svg",
    className: "totp-svg-ring",
    viewBox: "0 0 24 24",
    width: "22",
    height: "22",
    "aria-hidden": "true"
  }, svgEl("circle", {
    className: "totp-svg-track",
    cx: "12",
    cy: "12",
    r: String(TOTP_RING_RADIUS),
    fill: "none",
    "stroke-width": "2.4"
  }), arc);
  return { svg, arc };
}
function buildCopyWrap(btn) {
  return el("span", { className: "copy-wrap" }, btn, el("span", { className: "copy-tip", role: "status" }));
}
function totpUrgencyLevel2(rem) {
  if (rem < 5)
    return "danger";
  if (rem < 10)
    return "warning";
  return "normal";
}
function updateTotpCountdownUI(refs, rem) {
  if (!refs)
    return;
  const sec = Math.max(0, Math.min(30, Number(rem || 0)));
  const urgency = totpUrgencyLevel2(sec);
  const frac = sec / 30;
  const offset = (TOTP_RING_CIRC * (1 - frac)).toFixed(2);
  if (refs.totpCode) {
    refs.totpCode.dataset.urgency = urgency;
    refs.totpCode.dataset.expiring = sec < 5 ? "true" : "false";
  }
  if (refs.totpTimer) {
    refs.totpTimer.dataset.urgency = urgency;
  }
  if (refs.totpRem) {
    refs.totpRem.textContent = `${sec}s`;
  }
  if (refs.totpArc) {
    refs.totpArc.style.setProperty("stroke-dashoffset", offset);
  }
  if (refs.totpA11y) {
    refs.totpA11y.value = sec;
    refs.totpA11y.setAttribute("aria-valuetext", `${sec} seconds remaining`);
  }
}
function updateInspectorFavoriteUI(refs, isFavorite) {
  if (!refs?.favBtn)
    return;
  refs.favBtn.setAttribute("aria-pressed", isFavorite ? "true" : "false");
  const label = isFavorite ? "Remove from favorites" : "Add to favorites";
  refs.favBtn.setAttribute("aria-label", label);
  refs.favBtn.title = label;
  refs.favBtn.replaceChildren(buildHeroStarIcon(isFavorite));
}
function renderEmptyInspector(container) {
  if (!container)
    return;
  clear(container);
  mount(container, el("div", { className: "empty-emblem", ariaHidden: "true" }, inlineSvgIcon("vault", "ico ico-xl")), el("h2", null, "Select an item to inspect"), el("p", { className: "muted" }, "Select an item or press ", el("kbd", null, "Ctrl+K"), " to jump anywhere, ", el("kbd", null, "j"), "/", el("kbd", null, "k"), " to navigate, or ", el("kbd", null, "a"), " to create."));
}
function buildPasskeyFields(pk) {
  return [
    ["Relying Party (rpId)", pk.rpName ? `${pk.rpName} · ${pk.rpId || "—"}` : pk.rpId || "—"],
    ["User Name", pk.userName || pk.userDisplayName || pk.userHandle || "—"],
    ["Key Algorithm", pk.keyAlgorithm || pk.keyType || "—"],
    ["Key Curve", pk.keyCurve || "—"],
    ["Discoverable", pk.discoverable || "—"],
    ["Credential ID", pk.credentialId || "—"],
    ["Created", pk.creationDate || "—"]
  ];
}
function renderInspectorView({
  container,
  entry,
  isFavorite,
  modifiedAt,
  handlers
}) {
  if (!container || !entry)
    return null;
  const entryKind = classifyEntry(entry);
  const kindLabel = entryKind === "passkey" ? "Passkey" : entryKind === "note" ? "Secure Note" : entry.hasPasskey ? "Login · Passkey" : "Login";
  const backBtn = el("button", {
    type: "button",
    id: "insp-back-btn",
    className: "btn btn-ghost btn-sm detail-back-btn",
    onClick: handlers.onBackMobile
  }, inlineSvgIcon("chevron-left", "ico ico-sm"), el("span", null, "Items"));
  const editBtn = el("button", {
    type: "button",
    id: "edit-entry-btn",
    className: "btn btn-secondary btn-sm",
    onClick: handlers.onEdit
  }, inlineSvgIcon("edit", "ico ico-xs"), el("span", null, "Edit"), el("kbd", null, "e"));
  const favBtn = el("button", {
    type: "button",
    id: "toggle-favorite-btn",
    className: "btn-icon btn-star-toggle",
    ariaPressed: isFavorite ? "true" : "false",
    ariaLabel: isFavorite ? "Remove from favorites" : "Add to favorites",
    title: isFavorite ? "Remove from favorites" : "Add to favorites",
    onClick: handlers.onToggleFavorite
  }, buildHeroStarIcon(isFavorite));
  const moreBtn = el("button", {
    type: "button",
    id: "insp-more-btn",
    className: "btn-icon btn-more-toggle",
    popovertarget: "insp-more-menu",
    ariaLabel: "More item actions",
    ariaExpanded: "false",
    title: "More actions"
  }, inlineSvgIcon("more", "ico ico-sm"));
  const closeMenuAndRun = (fn) => () => {
    if (typeof moreMenu.hidePopover === "function")
      moreMenu.hidePopover();
    fn();
  };
  const moreMenu = el("div", {
    id: "insp-more-menu",
    className: "insp-more-menu",
    popover: "auto",
    onToggle: (e) => {
      moreBtn.setAttribute("aria-expanded", e.newState === "open" ? "true" : "false");
    }
  }, el("button", {
    type: "button",
    id: "duplicate-entry-btn",
    className: "more-menu-option",
    onClick: closeMenuAndRun(handlers.onDuplicate)
  }, inlineSvgIcon("plus", "ico ico-xs"), el("span", null, "Duplicate Item")), el("button", {
    type: "button",
    className: "more-menu-option",
    disabled: !entry.username,
    onClick: closeMenuAndRun(() => handlers.onCopyField("username", null))
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy Username")), el("button", {
    type: "button",
    className: "more-menu-option",
    disabled: !entry.hasPassword,
    onClick: closeMenuAndRun(() => handlers.onCopyField("password", null))
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy Password")), el("button", {
    type: "button",
    className: "more-menu-option",
    disabled: !entry.hasPassword,
    onClick: closeMenuAndRun(handlers.onLargeType)
  }, inlineSvgIcon("expand", "ico ico-xs"), el("span", null, "Show Large Type")), el("hr", { className: "menu-divider" }), el("button", {
    type: "button",
    id: "delete-entry-btn",
    className: "more-menu-option is-danger",
    onClick: closeMenuAndRun(handlers.onDelete)
  }, inlineSvgIcon("trash", "ico ico-xs"), el("span", null, "Delete Item")));
  const stickyBar = el("header", { className: "detail-sticky-bar" }, el("div", { className: "detail-sticky-left" }, backBtn), el("div", { className: "detail-sticky-actions" }, editBtn, favBtn, moreBtn, moreMenu));
  const tagPills = [
    el("span", { className: "tag-pill tag-kind" }, kindLabel),
    entry.folder ? el("button", {
      type: "button",
      className: "tag-pill tag-pill-btn",
      onClick: () => handlers.onFilterView(`folder:${entry.folder}`)
    }, entry.folder) : null,
    entry.collection ? el("button", {
      type: "button",
      className: "tag-pill tag-pill-btn",
      onClick: () => handlers.onFilterView(`col:${entry.collection}`)
    }, entry.collection) : null
  ];
  const hero = el("header", { className: "inspector-hero" }, el("div", { className: "hero-identity" }, buildInspectorSquircle(entry), el("div", { className: "hero-titles" }, el("div", { className: "hero-title-row" }, el("h1", { id: "insp-title" }, entry.title || `#${entry.id}`), el("span", { id: "insp-id", className: "id-chip" }, `#${entry.id}`)), el("div", { id: "insp-tags", className: "tags-row" }, ...tagPills))));
  const copyUserBtn = el("button", {
    type: "button",
    id: "copy-user-btn",
    className: "btn btn-subtle btn-xs action-pill",
    disabled: !entry.username,
    onClick: () => handlers.onCopyField("username", copyUserBtn)
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy"), el("kbd", null, "u"));
  const usernameRow = el("div", { className: "insp-field-row" }, el("div", { className: "field-row-meta" }, el("span", { className: "field-label" }, "Username"), el("span", {
    id: "insp-username",
    className: "field-value mono-text",
    dataset: { empty: entry.username ? "false" : "true" }
  }, entry.username || "—")), el("div", { className: "field-row-actions" }, buildCopyWrap(copyUserBtn)));
  let strengthBadge = null;
  let strengthMeter = null;
  if (entry.hasPassword && entry.strengthTier && entry.strengthTier !== "empty") {
    const label = entry.strengthTier.charAt(0).toUpperCase() + entry.strengthTier.slice(1);
    strengthBadge = el("span", {
      id: "insp-strength-badge",
      className: "strength-pill",
      dataset: { tier: entry.strengthTier }
    }, `${label} · ${entry.entropyBits} bits`);
    const barColor = entry.strengthTier === "strong" ? "var(--ok)" : entry.strengthTier === "good" ? "var(--accent)" : entry.strengthTier === "fair" ? "var(--warning)" : "var(--danger)";
    const barPct = Math.max(8, Math.min(100, Number(entry.strengthScore || 50)));
    strengthMeter = el("div", { className: "strength-meter strength-meter-compact", ariaHidden: "true" }, el("div", {
      className: "strength-bar",
      style: { "--pw-pct": `${barPct}%`, "--pw-bar-color": barColor }
    }));
  }
  const maskedPwText = entry.hasPassword ? `${"•".repeat(Math.min(18, Math.max(8, entry.passwordLen || 12)))} (${entry.passwordLen} chars)` : "— (not set)";
  const inspPassword = el("div", {
    id: "insp-password",
    className: "pw-display mono-text",
    dataset: { revealed: "0", empty: entry.hasPassword ? "false" : "true" }
  }, maskedPwText);
  const revealPwBtn = el("button", {
    type: "button",
    id: "reveal-pw-btn",
    className: "btn btn-subtle btn-xs action-pill",
    ariaPressed: "false",
    disabled: !entry.hasPassword,
    onClick: handlers.onToggleRevealPw
  }, inlineSvgIcon("eye", "ico ico-xs"), el("span", null, "Reveal"), el("kbd", null, "r"));
  const largeTypeBtn = el("button", {
    type: "button",
    id: "large-type-btn",
    className: "btn btn-subtle btn-xs action-pill",
    title: "Show in Large Type (v)",
    disabled: !entry.hasPassword,
    onClick: handlers.onLargeType
  }, inlineSvgIcon("expand", "ico ico-xs"), el("span", null, "Large Type"), el("kbd", null, "v"));
  const copyPwBtn = el("button", {
    type: "button",
    id: "copy-pw-btn",
    className: "btn btn-primary btn-xs action-pill",
    disabled: !entry.hasPassword,
    onClick: () => handlers.onCopyField("password", copyPwBtn)
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy"), el("kbd", null, "y"));
  const passwordRow = el("div", { className: "insp-field-row", dataset: { field: "password" } }, el("div", { className: "field-row-meta" }, el("div", { className: "field-label-bar" }, el("span", { className: "field-label" }, "Password"), strengthBadge), inspPassword, strengthMeter), el("div", { className: "field-row-actions" }, revealPwBtn, largeTypeBtn, buildCopyWrap(copyPwBtn)));
  const initialRem = Number(entry.totpRemainingSec || 30);
  const { svg: totpSvg, arc: totpArc } = buildTotpRingSvg(initialRem);
  const totpA11y = el("progress", {
    id: "insp-totp-a11y",
    className: "visually-hidden",
    max: "30",
    value: String(initialRem),
    ariaLabel: "One-Time Password seconds remaining"
  });
  const totpCode = el("code", { id: "insp-totp-code", className: "totp-code mono-text" }, formatTotpCode(entry.totpCode));
  const totpRem = el("span", { id: "insp-totp-rem", className: "totp-rem-sec" }, `${initialRem}s`);
  const totpTimer = el("div", { className: "totp-timer-pill", dataset: { urgency: totpUrgencyLevel2(initialRem) }, title: "Seconds remaining" }, totpA11y, totpSvg, totpRem);
  const totpSecret = el("code", { id: "insp-totp-secret", className: "secret-inline", hidden: true });
  const revealTotpBtn = el("button", {
    type: "button",
    id: "reveal-totp-btn",
    className: "btn btn-subtle btn-xs action-pill",
    ariaPressed: "false",
    onClick: handlers.onToggleTotpSecret
  }, el("span", null, "Secret"));
  const copyTotpBtn = el("button", {
    type: "button",
    id: "copy-totp-btn",
    className: "btn btn-secondary btn-xs action-pill",
    onClick: () => handlers.onCopyField("totp", copyTotpBtn)
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy"), el("kbd", null, "t"));
  const totpRow = el("div", { id: "insp-totp-row", className: "insp-field-row", hidden: !entry.hasTotp }, el("div", { className: "field-row-meta" }, el("span", { className: "field-label" }, "One-Time Password"), el("div", { className: "totp-inline" }, totpCode, totpTimer), totpSecret), el("div", { className: "field-row-actions" }, revealTotpBtn, buildCopyWrap(copyTotpBtn)));
  const credsCard = el("section", { className: "detail-card detail-card-grouped", ariaLabelledby: "card-creds-heading" }, el("h2", { id: "card-creds-heading", className: "card-section-title" }, "Credentials"), usernameRow, passwordRow, totpRow);
  const parsedUrl = safeHttpUrl(entry.url);
  let urlBadge = null;
  let urlSlotChild = null;
  let openUrlBtn = null;
  if (parsedUrl) {
    const isHttp = isInsecureHttp(parsedUrl);
    urlBadge = el("span", { id: "insp-url-security", className: "url-sec-badge", dataset: { sec: isHttp ? "http" : "https" } }, isHttp ? "HTTP (Unencrypted)" : "HTTPS");
    urlSlotChild = el("a", { href: parsedUrl.toString(), target: "_blank", rel: "noopener noreferrer" }, entry.url);
    openUrlBtn = el("a", {
      id: "open-url-btn",
      className: "btn btn-subtle btn-xs action-pill",
      href: parsedUrl.toString(),
      target: "_blank",
      rel: "noopener noreferrer"
    }, inlineSvgIcon("external", "ico ico-xs"), el("span", null, "Open"));
  } else {
    urlSlotChild = el("span", { className: entry.url ? "mono-text field-value" : "field-value", dataset: { empty: entry.url ? "false" : "true" } }, entry.url || "—");
  }
  const copyUrlBtn = el("button", {
    type: "button",
    id: "copy-url-btn",
    className: "btn btn-subtle btn-xs action-pill",
    hidden: !entry.url,
    onClick: () => handlers.onCopyUrl(copyUrlBtn)
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy"));
  const websiteRow = el("div", { className: "insp-field-row" }, el("div", { className: "field-row-meta" }, el("div", { className: "field-label-bar" }, el("span", { className: "field-label" }, "Website"), urlBadge), el("div", { id: "insp-url-slot", className: "url-slot" }, urlSlotChild)), el("div", { className: "field-row-actions" }, openUrlBtn, entry.url ? buildCopyWrap(copyUrlBtn) : null));
  const hasPasskey = Boolean(entry.hasPasskey && entry.passkey);
  const passkeySection = hasPasskey ? el("div", { id: "insp-passkey-card", className: "insp-passkey-section" }, el("div", { className: "field-label-bar" }, el("span", { className: "field-label" }, "Passkey (FIDO2 / WebAuthn)")), el("dl", { id: "insp-passkey-grid", className: "pk-grid" }, ...buildPasskeyFields(entry.passkey).map(([lbl, val]) => el("div", { className: "pk-item" }, el("dt", null, lbl), el("dd", null, val))))) : null;
  const webPasskeysCard = el("section", { className: "detail-card detail-card-grouped", ariaLabelledby: "card-web-heading" }, el("h2", { id: "card-web-heading", className: "card-section-title" }, hasPasskey ? "Websites & Passkeys" : "Website"), websiteRow, passkeySection);
  const inspNotes = el("p", { id: "insp-notes", className: "notes-display", dataset: { revealed: "0" } }, "•••••••• (hidden)");
  const revealNotesBtn = el("button", {
    type: "button",
    id: "reveal-notes-btn",
    className: "btn btn-subtle btn-xs action-pill",
    ariaPressed: "false",
    onClick: handlers.onToggleNotes
  }, inlineSvgIcon("eye", "ico ico-xs"), el("span", null, "Reveal"));
  const copyNotesBtn = el("button", {
    type: "button",
    id: "copy-notes-btn",
    className: "btn btn-subtle btn-xs action-pill",
    onClick: () => handlers.onCopyField("notes", copyNotesBtn)
  }, inlineSvgIcon("copy", "ico ico-xs"), el("span", null, "Copy"));
  const notesRow = entry.hasNotes ? el("div", { id: "insp-notes-card", className: "insp-field-row", dataset: { field: "notes" } }, el("div", { className: "field-row-meta" }, el("span", { className: "field-label" }, "Notes"), inspNotes), el("div", { className: "field-row-actions" }, revealNotesBtn, buildCopyWrap(copyNotesBtn))) : null;
  const orgRow = el("div", { className: "field-row-split insp-org-split" }, el("div", { className: "meta-cell" }, el("span", { className: "field-label" }, "Folder"), el("span", { id: "insp-folder", className: entry.folder ? "meta-value" : "meta-value muted" }, entry.folder || "—")), el("div", { className: "meta-cell" }, el("span", { className: "field-label" }, "Collection"), el("span", { id: "insp-collection", className: entry.collection ? "meta-value" : "meta-value muted" }, entry.collection || "—")));
  const notesMetaCard = el("section", { className: "detail-card detail-card-grouped", ariaLabelledby: "card-meta-heading" }, el("h2", { id: "card-meta-heading", className: "card-section-title" }, entry.hasNotes ? "Notes & Details" : "Details"), notesRow, orgRow);
  const createdStr = entry.createdAt ? `Added ${entry.createdAt} UTC` : `Entry #${entry.id}`;
  const modStr = modifiedAt ? ` · Edited ${new Date(modifiedAt).toLocaleDateString()}` : "";
  const metaFooter = el("footer", { className: "inspector-meta-footer" }, el("span", { id: "insp-created" }, `${createdStr}${modStr}`), el("span", null, "XChaCha20-Poly1305 · Per-Entry UUID AAD"));
  const body = el("div", { className: "detail-canvas-body" }, hero, el("div", { className: "detail-cards" }, credsCard, webPasskeysCard, notesMetaCard, metaFooter));
  clear(container);
  mount(container, stickyBar, body);
  const refs = {
    inspPassword,
    revealPwBtn,
    copyPwBtn,
    copyUserBtn,
    totpRow,
    totpCode,
    totpTimer,
    totpRem,
    totpArc,
    totpA11y,
    totpSecret,
    revealTotpBtn,
    copyTotpBtn,
    inspNotes,
    revealNotesBtn,
    copyNotesBtn,
    copyUrlBtn,
    favBtn
  };
  if (entry.hasTotp) {
    updateTotpCountdownUI(refs, initialRem);
  }
  return refs;
}

// web/public/src/views/editor.js
function updateHeroPreviewAvatar(node, titleVal, urlVal, entry) {
  const cleanTitle = (titleVal || "").trim();
  const cleanUrl = (urlVal || "").trim();
  if (!cleanTitle && !cleanUrl && !entry?.username) {
    node.className = "item-avatar item-avatar-hero item-avatar-glyph";
    node.dataset.kind = entry?.hasPasskey ? "passkey" : "note";
    node.replaceChildren(inlineSvgIcon(entry?.hasPasskey ? "passkey" : "note", "ico"));
    node.style.removeProperty("--av-c1");
    node.style.removeProperty("--av-c2");
    node.style.removeProperty("--av-pastel-bg");
    node.style.removeProperty("--av-pastel-fg");
    return;
  }
  const av = getSquircleAvatarData(cleanTitle || entry?.title || "Item", cleanUrl);
  node.className = "item-avatar item-avatar-hero";
  node.dataset.kind = "login";
  node.textContent = av.initials;
  node.style.setProperty("--av-c1", av.c1);
  node.style.setProperty("--av-c2", av.c2);
  node.style.setProperty("--av-pastel-bg", av.pastelBg);
  node.style.setProperty("--av-pastel-fg", av.pastelFg);
}
function buildModePills(name, options, initialVal, onChange) {
  const group = el("div", { className: "editor-mode-pills" });
  for (const [val, label] of options) {
    const input = el("input", {
      type: "radio",
      name,
      value: val,
      checked: val === initialVal,
      onChange: () => onChange(val)
    });
    group.appendChild(el("label", { className: "editor-mode-pill" }, input, el("span", null, label)));
  }
  return group;
}
function renderInPlaceEditor({
  container,
  mode = "edit",
  entry = null,
  existingNotes = "",
  onSave,
  onCancel,
  onGenerateSecret
}) {
  if (!container)
    return null;
  const isEdit = mode === "edit" && Boolean(entry);
  const initialTitle = isEdit ? entry.title || "" : entry ? `${entry.title || "Entry"} (Copy)` : "";
  const initialUsername = entry?.username || "";
  const initialUrl = entry?.url || "";
  const initialFolder = entry?.folder || "";
  const initialCollection = entry?.collection || "";
  const initialNotes = isEdit ? existingNotes || "" : "";
  let pwMode = isEdit ? "keep" : "set";
  let totpMode = isEdit ? "keep" : "set";
  let genMode = "password";
  let latestGenerated = "";
  const formId = "inline-edit-form";
  const saveBtn = el("button", {
    type: "submit",
    id: "inline-edit-save-btn",
    className: "btn btn-primary btn-sm",
    form: formId
  }, "Save");
  const cancelBtn = el("button", {
    type: "button",
    id: "inline-edit-cancel-btn",
    className: "btn btn-ghost btn-sm",
    onClick: onCancel
  }, el("span", null, "Cancel"), el("kbd", null, "Esc"));
  const stickyLabel = isEdit ? `Editing #${entry.id}` : entry ? "Duplicate Item" : "New Item";
  const stickyBar = el("header", { className: "detail-sticky-bar" }, el("div", { className: "detail-sticky-left" }, el("span", { className: "editor-status-badge" }, stickyLabel)), el("div", { className: "detail-sticky-actions" }, cancelBtn, saveBtn));
  const errorBanner = el("p", {
    id: "inline-edit-error",
    className: "form-error",
    role: "alert",
    hidden: true
  });
  const avatarPreview = el("div", { id: "inline-edit-avatar", ariaHidden: "true" });
  const titleInput = el("input", {
    id: "inline-edit-title",
    name: "title",
    type: "text",
    className: "editor-hero-title-input",
    maxlength: "127",
    required: true,
    autocomplete: "off",
    placeholder: "Item title",
    value: initialTitle
  });
  const usernameInput = el("input", {
    id: "inline-edit-username",
    name: "username",
    type: "text",
    maxlength: "127",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    placeholder: "username or email",
    value: initialUsername
  });
  const pwInput = el("input", {
    id: "inline-edit-password",
    name: "password",
    type: "password",
    maxlength: "255",
    autocomplete: "new-password",
    disabled: isEdit,
    placeholder: isEdit ? entry.hasPassword ? "(keeping existing password)" : "(no password set)" : "Enter or generate a strong password"
  });
  const pwToggleBtn = el("button", {
    type: "button",
    id: "inline-edit-pw-toggle",
    className: "btn btn-subtle btn-sm",
    ariaPressed: "false",
    onClick: () => {
      const show = pwInput.type === "password";
      pwInput.type = show ? "text" : "password";
      pwToggleBtn.textContent = show ? "Hide" : "Show";
      pwToggleBtn.setAttribute("aria-pressed", show ? "true" : "false");
    }
  }, "Show");
  const genTriggerBtn = el("button", {
    type: "button",
    id: "inline-gen-popover-btn",
    className: "btn btn-secondary btn-sm",
    popovertarget: "inline-gen-popover",
    ariaExpanded: "false"
  }, inlineSvgIcon("dice", "ico ico-xs"), el("span", null, "Generate"));
  const strengthBar = el("div", { id: "inline-edit-strength-bar", className: "strength-bar" });
  const strengthLabel = el("span", { id: "inline-edit-strength-label", className: "field-hint" }, "");
  const syncStrength = () => {
    const s = estimatePasswordStrength(pwInput.value);
    strengthBar.style.setProperty("--pw-pct", `${s.pct}%`);
    strengthBar.style.setProperty("--pw-bar-color", s.color);
    if (!pwInput.value) {
      strengthLabel.textContent = isEdit && pwMode === "keep" ? "Existing password untouched unless replaced." : "";
    } else {
      const tier = s.tier.charAt(0).toUpperCase() + s.tier.slice(1);
      strengthLabel.textContent = `${tier} (${s.bits} bits estimated)`;
    }
  };
  const genPreviewBox = el("div", { id: "inline-gen-preview", className: "inline-gen-preview mono-text" }, "Generating…");
  const genEntropyPill = el("span", { className: "strength-pill", dataset: { tier: "strong" } }, "—");
  const pwLenVal = el("strong", null, "24");
  const pwLenRange = el("input", { type: "range", min: "8", max: "64", value: "24" });
  const chkUpper = el("input", { type: "checkbox", checked: true });
  const chkLower = el("input", { type: "checkbox", checked: true });
  const chkDigits = el("input", { type: "checkbox", checked: true });
  const chkSymbols = el("input", { type: "checkbox", checked: true });
  const pwOptsPane = el("div", { className: "inline-gen-opts" }, el("div", { className: "inline-gen-range-row" }, el("span", null, "Length: ", pwLenVal), pwLenRange), el("div", { className: "inline-gen-flags" }, el("label", { className: "chip-check" }, chkUpper, "A-Z"), el("label", { className: "chip-check" }, chkLower, "a-z"), el("label", { className: "chip-check" }, chkDigits, "0-9"), el("label", { className: "chip-check" }, chkSymbols, "!@#")));
  const ppWordsVal = el("strong", null, "5");
  const ppWordsRange = el("input", { type: "range", min: "3", max: "10", value: "5" });
  const ppNumChk = el("input", { type: "checkbox", checked: true });
  const ppOptsPane = el("div", { className: "inline-gen-opts", hidden: true }, el("div", { className: "inline-gen-range-row" }, el("span", null, "Words: ", ppWordsVal), ppWordsRange), el("label", { className: "chip-check" }, ppNumChk, "Append digit"));
  const pinLenVal = el("strong", null, "6");
  const pinLenRange = el("input", { type: "range", min: "4", max: "12", value: "6" });
  const pinOptsPane = el("div", { className: "inline-gen-opts", hidden: true }, el("div", { className: "inline-gen-range-row" }, el("span", null, "Digits: ", pinLenVal), pinLenRange));
  const runPreview = async () => {
    const payload = { mode: genMode, copy: false };
    if (genMode === "password") {
      payload.length = Number(pwLenRange.value) || 24;
      payload.upper = chkUpper.checked;
      payload.lower = chkLower.checked;
      payload.digits = chkDigits.checked;
      payload.symbols = chkSymbols.checked;
      payload.noAmbiguous = true;
    } else if (genMode === "passphrase") {
      payload.words = Number(ppWordsRange.value) || 5;
      payload.separator = "-";
      payload.capitalize = true;
      payload.includeNumber = ppNumChk.checked;
    } else {
      payload.length = Number(pinLenRange.value) || 6;
    }
    try {
      const res = await onGenerateSecret(payload);
      latestGenerated = res.password || "";
      renderColoredPassword(genPreviewBox, latestGenerated);
      const tier = res.strengthTier || "strong";
      genEntropyPill.dataset.tier = tier;
      genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${tier.toUpperCase()}`;
    } catch (err) {
      genPreviewBox.textContent = err.message || "Generation failed";
    }
  };
  const tabBtns = [
    ["password", "Password"],
    ["passphrase", "Passphrase"],
    ["pin", "PIN"]
  ].map(([m, lbl]) => {
    const btn = el("button", {
      type: "button",
      className: "inline-gen-tab",
      ariaPressed: m === "password" ? "true" : "false",
      onClick: () => {
        genMode = m;
        for (const b of tabBtns) {
          b.setAttribute("aria-pressed", b.dataset.mode === m ? "true" : "false");
        }
        pwOptsPane.hidden = m !== "password";
        ppOptsPane.hidden = m !== "passphrase";
        pinOptsPane.hidden = m !== "pin";
        runPreview();
      }
    }, lbl);
    btn.dataset.mode = m;
    return btn;
  });
  const syncRange = (slider) => {
    slider.style.setProperty("--attr-min", slider.min || "0");
    slider.style.setProperty("--attr-max", slider.max || "100");
    slider.style.setProperty("--control-value", slider.value);
  };
  for (const [ctrl, display] of [[pwLenRange, pwLenVal], [ppWordsRange, ppWordsVal], [pinLenRange, pinLenVal]]) {
    syncRange(ctrl);
    ctrl.addEventListener("input", () => {
      display.textContent = ctrl.value;
      syncRange(ctrl);
      runPreview();
    });
  }
  for (const chk of [chkUpper, chkLower, chkDigits, chkSymbols, ppNumChk]) {
    chk.addEventListener("change", () => {
      runPreview();
    });
  }
  let pwModeGroup = null;
  const setPwMode = (val) => {
    pwMode = val;
    const enable = val === "set";
    pwInput.disabled = !enable;
    if (!enable)
      pwInput.value = "";
    if (pwModeGroup) {
      const radio = pwModeGroup.querySelector(`input[value="${val}"]`);
      if (radio)
        radio.checked = true;
    }
    syncStrength();
  };
  const genPopover = el("div", {
    id: "inline-gen-popover",
    className: "inline-gen-popover",
    popover: "auto",
    onToggle: (e) => {
      const isOpen = e.newState === "open";
      genTriggerBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
      if (isOpen)
        runPreview();
    }
  }, el("div", { className: "inline-gen-tabs" }, ...tabBtns), el("div", { className: "inline-gen-preview-head" }, genEntropyPill), genPreviewBox, pwOptsPane, ppOptsPane, pinOptsPane, el("div", { className: "inline-gen-actions" }, el("button", { type: "button", className: "btn btn-subtle btn-sm", onClick: () => {
    runPreview();
  } }, "Regenerate"), el("button", {
    type: "button",
    id: "inline-gen-use-btn",
    className: "btn btn-primary btn-sm",
    onClick: async () => {
      if (!latestGenerated)
        await runPreview();
      if (!latestGenerated)
        return;
      if (isEdit && pwMode !== "set")
        setPwMode("set");
      pwInput.disabled = false;
      pwInput.value = latestGenerated;
      pwInput.type = "text";
      pwToggleBtn.textContent = "Hide";
      pwToggleBtn.setAttribute("aria-pressed", "true");
      syncStrength();
      if (typeof genPopover.hidePopover === "function")
        genPopover.hidePopover();
      pwInput.focus();
    }
  }, "Use Password")));
  if (isEdit) {
    pwModeGroup = buildModePills("inline-pw-mode", [["keep", "Keep existing"], ["set", "Replace"], ["clear", "Clear"]], "keep", setPwMode);
  }
  pwInput.addEventListener("input", syncStrength);
  const totpInput = el("input", {
    id: "inline-edit-totp",
    name: "totp",
    type: "text",
    maxlength: "255",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    disabled: isEdit,
    placeholder: isEdit ? entry.hasTotp ? "(keeping existing TOTP)" : "JBSWY3DPEHPK3PXP or otpauth://totp/..." : "JBSWY3DPEHPK3PXP or otpauth://totp/..."
  });
  const totpModeGroup = isEdit ? buildModePills("inline-totp-mode", [["keep", "Keep existing"], ["set", "Replace"], ["clear", "Clear"]], "keep", (val) => {
    totpMode = val;
    const enable = val === "set";
    totpInput.disabled = !enable;
    if (!enable)
      totpInput.value = "";
  }) : null;
  const urlInput = el("input", {
    id: "inline-edit-url",
    name: "url",
    type: "text",
    maxlength: "255",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    placeholder: "https://example.com",
    value: initialUrl
  });
  const folderInput = el("input", {
    id: "inline-edit-folder",
    name: "folder",
    type: "text",
    maxlength: "127",
    list: "folder-datalist",
    autocomplete: "off",
    placeholder: "e.g. Work, Finance",
    value: initialFolder
  });
  const collectionInput = el("input", {
    id: "inline-edit-collection",
    name: "collection",
    type: "text",
    maxlength: "255",
    list: "collection-datalist",
    autocomplete: "off",
    placeholder: "e.g. Favorites, DevOps",
    value: initialCollection
  });
  const notesCount = el("span", { className: "field-hint" });
  const notesInput = el("input", {
    id: "inline-edit-notes",
    name: "notes",
    type: "text",
    maxlength: "511",
    autocomplete: "off",
    placeholder: "Optional single-line notes",
    value: initialNotes
  });
  const updateBytes = () => {
    const bytes = new TextEncoder().encode(notesInput.value || "").length;
    notesCount.textContent = `(${bytes} / 511 bytes, single-line)`;
  };
  notesInput.addEventListener("input", updateBytes);
  updateBytes();
  const refreshHeroPreview = () => {
    updateHeroPreviewAvatar(avatarPreview, titleInput.value, urlInput.value, entry);
  };
  titleInput.addEventListener("input", refreshHeroPreview);
  urlInput.addEventListener("input", refreshHeroPreview);
  refreshHeroPreview();
  syncStrength();
  const heroEditRow = el("div", { className: "inspector-hero editor-hero" }, el("div", { className: "hero-identity editor-hero-identity" }, avatarPreview, el("div", { className: "editor-hero-field" }, el("label", { htmlFor: "inline-edit-title", className: "field-label" }, "Title"), titleInput)));
  const credsCard = el("section", { className: "detail-card detail-card-grouped", ariaLabelledby: "edit-creds-heading" }, el("h2", { id: "edit-creds-heading", className: "card-section-title" }, "Credentials"), el("div", { className: "editor-field-row" }, el("label", { htmlFor: "inline-edit-username", className: "field-label" }, "Username / Email"), usernameInput), el("div", { className: "editor-field-row" }, el("label", { htmlFor: "inline-edit-password", className: "field-label" }, "Password"), pwModeGroup, el("div", { className: "input-with-actions" }, pwInput, pwToggleBtn, genTriggerBtn), el("div", { className: "strength-meter", ariaHidden: "true" }, strengthBar), strengthLabel, genPopover), el("div", { className: "editor-field-row" }, el("label", { htmlFor: "inline-edit-totp", className: "field-label" }, "One-Time Password (TOTP)"), totpModeGroup, totpInput));
  const orgCard = el("section", { className: "detail-card detail-card-grouped", ariaLabelledby: "edit-web-heading" }, el("h2", { id: "edit-web-heading", className: "card-section-title" }, "Website & Organization"), el("div", { className: "editor-field-row" }, el("label", { htmlFor: "inline-edit-url", className: "field-label" }, "Website URL"), urlInput), el("div", { className: "field-row-split editor-split-row" }, el("div", { className: "field" }, el("label", { htmlFor: "inline-edit-folder", className: "field-label" }, "Folder"), folderInput), el("div", { className: "field" }, el("label", { htmlFor: "inline-edit-collection", className: "field-label" }, "Collection"), collectionInput)), entry?.hasPasskey ? el("p", { className: "info-pill editor-passkey-note" }, "FIDO2 Passkey attached to this item will be preserved untouched.") : null);
  const notesCard = el("section", { className: "detail-card detail-card-grouped", ariaLabelledby: "edit-notes-heading" }, el("h2", { id: "edit-notes-heading", className: "card-section-title" }, "Notes"), el("div", { className: "editor-field-row" }, el("div", { className: "field-label-bar" }, el("label", { htmlFor: "inline-edit-notes", className: "field-label" }, "Secure Notes"), notesCount), notesInput));
  const form = el("form", {
    id: formId,
    className: "detail-canvas-body editor-form-body",
    onSubmit: async (e) => {
      e.preventDefault();
      errorBanner.hidden = true;
      saveBtn.disabled = true;
      try {
        await onSave({
          mode,
          id: isEdit ? entry.id : null,
          title: titleInput.value.trim(),
          username: usernameInput.value.trim(),
          url: urlInput.value.trim(),
          folder: folderInput.value.trim(),
          collection: collectionInput.value.trim(),
          passwordMode: pwMode,
          password: pwMode === "set" ? pwInput.value : "",
          totpMode,
          totp: totpMode === "set" ? totpInput.value.trim() : "",
          notes: notesInput.value.trim()
        });
      } catch (err) {
        errorBanner.textContent = err.message || "Failed to save entry";
        errorBanner.hidden = false;
      } finally {
        saveBtn.disabled = false;
      }
    }
  }, errorBanner, heroEditRow, el("div", { className: "detail-cards" }, credsCard, orgCard, notesCard));
  clear(container);
  mount(container, stickyBar, form);
  return { titleInput, saveBtn, cancelBtn, errorBanner, genPopover };
}

// web/public/src/views/watchtower.js
function getHealthHeadline(score, total) {
  if (total === 0)
    return "Empty Vault";
  if (score >= 85)
    return "Strong";
  if (score >= 60)
    return "Good";
  return "Needs Attention";
}
function getScoreUrgency(score) {
  if (score < 60)
    return "danger";
  if (score < 85)
    return "warning";
  return "strong";
}
function buildSeverityCard({
  key,
  title,
  countId,
  count,
  subtitle,
  severity,
  wide = false,
  onDrillDown
}) {
  const isClear = count === 0;
  const cls = ["wt-severity-card", wide ? "wt-card-wide" : ""].filter(Boolean).join(" ");
  const footerText = isClear ? key === "passkey" ? "None stored" : "All clear" : key === "passkey" ? "Browse passkeys" : "Fix in item list";
  return el("button", {
    type: "button",
    className: cls,
    disabled: isClear,
    dataset: {
      wtFilter: key,
      severity: isClear ? "clear" : severity,
      clear: isClear ? "true" : "false"
    },
    onClick: () => {
      if (!isClear)
        onDrillDown(key);
    }
  }, el("div", { className: "wt-sev-top" }, el("span", { className: "wt-sev-label" }, title), el("span", { className: "wt-sev-status" }, footerText, !isClear ? inlineSvgIcon("arrow-right", "ico ico-xs") : null)), el("div", { className: "wt-sev-bottom" }, el("strong", { id: countId, className: "wt-sev-count" }, String(count)), el("span", { className: "wt-sev-sub" }, subtitle)));
}
function buildFindingRows({ auditCache, allEntries, wtFilter, onInspectItem }) {
  const entryMap = new Map((allEntries || []).map((e) => [e.id, e]));
  const findings = [];
  for (const it of auditCache.itemsList || []) {
    const meta = entryMap.get(it.id);
    if (!meta)
      continue;
    const isWeak = it.hasPassword && it.strengthScore < 60;
    const isReused = Boolean(it.reused);
    const isNo2fa = Boolean(it.missingTwoFactor);
    const isHttp = Boolean(it.insecureHttp);
    if (wtFilter === "reused" && !isReused)
      continue;
    if (wtFilter === "weak" && !isWeak)
      continue;
    if (wtFilter === "no2fa" && !isNo2fa)
      continue;
    if (wtFilter === "http" && !isHttp)
      continue;
    if (wtFilter === "issues" && !isWeak && !isReused && !isNo2fa && !isHttp)
      continue;
    findings.push({ meta, audit: it, isWeak, isReused, isNo2fa, isHttp });
  }
  if (findings.length === 0) {
    return [el("p", { className: "wt-all-clear-note" }, "All clear — no issues in this category.")];
  }
  return findings.map((f) => {
    const av = createSquircleAvatar({ entry: f.meta, auditInfo: f.audit });
    const tags = el("div", { className: "wt-finding-tags" }, f.isReused ? el("span", { className: "issue-chip", dataset: { kind: "danger" } }, `Reused (${f.audit.reuseTag.slice(0, 6)})`) : null, f.isWeak ? el("span", { className: "issue-chip", dataset: { kind: "danger" } }, `Weak (${f.audit.entropyBits} bits)`) : null, f.isHttp ? el("span", { className: "issue-chip", dataset: { kind: "warn" } }, "HTTP URL") : null, f.isNo2fa ? el("span", { className: "issue-chip", dataset: { kind: "info" } }, "Missing 2FA") : null);
    return el("div", { className: "wt-finding-row" }, el("div", { className: "wt-finding-left" }, av, el("div", { className: "wt-finding-info" }, el("strong", { className: "wt-finding-title" }, f.meta.title || `#${f.meta.id}`), el("div", { className: "muted wt-finding-sub" }, f.meta.username || extractHost(f.meta.url) || `#${f.meta.id}`), tags)), el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      onClick: () => onInspectItem(f.meta.id)
    }, "Inspect & Fix"));
  });
}
function renderWatchtowerView({
  container,
  auditCache,
  allEntries,
  wtFilter,
  handlers
}) {
  if (!container)
    return;
  const s = auditCache?.summary || {
    total: allEntries?.length || 0,
    healthScore: 100,
    reusedEntryCount: 0,
    reusedGroupCount: 0,
    weakCount: 0,
    insecureUrlCount: 0,
    missing2faCount: 0,
    totpCount: 0,
    passkeyCount: 0
  };
  const scoreVal = Math.max(0, Math.min(100, Number(s.healthScore ?? 100)));
  const scoreUrgency = getScoreUrgency(scoreVal);
  const headline = getHealthHeadline(scoreVal, s.total);
  const msNum = Number(auditCache?.elapsedUs || 0) / 1000;
  const msText = msNum < 1 ? `${msNum.toFixed(2)} ms` : `${msNum.toFixed(1)} ms`;
  const header = el("header", { className: "dashboard-header" }, el("div", null, el("h1", { id: "wt-heading" }, "Watchtower"), el("p", { id: "wt-subtitle", className: "muted" }, "In-memory security audit using ephemeral-keyed BLAKE2b.")), el("div", { className: "wt-header-actions" }, el("span", { id: "wt-latency-pill", className: "speed-badge" }, msText), el("button", {
    type: "button",
    id: "wt-refresh-btn",
    className: "btn btn-secondary btn-sm",
    onClick: handlers.onRescan
  }, inlineSvgIcon("refresh", "ico ico-xs"), el("span", null, "Rescan"))));
  const scoreRing = el("progress", {
    id: "wt-score-ring",
    className: "progress-ring",
    max: "100",
    value: String(scoreVal),
    ariaLabel: "Vault security score",
    dataset: { tier: scoreUrgency, urgent: scoreVal < 60 ? "true" : "false" },
    style: { "--value": String(scoreVal) }
  });
  const banner = el("div", { className: "wt-score-card" }, el("div", { className: "progress-ring-wrap progress-ring-lg" }, scoreRing, el("div", { className: "progress-ring-center", ariaHidden: "true" }, el("strong", { id: "wt-score-num" }, String(scoreVal)), el("span", null, "Score"))), el("div", { className: "wt-score-meta" }, el("h2", { id: "wt-score-verdict" }, headline), el("p", { id: "wt-benchmark", className: "muted" }, `${s.total} item${s.total === 1 ? "" : "s"} scanned · ${s.totpCount} with 2FA · ${s.passkeyCount} passkey${s.passkeyCount === 1 ? "" : "s"}`)));
  const severityGrid = el("div", { className: "wt-severity-grid" }, buildSeverityCard({
    key: "reused",
    title: "Reused Passwords",
    countId: "wt-reused-count",
    count: s.reusedEntryCount,
    subtitle: `${s.reusedGroupCount} duplicate group${s.reusedGroupCount === 1 ? "" : "s"}`,
    severity: "danger",
    onDrillDown: handlers.onDrillDown
  }), buildSeverityCard({
    key: "weak",
    title: "Weak Passwords",
    countId: "wt-weak-count",
    count: s.weakCount,
    subtitle: "Strength score < 60",
    severity: "warning",
    onDrillDown: handlers.onDrillDown
  }), buildSeverityCard({
    key: "http",
    title: "Unsecured HTTP",
    countId: "wt-http-count",
    count: s.insecureUrlCount,
    subtitle: "Non-HTTPS websites",
    severity: "warning",
    onDrillDown: handlers.onDrillDown
  }), buildSeverityCard({
    key: "no2fa",
    title: "Missing Two-Factor Auth",
    countId: "wt-no2fa-count",
    count: s.missing2faCount,
    subtitle: "Logins without TOTP or Passkey",
    severity: "accent",
    onDrillDown: handlers.onDrillDown
  }), buildSeverityCard({
    key: "passkey",
    title: "Passkey Inventory",
    countId: "wt-passkey-count",
    count: s.passkeyCount,
    subtitle: "FIDO2 / WebAuthn credentials ready",
    severity: "success",
    wide: true,
    onDrillDown: handlers.onDrillDown
  }));
  const tabs = [
    ["issues", "All Findings"],
    ["reused", "Reused"],
    ["weak", "Weak"],
    ["no2fa", "Missing 2FA"],
    ["http", "HTTP"]
  ].map(([k, lbl]) => el("button", {
    type: "button",
    role: "tab",
    ariaSelected: wtFilter === k ? "true" : "false",
    dataset: { wtTab: k },
    onClick: () => handlers.onFilterTab(k)
  }, lbl));
  const findingsList = el("div", { id: "wt-findings-list", className: "wt-findings-list" }, ...auditCache ? buildFindingRows({ auditCache, allEntries, wtFilter, onInspectItem: handlers.onInspectItem }) : [el("p", { className: "muted" }, "Running Watchtower scan…")]);
  const findingsSection = el("div", { className: "wt-findings-section" }, el("div", { className: "wt-findings-bar" }, el("h3", { className: "wt-findings-heading" }, "Affected Items"), el("div", { className: "wt-filter-tabs", role: "tablist", ariaLabel: "Watchtower findings filter" }, ...tabs)), findingsList);
  clear(container);
  mount(container, header, banner, severityGrid, findingsSection);
}
function updateWatchtowerFindings({ listContainer, auditCache, allEntries, wtFilter, onInspectItem }) {
  if (!listContainer || !auditCache)
    return;
  clear(listContainer);
  mount(listContainer, ...buildFindingRows({ auditCache, allEntries, wtFilter, onInspectItem }));
}

// web/public/src/views/totp-grid.js
var copyFeedbackTimers = new WeakMap;
function flashTotpCardCopied(cardEl) {
  if (!cardEl)
    return;
  clearTimeout(copyFeedbackTimers.get(cardEl));
  cardEl.dataset.copied = "true";
  copyFeedbackTimers.set(cardEl, setTimeout(() => {
    delete cardEl.dataset.copied;
  }, 1600));
}
function updateTotpGridTimers(gridContainer, items) {
  if (!gridContainer || !Array.isArray(items))
    return;
  const byId = new Map(items.map((x) => [x.id, x]));
  for (const card of gridContainer.querySelectorAll(".totp-card")) {
    const item = byId.get(Number(card.dataset.id));
    if (!item)
      continue;
    const rem = Math.max(0, Math.min(30, Number(item.totpRemainingSec || 0)));
    const urgency = totpUrgencyLevel(rem);
    const circ = Number(card.dataset.circ || 2 * Math.PI * 10);
    const offset = (circ * (1 - rem / 30)).toFixed(2);
    const arc = card.querySelector(".totp-svg-arc");
    const remEl = card.querySelector(".totp-rem-sec");
    const timerEl = card.querySelector(".totp-timer-pill");
    const codeEl = card.querySelector(".totp-code");
    if (arc)
      arc.style.setProperty("stroke-dashoffset", offset);
    if (remEl)
      remEl.textContent = `${rem}s`;
    if (timerEl)
      timerEl.dataset.urgency = urgency;
    if (codeEl) {
      codeEl.dataset.urgency = urgency;
      codeEl.dataset.expiring = rem < 5 ? "true" : "false";
    }
  }
}
function renderTotpGridView({
  container,
  items,
  entryMetaMap,
  searchQuery,
  handlers
}) {
  if (!container)
    return;
  const q = (searchQuery || "").trim().toLowerCase();
  const filtered = (items || []).filter((item) => {
    if (!q)
      return true;
    const meta = entryMetaMap?.get(item.id);
    const folder = meta?.folder || item.folder || "";
    const collection = meta?.collection || item.collection || "";
    return (item.title || "").toLowerCase().includes(q) || (item.username || "").toLowerCase().includes(q) || (item.url || "").toLowerCase().includes(q) || folder.toLowerCase().includes(q) || collection.toLowerCase().includes(q);
  });
  const subText = q ? `Showing ${filtered.length} of ${items.length} authenticator codes` : `${items.length} live RFC 6238 authenticator${items.length === 1 ? "" : "s"}`;
  const header = el("header", { className: "dashboard-header" }, el("div", null, el("h1", { id: "totp-view-heading" }, "2FA Codes"), el("p", { id: "totp-view-sub", className: "muted" }, subText)), el("button", {
    type: "button",
    id: "totp-refresh-btn",
    className: "btn btn-secondary btn-sm",
    onClick: handlers.onRefresh
  }, inlineSvgIcon("refresh", "ico ico-xs"), el("span", null, "Refresh")));
  let gridContent;
  if (items.length === 0) {
    gridContent = el("div", { className: "totp-empty-box" }, el("p", { className: "list-empty-title" }, "No 2FA secrets configured yet"), el("p", { className: "list-empty-copy" }, "Add a TOTP secret or otpauth:// URI to any login to generate live codes here."));
  } else if (filtered.length === 0) {
    gridContent = el("div", { className: "totp-empty-box" }, el("p", { className: "list-empty-title" }, "No matching 2FA codes"), el("p", { className: "list-empty-copy" }, `No authenticators match “${(searchQuery || "").trim()}”.`), el("button", { type: "button", className: "btn btn-secondary btn-sm", onClick: handlers.onClearSearch }, "Clear search"));
  } else {
    gridContent = filtered.map((item) => {
      const av = createSquircleAvatar({ entry: item });
      const rem = Math.max(0, Math.min(30, Number(item.totpRemainingSec || 30)));
      const urgency = totpUrgencyLevel(rem);
      const { svg, circ } = createTotpSvgRing({ size: 24, radius: 10, strokeWidth: 2.3, rem });
      let cardEl = null;
      const copyBtn = el("button", {
        type: "button",
        className: "totp-card-copy-trigger",
        ariaLabel: `Copy 2FA code for ${item.title || `#${item.id}`}`,
        onClick: () => handlers.onCopyCode(item.id, cardEl)
      }, el("code", {
        className: "totp-code mono-text",
        dataset: { urgency, expiring: rem < 5 ? "true" : "false" }
      }, formatTotpCode(item.totpCode)), el("span", { className: "totp-copied-badge", role: "status" }, "Copied"));
      const inspectBtn = el("button", {
        type: "button",
        className: "btn-icon btn-totp-inspect",
        ariaLabel: `Open ${item.title || `#${item.id}`} in inspector`,
        title: "Open in inspector",
        onClick: (ev) => {
          ev.stopPropagation();
          handlers.onInspectItem(item.id);
        }
      }, inlineSvgIcon("external", "ico ico-xs"));
      cardEl = el("article", {
        className: "totp-card",
        dataset: { id: String(item.id), circ: String(circ) }
      }, el("div", { className: "totp-card-head" }, av, el("div", { className: "entry-text-col" }, el("strong", { className: "entry-title" }, item.title || `#${item.id}`), el("span", { className: "entry-subtitle" }, item.username || extractHost(item.url) || "Authenticator")), inspectBtn), el("div", { className: "totp-card-body" }, copyBtn, el("div", { className: "totp-timer-pill", dataset: { urgency }, title: "Seconds remaining" }, svg, el("span", { className: "totp-rem-sec" }, `${rem}s`))));
      return cardEl;
    });
  }
  const grid = el("div", { id: "totp-grid", className: "totp-cards-grid" }, ...Array.isArray(gridContent) ? gridContent : [gridContent]);
  clear(container);
  mount(container, header, grid);
}

// web/public/src/views/lock-screen.js
function buildBrandEmblem() {
  return el("div", { className: "gate-squircle-emblem", ariaHidden: "true" }, el("img", { src: "/icon.svg", alt: "", width: "34", height: "34" }));
}
function triggerUnlockShake(refs) {
  const pill = refs?.unlockPillGroup;
  const input = refs?.masterPassword;
  if (pill) {
    pill.classList.remove("is-shaking");
    pill.offsetWidth;
    pill.classList.add("is-shaking");
    const clearClass = () => pill.classList.remove("is-shaking");
    if (typeof pill.getAnimations === "function" && pill.getAnimations().length === 0) {
      clearClass();
    } else {
      pill.addEventListener("animationend", clearClass, { once: true });
    }
  }
  if (input) {
    input.focus();
    input.select();
  }
}
function renderLockScreen({ container, handlers }) {
  if (!container)
    return null;
  const backdrop = el("div", { className: "gate-backdrop", ariaHidden: "true" });
  const webTokenInput = el("input", {
    id: "web-token",
    name: "token",
    type: "password",
    autocomplete: "off",
    required: true,
    placeholder: "Paste LOCKFAST_WEB_TOKEN"
  });
  const authError = el("p", { id: "auth-error", className: "form-error", role: "alert", hidden: true });
  const authSubmitBtn = el("button", { type: "submit", id: "auth-submit-btn", className: "btn btn-primary btn-lg" }, "Authenticate Tab");
  const tokenForm = el("form", {
    id: "token-form",
    className: "stack",
    onSubmit: async (e) => {
      e.preventDefault();
      authError.hidden = true;
      authSubmitBtn.disabled = true;
      try {
        await handlers.onAuthenticate(webTokenInput.value.trim());
        webTokenInput.value = "";
      } catch (err) {
        authError.textContent = err.message || "Authentication failed";
        authError.hidden = false;
      } finally {
        authSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { htmlFor: "web-token" }, "Local Access Token"), webTokenInput), authError, authSubmitBtn);
  const authSection = el("section", { id: "auth-section", className: "gate-card gate-card-minimal", hidden: true, ariaLabelledby: "auth-heading" }, el("div", { className: "gate-brand-centered" }, buildBrandEmblem(), el("h1", { id: "auth-heading" }, "Lockfast Web"), el("p", { className: "muted" }, "Paste local token from ~/.config/lockfast-web.env")), tokenForm);
  const createVaultPath = el("p", { id: "create-vault-path", className: "vault-path-chip" });
  const createPassword = el("input", {
    id: "create-password",
    name: "password",
    type: "password",
    minlength: "8",
    maxlength: "255",
    autocomplete: "new-password",
    ariaDescribedby: "create-pw-hint",
    required: true,
    placeholder: "Minimum 8 characters"
  });
  const createPwToggle = el("button", {
    type: "button",
    id: "create-pw-toggle",
    className: "btn-icon",
    ariaPressed: "false",
    ariaLabel: "Show master password",
    onClick: () => {
      const showing = createPassword.type === "text";
      createPassword.type = showing ? "password" : "text";
      createPwToggle.setAttribute("aria-pressed", showing ? "false" : "true");
      createPwToggle.setAttribute("aria-label", showing ? "Show master password" : "Hide master password");
      createPwToggle.replaceChildren(inlineSvgIcon(showing ? "eye" : "eye-off", "ico ico-sm"));
    }
  }, inlineSvgIcon("eye", "ico ico-sm"));
  const createStrengthBar = el("div", { id: "create-strength-bar", className: "strength-bar" });
  const createStrengthLabel = el("span", { id: "create-strength-label", className: "field-hint" });
  createPassword.addEventListener("input", () => {
    const s = estimatePasswordStrength(createPassword.value);
    createStrengthBar.style.setProperty("--pw-pct", `${s.pct}%`);
    createStrengthBar.style.setProperty("--pw-bar-color", s.color);
    createStrengthLabel.textContent = createPassword.value ? `Strength: ${s.tier.toUpperCase()} (${s.bits} bits)` : "";
  });
  const createConfirm = el("input", {
    id: "create-confirm",
    name: "confirm",
    type: "password",
    minlength: "8",
    maxlength: "255",
    autocomplete: "new-password",
    required: true,
    placeholder: "Re-enter master password"
  });
  const createError = el("p", { id: "create-error", className: "form-error", role: "alert", hidden: true });
  const createSubmitBtn = el("button", { type: "submit", id: "create-submit-btn", className: "btn btn-primary btn-lg" }, "Create & Unlock Vault");
  const createForm = el("form", {
    id: "create-form",
    className: "stack",
    onSubmit: async (e) => {
      e.preventDefault();
      createError.hidden = true;
      if (createPassword.value !== createConfirm.value) {
        createError.textContent = "Master passwords do not match.";
        createError.hidden = false;
        return;
      }
      createSubmitBtn.disabled = true;
      try {
        await handlers.onCreateVault(createPassword.value);
        createPassword.value = "";
        createConfirm.value = "";
        createStrengthBar.style.setProperty("--pw-pct", "0%");
        createStrengthLabel.textContent = "";
      } catch (err) {
        createError.textContent = err.message || "Vault creation failed";
        createError.hidden = false;
      } finally {
        createSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { htmlFor: "create-password" }, "Master Password"), el("span", { id: "create-pw-hint", className: "field-hint" }, "Used to derive your Argon2id KEK locally in C11."), el("div", { className: "input-with-actions" }, createPassword, createPwToggle), el("div", { className: "strength-meter", ariaHidden: "true" }, createStrengthBar), createStrengthLabel), el("div", { className: "field" }, el("label", { htmlFor: "create-confirm" }, "Confirm Master Password"), createConfirm), createError, createSubmitBtn);
  const createSection = el("section", { id: "create-section", className: "gate-card gate-card-minimal", hidden: true, ariaLabelledby: "create-heading" }, el("div", { className: "gate-brand-centered" }, buildBrandEmblem(), el("h1", { id: "create-heading" }, "Create Your Vault"), el("p", { className: "muted" }, "Argon2id + XChaCha20-Poly1305 · Pure C11"), createVaultPath), createForm);
  const unlockAgentBadge = el("span", { id: "unlock-agent-badge", className: "status-chip", dataset: { state: "locked" } }, "Checking agent…");
  const unlockVaultPath = el("span", { id: "unlock-vault-path", className: "vault-path-chip" });
  const masterPassword = el("input", {
    id: "master-password",
    name: "password",
    type: "password",
    className: "unlock-pill-input",
    autocomplete: "current-password",
    enterkeyhint: "go",
    required: true,
    placeholder: "Master password"
  });
  const toggleMasterBtn = el("button", {
    type: "button",
    id: "toggle-master-btn",
    className: "unlock-eye-btn",
    ariaPressed: "false",
    ariaLabel: "Show master password",
    onClick: () => {
      const showing = masterPassword.type === "text";
      masterPassword.type = showing ? "password" : "text";
      toggleMasterBtn.setAttribute("aria-pressed", showing ? "false" : "true");
      toggleMasterBtn.setAttribute("aria-label", showing ? "Show master password" : "Hide master password");
      toggleMasterBtn.replaceChildren(inlineSvgIcon(showing ? "eye" : "eye-off", "ico ico-sm"));
    }
  }, inlineSvgIcon("eye", "ico ico-sm"));
  const unlockSubmitBtn = el("button", {
    type: "submit",
    id: "unlock-submit-btn",
    className: "unlock-arrow-btn",
    ariaLabel: "Unlock vault",
    title: "Unlock"
  }, inlineSvgIcon("arrow-right", "ico ico-sm"));
  const unlockPillGroup = el("div", { id: "unlock-pill-group", className: "unlock-pill-group" }, masterPassword, toggleMasterBtn, unlockSubmitBtn);
  const unlockError = el("p", { id: "unlock-error", className: "form-error unlock-error-msg", role: "alert", hidden: true });
  masterPassword.addEventListener("input", () => {
    if (!unlockError.hidden)
      unlockError.hidden = true;
    unlockPillGroup.classList.remove("is-shaking");
  });
  const recoverSharesInput = el("textarea", {
    id: "recover-shares-input",
    rows: "3",
    required: true,
    placeholder: "LOCKFAST-R1-... or M LOCKFAST-S1-... shares (one per line)",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false"
  });
  const recoverNewPw = el("input", {
    id: "recover-new-pw",
    type: "password",
    minlength: "8",
    maxlength: "255",
    autocomplete: "new-password",
    required: true,
    placeholder: "New master password (min 8 chars)"
  });
  const recoverConfirmPw = el("input", {
    id: "recover-confirm-pw",
    type: "password",
    minlength: "8",
    maxlength: "255",
    autocomplete: "new-password",
    required: true,
    placeholder: "Confirm new master password"
  });
  const recoverError = el("p", { id: "recover-error", className: "form-error", role: "alert", hidden: true });
  const recoverSubmitBtn = el("button", { type: "submit", id: "recover-submit-btn", className: "btn btn-primary btn-sm" }, "Reset Password & Unlock");
  const recoverForm = el("form", {
    id: "recover-form",
    className: "stack recover-form-stack",
    onSubmit: async (e) => {
      e.preventDefault();
      recoverError.hidden = true;
      if (recoverNewPw.value !== recoverConfirmPw.value) {
        recoverError.textContent = "New passwords do not match.";
        recoverError.hidden = false;
        return;
      }
      const shares = recoverSharesInput.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (shares.length === 0) {
        recoverError.textContent = "Paste 1 recovery key or M Shamir shares.";
        recoverError.hidden = false;
        return;
      }
      recoverSubmitBtn.disabled = true;
      try {
        await handlers.onRecoverVault(shares, recoverNewPw.value);
        recoverForm.reset();
      } catch (err) {
        recoverError.textContent = err.message || "Recovery failed";
        recoverError.hidden = false;
      } finally {
        recoverSubmitBtn.disabled = false;
      }
    }
  }, el("div", { className: "field" }, el("label", { htmlFor: "recover-shares-input" }, "Emergency Recovery Key or Shamir Shares"), recoverSharesInput), el("div", { className: "field" }, el("label", { htmlFor: "recover-new-pw" }, "New Master Password"), recoverNewPw), el("div", { className: "field" }, el("label", { htmlFor: "recover-confirm-pw" }, "Confirm Password"), recoverConfirmPw), recoverError, recoverSubmitBtn);
  const recoverPanel = el("div", { id: "recover-panel", className: "gate-recover-panel", hidden: true }, recoverForm);
  const openRecoverBtn = el("button", {
    type: "button",
    id: "open-recover-btn",
    className: "gate-recover-toggle",
    ariaExpanded: "false",
    ariaControls: "recover-panel",
    onClick: () => {
      const nextOpen = recoverPanel.hidden;
      recoverPanel.hidden = !nextOpen;
      openRecoverBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      if (nextOpen) {
        recoverError.hidden = true;
        recoverSharesInput.focus();
      }
    }
  }, inlineSvgIcon("lifebuoy", "ico ico-xs"), el("span", null, "Forgot password? Recover with Emergency Kit"));
  const refs = {
    authSection,
    createSection,
    unlockSection: null,
    createVaultPath,
    createPassword,
    unlockAgentBadge,
    unlockVaultPath,
    masterPassword,
    unlockPillGroup,
    unlockError,
    webTokenInput,
    recoverPanel,
    openRecoverBtn,
    recoverError
  };
  const unlockForm = el("form", {
    id: "unlock-form",
    className: "unlock-form-pill-wrap",
    onSubmit: async (e) => {
      e.preventDefault();
      unlockError.hidden = true;
      unlockSubmitBtn.disabled = true;
      try {
        await handlers.onUnlockVault(masterPassword.value);
        masterPassword.value = "";
      } catch (err) {
        unlockError.textContent = err.message || "Incorrect master password";
        unlockError.hidden = false;
        triggerUnlockShake(refs);
      } finally {
        unlockSubmitBtn.disabled = false;
      }
    }
  }, el("label", { htmlFor: "master-password", className: "visually-hidden" }, "Master Password"), unlockPillGroup, unlockError);
  const unlockSection = el("section", { id: "unlock-section", className: "gate-card gate-card-minimal gate-card-unlock", hidden: true, ariaLabelledby: "unlock-heading" }, el("div", { className: "gate-brand-centered" }, buildBrandEmblem(), el("h1", { id: "unlock-heading" }, "Personal Vault"), el("p", { className: "muted" }, "Enter master password to unlock")), unlockForm, el("div", { className: "gate-status-row gate-status-subtle" }, unlockAgentBadge, unlockVaultPath), el("div", { className: "gate-recover-wrap" }, openRecoverBtn, recoverPanel));
  refs.unlockSection = unlockSection;
  clear(container);
  mount(container, backdrop, authSection, createSection, unlockSection);
  return refs;
}

// web/public/src/views/command-palette.js
function fuzzySubsequenceScore(text, query) {
  if (!text || !query)
    return 0;
  let ti = 0;
  let qi = 0;
  let consecutive = 0;
  let score = 0;
  while (ti < text.length && qi < query.length) {
    if (text[ti] === query[qi]) {
      consecutive += 1;
      score += 2 + consecutive * 2;
      if (ti === 0 || text[ti - 1] === " " || text[ti - 1] === "." || text[ti - 1] === "-" || text[ti - 1] === "@") {
        score += 4;
      }
      qi += 1;
    } else {
      consecutive = 0;
    }
    ti += 1;
  }
  return qi === query.length ? score : 0;
}
function scoreEntryMatch(entry, q) {
  if (!q)
    return 100;
  const title = (entry.title || "").toLowerCase();
  const user = (entry.username || "").toLowerCase();
  const domain = extractHost(entry.url || "").toLowerCase();
  const url = (entry.url || "").toLowerCase();
  const folder = (entry.folder || "").toLowerCase();
  if (title === q)
    return 500;
  if (title.startsWith(q))
    return 420;
  if (title.includes(` ${q}`))
    return 370;
  if (title.includes(q))
    return 320;
  if (user.startsWith(q) || domain.startsWith(q))
    return 260;
  if (user.includes(q) || domain.includes(q) || url.includes(q))
    return 210;
  if (folder.includes(q))
    return 160;
  const fuzzy = Math.max(fuzzySubsequenceScore(title, q), fuzzySubsequenceScore(user, q), fuzzySubsequenceScore(domain, q));
  return fuzzy > 0 ? Math.min(140, fuzzy) : 0;
}
function scoreActionMatch(action, q) {
  if (!q)
    return 50;
  const title = action.title.toLowerCase();
  const sub = action.sub.toLowerCase();
  const kw = (action.keywords || "").toLowerCase();
  if (title.startsWith(q))
    return 380;
  if (title.includes(q))
    return 300;
  if (sub.includes(q) || kw.includes(q))
    return 220;
  const fuzzy = fuzzySubsequenceScore(title, q);
  return fuzzy > 0 ? Math.min(120, fuzzy) : 0;
}
function createActionAvatar(iconName) {
  return el("div", { className: "item-avatar item-avatar-sm item-avatar-action", ariaHidden: "true" }, inlineSvgIcon(iconName || "bolt", "ico ico-xs"));
}
function formatFooterHint(keys, label) {
  return el("span", { className: "palette-hint-chip" }, el("kbd", null, keys), el("span", null, label));
}
function initQuickAccess({
  dialog,
  getState,
  onInspectEntry,
  onCopyPassword,
  onCopyTotp,
  onRunAction
}) {
  if (!dialog)
    return null;
  let matches = [];
  let activeIdx = 0;
  let lastFocusedEl = null;
  let restoreFocusOnClose = true;
  const input = el("input", {
    id: "palette-input",
    type: "text",
    inputMode: "search",
    role: "combobox",
    ariaExpanded: "true",
    ariaAutocomplete: "list",
    ariaControls: "palette-results",
    ariaLabel: "Search Quick Access",
    placeholder: "Search items, domains, usernames, or commands…",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    autofocus: true
  });
  const closeBtn = el("button", {
    type: "button",
    id: "palette-close-btn",
    className: "btn btn-ghost btn-xs",
    ariaLabel: "Close Quick Access",
    onClick: () => close(true)
  }, "Esc");
  const resultsEl = el("div", {
    id: "palette-results",
    className: "palette-results",
    role: "listbox",
    ariaLabel: "Quick Access results"
  });
  const footerEl = el("div", { className: "palette-footer" }, formatFooterHint("↵", "Open"), formatFooterHint("⇧↵", "Copy Password"), formatFooterHint("⌥↵", "Copy 2FA"), formatFooterHint("Esc", "Close"));
  const box = el("div", { className: "palette-box" }, el("h1", { id: "palette-title", className: "visually-hidden" }, "Quick Access"), el("div", { className: "palette-input-row" }, inlineSvgIcon("search", "ico palette-search-ico"), input, closeBtn), resultsEl, footerEl);
  clear(dialog);
  mount(dialog, box);
  const ACTIONS = [
    { kind: "action", id: "act:new-login", icon: "plus", title: "New Login", sub: "Add a login credential", kbd: "a", keywords: "create add login credential password", restoresFocus: false },
    { kind: "action", id: "act:new-note", icon: "note", title: "New Secure Note", sub: "Add an encrypted note", kbd: "", keywords: "create add note memo", restoresFocus: false },
    { kind: "action", id: "act:gen", icon: "dice", title: "Generate Password", sub: "C11 CSPRNG password, passphrase & PIN", kbd: "p", keywords: "random generator passphrase pin", restoresFocus: false },
    { kind: "action", id: "act:watchtower", icon: "shield", title: "Watchtower", sub: "Security audit: weak, reused & HTTP", kbd: "", keywords: "audit weak reused security health", restoresFocus: false },
    { kind: "action", id: "act:totp", icon: "clock", title: "2FA Codes", sub: "Live TOTP authenticator dashboard", kbd: "", keywords: "totp authenticator otp two-factor", restoresFocus: false },
    { kind: "action", id: "act:lock", icon: "lock", title: "Lock Vault", sub: "Lock vault and wipe agent DEK", kbd: "L", keywords: "lock close security wipe", restoresFocus: false },
    { kind: "action", id: "act:theme", icon: "bolt", title: "Toggle Theme", sub: "Switch between Light and Dark appearance", kbd: "", keywords: "dark light theme color appearance", restoresFocus: true },
    { kind: "action", id: "act:favorites", icon: "star", title: "Show Favorites", sub: "Filter starred vault items", kbd: "", keywords: "starred favorites filter", restoresFocus: false },
    { kind: "action", id: "act:xfer", icon: "transfer", title: "Import & Export", sub: "Bitwarden JSON, Proton PGP, CSV, Lockfast", kbd: "", keywords: "import export backup migrate", restoresFocus: false },
    { kind: "action", id: "act:emerg", icon: "lifebuoy", title: "Emergency Kit", sub: "Shamir M-of-N shares & DEK rotation", kbd: "", keywords: "shamir recovery backup kit keyslots", restoresFocus: false },
    { kind: "action", id: "act:settings", icon: "settings", title: "Open Settings", sub: "Auto-lock timer, master password & diagnostics", kbd: "", keywords: "settings preferences master password", restoresFocus: false }
  ];
  function buildResults() {
    const state = getState();
    const allEntries = state.allEntries || [];
    const auditMap = state.auditCache?.itemsMap || null;
    const q = input.value.trim().toLowerCase();
    const matchedEntries = allEntries.map((entry) => ({ entry, score: scoreEntryMatch(entry, q) })).filter((x) => x.score > 0).sort((a, b) => (q ? b.score - a.score : 0) || (b.entry.updatedAt || 0) - (a.entry.updatedAt || 0)).slice(0, q ? 12 : 8).map((x) => ({
      kind: "entry",
      entry: x.entry,
      auditInfo: auditMap ? auditMap.get(x.entry.id) || null : null
    }));
    const matchedActions = ACTIONS.map((action) => ({ action, score: scoreActionMatch(action, q) })).filter((x) => x.score > 0).sort((a, b) => q ? b.score - a.score : 0).map((x) => x.action);
    matches = [...matchedEntries, ...matchedActions];
    activeIdx = matches.length === 0 ? -1 : Math.min(Math.max(0, activeIdx), matches.length - 1);
    clear(resultsEl);
    if (matches.length === 0) {
      input.removeAttribute("aria-activedescendant");
      mount(resultsEl, el("div", { className: "palette-empty" }, el("p", { className: "muted" }, "No matching items or actions.")));
      return;
    }
    const nodes = [];
    let renderedEntriesHeader = false;
    let renderedActionsHeader = false;
    matches.forEach((item, idx) => {
      if (item.kind === "entry" && !renderedEntriesHeader) {
        renderedEntriesHeader = true;
        nodes.push(el("div", { className: "palette-group-label", ariaHidden: "true" }, "Vault Items"));
      } else if (item.kind === "action" && !renderedActionsHeader) {
        renderedActionsHeader = true;
        nodes.push(el("div", { className: "palette-group-label", ariaHidden: "true" }, "Actions"));
      }
      const isSelected = idx === activeIdx;
      const optId = `palette-opt-${idx}`;
      if (isSelected)
        input.setAttribute("aria-activedescendant", optId);
      if (item.kind === "entry") {
        const entry = item.entry;
        const aInfo = item.auditInfo;
        const kind = classifyEntry(entry, aInfo);
        const typeLabel = kind === "passkey" ? "Passkey" : kind === "note" ? "Secure Note" : "Login";
        const av = createSquircleAvatar({ entry, auditInfo: aInfo, sizeClass: "item-avatar-sm" });
        const domain = extractHost(entry.url || "");
        const subParts = [entry.username, domain].filter(Boolean);
        const subText = subParts.join(" · ") || entry.folder || typeLabel;
        const badges = [];
        if (aInfo?.hasTotp) {
          badges.push(el("span", { className: "palette-mini-badge", dataset: { kind: "totp" }, title: "2FA configured (Alt+Enter to copy)" }, inlineSvgIcon("clock", "ico ico-xs"), el("span", null, "2FA")));
        }
        if (aInfo?.hasPasskey && kind !== "passkey") {
          badges.push(el("span", { className: "palette-mini-badge", dataset: { kind: "passkey" }, title: "Passkey stored" }, inlineSvgIcon("passkey", "ico ico-xs")));
        }
        badges.push(el("span", { className: "palette-type-pill" }, typeLabel));
        nodes.push(el("button", {
          id: optId,
          type: "button",
          className: "palette-item",
          role: "option",
          dataset: { kind: "entry", index: String(idx) },
          ariaSelected: isSelected ? "true" : "false",
          onMouseEnter: () => setActiveIndex(idx, false),
          onClick: () => executeItem(item)
        }, el("div", { className: "palette-item-left" }, av, el("div", { className: "entry-text-col" }, el("span", { className: "entry-title" }, entry.title || `#${entry.id}`), el("span", { className: "entry-subtitle" }, subText))), el("div", { className: "palette-item-right", ariaHidden: "true" }, ...badges)));
      } else {
        nodes.push(el("button", {
          id: optId,
          type: "button",
          className: "palette-item",
          role: "option",
          dataset: { kind: "action", index: String(idx) },
          ariaSelected: isSelected ? "true" : "false",
          onMouseEnter: () => setActiveIndex(idx, false),
          onClick: () => executeItem(item)
        }, el("div", { className: "palette-item-left" }, createActionAvatar(item.icon), el("div", { className: "entry-text-col" }, el("span", { className: "entry-title" }, item.title), el("span", { className: "entry-subtitle" }, item.sub))), el("div", { className: "palette-item-right", ariaHidden: "true" }, item.kbd ? el("kbd", null, item.kbd) : el("span", { className: "palette-type-pill" }, "Action"))));
      }
    });
    mount(resultsEl, nodes);
  }
  function setActiveIndex(nextIdx, scroll = true) {
    if (matches.length === 0)
      return;
    const bounded = (nextIdx % matches.length + matches.length) % matches.length;
    activeIdx = bounded;
    const optionButtons = resultsEl.querySelectorAll(".palette-item");
    optionButtons.forEach((btn, i) => {
      const active = i === bounded;
      btn.setAttribute("aria-selected", active ? "true" : "false");
      if (active) {
        input.setAttribute("aria-activedescendant", btn.id);
        if (scroll)
          btn.scrollIntoView({ block: "nearest" });
      }
    });
  }
  function close(restoreFocus = true) {
    restoreFocusOnClose = restoreFocus;
    if (dialog.open)
      dialog.close();
  }
  function executeItem(item) {
    if (!item)
      return;
    if (item.kind === "entry") {
      close(false);
      onInspectEntry(item.entry.id);
    } else {
      close(Boolean(item.restoresFocus));
      onRunAction(item.id);
    }
  }
  function open() {
    lastFocusedEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    restoreFocusOnClose = true;
    input.value = "";
    activeIdx = 0;
    buildResults();
    if (!dialog.open)
      dialog.showModal();
    input.focus();
  }
  dialog.addEventListener("cancel", () => {
    restoreFocusOnClose = true;
  });
  dialog.addEventListener("close", () => {
    if (restoreFocusOnClose && lastFocusedEl && lastFocusedEl.isConnected) {
      requestAnimationFrame(() => {
        if (lastFocusedEl && lastFocusedEl.isConnected && !document.querySelector("dialog[open]")) {
          lastFocusedEl.focus();
        }
      });
    }
    restoreFocusOnClose = true;
  });
  input.addEventListener("input", () => {
    activeIdx = 0;
    buildResults();
  });
  dialog.addEventListener("keydown", (e) => {
    const key = e.key;
    if (key === "Escape") {
      e.preventDefault();
      close(true);
      return;
    }
    const isCtrlN = e.ctrlKey && !e.metaKey && !e.altKey && key.toLowerCase() === "n";
    const isCtrlP = e.ctrlKey && !e.metaKey && !e.altKey && key.toLowerCase() === "p";
    if (key === "ArrowDown" || isCtrlN) {
      e.preventDefault();
      if (matches.length > 0)
        setActiveIndex(activeIdx + 1, true);
      return;
    }
    if (key === "ArrowUp" || isCtrlP) {
      e.preventDefault();
      if (matches.length > 0)
        setActiveIndex(activeIdx - 1, true);
      return;
    }
    if (key === "Enter") {
      const sel = matches[activeIdx];
      if (!sel)
        return;
      e.preventDefault();
      if (e.shiftKey && sel.kind === "entry") {
        close(true);
        onCopyPassword(sel.entry.id);
      } else if (e.altKey && sel.kind === "entry") {
        close(true);
        onCopyTotp(sel.entry.id);
      } else {
        executeItem(sel);
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && key.toLowerCase() === "c") {
      const sel = matches[activeIdx];
      if (sel && sel.kind === "entry" && !window.getSelection()?.toString()) {
        e.preventDefault();
        close(true);
        onCopyPassword(sel.entry.id);
      }
    }
  });
  return {
    open,
    close,
    refresh: () => {
      if (dialog.open)
        buildResults();
    }
  };
}

// web/public/src/app.js
var els = {
  liveAnnouncer: byId("live-announcer"),
  toastRegion: byId("toast-region"),
  gateShell: byId("gate-shell"),
  vaultShell: byId("vault-shell"),
  sidebar: byId("sidebar"),
  sidebarScrim: byId("sidebar-scrim"),
  openSidebarBtn: byId("open-sidebar-btn"),
  topbarViewTitle: byId("topbar-view-title"),
  c11LatencyText: byId("c11-latency-text"),
  lockBtn: byId("lock-btn"),
  openPaletteBtn: byId("open-palette-btn"),
  clipboardPill: byId("clipboard-pill"),
  clipboardSec: byId("clipboard-sec"),
  clearClipboardBtn: byId("clear-clipboard-btn"),
  idlePill: byId("idle-pill"),
  idleRem: byId("idle-rem"),
  addEntryBtn: byId("add-entry-btn"),
  addMenuTrigger: byId("add-menu-trigger"),
  addTypeMenu: byId("add-type-menu"),
  workspaceMain: byId("workspace-main"),
  listPane: byId("list-pane"),
  listHeaderSlot: byId("list-header-slot"),
  searchForm: byId("search-form"),
  searchQuery: byId("search-query"),
  clearSearchBtn: byId("clear-search-btn"),
  entriesList: byId("entries-list"),
  detailPane: byId("detail-pane"),
  inspectorEmpty: byId("inspector-empty"),
  inspectorCard: byId("inspector-card"),
  editorCard: byId("editor-card"),
  watchtowerView: byId("watchtower-view"),
  totpView: byId("totp-view"),
  paletteDialog: byId("palette-dialog"),
  entryDialog: byId("entry-dialog"),
  entryDialogTitle: byId("entry-dialog-title"),
  entryForm: byId("entry-form"),
  entryIdHidden: byId("entry-id-hidden"),
  entryTitle: byId("entry-title"),
  entryUsername: byId("entry-username"),
  entryUrl: byId("entry-url"),
  entryFolder: byId("entry-folder"),
  entryCollection: byId("entry-collection"),
  folderDatalist: byId("folder-datalist"),
  collectionDatalist: byId("collection-datalist"),
  entryPwModeRow: byId("entry-pw-mode-row"),
  entryPassword: byId("entry-password"),
  entryPwToggleBtn: byId("entry-pw-toggle-btn"),
  entryGenToggleBtn: byId("entry-gen-toggle-btn"),
  entryStrengthBar: byId("entry-strength-bar"),
  entryInlineGen: byId("entry-inline-gen"),
  inlineGenLen: byId("inline-gen-len"),
  inlineGenLenVal: byId("inline-gen-len-val"),
  inlineGenPassphraseBtn: byId("inline-gen-passphrase-btn"),
  inlineGenRefreshBtn: byId("inline-gen-refresh-btn"),
  entryTotpModeRow: byId("entry-totp-mode-row"),
  entryTotp: byId("entry-totp"),
  entryNotes: byId("entry-notes"),
  notesByteCount: byId("notes-byte-count"),
  entryPasskeyPreserveNote: byId("entry-passkey-preserve-note"),
  entryFormError: byId("entry-form-error"),
  entrySaveBtn: byId("entry-save-btn"),
  largeTypeDialog: byId("large-type-dialog"),
  largeTypeGrid: byId("large-type-grid"),
  deleteDialog: byId("delete-dialog"),
  deleteEntryName: byId("delete-entry-name"),
  confirmDeleteBtn: byId("confirm-delete-btn"),
  genDialog: byId("gen-dialog"),
  genColoredOutput: byId("gen-colored-output"),
  genEntropyPill: byId("gen-entropy-pill"),
  genLatencyPill: byId("gen-latency-pill"),
  genOptsPassword: byId("gen-opts-password"),
  genOptsPassphrase: byId("gen-opts-passphrase"),
  genOptsPin: byId("gen-opts-pin"),
  genPwLen: byId("gen-pw-len"),
  genPwLenVal: byId("gen-pw-len-val"),
  genOptUpper: byId("gen-opt-upper"),
  genOptLower: byId("gen-opt-lower"),
  genOptDigits: byId("gen-opt-digits"),
  genOptSymbols: byId("gen-opt-symbols"),
  genOptNoambig: byId("gen-opt-noambig"),
  genPpWords: byId("gen-pp-words"),
  genPpWordsVal: byId("gen-pp-words-val"),
  genPpSep: byId("gen-pp-sep"),
  genPpCap: byId("gen-pp-cap"),
  genPpNum: byId("gen-pp-num"),
  genPinLen: byId("gen-pin-len"),
  genPinLenVal: byId("gen-pin-len-val"),
  genHistoryList: byId("gen-history-list"),
  genRegenerateBtn: byId("gen-regenerate-btn"),
  genCopyBtn: byId("gen-copy-btn"),
  transferDialog: byId("transfer-dialog"),
  exportForm: byId("export-form"),
  exportFormat: byId("export-format"),
  exportPwField: byId("export-pw-field"),
  exportPassword: byId("export-password"),
  exportPlaintextWarn: byId("export-plaintext-warn"),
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
  settingsDialog: byId("settings-dialog"),
  autoLockToggle: byId("auto-lock-toggle"),
  idleLockSelect: byId("idle-lock-select"),
  masterForm: byId("master-form"),
  curMasterPw: byId("cur-master-pw"),
  newMasterPw: byId("new-master-pw"),
  confirmMasterPw: byId("confirm-master-pw"),
  masterFormError: byId("master-form-error"),
  masterSaveBtn: byId("master-save-btn"),
  engineDiagGrid: byId("engine-diag-grid"),
  helpDialog: byId("help-dialog"),
  printKitMeta: byId("print-kit-meta"),
  printKitShares: byId("print-kit-shares")
};
var pwHideTimer = null;
var notesHideTimer = null;
var totpHideTimer = null;
var largeTypeHideTimer = null;
var totpTickTimer = null;
var totpAllTimer = null;
var clipTimer = null;
var idleTickTimer = null;
var copyTipTimers = new WeakMap;
var lastCopyMsg = "";
var auditInFlight = null;
var activeInspector = null;
var presence = createPresenceClient();
subscribe((next) => {
  if (typeof next.lastLatencyUs === "number" && !Number.isNaN(next.lastLatencyUs)) {
    const ms = next.lastLatencyUs / 1000;
    els.c11LatencyText.textContent = ms < 1 ? `${ms.toFixed(2)} ms` : `${ms.toFixed(1)} ms`;
  }
}, ["lastLatencyUs"]);
subscribe(() => {
  if (!els.vaultShell.hidden)
    updateSidebarNavigation();
}, ["currentStatus", "favoriteIds"]);
function applyThemePreference(pref) {
  const normalized = pref === "light" || pref === "dark" ? pref : "system";
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (normalized === "light" || normalized === "dark") {
    document.documentElement.dataset.theme = normalized;
    if (meta)
      meta.setAttribute("content", normalized);
    try {
      localStorage.setItem("lockfast-color-scheme", normalized);
    } catch {}
  } else {
    delete document.documentElement.dataset.theme;
    if (meta)
      meta.setAttribute("content", "light dark");
    try {
      localStorage.removeItem("lockfast-color-scheme");
    } catch {}
  }
  setState({ theme: normalized });
  for (const btn of document.querySelectorAll(".theme-opt")) {
    btn.setAttribute("aria-pressed", btn.dataset.themeVal === normalized ? "true" : "false");
  }
}
function initThemeUI() {
  applyThemePreference(loadStoredTheme());
  window.addEventListener("storage", (e) => {
    if (e.key === "lockfast-color-scheme") {
      const next = e.newValue === "light" || e.newValue === "dark" ? e.newValue : "system";
      applyThemePreference(next);
    }
  });
}
function syncSliderVisual(slider) {
  if (!slider)
    return;
  slider.style.setProperty("--attr-min", slider.min || "0");
  slider.style.setProperty("--attr-max", slider.max || "100");
  slider.style.setProperty("--control-value", slider.value);
}
function installDialogPolyfills() {
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      const isOutside = (e) => {
        const r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      dialog.addEventListener("pointerdown", (e) => {
        pressedOutside = isOutside(e);
      });
      dialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && isOutside(e))
          dialog.close();
        pressedOutside = false;
      });
    }
  }
  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    document.addEventListener("click", (e) => {
      const btn = e.target.closest('button[command="close"][commandfor]');
      if (!btn)
        return;
      const dlg = byId(btn.getAttribute("commandfor"));
      if (dlg && typeof dlg.close === "function")
        dlg.close();
    });
  }
  for (const dlg of document.querySelectorAll("dialog")) {
    dlg.addEventListener("close", () => {
      dlg.returnValue = "";
    });
  }
}
function announce(msg) {
  els.liveAnnouncer.textContent = "";
  requestAnimationFrame(() => {
    els.liveAnnouncer.textContent = msg;
  });
}
var activeClipToast = null;
function syncToastRegionPopover() {
  const region = els.toastRegion;
  if (!region)
    return;
  const hasChildren = region.children.length > 0;
  try {
    if (hasChildren) {
      if (typeof region.showPopover === "function" && !region.matches(":popover-open")) {
        region.showPopover();
      }
    } else if (typeof region.hidePopover === "function" && region.matches(":popover-open")) {
      region.hidePopover();
    }
  } catch {}
}
function dismissToastNode(toast) {
  if (!toast)
    return;
  if (typeof toast._clearTimer === "function")
    toast._clearTimer();
  if (activeClipToast && activeClipToast.toast === toast) {
    activeClipToast = null;
  }
  toast.remove();
  syncToastRegionPopover();
}
function dismissActiveClipboardToast() {
  if (activeClipToast) {
    dismissToastNode(activeClipToast.toast);
  }
}
async function clearClipboardNow() {
  try {
    await clearClipboard();
    if (clipTimer) {
      clearInterval(clipTimer);
      clipTimer = null;
    }
    els.clipboardPill.hidden = true;
    dismissActiveClipboardToast();
    showToast("Clipboard cleared.", "success", 3200);
  } catch (err) {
    showToast(err.message, "error");
  }
}
function updateActiveClipboardToast(remSec) {
  if (!activeClipToast)
    return;
  const { toast, secEl, fillEl, totalSec } = activeClipToast;
  if (!toast.isConnected) {
    activeClipToast = null;
    return;
  }
  const safeRem = Math.max(0, remSec);
  const ratio = totalSec > 0 ? Math.max(0, Math.min(1, safeRem / totalSec)) : 0;
  if (secEl)
    secEl.textContent = `${safeRem}s`;
  if (fillEl)
    fillEl.style.setProperty("--clip-pct", ratio.toFixed(4));
}
function showToast(message, kind = "info", durationMs = 4200, opts = {}) {
  if (!message)
    return;
  const clipTotal = Number(opts.clipboardSec || 0);
  announce(clipTotal > 0 ? `${message} Clears in ${clipTotal} seconds.` : message);
  if (document.querySelector("dialog[open]"))
    return;
  if (clipTotal > 0) {
    dismissActiveClipboardToast();
  }
  let timer = null;
  let toast = null;
  const dismiss = () => {
    clearTimeout(timer);
    dismissToastNode(toast);
  };
  const iconName = kind === "error" ? "alert-triangle" : clipTotal > 0 ? "copy" : "check";
  const secBadge = clipTotal > 0 ? el("span", { className: "toast-sec", ariaLabel: "Clipboard auto-clear countdown" }, `${clipTotal}s`) : null;
  const clearBtn = clipTotal > 0 ? el("button", {
    type: "button",
    className: "toast-clear-btn",
    onClick: () => {
      clearClipboardNow();
    }
  }, "Clear now") : null;
  const dismissBtn = el("button", {
    type: "button",
    className: "toast-dismiss-btn",
    ariaLabel: "Dismiss notification",
    onClick: dismiss
  }, "×");
  const progressFill = clipTotal > 0 ? el("div", { className: "toast-progress-fill", style: { "--clip-pct": "1" } }) : null;
  const progressTrack = progressFill ? el("div", { className: "toast-progress-track", ariaHidden: "true" }, progressFill) : null;
  toast = el("div", {
    className: "toast-item",
    dataset: {
      kind,
      hasProgress: clipTotal > 0 ? "true" : "false",
      clipboardToast: clipTotal > 0 ? "true" : "false"
    },
    role: "status"
  }, el("div", { className: "toast-row" }, el("div", { className: "toast-msg-wrap" }, inlineSvgIcon(iconName, "ico ico-sm toast-ico"), el("span", { className: "toast-msg-text" }, message), secBadge), el("div", { className: "toast-actions" }, clearBtn, dismissBtn)), progressTrack);
  toast._clearTimer = () => clearTimeout(timer);
  if (clipTotal > 0) {
    activeClipToast = {
      toast,
      secEl: secBadge,
      fillEl: progressFill,
      totalSec: clipTotal,
      dismiss
    };
  }
  els.toastRegion.appendChild(toast);
  while (els.toastRegion.children.length > 3) {
    dismissToastNode(els.toastRegion.firstElementChild);
  }
  syncToastRegionPopover();
  const effectiveDuration = clipTotal > 0 ? clipTotal * 1000 : durationMs;
  if (effectiveDuration > 0) {
    const startTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (toast.contains(document.activeElement))
          return;
        dismiss();
      }, effectiveDuration);
    };
    toast.addEventListener("focusin", () => clearTimeout(timer));
    toast.addEventListener("focusout", startTimer);
    startTimer();
  }
}
function reportCopyButton(button, ok) {
  if (!button)
    return;
  const tip = button.nextElementSibling;
  if (!tip || !tip.classList.contains("copy-tip"))
    return;
  clearTimeout(copyTipTimers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");
  let msg = ok ? "Copied" : "Copy failed";
  if (msg === lastCopyMsg)
    msg += " ";
  lastCopyMsg = msg;
  tip.textContent = "";
  button.offsetWidth;
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  requestAnimationFrame(() => {
    tip.textContent = msg;
  });
  copyTipTimers.set(button, setTimeout(() => {
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    tip.textContent = "";
  }, 1800));
}
function clearInspectorSecrets() {
  if (pwHideTimer) {
    clearTimeout(pwHideTimer);
    pwHideTimer = null;
  }
  if (notesHideTimer) {
    clearTimeout(notesHideTimer);
    notesHideTimer = null;
  }
  if (totpHideTimer) {
    clearTimeout(totpHideTimer);
    totpHideTimer = null;
  }
  if (totpTickTimer) {
    clearInterval(totpTickTimer);
    totpTickTimer = null;
  }
  if (!activeInspector)
    return;
  activeInspector.inspPassword.textContent = "—";
  activeInspector.inspPassword.dataset.revealed = "0";
  activeInspector.revealPwBtn.setAttribute("aria-pressed", "false");
  const pwSpan = activeInspector.revealPwBtn.querySelector("span");
  if (pwSpan)
    pwSpan.textContent = "Reveal";
  activeInspector.inspNotes.textContent = "•••••••• (hidden)";
  activeInspector.inspNotes.dataset.revealed = "0";
  activeInspector.revealNotesBtn.setAttribute("aria-pressed", "false");
  const notesSpan = activeInspector.revealNotesBtn.querySelector("span");
  if (notesSpan)
    notesSpan.textContent = "Reveal";
  activeInspector.totpSecret.textContent = "";
  activeInspector.totpSecret.hidden = true;
  activeInspector.revealTotpBtn.setAttribute("aria-pressed", "false");
  const totpSpan = activeInspector.revealTotpBtn.querySelector("span");
  if (totpSpan)
    totpSpan.textContent = "Secret";
}
function clearAllInMemorySecrets() {
  auditInFlight = null;
  activeInspector = null;
  delete els.workspaceMain.dataset.mobilePane;
  setState({
    allEntries: [],
    filteredEntries: [],
    selectedId: null,
    inspectedEntry: null,
    searchQuery: "",
    auditCache: null,
    totpAllItems: [],
    currentGenerated: "",
    genHistory: []
  });
  if (totpAllTimer) {
    clearInterval(totpAllTimer);
    totpAllTimer = null;
  }
  if (largeTypeHideTimer) {
    clearTimeout(largeTypeHideTimer);
    largeTypeHideTimer = null;
  }
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  clearInspectorSecrets();
  if (els.editorCard) {
    els.editorCard.hidden = true;
    clear(els.editorCard);
  }
  clear(els.entriesList);
  clear(els.totpView);
  clear(els.watchtowerView);
  clear(els.genColoredOutput);
  clear(els.genHistoryList);
  clear(els.largeTypeGrid);
}
function startClipboardCountdown(sec = 30) {
  if (clipTimer)
    clearInterval(clipTimer);
  setState({ clipRemSec: sec });
  els.clipboardSec.textContent = `${sec}s`;
  els.clipboardPill.hidden = false;
  updateActiveClipboardToast(sec);
  clipTimer = setInterval(() => {
    const nextRem = getState().clipRemSec - 1;
    setState({ clipRemSec: nextRem });
    if (nextRem <= 0) {
      clearInterval(clipTimer);
      clipTimer = null;
      els.clipboardPill.hidden = true;
      dismissActiveClipboardToast();
    } else {
      els.clipboardSec.textContent = `${nextRem}s`;
      updateActiveClipboardToast(nextRem);
    }
  }, 1000);
}
function startIdleTimer() {
  if (idleTickTimer)
    clearInterval(idleTickTimer);
  touchActivity();
  const limit = getState().idleLimitSec;
  if (limit <= 0) {
    els.idlePill.hidden = true;
    return;
  }
  els.idlePill.hidden = false;
  const update = () => {
    if (els.vaultShell.hidden)
      return;
    const { idleLimitSec, idleLastActivity, lockingInProgress } = getState();
    const elapsedSec = Math.floor((Date.now() - idleLastActivity) / 1000);
    const rem = Math.max(0, idleLimitSec - elapsedSec);
    const m = Math.floor(rem / 60);
    const s = rem % 60;
    els.idleRem.textContent = `${m}:${String(s).padStart(2, "0")}`;
    if (rem === 0 && !lockingInProgress) {
      lockVaultNow("Auto-locked due to inactivity.");
    }
  };
  update();
  idleTickTimer = setInterval(update, 1000);
}
function stopIdleTimer() {
  if (idleTickTimer) {
    clearInterval(idleTickTimer);
    idleTickTimer = null;
  }
  els.idlePill.hidden = true;
}
function toggleSidebarSection(sectionId) {
  const prev = getState().collapsedSections || { categories: false, folders: false, collections: false };
  const isCollapsed = !prev[sectionId];
  const next = { ...prev, [sectionId]: isCollapsed };
  saveCollapsedSections(next);
  setState({ collapsedSections: next });
  const body = byId(`sidebar-sec-${sectionId}`);
  const section = body?.closest(".nav-section");
  const toggleBtn = section?.querySelector(".nav-section-toggle");
  if (section)
    section.dataset.collapsed = isCollapsed ? "true" : "false";
  if (body)
    body.hidden = isCollapsed;
  if (toggleBtn)
    toggleBtn.setAttribute("aria-expanded", isCollapsed ? "false" : "true");
}
var sidebarHandlers = {
  onSelectView: (viewKey) => {
    switchView(viewKey);
  },
  onToggleSection: toggleSidebarSection,
  onCloseMobile: () => {
    closeMobileSidebar(true);
  },
  onOpenGenerator: () => {
    closeMobileSidebar(false);
    openGeneratorDialog();
  },
  onOpenTransfer: () => {
    closeMobileSidebar(false);
    openTransferDialog("export");
  },
  onOpenEmergency: () => {
    closeMobileSidebar(false);
    openEmergencyDialog();
  },
  onOpenSettings: () => {
    closeMobileSidebar(false);
    openSettingsDialog();
  },
  onOpenHelp: () => {
    closeMobileSidebar(false);
    els.helpDialog.showModal();
  }
};
function updateSidebarNavigation() {
  const state = getState();
  const res = renderSidebar({
    container: els.sidebar,
    state,
    handlers: sidebarHandlers
  });
  if (res) {
    els.folderDatalist.replaceChildren(...Array.from(res.folders.keys()).toSorted().map((f) => el("option", { value: f })));
    els.collectionDatalist.replaceChildren(...Array.from(res.collections.keys()).toSorted().map((c) => el("option", { value: c })));
  }
}
function viewDisplayName(view) {
  if (view === "all")
    return "All Items";
  if (view === "favorites")
    return "Favorites";
  if (view === "watchtower")
    return "Watchtower";
  if (view === "totp")
    return "2FA Codes";
  if (view === "wt:reused")
    return "Watchtower: Reused";
  if (view === "wt:weak")
    return "Watchtower: Weak";
  if (view === "wt:http")
    return "Watchtower: Unsecured HTTP";
  if (view === "wt:no2fa")
    return "Watchtower: Missing 2FA";
  if (view === "wt:passkey")
    return "Passkeys";
  if (view === "cat:logins")
    return "Logins";
  if (view === "cat:passkeys")
    return "Passkeys";
  if (view === "cat:notes")
    return "Secure Notes";
  if (view.startsWith("folder:"))
    return `Folder: ${view.slice(7)}`;
  if (view.startsWith("col:"))
    return `Collection: ${view.slice(4)}`;
  return "Vault";
}
function closeMobileSidebar(restoreFocus = false) {
  const wasOpen = els.sidebar.dataset.open === "true";
  els.sidebar.dataset.open = "false";
  els.openSidebarBtn.setAttribute("aria-expanded", "false");
  els.sidebarScrim.hidden = true;
  if (restoreFocus && wasOpen && els.openSidebarBtn.offsetParent !== null) {
    els.openSidebarBtn.focus();
  }
}
async function switchView(view, opts = {}) {
  setState({ activeView: view });
  closeMobileSidebar(false);
  updateSidebarNavigation();
  const isMobile = window.matchMedia("(max-width: 720px)").matches;
  const label = viewDisplayName(view);
  els.topbarViewTitle.textContent = label;
  els.searchQuery.placeholder = view === "totp" ? "Filter 2FA codes…" : view === "watchtower" ? "Search All Items…" : `Search ${label}…`;
  if (view === "watchtower") {
    els.workspaceMain.classList.add("is-full-detail");
    if (isMobile)
      els.workspaceMain.dataset.mobilePane = "detail";
    els.inspectorEmpty.hidden = true;
    els.inspectorCard.hidden = true;
    els.editorCard.hidden = true;
    clear(els.editorCard);
    els.totpView.hidden = true;
    els.watchtowerView.hidden = false;
    await loadWatchtower(false);
    return;
  }
  if (view === "totp") {
    els.workspaceMain.classList.add("is-full-detail");
    if (isMobile)
      els.workspaceMain.dataset.mobilePane = "detail";
    els.inspectorEmpty.hidden = true;
    els.inspectorCard.hidden = true;
    els.editorCard.hidden = true;
    clear(els.editorCard);
    els.watchtowerView.hidden = true;
    els.totpView.hidden = false;
    await loadTotpDashboard();
    return;
  }
  if (totpAllTimer) {
    clearInterval(totpAllTimer);
    totpAllTimer = null;
  }
  els.workspaceMain.classList.remove("is-full-detail");
  if (isMobile && !opts.preserveMobileDetail) {
    els.workspaceMain.dataset.mobilePane = "list";
  }
  els.watchtowerView.hidden = true;
  els.totpView.hidden = true;
  els.editorCard.hidden = true;
  clear(els.editorCard);
  if ((view === "cat:passkeys" || view.startsWith("wt:")) && !getState().auditCache) {
    await ensureAuditLoaded();
  }
  applyFilters();
  const { filteredEntries, selectedId } = getState();
  if (filteredEntries.length > 0) {
    if (!selectedId || !filteredEntries.some((e) => e.id === selectedId)) {
      await selectEntry(filteredEntries[0].id);
    } else {
      els.inspectorEmpty.hidden = true;
      els.inspectorCard.hidden = false;
    }
  } else {
    setState({ selectedId: null });
    renderInspector(null);
  }
}
function handleClearListFilter() {
  setState({ searchQuery: "" });
  if (getState().activeView !== "all") {
    switchView("all");
    return;
  }
  applyFilters();
}
var listHeaderRefs = initListHeader({
  container: els.listHeaderSlot,
  sortBy: getState().sortBy,
  onSortChange: (val) => {
    const nextSort = normalizeSortBy(val);
    saveSortBy(nextSort);
    setState({ sortBy: nextSort });
    applyFilters();
  },
  onClearFilter: handleClearListFilter
});
var itemListHandlers = {
  onSelect: (id) => {
    if (window.matchMedia("(max-width: 720px)").matches) {
      els.workspaceMain.dataset.mobilePane = "detail";
    }
    const { selectedId, inspectedEntry } = getState();
    if (selectedId === id && inspectedEntry?.id === id && els.editorCard.hidden && !els.inspectorCard.hidden) {
      return;
    }
    selectEntry(id);
  },
  onQuickCopy: (id) => {
    copySpecificEntryField(id, "password", null);
  },
  onNewItem: () => {
    openAddDialog(null);
  },
  onClearFilter: handleClearListFilter
};
function applyFilters() {
  const {
    allEntries,
    activeView,
    auditCache,
    searchQuery,
    favoriteIds,
    sortBy,
    modifiedTimestamps
  } = getState();
  const rawQuery = typeof searchQuery === "string" ? searchQuery : "";
  if (els.searchQuery.value !== rawQuery) {
    els.searchQuery.value = rawQuery;
  }
  const q = rawQuery.trim().toLowerCase();
  els.clearSearchBtn.hidden = !q;
  const favSet = new Set(favoriteIds || []);
  let list = allEntries.filter((e) => {
    if (activeView === "favorites") {
      if (!favSet.has(e.id) && (e.collection || "").toLowerCase() !== "favorites")
        return false;
    } else if (activeView === "wt:reused") {
      if (!auditCache?.itemsMap.get(e.id)?.reused)
        return false;
    } else if (activeView === "wt:weak") {
      const a = auditCache?.itemsMap.get(e.id);
      if (!a || !a.hasPassword || a.strengthScore >= 60)
        return false;
    } else if (activeView === "wt:http") {
      if (!auditCache?.itemsMap.get(e.id)?.insecureHttp)
        return false;
    } else if (activeView === "wt:no2fa") {
      if (!auditCache?.itemsMap.get(e.id)?.missingTwoFactor)
        return false;
    } else if (activeView === "wt:passkey") {
      if (!auditCache?.itemsMap.get(e.id)?.hasPasskey)
        return false;
    } else if (activeView === "cat:logins") {
      if (!e.username && !e.url)
        return false;
    } else if (activeView === "cat:notes") {
      if (e.username || e.url)
        return false;
    } else if (activeView === "cat:passkeys") {
      const a = auditCache?.itemsMap.get(e.id);
      if (!a || !a.hasPasskey)
        return false;
    } else if (activeView.startsWith("folder:")) {
      if (e.folder !== activeView.slice(7))
        return false;
    } else if (activeView.startsWith("col:")) {
      if (e.collection !== activeView.slice(4))
        return false;
    }
    if (!q)
      return true;
    return (e.title || "").toLowerCase().includes(q) || (e.username || "").toLowerCase().includes(q) || (e.url || "").toLowerCase().includes(q) || (e.folder || "").toLowerCase().includes(q) || (e.collection || "").toLowerCase().includes(q);
  });
  const activeSort = normalizeSortBy(sortBy);
  if (activeSort === "created") {
    list = list.toSorted((a, b) => b.id - a.id);
  } else if (activeSort === "updated") {
    const tsMap = modifiedTimestamps || {};
    list = list.toSorted((a, b) => {
      const ta = Number(tsMap[String(a.id)] || 0);
      const tb = Number(tsMap[String(b.id)] || 0);
      if (ta !== tb)
        return tb - ta;
      return b.id - a.id;
    });
  } else {
    list = list.toSorted((a, b) => (a.title || "").localeCompare(b.title || "") || a.id - b.id);
  }
  setState({ filteredEntries: list });
  updateListHeader(listHeaderRefs, {
    count: list.length,
    activeView,
    activeViewLabel: viewDisplayName(activeView),
    searchQuery: rawQuery,
    sortBy: activeSort
  });
  renderEntriesList();
}
function renderEntriesList() {
  const {
    filteredEntries,
    allEntries,
    selectedId,
    auditCache,
    favoriteIds,
    activeView,
    searchQuery
  } = getState();
  renderItemList({
    container: els.entriesList,
    filteredEntries,
    allEntriesCount: allEntries.length,
    selectedId,
    auditCache,
    favoriteIds,
    activeView,
    activeViewLabel: viewDisplayName(activeView),
    searchQuery,
    handlers: itemListHandlers
  });
}
function syncSelectedRowVisuals() {
  syncSelectedRow(els.entriesList, getState().selectedId);
}
async function refreshTotpForCurrent() {
  const { inspectedEntry, totpRefreshing } = getState();
  if (!inspectedEntry || !inspectedEntry.hasTotp || totpRefreshing || !activeInspector)
    return;
  setState({ totpRefreshing: true });
  const idAtReq = inspectedEntry.id;
  try {
    const data = await fetchEntryTotp(idAtReq);
    const current = getState().inspectedEntry;
    if (!current || current.id !== idAtReq || !activeInspector)
      return;
    const rem = Number(data.totpRemainingSec || 30);
    setState({ totpRemaining: rem });
    activeInspector.totpCode.textContent = formatTotpCode(data.totpCode);
    updateTotpCountdownUI(activeInspector, rem);
  } catch {} finally {
    setState({ totpRefreshing: false });
  }
}
function startTotpCountdown() {
  if (totpTickTimer) {
    clearInterval(totpTickTimer);
    totpTickTimer = null;
  }
  const { inspectedEntry } = getState();
  if (!inspectedEntry || !inspectedEntry.hasTotp || !activeInspector)
    return;
  totpTickTimer = setInterval(() => {
    const st = getState();
    if (!st.inspectedEntry || !st.inspectedEntry.hasTotp || !activeInspector)
      return;
    if (st.totpRemaining > 1) {
      const rem = st.totpRemaining - 1;
      setState({ totpRemaining: rem });
      updateTotpCountdownUI(activeInspector, rem);
    } else {
      setState({ totpRemaining: 0 });
      updateTotpCountdownUI(activeInspector, 0);
      refreshTotpForCurrent();
    }
  }, 1000);
}
function isEntryFavorite(entry, favoriteIds) {
  if (!entry)
    return false;
  const favSet = new Set(favoriteIds || []);
  return favSet.has(entry.id) || (entry.collection || "").toLowerCase() === "favorites";
}
async function toggleFavoriteEntry() {
  const entry = getState().inspectedEntry;
  if (!entry)
    return;
  const currentFavs = new Set(getState().favoriteIds || []);
  const wasColFav = (entry.collection || "").toLowerCase() === "favorites";
  if (wasColFav && !currentFavs.has(entry.id)) {
    showToast("Remove Collection 'Favorites' in Edit to unstar this item.", "info");
    return;
  }
  if (currentFavs.has(entry.id)) {
    currentFavs.delete(entry.id);
  } else {
    currentFavs.add(entry.id);
  }
  const nextIds = Array.from(currentFavs);
  saveFavoriteIds(nextIds);
  setState({ favoriteIds: nextIds });
  const nowFav = currentFavs.has(entry.id) || wasColFav;
  updateInspectorFavoriteUI(activeInspector, nowFav);
  applyFilters();
  if (getState().activeView === "favorites" && !nowFav) {
    const { filteredEntries } = getState();
    if (filteredEntries.length > 0)
      await selectEntry(filteredEntries[0].id);
    else
      renderInspector(null);
  }
}
async function toggleRevealTotpSecret() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasTotp || !activeInspector)
    return;
  const { totpSecret, revealTotpBtn } = activeInspector;
  if (!totpSecret.hidden) {
    if (totpHideTimer) {
      clearTimeout(totpHideTimer);
      totpHideTimer = null;
    }
    totpSecret.hidden = true;
    totpSecret.textContent = "";
    revealTotpBtn.setAttribute("aria-pressed", "false");
    revealTotpBtn.querySelector("span").textContent = "Secret";
    return;
  }
  try {
    const data = await revealEntryField(entry.id, "totpSpec");
    totpSecret.textContent = data.value || "";
    totpSecret.hidden = false;
    revealTotpBtn.setAttribute("aria-pressed", "true");
    revealTotpBtn.querySelector("span").textContent = "Hide";
    if (totpHideTimer)
      clearTimeout(totpHideTimer);
    totpHideTimer = setTimeout(() => {
      if (!activeInspector)
        return;
      activeInspector.totpSecret.hidden = true;
      activeInspector.totpSecret.textContent = "";
      activeInspector.revealTotpBtn.setAttribute("aria-pressed", "false");
      activeInspector.revealTotpBtn.querySelector("span").textContent = "Secret";
    }, 15000);
  } catch (err) {
    showToast(err.message, "error");
  }
}
async function toggleRevealNotes() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasNotes || !activeInspector)
    return;
  const { inspNotes, revealNotesBtn } = activeInspector;
  if (inspNotes.dataset.revealed === "1") {
    if (notesHideTimer) {
      clearTimeout(notesHideTimer);
      notesHideTimer = null;
    }
    inspNotes.textContent = "•••••••• (hidden)";
    inspNotes.dataset.revealed = "0";
    revealNotesBtn.setAttribute("aria-pressed", "false");
    revealNotesBtn.querySelector("span").textContent = "Reveal";
    return;
  }
  try {
    const data = await revealEntryField(entry.id, "notes");
    inspNotes.textContent = data.value || "";
    inspNotes.dataset.revealed = "1";
    revealNotesBtn.setAttribute("aria-pressed", "true");
    revealNotesBtn.querySelector("span").textContent = "Hide";
    if (notesHideTimer)
      clearTimeout(notesHideTimer);
    notesHideTimer = setTimeout(() => {
      if (!activeInspector)
        return;
      activeInspector.inspNotes.textContent = "•••••••• (hidden)";
      activeInspector.inspNotes.dataset.revealed = "0";
      activeInspector.revealNotesBtn.setAttribute("aria-pressed", "false");
      activeInspector.revealNotesBtn.querySelector("span").textContent = "Reveal";
    }, 15000);
  } catch (err) {
    showToast(err.message, "error");
  }
}
async function copyInspectorUrl(btn) {
  const entry = getState().inspectedEntry;
  if (!entry?.url)
    return;
  try {
    await navigator.clipboard.writeText(entry.url);
    if (btn)
      reportCopyButton(btn, true);
    showToast("Copied URL to clipboard.", "success");
  } catch {
    if (btn)
      reportCopyButton(btn, false);
    showToast("Clipboard permission denied for URL.", "error");
  }
}
var inspectorHandlers = {
  onBackMobile: () => {
    if (window.matchMedia("(max-width: 720px)").matches) {
      els.workspaceMain.dataset.mobilePane = "list";
    }
    const targetBtn = els.entriesList.querySelector('.entry-row[data-selected="true"] .entry-item-btn') || els.entriesList.querySelector(".entry-item-btn");
    if (targetBtn)
      targetBtn.focus();
  },
  onEdit: () => {
    openInPlaceEditor("edit");
  },
  onToggleFavorite: () => {
    toggleFavoriteEntry();
  },
  onDuplicate: () => {
    const entry = getState().inspectedEntry;
    if (entry)
      openInPlaceEditor("create", entry);
  },
  onDelete: () => {
    openDeleteDialog();
  },
  onCopyField: (field, btn) => {
    const entry = getState().inspectedEntry;
    if (entry)
      copySpecificEntryField(entry.id, field, btn);
  },
  onCopyUrl: (btn) => {
    copyInspectorUrl(btn);
  },
  onToggleRevealPw: () => {
    toggleRevealPassword();
  },
  onLargeType: () => {
    openLargeTypeModal();
  },
  onToggleTotpSecret: () => {
    toggleRevealTotpSecret();
  },
  onToggleNotes: () => {
    toggleRevealNotes();
  },
  onFilterView: (viewKey) => {
    switchView(viewKey);
  }
};
function renderInspector(entry) {
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  clearInspectorSecrets();
  els.editorCard.hidden = true;
  clear(els.editorCard);
  setState({ inspectedEntry: entry });
  if (!entry) {
    activeInspector = null;
    els.inspectorEmpty.hidden = false;
    els.inspectorCard.hidden = true;
    clear(els.inspectorCard);
    return;
  }
  els.inspectorEmpty.hidden = true;
  els.inspectorCard.hidden = false;
  const { favoriteIds, modifiedTimestamps } = getState();
  activeInspector = renderInspectorView({
    container: els.inspectorCard,
    entry,
    isFavorite: isEntryFavorite(entry, favoriteIds),
    modifiedAt: modifiedTimestamps?.[String(entry.id)] || null,
    handlers: inspectorHandlers
  });
  if (entry.hasTotp) {
    const rem = Number(entry.totpRemainingSec || 30);
    setState({ totpRemaining: rem });
    startTotpCountdown();
  }
}
var selectionSeq = 0;
async function selectEntry(id) {
  const seq = ++selectionSeq;
  setState({ selectedId: id });
  syncSelectedRowVisuals();
  els.editorCard.hidden = true;
  clear(els.editorCard);
  if (!id) {
    renderInspector(null);
    return;
  }
  try {
    const data = await fetchEntry(id);
    if (seq === selectionSeq && getState().selectedId === id) {
      renderInspector(data.entry);
    }
  } catch (err) {
    showToast(err.message, "error");
    if (err.status === 423) {
      await refreshState();
    }
  }
}
async function loadEntries(preserveSelection = true) {
  const data = await fetchEntries();
  const entries = Array.isArray(data.entries) ? data.entries : [];
  setState({ allEntries: entries });
  updateSidebarNavigation();
  applyFilters();
  const { selectedId, filteredEntries, activeView } = getState();
  if (preserveSelection && selectedId && filteredEntries.some((e) => e.id === selectedId)) {
    await selectEntry(selectedId);
  } else if (filteredEntries.length > 0 && activeView !== "watchtower" && activeView !== "totp") {
    await selectEntry(filteredEntries[0].id);
  } else {
    setState({ selectedId: null });
    renderInspector(null);
  }
  if (entries.length > 0 && !getState().auditCache) {
    ensureAuditLoaded(false).catch(() => {});
  }
}
async function toggleRevealPassword() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasPassword || !activeInspector)
    return;
  const { inspPassword, revealPwBtn } = activeInspector;
  if (inspPassword.dataset.revealed === "1") {
    if (pwHideTimer) {
      clearTimeout(pwHideTimer);
      pwHideTimer = null;
    }
    inspPassword.textContent = `${"•".repeat(Math.min(18, Math.max(8, entry.passwordLen || 12)))} (${entry.passwordLen} chars)`;
    inspPassword.dataset.revealed = "0";
    revealPwBtn.setAttribute("aria-pressed", "false");
    revealPwBtn.querySelector("span").textContent = "Reveal";
    return;
  }
  try {
    const data = await revealEntryField(entry.id, "password");
    renderColoredPassword(inspPassword, data.value || "");
    inspPassword.dataset.revealed = "1";
    revealPwBtn.setAttribute("aria-pressed", "true");
    revealPwBtn.querySelector("span").textContent = "Hide";
    if (pwHideTimer)
      clearTimeout(pwHideTimer);
    pwHideTimer = setTimeout(() => {
      const cur = getState().inspectedEntry;
      if (cur && activeInspector) {
        activeInspector.inspPassword.textContent = `${"•".repeat(Math.min(18, Math.max(8, cur.passwordLen || 12)))} (${cur.passwordLen} chars)`;
        activeInspector.inspPassword.dataset.revealed = "0";
        activeInspector.revealPwBtn.setAttribute("aria-pressed", "false");
        activeInspector.revealPwBtn.querySelector("span").textContent = "Reveal";
      }
    }, 15000);
  } catch (err) {
    showToast(err.message, "error");
  }
}
async function openLargeTypeModal() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasPassword)
    return;
  try {
    const data = await revealEntryField(entry.id, "password");
    const pw = data.value || "";
    clear(els.largeTypeGrid);
    let idx = 1;
    const cells = Array.from(pw, (ch) => {
      let cls = "lt-char pw-ch-sym";
      if (ch >= "0" && ch <= "9")
        cls = "lt-char pw-ch-dig";
      else if (/[\p{L}\s]/u.test(ch))
        cls = "lt-char pw-ch-let";
      return el("div", { className: "lt-cell" }, el("span", { className: cls }, ch === " " ? "␣" : ch), el("span", { className: "lt-idx" }, String(idx++)));
    });
    mount(els.largeTypeGrid, cells);
    els.largeTypeDialog.showModal();
    if (largeTypeHideTimer)
      clearTimeout(largeTypeHideTimer);
    largeTypeHideTimer = setTimeout(() => {
      if (els.largeTypeDialog.open)
        els.largeTypeDialog.close();
      clear(els.largeTypeGrid);
    }, 20000);
  } catch (err) {
    showToast(err.message, "error");
  }
}
els.largeTypeDialog.addEventListener("close", () => {
  if (largeTypeHideTimer) {
    clearTimeout(largeTypeHideTimer);
    largeTypeHideTimer = null;
  }
  clear(els.largeTypeGrid);
});
async function copySpecificEntryField(entryId, field, btn) {
  try {
    const res = await copyEntryField(entryId, field);
    if (btn)
      reportCopyButton(btn, true);
    startClipboardCountdown(30);
    showToast(res.message, "success", 30000, { clipboardSec: 30 });
  } catch (err) {
    if (btn)
      reportCopyButton(btn, false);
    showToast(err.message, "error");
    if (err.status === 423)
      await refreshState();
  }
}
async function ensureAuditLoaded(force = false) {
  const existing = getState().auditCache;
  if (existing && !force)
    return existing;
  if (auditInFlight && !force)
    return auditInFlight;
  const task = (async () => {
    const data = await fetchAudit();
    if (!getState().currentStatus?.unlocked)
      return null;
    const map = new Map;
    const items = Array.isArray(data.items) ? data.items : [];
    for (const it of items)
      map.set(it.id, it);
    const nextCache = { summary: data.summary, itemsMap: map, itemsList: items, elapsedUs: data.elapsedUs || 0 };
    setState({ auditCache: nextCache });
    updateSidebarNavigation();
    const { activeView } = getState();
    if (activeView !== "watchtower" && activeView !== "totp")
      renderEntriesList();
    return nextCache;
  })();
  auditInFlight = task;
  try {
    return await task;
  } finally {
    if (auditInFlight === task)
      auditInFlight = null;
  }
}
var watchtowerHandlers = {
  onRescan: () => {
    loadWatchtower(true);
  },
  onDrillDown: (category) => {
    if (category === "passkey") {
      switchView("cat:passkeys");
    } else {
      switchView(`wt:${category}`);
    }
  },
  onFilterTab: (tabKey) => {
    setState({ wtFilter: tabKey });
    for (const b of els.watchtowerView.querySelectorAll("[data-wt-tab]")) {
      b.setAttribute("aria-selected", b.dataset.wtTab === tabKey ? "true" : "false");
    }
    const { auditCache, allEntries } = getState();
    updateWatchtowerFindings({
      listContainer: byId("wt-findings-list"),
      auditCache,
      allEntries,
      wtFilter: tabKey,
      onInspectItem: (id) => {
        setState({ selectedId: id });
        if (window.matchMedia("(max-width: 720px)").matches) {
          els.workspaceMain.dataset.mobilePane = "detail";
        }
        switchView("all", { preserveMobileDetail: true });
      }
    });
  },
  onInspectItem: (id) => {
    setState({ selectedId: id });
    if (window.matchMedia("(max-width: 720px)").matches) {
      els.workspaceMain.dataset.mobilePane = "detail";
    }
    switchView("all", { preserveMobileDetail: true });
  }
};
async function loadWatchtower(force = false) {
  try {
    const data = await ensureAuditLoaded(force);
    const { allEntries, wtFilter } = getState();
    renderWatchtowerView({
      container: els.watchtowerView,
      auditCache: data,
      allEntries,
      wtFilter,
      handlers: watchtowerHandlers
    });
  } catch (err) {
    showToast(err.message, "error");
    if (err.status === 423)
      await refreshState();
  }
}
function renderCurrentTotpGrid() {
  const { totpAllItems, allEntries, searchQuery } = getState();
  els.clearSearchBtn.hidden = !(searchQuery || "").trim();
  const entryMetaMap = new Map((allEntries || []).map((e) => [e.id, e]));
  renderTotpGridView({
    container: els.totpView,
    items: totpAllItems,
    entryMetaMap,
    searchQuery,
    handlers: {
      onRefresh: () => {
        loadTotpDashboard();
      },
      onCopyCode: (id, cardEl) => {
        flashTotpCardCopied(cardEl);
        copySpecificEntryField(id, "totp", null);
      },
      onInspectItem: (id) => {
        setState({ selectedId: id });
        if (window.matchMedia("(max-width: 720px)").matches) {
          els.workspaceMain.dataset.mobilePane = "detail";
        }
        switchView("all", { preserveMobileDetail: true });
      },
      onClearSearch: () => {
        setState({ searchQuery: "" });
        els.searchQuery.value = "";
        renderCurrentTotpGrid();
        els.searchQuery.focus();
      }
    }
  });
}
async function loadTotpDashboard() {
  if (totpAllTimer) {
    clearInterval(totpAllTimer);
    totpAllTimer = null;
  }
  try {
    const data = await fetchAllTotp();
    setState({ totpAllItems: Array.isArray(data.items) ? data.items : [] });
    renderCurrentTotpGrid();
    totpAllTimer = setInterval(() => {
      const st = getState();
      if (st.activeView !== "totp" || els.vaultShell.hidden)
        return;
      let needReload = false;
      for (const item of st.totpAllItems) {
        if (item.totpRemainingSec > 1) {
          item.totpRemainingSec -= 1;
        } else {
          needReload = true;
        }
      }
      if (needReload) {
        loadTotpDashboard();
        return;
      }
      updateTotpGridTimers(byId("totp-grid"), st.totpAllItems);
    }, 1000);
  } catch (err) {
    showToast(err.message, "error");
    if (err.status === 423)
      await refreshState();
  }
}
function toggleThemeFromQuickAccess() {
  const cur = getState().theme;
  const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const isDarkNow = cur === "dark" || cur === "system" && sysDark;
  const next = isDarkNow ? "light" : "dark";
  applyThemePreference(next);
  showToast(`Switched to ${next === "dark" ? "Dark" : "Light"} theme.`, "info", 2600);
}
var quickAccess = initQuickAccess({
  dialog: els.paletteDialog,
  getState,
  onInspectEntry: (id) => {
    setState({ selectedId: id });
    if (window.matchMedia("(max-width: 720px)").matches) {
      els.workspaceMain.dataset.mobilePane = "detail";
    }
    switchView("all", { preserveMobileDetail: true });
  },
  onCopyPassword: (id) => {
    copySpecificEntryField(id, "password", null);
  },
  onCopyTotp: (id) => {
    copySpecificEntryField(id, "totp", null);
  },
  onRunAction: (actionId) => {
    switch (actionId) {
      case "act:new-login":
        openAddDialog(null, "login");
        break;
      case "act:new-note":
        openAddDialog(null, "note");
        break;
      case "act:gen":
        openGeneratorDialog();
        break;
      case "act:watchtower":
        switchView("watchtower");
        break;
      case "act:totp":
        switchView("totp");
        break;
      case "act:lock":
        lockVaultNow();
        break;
      case "act:theme":
        toggleThemeFromQuickAccess();
        break;
      case "act:favorites":
        switchView("favorites");
        break;
      case "act:xfer":
        openTransferDialog("export");
        break;
      case "act:emerg":
        openEmergencyDialog();
        break;
      case "act:settings":
        openSettingsDialog();
        break;
      default:
        break;
    }
  }
});
function openPalette() {
  if (els.vaultShell.hidden || !quickAccess)
    return;
  quickAccess.open();
}
var lockScreenRefs = renderLockScreen({
  container: els.gateShell,
  handlers: {
    onAuthenticate: async (token) => {
      await authenticateToken(token);
      showToast("Session authenticated.", "success");
      await refreshState();
    },
    onCreateVault: async (password) => {
      await createVault(password);
      showToast("Vault created and unlocked.", "success");
      await refreshState();
    },
    onUnlockVault: async (password) => {
      const data = await unlockVault(password);
      setState({ allEntries: Array.isArray(data.entries) ? data.entries : [] });
      await refreshState();
    },
    onRecoverVault: async (shares, newPassword) => {
      const res = await recoverVault(shares, newPassword);
      showToast(`Recovered via '${res.matchedSlotLabel || "keyslot"}' & reset master password.`, "success");
      await refreshState();
    }
  }
});
var pendingLaunchView = null;
var pendingLaunchAction = null;
function showGateView(which) {
  els.gateShell.hidden = which === "vault";
  els.vaultShell.hidden = which !== "vault";
  lockScreenRefs.authSection.hidden = which !== "auth";
  lockScreenRefs.createSection.hidden = which !== "create";
  lockScreenRefs.unlockSection.hidden = which !== "unlock";
  if (which === "unlock") {
    lockScreenRefs.recoverPanel.hidden = true;
    lockScreenRefs.openRecoverBtn.setAttribute("aria-expanded", "false");
    lockScreenRefs.recoverError.hidden = true;
    lockScreenRefs.unlockError.hidden = true;
  }
  if (which === "vault") {
    startIdleTimer();
  } else {
    stopIdleTimer();
  }
}
async function refreshState() {
  try {
    const st = await fetchStatus();
    setState({ currentStatus: st });
    els.autoLockToggle.checked = Boolean(st.autoLockOnExit);
    if (!st.initialized) {
      clearAllInMemorySecrets();
      lockScreenRefs.createVaultPath.textContent = st.vaultPath || "default";
      showGateView("create");
      lockScreenRefs.createPassword.focus();
      return;
    }
    if (st.unlocked) {
      showGateView("vault");
      updateSidebarNavigation();
      await loadEntries(true);
      if (pendingLaunchView) {
        const nextView = pendingLaunchView;
        pendingLaunchView = null;
        await switchView(nextView);
      }
      if (pendingLaunchAction) {
        const nextAct = pendingLaunchAction;
        pendingLaunchAction = null;
        if (nextAct === "generate")
          openGeneratorDialog();
        else if (nextAct === "new-login")
          openAddDialog(null, "login");
        else if (nextAct === "new-note")
          openAddDialog(null, "note");
      }
    } else {
      clearAllInMemorySecrets();
      lockScreenRefs.unlockAgentBadge.dataset.state = "locked";
      lockScreenRefs.unlockAgentBadge.textContent = st.agentRunning ? "Agent Running · Vault Locked" : "Agent Stopped";
      lockScreenRefs.unlockVaultPath.textContent = st.vaultPath || "default";
      showGateView("unlock");
      lockScreenRefs.masterPassword.focus();
    }
  } catch (err) {
    if (err.status === 401) {
      clearAllInMemorySecrets();
      showGateView("auth");
      lockScreenRefs.webTokenInput.focus();
    } else {
      showToast(err.message, "error");
    }
  }
}
async function lockVaultNow(toastMsg = "Vault locked and agent DEK wiped.") {
  if (getState().lockingInProgress)
    return;
  setState({ lockingInProgress: true });
  try {
    for (const dlg of document.querySelectorAll("dialog[open]"))
      dlg.close();
    await lockVault();
    clearAllInMemorySecrets();
    showToast(toastMsg, "success");
    await refreshState();
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    setState({ lockingInProgress: false });
  }
}
function updateNotesByteCount() {
  const bytes = new TextEncoder().encode(els.entryNotes.value || "").length;
  els.notesByteCount.textContent = `(${bytes} / 511 bytes, single-line)`;
}
function updateEntryStrengthBar() {
  const s = estimatePasswordStrength(els.entryPassword.value);
  els.entryStrengthBar.style.setProperty("--pw-pct", `${s.pct}%`);
  els.entryStrengthBar.style.setProperty("--pw-bar-color", s.color);
}
function openAddDialog(prefill = null, createKind = null) {
  const { activeView } = getState();
  if (prefill) {
    els.entryDialogTitle.textContent = "Duplicate Item";
  } else if (createKind === "note") {
    els.entryDialogTitle.textContent = "New Secure Note";
  } else if (createKind === "login") {
    els.entryDialogTitle.textContent = "New Login";
  } else {
    els.entryDialogTitle.textContent = "New Vault Item";
  }
  els.entryIdHidden.value = "";
  els.entryForm.reset();
  els.entryPwModeRow.hidden = true;
  els.entryTotpModeRow.hidden = true;
  els.entryPasskeyPreserveNote.hidden = true;
  els.entryPassword.disabled = false;
  els.entryGenToggleBtn.disabled = false;
  els.entryInlineGen.hidden = true;
  els.entryPassword.placeholder = "Enter or generate a strong password";
  els.entryPassword.type = "password";
  els.entryPwToggleBtn.textContent = "Show";
  els.entryPwToggleBtn.setAttribute("aria-pressed", "false");
  els.entryTotp.disabled = false;
  els.entryFormError.hidden = true;
  els.entryTitle.placeholder = createKind === "note" ? "e.g. Recovery Codes or Wi-Fi Key" : "e.g. GitHub Personal";
  if (prefill) {
    els.entryTitle.value = `${prefill.title || "Entry"} (Copy)`;
    els.entryUsername.value = prefill.username || "";
    els.entryUrl.value = prefill.url || "";
    els.entryFolder.value = prefill.folder || "";
    els.entryCollection.value = prefill.collection || "";
  } else if (activeView.startsWith("folder:")) {
    els.entryFolder.value = activeView.slice(7);
  } else if (activeView.startsWith("col:")) {
    els.entryCollection.value = activeView.slice(4);
  }
  updateNotesByteCount();
  updateEntryStrengthBar();
  syncSliderVisual(els.inlineGenLen);
  els.entryDialog.showModal();
  if (createKind === "note") {
    els.entryTitle.focus();
  } else {
    els.entryTitle.focus();
  }
}
async function saveInPlaceEditor(payload) {
  if (payload.mode === "create") {
    const res = await createEntry({
      title: payload.title,
      username: payload.username,
      url: payload.url,
      folder: payload.folder,
      collection: payload.collection,
      password: payload.password,
      notes: payload.notes,
      totp: payload.totp
    });
    recordEntryModified(res.id);
    setState({ auditCache: null, selectedId: Number(res.id) });
    els.editorCard.hidden = true;
    clear(els.editorCard);
    await loadEntries(true);
    showToast(`Saved item #${res.id}.`, "success");
    return;
  }
  await updateEntry(payload.id, {
    title: payload.title,
    username: payload.username,
    url: payload.url,
    folder: payload.folder,
    collection: payload.collection,
    passwordMode: payload.passwordMode,
    password: payload.password,
    notes: payload.notes,
    totpMode: payload.totpMode,
    totp: payload.totp
  });
  recordEntryModified(payload.id);
  setState({ auditCache: null });
  els.editorCard.hidden = true;
  clear(els.editorCard);
  await loadEntries(true);
  showToast(`Updated item #${payload.id}.`, "success");
}
function cancelInPlaceEdit() {
  if (!els.editorCard || els.editorCard.hidden)
    return;
  els.editorCard.hidden = true;
  clear(els.editorCard);
  renderInspector(getState().inspectedEntry);
  const editBtn = byId("edit-entry-btn");
  if (editBtn)
    editBtn.focus();
}
async function openInPlaceEditor(mode = "edit", sourceEntry = null) {
  const seq = ++selectionSeq;
  const entry = mode === "edit" ? sourceEntry || getState().inspectedEntry : sourceEntry;
  if (mode === "edit" && !entry)
    return;
  let existingNotes = "";
  if (mode === "edit" && entry?.hasNotes) {
    try {
      const res = await revealEntryField(entry.id, "notes");
      if (seq !== selectionSeq)
        return;
      existingNotes = res.value || "";
    } catch (err) {
      showToast(err.message, "error");
      return;
    }
  }
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  clearInspectorSecrets();
  els.inspectorEmpty.hidden = true;
  els.inspectorCard.hidden = true;
  els.editorCard.hidden = false;
  if (window.matchMedia("(max-width: 720px)").matches) {
    els.workspaceMain.dataset.mobilePane = "detail";
  }
  const refs = renderInPlaceEditor({
    container: els.editorCard,
    mode,
    entry,
    existingNotes,
    onSave: saveInPlaceEditor,
    onCancel: cancelInPlaceEdit,
    onGenerateSecret: (payload) => generateSecret(payload)
  });
  if (refs?.titleInput)
    refs.titleInput.focus();
}
function openDeleteDialog() {
  const entry = getState().inspectedEntry;
  if (!entry)
    return;
  els.deleteEntryName.textContent = entry.title || `#${entry.id}`;
  els.deleteDialog.showModal();
}
async function runGeneratorPreview(mode = getState().genMode) {
  const payload = { mode, copy: false };
  if (mode === "password") {
    payload.length = Number(els.genPwLen.value) || 24;
    payload.upper = els.genOptUpper.checked;
    payload.lower = els.genOptLower.checked;
    payload.digits = els.genOptDigits.checked;
    payload.symbols = els.genOptSymbols.checked;
    payload.noAmbiguous = els.genOptNoambig.checked;
  } else if (mode === "passphrase") {
    payload.words = Number(els.genPpWords.value) || 5;
    payload.separator = els.genPpSep.value || "-";
    payload.capitalize = els.genPpCap.checked;
    payload.includeNumber = els.genPpNum.checked;
  } else {
    payload.length = Number(els.genPinLen.value) || 6;
  }
  try {
    const res = await generateSecret(payload);
    const secret = res.password || "";
    const curHist = getState().genHistory;
    const nextHist = secret && curHist[0] !== secret ? [secret, ...curHist].slice(0, 8) : curHist;
    setState({ currentGenerated: secret, genHistory: nextHist });
    renderColoredPassword(els.genColoredOutput, secret);
    els.genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${(res.strengthTier || "strong").toUpperCase()}`;
    els.genEntropyPill.dataset.tier = res.strengthTier || "strong";
    els.genLatencyPill.textContent = `C11 CSPRNG · ${((res.elapsedUs || 0) / 1000).toFixed(2)} ms`;
    renderGenHistory();
  } catch (err) {
    showToast(err.message, "error");
  }
}
function renderGenHistory() {
  const { genHistory } = getState();
  clear(els.genHistoryList);
  const items = genHistory.map((item) => el("li", { className: "gen-history-item" }, el("code", null, item), el("button", {
    type: "button",
    className: "btn btn-subtle btn-sm",
    onClick: async () => {
      try {
        await navigator.clipboard.writeText(item);
        showToast("Copied historical secret to clipboard.", "success");
      } catch {
        showToast("Clipboard permission denied.", "error");
      }
    }
  }, "Copy")));
  mount(els.genHistoryList, items);
}
function openGeneratorDialog() {
  syncSliderVisual(els.genPwLen);
  syncSliderVisual(els.genPpWords);
  syncSliderVisual(els.genPinLen);
  els.genDialog.showModal();
  runGeneratorPreview();
}
function syncExportFormatUI() {
  const fmt = els.exportFormat.value;
  const isEncrypted = ["lockfast", "bitwarden-enc-json", "bitwarden-org-enc-json", "proton-pgp", "proton-pgp-zip"].includes(fmt);
  els.exportPwField.hidden = !isEncrypted;
  els.exportPassword.required = isEncrypted;
  els.exportPlaintextWarn.hidden = isEncrypted;
  els.exportError.hidden = true;
}
function openTransferDialog(tab = "export") {
  for (const btn of els.transferDialog.querySelectorAll("[data-xfer-tab]")) {
    btn.setAttribute("aria-selected", btn.dataset.xferTab === tab ? "true" : "false");
  }
  els.exportForm.hidden = tab !== "export";
  els.importForm.hidden = tab !== "import";
  els.exportError.hidden = true;
  els.importError.hidden = true;
  els.importResult.hidden = true;
  syncExportFormatUI();
  els.transferDialog.showModal();
}
async function refreshKeyslotsTable() {
  clear(els.keyslotsTbody);
  try {
    const data = await fetchKeyslots();
    const slots = Array.isArray(data.keyslots) ? data.keyslots : [];
    if (slots.length === 0) {
      mount(els.keyslotsTbody, el("tr", null, el("td", { colSpan: 5, className: "muted" }, "No emergency keyslots enrolled yet.")));
      return;
    }
    const rows = slots.map((s) => el("tr", null, el("td", null, `#${s.id}`), el("td", null, s.label || "—"), el("td", null, s.type === 1 ? "1-of-1 Recovery Key" : `${s.threshold}-of-${s.shares} Shamir`), el("td", null, s.createdAt ? new Date(Number(s.createdAt) * 1000).toLocaleDateString() : "—"), el("td", null, el("button", {
      type: "button",
      className: "btn btn-danger-ghost btn-sm",
      onClick: async () => {
        try {
          await revokeKeyslot(s.id);
          await refreshKeyslotsTable();
          showToast(`Revoked keyslot #${s.id}.`, "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      }
    }, "Revoke"))));
    mount(els.keyslotsTbody, rows);
  } catch (err) {
    mount(els.keyslotsTbody, el("tr", null, el("td", { colSpan: 5, className: "form-error" }, err.message)));
  }
}
function openEmergencyDialog() {
  els.ksGeneratedBox.hidden = true;
  clear(els.ksSecretsList);
  els.emergencyDialog.showModal();
  refreshKeyslotsTable();
}
function openSettingsDialog() {
  const { currentStatus, idleLimitSec } = getState();
  els.idleLockSelect.value = String(idleLimitSec);
  els.masterForm.reset();
  els.masterFormError.hidden = true;
  const st = currentStatus || {};
  const rows = [
    ["Lockfast Core", st.version || "C11"],
    ["Vault Database", st.vaultPath || "default"],
    ["Agent Daemon PID", st.agentRunning ? String(st.agentPid || "active") : "Stopped"],
    ["Agent Cache", `${st.cachedVaults || 0} vault(s) · ${st.agentIdleTimeoutSec || 900}s idle / ${st.agentMaxTtlSec || 3600}s max`],
    ["Clipboard Backend", st.clipboardAvailable ? "Wayland/X11 native (30s auto-clear)" : "Unavailable"],
    ["C11 Last Latency", els.c11LatencyText.textContent]
  ];
  clear(els.engineDiagGrid);
  mount(els.engineDiagGrid, rows.map(([k, v]) => el("div", { className: "pk-item" }, el("dt", null, k), el("dd", null, v))));
  els.settingsDialog.showModal();
}
for (const btn of document.querySelectorAll("[data-close-dialog]")) {
  btn.addEventListener("click", () => {
    const dlg = byId(btn.dataset.closeDialog);
    if (dlg)
      dlg.close();
  });
}
els.openSidebarBtn.addEventListener("click", () => {
  els.sidebar.dataset.open = "true";
  els.openSidebarBtn.setAttribute("aria-expanded", "true");
  els.sidebarScrim.hidden = false;
  const closeBtn = byId("close-sidebar-btn");
  if (closeBtn)
    closeBtn.focus();
});
els.sidebarScrim.addEventListener("click", () => {
  closeMobileSidebar(true);
});
els.lockBtn.addEventListener("click", () => {
  lockVaultNow();
});
els.openPaletteBtn.addEventListener("click", openPalette);
els.addEntryBtn.addEventListener("click", () => openAddDialog(null));
if (els.addTypeMenu && els.addMenuTrigger) {
  els.addTypeMenu.addEventListener("toggle", (e) => {
    const isOpen = e.newState === "open";
    els.addMenuTrigger.setAttribute("aria-expanded", isOpen ? "true" : "false");
  });
  els.addTypeMenu.addEventListener("click", (e) => {
    const btn = e.target.closest(".add-type-option[data-create-kind]");
    if (!btn)
      return;
    if (typeof els.addTypeMenu.hidePopover === "function") {
      els.addTypeMenu.hidePopover();
    }
    openAddDialog(null, btn.dataset.createKind);
  });
}
els.clearClipboardBtn.addEventListener("click", () => {
  clearClipboardNow();
});
els.searchForm.addEventListener("submit", (e) => e.preventDefault());
els.searchQuery.addEventListener("input", () => {
  const q = els.searchQuery.value;
  setState({ searchQuery: q });
  const { activeView } = getState();
  if (activeView === "totp") {
    renderCurrentTotpGrid();
    return;
  }
  if (q.trim() && activeView === "watchtower") {
    switchView("all");
    return;
  }
  applyFilters();
});
els.clearSearchBtn.addEventListener("click", () => {
  setState({ searchQuery: "" });
  if (getState().activeView === "totp") {
    els.searchQuery.value = "";
    renderCurrentTotpGrid();
  } else {
    applyFilters();
  }
  els.searchQuery.focus();
});
if (els.listPane && els.listHeaderSlot) {
  els.listPane.addEventListener("scroll", () => {
    els.listHeaderSlot.classList.toggle("is-stuck", els.listPane.scrollTop > 2);
  }, { passive: true });
}
if (els.detailPane) {
  els.detailPane.addEventListener("scroll", () => {
    els.detailPane.classList.toggle("is-scrolled", els.detailPane.scrollTop > 2);
  }, { passive: true });
}
for (const radio of els.entryForm.querySelectorAll('input[name="pw-mode"]')) {
  radio.addEventListener("change", () => {
    const mode = els.entryForm.querySelector('input[name="pw-mode"]:checked').value;
    const enable = mode === "set";
    els.entryPassword.disabled = !enable;
    els.entryGenToggleBtn.disabled = !enable;
    if (!enable) {
      els.entryPassword.value = "";
      els.entryInlineGen.hidden = true;
    }
    updateEntryStrengthBar();
  });
}
for (const radio of els.entryForm.querySelectorAll('input[name="totp-mode"]')) {
  radio.addEventListener("change", () => {
    const mode = els.entryForm.querySelector('input[name="totp-mode"]:checked').value;
    const enable = mode === "set";
    els.entryTotp.disabled = !enable;
    if (!enable)
      els.entryTotp.value = "";
  });
}
els.entryPwToggleBtn.addEventListener("click", () => {
  const showing = els.entryPassword.type === "text";
  els.entryPassword.type = showing ? "password" : "text";
  els.entryPwToggleBtn.textContent = showing ? "Show" : "Hide";
  els.entryPwToggleBtn.setAttribute("aria-pressed", showing ? "false" : "true");
});
els.entryPassword.addEventListener("input", updateEntryStrengthBar);
els.entryNotes.addEventListener("input", updateNotesByteCount);
els.entryGenToggleBtn.addEventListener("click", () => {
  els.entryInlineGen.hidden = !els.entryInlineGen.hidden;
  if (!els.entryInlineGen.hidden) {
    syncSliderVisual(els.inlineGenLen);
  }
});
els.inlineGenLen.addEventListener("input", () => {
  els.inlineGenLenVal.textContent = els.inlineGenLen.value;
  syncSliderVisual(els.inlineGenLen);
});
async function fillInlineGenerated(mode) {
  try {
    const body = mode === "passphrase" ? { mode: "passphrase", words: 4, separator: "-", capitalize: true, includeNumber: true, copy: false } : { mode: "password", length: Number(els.inlineGenLen.value) || 24, copy: false };
    const res = await generateSecret(body);
    els.entryPassword.value = res.password || "";
    els.entryPassword.type = "text";
    els.entryPwToggleBtn.textContent = "Hide";
    els.entryPwToggleBtn.setAttribute("aria-pressed", "true");
    updateEntryStrengthBar();
  } catch (err) {
    els.entryFormError.textContent = err.message;
    els.entryFormError.hidden = false;
  }
}
els.inlineGenRefreshBtn.addEventListener("click", () => {
  fillInlineGenerated("password");
});
els.inlineGenPassphraseBtn.addEventListener("click", () => {
  fillInlineGenerated("passphrase");
});
els.entryForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.entryFormError.hidden = true;
  const editId = els.entryIdHidden.value;
  els.entrySaveBtn.disabled = true;
  try {
    if (!editId) {
      const res = await createEntry({
        title: els.entryTitle.value.trim(),
        username: els.entryUsername.value.trim(),
        url: els.entryUrl.value.trim(),
        folder: els.entryFolder.value.trim(),
        collection: els.entryCollection.value.trim(),
        password: els.entryPassword.value,
        notes: els.entryNotes.value.trim(),
        totp: els.entryTotp.value.trim()
      });
      recordEntryModified(res.id);
      setState({ auditCache: null, selectedId: Number(res.id) });
      els.entryDialog.close();
      await loadEntries(true);
      showToast(`Saved item #${res.id}.`, "success");
    } else {
      const pwMode = els.entryForm.querySelector('input[name="pw-mode"]:checked').value;
      const totpMode = els.entryForm.querySelector('input[name="totp-mode"]:checked').value;
      await updateEntry(editId, {
        title: els.entryTitle.value.trim(),
        username: els.entryUsername.value.trim(),
        url: els.entryUrl.value.trim(),
        folder: els.entryFolder.value.trim(),
        collection: els.entryCollection.value.trim(),
        passwordMode: pwMode,
        password: pwMode === "set" ? els.entryPassword.value : "",
        notes: els.entryNotes.value.trim(),
        totpMode,
        totp: totpMode === "set" ? els.entryTotp.value.trim() : ""
      });
      recordEntryModified(editId);
      setState({ auditCache: null });
      els.entryDialog.close();
      await loadEntries(true);
      showToast(`Updated item #${editId}.`, "success");
    }
  } catch (err) {
    els.entryFormError.textContent = err.message;
    els.entryFormError.hidden = false;
  } finally {
    els.entrySaveBtn.disabled = false;
  }
});
els.confirmDeleteBtn.addEventListener("click", async () => {
  const entry = getState().inspectedEntry;
  if (!entry)
    return;
  const id = entry.id;
  els.confirmDeleteBtn.disabled = true;
  try {
    await deleteEntry(id);
    setState({ auditCache: null, selectedId: null });
    els.deleteDialog.close();
    await loadEntries(false);
    showToast(`Deleted item #${id}.`, "success");
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    els.confirmDeleteBtn.disabled = false;
  }
});
for (const tabBtn of els.genDialog.querySelectorAll("[data-gen-mode]")) {
  tabBtn.addEventListener("click", () => {
    const mode = tabBtn.dataset.genMode;
    setState({ genMode: mode });
    for (const b of els.genDialog.querySelectorAll("[data-gen-mode]")) {
      b.setAttribute("aria-selected", b === tabBtn ? "true" : "false");
    }
    els.genOptsPassword.hidden = mode !== "password";
    els.genOptsPassphrase.hidden = mode !== "passphrase";
    els.genOptsPin.hidden = mode !== "pin";
    runGeneratorPreview(mode);
  });
}
els.genPwLen.addEventListener("input", () => {
  els.genPwLenVal.textContent = els.genPwLen.value;
  syncSliderVisual(els.genPwLen);
  runGeneratorPreview("password");
});
els.genPpWords.addEventListener("input", () => {
  els.genPpWordsVal.textContent = els.genPpWords.value;
  syncSliderVisual(els.genPpWords);
  runGeneratorPreview("passphrase");
});
els.genPinLen.addEventListener("input", () => {
  els.genPinLenVal.textContent = els.genPinLen.value;
  syncSliderVisual(els.genPinLen);
  runGeneratorPreview("pin");
});
for (const ctrl of [
  els.genOptUpper,
  els.genOptLower,
  els.genOptDigits,
  els.genOptSymbols,
  els.genOptNoambig,
  els.genPpSep,
  els.genPpCap,
  els.genPpNum
]) {
  ctrl.addEventListener("change", () => {
    runGeneratorPreview();
  });
}
els.genRegenerateBtn.addEventListener("click", () => {
  runGeneratorPreview();
});
els.genCopyBtn.addEventListener("click", async () => {
  const { genMode, currentGenerated } = getState();
  const payload = { mode: genMode, copy: true };
  if (genMode === "password") {
    payload.length = Number(els.genPwLen.value) || 24;
    payload.upper = els.genOptUpper.checked;
    payload.lower = els.genOptLower.checked;
    payload.digits = els.genOptDigits.checked;
    payload.symbols = els.genOptSymbols.checked;
    payload.noAmbiguous = els.genOptNoambig.checked;
  } else if (genMode === "passphrase") {
    payload.words = Number(els.genPpWords.value) || 5;
    payload.separator = els.genPpSep.value || "-";
    payload.capitalize = els.genPpCap.checked;
    payload.includeNumber = els.genPpNum.checked;
  } else {
    payload.length = Number(els.genPinLen.value) || 6;
  }
  try {
    const res = await generateSecret(payload);
    els.genDialog.close();
    startClipboardCountdown(30);
    showToast(res.message, "success");
  } catch (err) {
    if (currentGenerated) {
      try {
        await navigator.clipboard.writeText(currentGenerated);
        els.genDialog.close();
        showToast("Copied generated secret to browser clipboard.", "success");
        return;
      } catch {}
    }
    showToast(err.message, "error");
  }
});
for (const tabBtn of els.transferDialog.querySelectorAll("[data-xfer-tab]")) {
  tabBtn.addEventListener("click", () => {
    openTransferDialog(tabBtn.dataset.xferTab);
  });
}
els.exportFormat.addEventListener("change", syncExportFormatUI);
els.exportForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.exportError.hidden = true;
  els.exportSubmitBtn.disabled = true;
  try {
    const format = els.exportFormat.value;
    const password = els.exportPwField.hidden ? "" : els.exportPassword.value;
    const { blob, filename, exportedCount } = await exportVault(format, password);
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    els.exportPassword.value = "";
    els.transferDialog.close();
    showToast(`Exported ${exportedCount} items to ${filename}.`, "success");
  } catch (err) {
    els.exportError.textContent = err.message;
    els.exportError.hidden = false;
  } finally {
    els.exportSubmitBtn.disabled = false;
  }
});
els.importForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.importError.hidden = true;
  els.importResult.hidden = true;
  const file = els.importFile.files?.[0];
  if (!file) {
    els.importError.textContent = "Select a file to import.";
    els.importError.hidden = false;
    return;
  }
  els.importSubmitBtn.disabled = true;
  try {
    const formData = new FormData;
    formData.append("file", file);
    formData.append("format", els.importFormat.value);
    if (els.importPassword.value) {
      formData.append("password", els.importPassword.value);
    }
    const data = await importVault(formData);
    els.importPassword.value = "";
    els.importFile.value = "";
    setState({ auditCache: null });
    els.importResult.textContent = `Imported ${data.imported || 0} entries (${data.skipped || 0} skipped) using ${data.format}.`;
    els.importResult.hidden = false;
    await loadEntries(true);
    showToast(`Imported ${data.imported || 0} items.`, "success");
  } catch (err) {
    if (err.payload?.needsPassword) {
      els.importError.textContent = `Detected encrypted ${err.payload.detectedFormat}. Enter the archive passphrase above and click Import again.`;
      els.importError.hidden = false;
      els.importPassword.focus();
    } else {
      els.importError.textContent = err.message;
      els.importError.hidden = false;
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
  let threshold = 2;
  let shares = 3;
  const val = els.ksScheme.value;
  if (val === "1-1") {
    threshold = 1;
    shares = 1;
  } else if (val === "3-5") {
    threshold = 3;
    shares = 5;
  } else if (val === "custom") {
    threshold = Number(els.ksThreshold.value);
    shares = Number(els.ksShares.value);
  }
  els.ksCreateBtn.disabled = true;
  try {
    const res = await createKeyslot({
      threshold,
      shares,
      label: els.ksLabel.value.trim()
    });
    els.ksLabel.value = "";
    els.ksGeneratedTitle.textContent = `${res.label} (${res.threshold}-of-${res.shares})`;
    const secrets = Array.isArray(res.secrets) ? res.secrets : [];
    clear(els.ksSecretsList);
    mount(els.ksSecretsList, secrets.map((sec, i) => {
      const cpBtn = el("button", {
        type: "button",
        className: "btn btn-subtle btn-sm",
        onClick: async () => {
          try {
            await navigator.clipboard.writeText(sec);
            cpBtn.textContent = "Copied";
          } catch {}
        }
      }, "Copy");
      return el("div", { className: "share-card-row" }, el("strong", null, secrets.length === 1 ? "Key:" : `#${i + 1}:`), el("code", null, sec), cpBtn);
    }));
    els.printKitMeta.textContent = `Kit: ${res.label} · Scheme: ${res.threshold}-of-${res.shares} · Generated: ${new Date().toISOString()}`;
    els.printKitShares.replaceChildren(...secrets.map((sec) => el("li", null, sec)));
    els.ksGeneratedBox.hidden = false;
    await refreshKeyslotsTable();
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    els.ksCreateBtn.disabled = false;
  }
});
els.ksPrintBtn.addEventListener("click", () => {
  window.print();
});
els.rotateDekForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.rotateDekBtn.disabled = true;
  try {
    await rotateDek(els.rotateDekPw.value);
    els.rotateDekPw.value = "";
    els.ksGeneratedBox.hidden = true;
    clear(els.ksSecretsList);
    await refreshKeyslotsTable();
    showToast("Rotated vault DEK, re-encrypted all entries, and revoked old keyslots.", "success");
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    els.rotateDekBtn.disabled = false;
  }
});
for (const btn of document.querySelectorAll(".theme-opt")) {
  btn.addEventListener("click", () => {
    applyThemePreference(btn.dataset.themeVal);
  });
}
els.autoLockToggle.addEventListener("change", async () => {
  try {
    await updateSettings({ autoLockOnExit: els.autoLockToggle.checked });
  } catch (err) {
    showToast(err.message, "error");
  }
});
els.idleLockSelect.addEventListener("change", () => {
  const nextLimit = Number(els.idleLockSelect.value) || 0;
  setState({ idleLimitSec: nextLimit });
  saveIdlePreference(nextLimit);
  startIdleTimer();
});
els.masterForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.masterFormError.hidden = true;
  if (els.newMasterPw.value !== els.confirmMasterPw.value) {
    els.masterFormError.textContent = "New passwords do not match.";
    els.masterFormError.hidden = false;
    return;
  }
  els.masterSaveBtn.disabled = true;
  try {
    await changeMasterPassword(els.curMasterPw.value, els.newMasterPw.value);
    els.masterForm.reset();
    els.settingsDialog.close();
    showToast("Master password updated and agent DEK refreshed.", "success");
  } catch (err) {
    els.masterFormError.textContent = err.message;
    els.masterFormError.hidden = false;
  } finally {
    els.masterSaveBtn.disabled = false;
  }
});
for (const ev of ["pointerdown", "keydown", "scroll"]) {
  document.addEventListener(ev, touchActivity, { passive: true });
}
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    if (!els.vaultShell.hidden && quickAccess) {
      e.preventDefault();
      if (els.paletteDialog.open)
        quickAccess.close(true);
      else
        openPalette();
    }
    return;
  }
  if (document.querySelector("dialog[open]"))
    return;
  if (e.key === "Escape" && els.sidebar.dataset.open === "true") {
    e.preventDefault();
    closeMobileSidebar(true);
    return;
  }
  if (e.key === "Escape" && !els.editorCard.hidden) {
    if (!document.querySelector("[popover]:popover-open")) {
      e.preventDefault();
      cancelInPlaceEdit();
    }
    return;
  }
  if (!els.editorCard.hidden) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      const form = byId("inline-edit-form");
      if (form)
        form.requestSubmit();
    }
    return;
  }
  const target = e.target;
  const isTyping = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT");
  if (e.key === "Escape" && target === els.searchQuery) {
    setState({ searchQuery: "" });
    if (getState().activeView === "totp") {
      els.searchQuery.value = "";
      renderCurrentTotpGrid();
    } else {
      applyFilters();
    }
    els.searchQuery.blur();
    return;
  }
  if (isTyping || els.vaultShell.hidden)
    return;
  if (e.ctrlKey || e.metaKey || e.altKey)
    return;
  const { activeView, filteredEntries, selectedId, inspectedEntry } = getState();
  if (e.key === "/") {
    e.preventDefault();
    if (activeView === "watchtower") {
      switchView("all").then(() => {
        els.searchQuery.focus();
        els.searchQuery.select();
      });
    } else {
      els.searchQuery.focus();
      els.searchQuery.select();
    }
  } else if (e.key === "?") {
    e.preventDefault();
    els.helpDialog.showModal();
  } else if (e.key === "j" || e.key === "ArrowDown") {
    if (activeView === "watchtower" || activeView === "totp")
      return;
    e.preventDefault();
    if (filteredEntries.length === 0)
      return;
    const idx = filteredEntries.findIndex((item) => item.id === selectedId);
    const nextIdx = idx < 0 ? 0 : Math.min(filteredEntries.length - 1, idx + 1);
    selectEntry(filteredEntries[nextIdx].id);
  } else if (e.key === "k" || e.key === "ArrowUp") {
    if (activeView === "watchtower" || activeView === "totp")
      return;
    e.preventDefault();
    if (filteredEntries.length === 0)
      return;
    const idx = filteredEntries.findIndex((item) => item.id === selectedId);
    const prevIdx = idx <= 0 ? 0 : idx - 1;
    selectEntry(filteredEntries[prevIdx].id);
  } else if (e.key === "g") {
    e.preventDefault();
    if (filteredEntries.length > 0)
      selectEntry(filteredEntries[0].id);
  } else if (e.key === "G") {
    e.preventDefault();
    if (filteredEntries.length > 0)
      selectEntry(filteredEntries[filteredEntries.length - 1].id);
  } else if (e.key === "a") {
    e.preventDefault();
    openAddDialog(null);
  } else if (e.key === "e") {
    e.preventDefault();
    openInPlaceEditor("edit");
  } else if (e.key === "d") {
    e.preventDefault();
    openDeleteDialog();
  } else if (e.key === "r") {
    e.preventDefault();
    toggleRevealPassword();
  } else if (e.key === "v") {
    e.preventDefault();
    openLargeTypeModal();
  } else if (e.key === "y") {
    e.preventDefault();
    if (inspectedEntry)
      copySpecificEntryField(inspectedEntry.id, "password", activeInspector?.copyPwBtn);
  } else if (e.key === "u") {
    e.preventDefault();
    if (inspectedEntry)
      copySpecificEntryField(inspectedEntry.id, "username", activeInspector?.copyUserBtn);
  } else if (e.key === "t") {
    e.preventDefault();
    if (inspectedEntry)
      copySpecificEntryField(inspectedEntry.id, "totp", activeInspector?.copyTotpBtn);
  } else if (e.key === "p") {
    e.preventDefault();
    openGeneratorDialog();
  } else if (e.key === "L") {
    e.preventDefault();
    lockVaultNow();
  }
});
async function consumeHashDirectives(triggerNav = false) {
  if (location.hash.length <= 1)
    return;
  const params = new URLSearchParams(location.hash.slice(1));
  const token = params.get("token");
  const reqView = params.get("view");
  const reqAction = params.get("action");
  if (reqView === "watchtower" || reqView === "totp" || reqView === "favorites" || reqView === "cat:passkeys" || reqView === "all") {
    pendingLaunchView = reqView;
  }
  if (reqAction === "generate" || reqAction === "new-login" || reqAction === "new-note") {
    pendingLaunchAction = reqAction;
  }
  if (token || reqView || reqAction) {
    history.replaceState(null, "", "/");
  }
  if (token) {
    try {
      await authenticateToken(token);
    } catch (err) {
      showToast(err.message, "error");
    }
  }
  if (triggerNav && !els.vaultShell.hidden) {
    if (pendingLaunchView) {
      const nextView = pendingLaunchView;
      pendingLaunchView = null;
      await switchView(nextView);
    }
    if (pendingLaunchAction) {
      const nextAct = pendingLaunchAction;
      pendingLaunchAction = null;
      if (nextAct === "generate")
        openGeneratorDialog();
      else if (nextAct === "new-login")
        openAddDialog(null, "login");
      else if (nextAct === "new-note")
        openAddDialog(null, "note");
    }
  }
}
async function bootstrap() {
  initThemeUI();
  installDialogPolyfills();
  renderEmptyInspector(els.inspectorEmpty);
  presence.connect();
  window.addEventListener("hashchange", () => {
    consumeHashDirectives(true);
  });
  await consumeHashDirectives(false);
  await refreshState();
}
bootstrap();
