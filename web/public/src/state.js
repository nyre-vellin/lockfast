export function loadIdlePreference() {
  try {
    const raw = localStorage.getItem('lockfast-idle-sec');
    if (raw == null) return 900;
    const num = Number(raw);
    return Number.isFinite(num) && num >= 0 ? num : 900;
  } catch {
    return 900;
  }
}

export function saveIdlePreference(sec) {
  try {
    localStorage.setItem('lockfast-idle-sec', String(sec));
  } catch {}
}

export function loadStoredTheme() {
  try {
    const val = localStorage.getItem('lockfast-theme');
    return val === 'light' || val === 'dark' || val === 'auto' ? val : 'auto';
  } catch {
    return 'auto';
  }
}

export function loadDensity() {
  try {
    return localStorage.getItem('lockfast-density') === 'compact' ? 'compact' : 'cozy';
  } catch {
    return 'cozy';
  }
}

export function saveDensity(density) {
  try {
    localStorage.setItem('lockfast-density', density === 'compact' ? 'compact' : 'cozy');
  } catch {}
}

export function loadCollapsedSections() {
  try {
    const raw = localStorage.getItem('lockfast-sidebar-collapsed');
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set();
  } catch {
    return new Set();
  }
}

export function saveCollapsedSections(collapsed) {
  try {
    localStorage.setItem('lockfast-sidebar-collapsed', JSON.stringify([...collapsed]));
  } catch {}
}

export function loadCollapsedTags() {
  try {
    const raw = localStorage.getItem('lockfast-collapsed-tags');
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set();
  } catch {
    return new Set();
  }
}

export function saveCollapsedTags(collapsed) {
  try {
    localStorage.setItem('lockfast-collapsed-tags', JSON.stringify([...collapsed]));
  } catch {}
}

/**
 * Zero-plaintext security rule: migrate any legacy client-side favorite IDs once
 * into the encrypted vault (`entry_ext`) and immediately erase legacy metadata keys.
 */
export function consumeLegacyLocalFavorites() {
  const ids = [];
  try {
    const raw = localStorage.getItem('lockfast-favorites');
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const n of parsed) {
          if (Number.isInteger(n) && n > 0) ids.push(n);
        }
      }
    }
    localStorage.removeItem('lockfast-favorites');
    localStorage.removeItem('lockfast-modified-ts');
  } catch {}
  return ids;
}

const VALID_SORT_MODES = new Set(['title', 'username', 'modified', 'strength', 'recent']);

export function normalizeSortBy(val) {
  const v = String(val || 'title');
  return VALID_SORT_MODES.has(v) ? v : 'title';
}

export function loadSortBy() {
  try {
    return normalizeSortBy(localStorage.getItem('lockfast-sort-by') || 'title');
  } catch {
    return 'title';
  }
}

export function saveSortBy(sortBy) {
  try {
    localStorage.setItem('lockfast-sort-by', normalizeSortBy(sortBy));
  } catch {}
}

export function loadSortDir() {
  try {
    return localStorage.getItem('lockfast-sort-dir') === 'desc' ? 'desc' : 'asc';
  } catch {
    return 'asc';
  }
}

export function saveSortDir(dir) {
  try {
    localStorage.setItem('lockfast-sort-dir', dir === 'desc' ? 'desc' : 'asc');
  } catch {}
}

export function entryKey(entryOrId, vaultUuid = '') {
  if (entryOrId && typeof entryOrId === 'object') {
    const vu = entryOrId.vaultUuid || vaultUuid || '';
    return vu ? `${vu}:${entryOrId.id}` : String(entryOrId.id);
  }
  return vaultUuid ? `${vaultUuid}:${entryOrId}` : String(entryOrId);
}

const initialState = {
  status: null,
  unlocked: false,
  initialized: false,
  activeVault: '',
  activeVaultUuid: '',
  registryStatus: 'ok',
  registryError: '',
  namespaces: [],
  vaults: [],
  collections: [],
  selection: { type: 'vault', targetId: '', activeVaultUuid: '' },
  activeNamespaceId: 'all',
  scopeSummary: null,
  journal: [],
  prefs: {},

  entries: [],
  filteredEntries: [],
  audit: null,
  auditMap: new Map(),

  selectedId: null,
  selectedVaultUuid: '',
  selectedKey: null,
  selectedIds: new Set(),
  inspectedEntry: null,
  composerOpen: false,
  composerMode: 'create', // 'create' | 'edit'

  activeNav: 'all', // all | favorites | watchtower | totp | archive | trash | cat:<type> | folder:<name> | col:<name> | tag:<name>
  searchQuery: '',
  sortBy: loadSortBy(),
  sortDir: loadSortDir(),
  inspectorTab: 'details', // details | security

  watchtowerFilter: 'all', // all | weak | reused | stale | http | mfa
  totpItems: [],

  keyslots: [],
  collapsedSections: loadCollapsedSections(),
  collapsedTags: loadCollapsedTags(),
  lastUsedFolder: '',

  theme: loadStoredTheme(),
  density: loadDensity(),
  idleTimeoutSec: loadIdlePreference(),
  lastActivityAt: Date.now(),

  sidebarOpen: false,
  paletteOpen: false,
};

let state = initialState;
const subscribers = new Set();

export function getState() {
  return state;
}

export function setState(patchOrUpdater) {
  const prev = state;
  const patch = typeof patchOrUpdater === 'function' ? patchOrUpdater(prev) : patchOrUpdater;
  if (!patch || typeof patch !== 'object') return state;

  const changedKeys = new Set();
  const next = { ...prev };
  for (const [k, v] of Object.entries(patch)) {
    if (!Object.is(prev[k], v)) {
      next[k] = v;
      changedKeys.add(k);
    }
  }
  if (changedKeys.size === 0) return state;

  state = next;
  for (const sub of subscribers) {
    if (!sub.keys || sub.keys.some((k) => changedKeys.has(k))) {
      sub.fn(state, prev, changedKeys);
    }
  }
  return state;
}

export function subscribe(listener, keys = null) {
  const entry = {
    fn: listener,
    keys: Array.isArray(keys) && keys.length > 0 ? keys : null,
  };
  subscribers.add(entry);
  return () => subscribers.delete(entry);
}
