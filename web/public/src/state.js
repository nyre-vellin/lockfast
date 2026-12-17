export function loadIdlePreference() {
  try {
    const raw = localStorage.getItem('lockfast-idle-sec');
    if (raw !== null) {
      const n = Number(raw);
      if ([0, 60, 300, 900, 1800].includes(n)) return n;
    }
  } catch {}
  return 300;
}

export function saveIdlePreference(sec) {
  try {
    localStorage.setItem('lockfast-idle-sec', String(sec));
  } catch {}
}

export function loadStoredTheme() {
  try {
    const stored = localStorage.getItem('lockfast-color-scheme');
    if (stored === 'light' || stored === 'dark') return stored;
  } catch {}
  return 'system';
}

export function loadCollapsedSections() {
  const defaults = { categories: false, folders: false, collections: false };
  try {
    const raw = localStorage.getItem('lockfast-sidebar-collapsed');
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        return {
          categories: Boolean(parsed.categories),
          folders: Boolean(parsed.folders),
          collections: Boolean(parsed.collections),
        };
      }
    }
  } catch {}
  return defaults;
}

export function saveCollapsedSections(collapsed) {
  try {
    localStorage.setItem('lockfast-sidebar-collapsed', JSON.stringify(collapsed));
  } catch {}
}

export function loadFavoriteIds() {
  try {
    const raw = localStorage.getItem('lockfast-favorites');
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.map(Number).filter(Number.isFinite);
      }
    }
  } catch {}
  return [];
}

export function saveFavoriteIds(ids) {
  try {
    localStorage.setItem('lockfast-favorites', JSON.stringify(ids));
  } catch {}
}

const VALID_SORT_KEYS = new Set(['title', 'updated', 'created']);

export function normalizeSortBy(val) {
  if (VALID_SORT_KEYS.has(val)) return val;
  if (val === 'id-desc' || val === 'id-asc') return 'created';
  return 'title';
}

export function loadSortBy() {
  try {
    const raw = localStorage.getItem('lockfast-sort-by');
    if (raw) return normalizeSortBy(raw);
  } catch {}
  return 'title';
}

export function saveSortBy(sortBy) {
  try {
    localStorage.setItem('lockfast-sort-by', normalizeSortBy(sortBy));
  } catch {}
}

export function loadModifiedTimestamps() {
  try {
    const raw = localStorage.getItem('lockfast-modified-ts');
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed;
      }
    }
  } catch {}
  return {};
}

export function recordEntryModified(id) {
  if (!id) return;
  const key = String(id);
  const next = { ...(state?.modifiedTimestamps || loadModifiedTimestamps()), [key]: Date.now() };
  try {
    localStorage.setItem('lockfast-modified-ts', JSON.stringify(next));
  } catch {}
  if (typeof setState === 'function') {
    setState({ modifiedTimestamps: next });
  }
}

const initialState = {
  currentStatus: null,
  allEntries: [],
  filteredEntries: [],
  selectedId: null,
  inspectedEntry: null,
  activeView: 'all',
  searchQuery: '',
  sortBy: loadSortBy(),
  modifiedTimestamps: loadModifiedTimestamps(),
  collapsedSections: loadCollapsedSections(),
  favoriteIds: loadFavoriteIds(),

  auditCache: null,
  wtFilter: 'issues',
  totpAllItems: [],

  genMode: 'password',
  currentGenerated: '',
  genHistory: [],

  totpRemaining: 0,
  totpRefreshing: false,
  clipRemSec: 0,

  idleLimitSec: loadIdlePreference(),
  idleLastActivity: Date.now(),
  lockingInProgress: false,

  lastLatencyUs: null,
  theme: loadStoredTheme(),
};

let state = Object.assign({}, initialState);
const subscribers = new Set();

export function getState() {
  return state;
}

export function setState(patchOrUpdater) {
  const patch = typeof patchOrUpdater === 'function' ? patchOrUpdater(state) : patchOrUpdater;
  if (!patch || typeof patch !== 'object') return state;

  const changedKeys = [];
  for (const [k, v] of Object.entries(patch)) {
    if (!Object.is(state[k], v)) {
      changedKeys.push(k);
    }
  }
  if (changedKeys.length === 0) return state;

  state = Object.assign({}, state, patch);
  const changedSet = new Set(changedKeys);
  for (const sub of subscribers) {
    if (!sub.keys || sub.keys.some((k) => changedSet.has(k))) {
      sub.listener(state, changedSet);
    }
  }
  return state;
}

export function subscribe(listener, keys = null) {
  const entry = {
    listener,
    keys: Array.isArray(keys) && keys.length > 0 ? keys : null,
  };
  subscribers.add(entry);
  return () => {
    subscribers.delete(entry);
  };
}
