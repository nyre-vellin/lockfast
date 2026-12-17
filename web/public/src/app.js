import { el, clear, mount, byId } from './dom.js';
import {
  getState,
  setState,
  subscribe,
  loadStoredTheme,
  saveIdlePreference,
  saveCollapsedSections,
  saveFavoriteIds,
  saveSortBy,
  normalizeSortBy,
  recordEntryModified,
} from './state.js';
import * as api from './api.js';
import { icon, inlineSvgIcon } from './icons.js';
import {
  renderColoredPassword,
  estimatePasswordStrength,
  formatTotpCode,
} from './format.js';
import { renderSidebar } from './views/sidebar.js';
import {
  initListHeader,
  updateListHeader,
  renderItemList,
  syncSelectedRow,
} from './views/item-list.js';
import {
  renderEmptyInspector,
  renderInspectorView,
  updateTotpCountdownUI,
  updateInspectorFavoriteUI,
} from './views/inspector.js';
import { renderInPlaceEditor } from './views/editor.js';
import {
  renderWatchtowerView,
  updateWatchtowerFindings,
} from './views/watchtower.js';
import {
  renderTotpGridView,
  updateTotpGridTimers,
  flashTotpCardCopied,
} from './views/totp-grid.js';
import { renderLockScreen } from './views/lock-screen.js';
import { initQuickAccess } from './views/command-palette.js';

const els = {
  liveAnnouncer: byId('live-announcer'),
  toastRegion: byId('toast-region'),

  gateShell: byId('gate-shell'),

  vaultShell: byId('vault-shell'),
  sidebar: byId('sidebar'),
  sidebarScrim: byId('sidebar-scrim'),
  openSidebarBtn: byId('open-sidebar-btn'),
  topbarViewTitle: byId('topbar-view-title'),
  c11LatencyText: byId('c11-latency-text'),
  lockBtn: byId('lock-btn'),

  openPaletteBtn: byId('open-palette-btn'),
  clipboardPill: byId('clipboard-pill'),
  clipboardSec: byId('clipboard-sec'),
  clearClipboardBtn: byId('clear-clipboard-btn'),
  idlePill: byId('idle-pill'),
  idleRem: byId('idle-rem'),
  addEntryBtn: byId('add-entry-btn'),
  addMenuTrigger: byId('add-menu-trigger'),
  addTypeMenu: byId('add-type-menu'),

  workspaceMain: byId('workspace-main'),
  listPane: byId('list-pane'),
  listHeaderSlot: byId('list-header-slot'),
  searchForm: byId('search-form'),
  searchQuery: byId('search-query'),
  clearSearchBtn: byId('clear-search-btn'),
  entriesList: byId('entries-list'),

  detailPane: byId('detail-pane'),
  inspectorEmpty: byId('inspector-empty'),
  inspectorCard: byId('inspector-card'),
  editorCard: byId('editor-card'),

  watchtowerView: byId('watchtower-view'),
  totpView: byId('totp-view'),

  paletteDialog: byId('palette-dialog'),

  entryDialog: byId('entry-dialog'),
  entryDialogTitle: byId('entry-dialog-title'),
  entryForm: byId('entry-form'),
  entryIdHidden: byId('entry-id-hidden'),
  entryTitle: byId('entry-title'),
  entryUsername: byId('entry-username'),
  entryUrl: byId('entry-url'),
  entryFolder: byId('entry-folder'),
  entryCollection: byId('entry-collection'),
  folderDatalist: byId('folder-datalist'),
  collectionDatalist: byId('collection-datalist'),
  entryPwModeRow: byId('entry-pw-mode-row'),
  entryPassword: byId('entry-password'),
  entryPwToggleBtn: byId('entry-pw-toggle-btn'),
  entryGenToggleBtn: byId('entry-gen-toggle-btn'),
  entryStrengthBar: byId('entry-strength-bar'),
  entryInlineGen: byId('entry-inline-gen'),
  inlineGenLen: byId('inline-gen-len'),
  inlineGenLenVal: byId('inline-gen-len-val'),
  inlineGenPassphraseBtn: byId('inline-gen-passphrase-btn'),
  inlineGenRefreshBtn: byId('inline-gen-refresh-btn'),
  entryTotpModeRow: byId('entry-totp-mode-row'),
  entryTotp: byId('entry-totp'),
  entryNotes: byId('entry-notes'),
  notesByteCount: byId('notes-byte-count'),
  entryPasskeyPreserveNote: byId('entry-passkey-preserve-note'),
  entryFormError: byId('entry-form-error'),
  entrySaveBtn: byId('entry-save-btn'),

  largeTypeDialog: byId('large-type-dialog'),
  largeTypeGrid: byId('large-type-grid'),

  deleteDialog: byId('delete-dialog'),
  deleteEntryName: byId('delete-entry-name'),
  confirmDeleteBtn: byId('confirm-delete-btn'),

  genDialog: byId('gen-dialog'),
  genColoredOutput: byId('gen-colored-output'),
  genEntropyPill: byId('gen-entropy-pill'),
  genLatencyPill: byId('gen-latency-pill'),
  genOptsPassword: byId('gen-opts-password'),
  genOptsPassphrase: byId('gen-opts-passphrase'),
  genOptsPin: byId('gen-opts-pin'),
  genPwLen: byId('gen-pw-len'),
  genPwLenVal: byId('gen-pw-len-val'),
  genOptUpper: byId('gen-opt-upper'),
  genOptLower: byId('gen-opt-lower'),
  genOptDigits: byId('gen-opt-digits'),
  genOptSymbols: byId('gen-opt-symbols'),
  genOptNoambig: byId('gen-opt-noambig'),
  genPpWords: byId('gen-pp-words'),
  genPpWordsVal: byId('gen-pp-words-val'),
  genPpSep: byId('gen-pp-sep'),
  genPpCap: byId('gen-pp-cap'),
  genPpNum: byId('gen-pp-num'),
  genPinLen: byId('gen-pin-len'),
  genPinLenVal: byId('gen-pin-len-val'),
  genHistoryList: byId('gen-history-list'),
  genRegenerateBtn: byId('gen-regenerate-btn'),
  genCopyBtn: byId('gen-copy-btn'),

  transferDialog: byId('transfer-dialog'),
  exportForm: byId('export-form'),
  exportFormat: byId('export-format'),
  exportPwField: byId('export-pw-field'),
  exportPassword: byId('export-password'),
  exportPlaintextWarn: byId('export-plaintext-warn'),
  exportError: byId('export-error'),
  exportSubmitBtn: byId('export-submit-btn'),
  importForm: byId('import-form'),
  importFile: byId('import-file'),
  importFormat: byId('import-format'),
  importPassword: byId('import-password'),
  importResult: byId('import-result'),
  importError: byId('import-error'),
  importSubmitBtn: byId('import-submit-btn'),

  emergencyDialog: byId('emergency-dialog'),
  keyslotsTbody: byId('keyslots-tbody'),
  keyslotCreateForm: byId('keyslot-create-form'),
  ksLabel: byId('ks-label'),
  ksScheme: byId('ks-scheme'),
  ksCustomRow: byId('ks-custom-row'),
  ksThreshold: byId('ks-threshold'),
  ksShares: byId('ks-shares'),
  ksCreateBtn: byId('ks-create-btn'),
  ksGeneratedBox: byId('ks-generated-box'),
  ksGeneratedTitle: byId('ks-generated-title'),
  ksPrintBtn: byId('ks-print-btn'),
  ksSecretsList: byId('ks-secrets-list'),
  rotateDekForm: byId('rotate-dek-form'),
  rotateDekPw: byId('rotate-dek-pw'),
  rotateDekBtn: byId('rotate-dek-btn'),

  settingsDialog: byId('settings-dialog'),
  autoLockToggle: byId('auto-lock-toggle'),
  idleLockSelect: byId('idle-lock-select'),
  masterForm: byId('master-form'),
  curMasterPw: byId('cur-master-pw'),
  newMasterPw: byId('new-master-pw'),
  confirmMasterPw: byId('confirm-master-pw'),
  masterFormError: byId('master-form-error'),
  masterSaveBtn: byId('master-save-btn'),
  engineDiagGrid: byId('engine-diag-grid'),

  helpDialog: byId('help-dialog'),

  printKitMeta: byId('print-kit-meta'),
  printKitShares: byId('print-kit-shares'),
};

let pwHideTimer = null;
let notesHideTimer = null;
let totpHideTimer = null;
let largeTypeHideTimer = null;
let totpTickTimer = null;
let totpAllTimer = null;
let clipTimer = null;
let idleTickTimer = null;

const copyTipTimers = new WeakMap();
let lastCopyMsg = '';
let auditInFlight = null;
let activeInspector = null;
const presence = api.createPresenceClient();

/* ---------------- State Subscriptions ---------------- */

subscribe((next) => {
  if (typeof next.lastLatencyUs === 'number' && !Number.isNaN(next.lastLatencyUs)) {
    const ms = next.lastLatencyUs / 1000;
    els.c11LatencyText.textContent = ms < 1 ? `${ms.toFixed(2)} ms` : `${ms.toFixed(1)} ms`;
  }
}, ['lastLatencyUs']);

subscribe(() => {
  if (!els.vaultShell.hidden) updateSidebarNavigation();
}, ['currentStatus', 'favoriteIds']);

/* ---------------- Theme, Visuals & Dialog Polyfills ---------------- */

function applyThemePreference(pref) {
  const normalized = pref === 'light' || pref === 'dark' ? pref : 'system';
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (normalized === 'light' || normalized === 'dark') {
    document.documentElement.dataset.theme = normalized;
    if (meta) meta.setAttribute('content', normalized);
    try { localStorage.setItem('lockfast-color-scheme', normalized); } catch {}
  } else {
    delete document.documentElement.dataset.theme;
    if (meta) meta.setAttribute('content', 'light dark');
    try { localStorage.removeItem('lockfast-color-scheme'); } catch {}
  }
  setState({ theme: normalized });
  for (const btn of document.querySelectorAll('.theme-opt')) {
    btn.setAttribute('aria-pressed', btn.dataset.themeVal === normalized ? 'true' : 'false');
  }
}

function initThemeUI() {
  applyThemePreference(loadStoredTheme());
  window.addEventListener('storage', (e) => {
    if (e.key === 'lockfast-color-scheme') {
      const next = e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : 'system';
      applyThemePreference(next);
    }
  });
}

function syncSliderVisual(slider) {
  if (!slider) return;
  slider.style.setProperty('--attr-min', slider.min || '0');
  slider.style.setProperty('--attr-max', slider.max || '100');
  slider.style.setProperty('--control-value', slider.value);
}

function installDialogPolyfills() {
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      const isOutside = (e) => {
        const r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      dialog.addEventListener('pointerdown', (e) => { pressedOutside = isOutside(e); });
      dialog.addEventListener('pointerup', (e) => {
        if (pressedOutside && isOutside(e)) dialog.close();
        pressedOutside = false;
      });
    }
  }
  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    document.addEventListener('click', (e) => {
      const btn = e.target.closest('button[command="close"][commandfor]');
      if (!btn) return;
      const dlg = byId(btn.getAttribute('commandfor'));
      if (dlg && typeof dlg.close === 'function') dlg.close();
    });
  }
  for (const dlg of document.querySelectorAll('dialog')) {
    dlg.addEventListener('close', () => {
      dlg.returnValue = '';
    });
  }
}

function announce(msg) {
  els.liveAnnouncer.textContent = '';
  requestAnimationFrame(() => {
    els.liveAnnouncer.textContent = msg;
  });
}

let activeClipToast = null;

function syncToastRegionPopover() {
  const region = els.toastRegion;
  if (!region) return;
  const hasChildren = region.children.length > 0;
  try {
    if (hasChildren) {
      if (typeof region.showPopover === 'function' && !region.matches(':popover-open')) {
        region.showPopover();
      }
    } else if (typeof region.hidePopover === 'function' && region.matches(':popover-open')) {
      region.hidePopover();
    }
  } catch {}
}

function dismissToastNode(toast) {
  if (!toast) return;
  if (typeof toast._clearTimer === 'function') toast._clearTimer();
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
    await api.clearClipboard();
    if (clipTimer) { clearInterval(clipTimer); clipTimer = null; }
    els.clipboardPill.hidden = true;
    dismissActiveClipboardToast();
    showToast('Clipboard cleared.', 'success', 3200);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function updateActiveClipboardToast(remSec) {
  if (!activeClipToast) return;
  const { toast, secEl, fillEl, totalSec } = activeClipToast;
  if (!toast.isConnected) {
    activeClipToast = null;
    return;
  }
  const safeRem = Math.max(0, remSec);
  const ratio = totalSec > 0 ? Math.max(0, Math.min(1, safeRem / totalSec)) : 0;
  if (secEl) secEl.textContent = `${safeRem}s`;
  if (fillEl) fillEl.style.setProperty('--clip-pct', ratio.toFixed(4));
}

function showToast(message, kind = 'info', durationMs = 4200, opts = {}) {
  if (!message) return;
  const clipTotal = Number(opts.clipboardSec || 0);
  announce(clipTotal > 0 ? `${message} Clears in ${clipTotal} seconds.` : message);
  if (document.querySelector('dialog[open]')) return;

  if (clipTotal > 0) {
    dismissActiveClipboardToast();
  }

  let timer = null;
  let toast = null;
  const dismiss = () => {
    clearTimeout(timer);
    dismissToastNode(toast);
  };

  const iconName = kind === 'error' ? 'alert-triangle' : clipTotal > 0 ? 'copy' : 'check';
  const secBadge = clipTotal > 0
    ? el('span', { className: 'toast-sec', ariaLabel: 'Clipboard auto-clear countdown' }, `${clipTotal}s`)
    : null;
  const clearBtn = clipTotal > 0
    ? el(
        'button',
        {
          type: 'button',
          className: 'toast-clear-btn',
          onClick: () => { void clearClipboardNow(); },
        },
        'Clear now',
      )
    : null;
  const dismissBtn = el(
    'button',
    {
      type: 'button',
      className: 'toast-dismiss-btn',
      ariaLabel: 'Dismiss notification',
      onClick: dismiss,
    },
    '×',
  );

  const progressFill = clipTotal > 0
    ? el('div', { className: 'toast-progress-fill', style: { '--clip-pct': '1' } })
    : null;
  const progressTrack = progressFill
    ? el('div', { className: 'toast-progress-track', ariaHidden: 'true' }, progressFill)
    : null;

  toast = el(
    'div',
    {
      className: 'toast-item',
      dataset: {
        kind,
        hasProgress: clipTotal > 0 ? 'true' : 'false',
        clipboardToast: clipTotal > 0 ? 'true' : 'false',
      },
      role: 'status',
    },
    el(
      'div',
      { className: 'toast-row' },
      el(
        'div',
        { className: 'toast-msg-wrap' },
        inlineSvgIcon(iconName, 'ico ico-sm toast-ico'),
        el('span', { className: 'toast-msg-text' }, message),
        secBadge,
      ),
      el('div', { className: 'toast-actions' }, clearBtn, dismissBtn),
    ),
    progressTrack,
  );

  toast._clearTimer = () => clearTimeout(timer);

  if (clipTotal > 0) {
    activeClipToast = {
      toast,
      secEl: secBadge,
      fillEl: progressFill,
      totalSec: clipTotal,
      dismiss,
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
        if (toast.contains(document.activeElement)) return;
        dismiss();
      }, effectiveDuration);
    };
    toast.addEventListener('focusin', () => clearTimeout(timer));
    toast.addEventListener('focusout', startTimer);
    startTimer();
  }
}

function reportCopyButton(button, ok) {
  if (!button) return;
  const tip = button.nextElementSibling;
  if (!tip || !tip.classList.contains('copy-tip')) return;
  clearTimeout(copyTipTimers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');
  let msg = ok ? 'Copied' : 'Copy failed';
  if (msg === lastCopyMsg) msg += '\u00A0';
  lastCopyMsg = msg;
  tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => { tip.textContent = msg; });
  copyTipTimers.set(button, setTimeout(() => {
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    tip.textContent = '';
  }, 1800));
}

/* ---------------- Secret & Clipboard Timers ---------------- */

function clearInspectorSecrets() {
  if (pwHideTimer) { clearTimeout(pwHideTimer); pwHideTimer = null; }
  if (notesHideTimer) { clearTimeout(notesHideTimer); notesHideTimer = null; }
  if (totpHideTimer) { clearTimeout(totpHideTimer); totpHideTimer = null; }
  if (totpTickTimer) { clearInterval(totpTickTimer); totpTickTimer = null; }
  if (!activeInspector) return;

  activeInspector.inspPassword.textContent = '—';
  activeInspector.inspPassword.dataset.revealed = '0';
  activeInspector.revealPwBtn.setAttribute('aria-pressed', 'false');
  const pwSpan = activeInspector.revealPwBtn.querySelector('span');
  if (pwSpan) pwSpan.textContent = 'Reveal';

  activeInspector.inspNotes.textContent = '•••••••• (hidden)';
  activeInspector.inspNotes.dataset.revealed = '0';
  activeInspector.revealNotesBtn.setAttribute('aria-pressed', 'false');
  const notesSpan = activeInspector.revealNotesBtn.querySelector('span');
  if (notesSpan) notesSpan.textContent = 'Reveal';

  activeInspector.totpSecret.textContent = '';
  activeInspector.totpSecret.hidden = true;
  activeInspector.revealTotpBtn.setAttribute('aria-pressed', 'false');
  const totpSpan = activeInspector.revealTotpBtn.querySelector('span');
  if (totpSpan) totpSpan.textContent = 'Secret';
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
    searchQuery: '',
    auditCache: null,
    totpAllItems: [],
    currentGenerated: '',
    genHistory: [],
  });
  if (totpAllTimer) { clearInterval(totpAllTimer); totpAllTimer = null; }
  if (largeTypeHideTimer) { clearTimeout(largeTypeHideTimer); largeTypeHideTimer = null; }
  if (clipTimer) { clearInterval(clipTimer); clipTimer = null; }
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
  if (clipTimer) clearInterval(clipTimer);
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
  if (idleTickTimer) clearInterval(idleTickTimer);
  api.touchActivity();
  const limit = getState().idleLimitSec;
  if (limit <= 0) {
    els.idlePill.hidden = true;
    return;
  }
  els.idlePill.hidden = false;
  const update = () => {
    if (els.vaultShell.hidden) return;
    const { idleLimitSec, idleLastActivity, lockingInProgress } = getState();
    const elapsedSec = Math.floor((Date.now() - idleLastActivity) / 1000);
    const rem = Math.max(0, idleLimitSec - elapsedSec);
    const m = Math.floor(rem / 60);
    const s = rem % 60;
    els.idleRem.textContent = `${m}:${String(s).padStart(2, '0')}`;
    if (rem === 0 && !lockingInProgress) {
      void lockVaultNow('Auto-locked due to inactivity.');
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

/* ---------------- Navigation & Filtering ---------------- */

function toggleSidebarSection(sectionId) {
  const prev = getState().collapsedSections || { categories: false, folders: false, collections: false };
  const isCollapsed = !prev[sectionId];
  const next = { ...prev, [sectionId]: isCollapsed };
  saveCollapsedSections(next);
  setState({ collapsedSections: next });

  const body = byId(`sidebar-sec-${sectionId}`);
  const section = body?.closest('.nav-section');
  const toggleBtn = section?.querySelector('.nav-section-toggle');
  if (section) section.dataset.collapsed = isCollapsed ? 'true' : 'false';
  if (body) body.hidden = isCollapsed;
  if (toggleBtn) toggleBtn.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
}

const sidebarHandlers = {
  onSelectView: (viewKey) => { void switchView(viewKey); },
  onToggleSection: toggleSidebarSection,
  onCloseMobile: () => { closeMobileSidebar(true); },
  onOpenGenerator: () => { closeMobileSidebar(false); openGeneratorDialog(); },
  onOpenTransfer: () => { closeMobileSidebar(false); openTransferDialog('export'); },
  onOpenEmergency: () => { closeMobileSidebar(false); openEmergencyDialog(); },
  onOpenSettings: () => { closeMobileSidebar(false); openSettingsDialog(); },
  onOpenHelp: () => { closeMobileSidebar(false); els.helpDialog.showModal(); },
};

function updateSidebarNavigation() {
  const state = getState();
  const res = renderSidebar({
    container: els.sidebar,
    state,
    handlers: sidebarHandlers,
  });
  if (res) {
    els.folderDatalist.replaceChildren(
      ...Array.from(res.folders.keys()).toSorted().map((f) => el('option', { value: f })),
    );
    els.collectionDatalist.replaceChildren(
      ...Array.from(res.collections.keys()).toSorted().map((c) => el('option', { value: c })),
    );
  }
}

function viewDisplayName(view) {
  if (view === 'all') return 'All Items';
  if (view === 'favorites') return 'Favorites';
  if (view === 'watchtower') return 'Watchtower';
  if (view === 'totp') return '2FA Codes';
  if (view === 'wt:reused') return 'Watchtower: Reused';
  if (view === 'wt:weak') return 'Watchtower: Weak';
  if (view === 'wt:http') return 'Watchtower: Unsecured HTTP';
  if (view === 'wt:no2fa') return 'Watchtower: Missing 2FA';
  if (view === 'wt:passkey') return 'Passkeys';
  if (view === 'cat:logins') return 'Logins';
  if (view === 'cat:passkeys') return 'Passkeys';
  if (view === 'cat:notes') return 'Secure Notes';
  if (view.startsWith('folder:')) return `Folder: ${view.slice(7)}`;
  if (view.startsWith('col:')) return `Collection: ${view.slice(4)}`;
  return 'Vault';
}

function closeMobileSidebar(restoreFocus = false) {
  const wasOpen = els.sidebar.dataset.open === 'true';
  els.sidebar.dataset.open = 'false';
  els.openSidebarBtn.setAttribute('aria-expanded', 'false');
  els.sidebarScrim.hidden = true;
  if (restoreFocus && wasOpen && els.openSidebarBtn.offsetParent !== null) {
    els.openSidebarBtn.focus();
  }
}

async function switchView(view, opts = {}) {
  setState({ activeView: view });
  closeMobileSidebar(false);
  updateSidebarNavigation();
  const isMobile = window.matchMedia('(max-width: 720px)').matches;

  const label = viewDisplayName(view);
  els.topbarViewTitle.textContent = label;
  els.searchQuery.placeholder = view === 'totp'
    ? 'Filter 2FA codes…'
    : view === 'watchtower'
      ? 'Search All Items…'
      : `Search ${label}…`;

  if (view === 'watchtower') {
    els.workspaceMain.classList.add('is-full-detail');
    if (isMobile) els.workspaceMain.dataset.mobilePane = 'detail';
    els.inspectorEmpty.hidden = true;
    els.inspectorCard.hidden = true;
    els.editorCard.hidden = true;
    clear(els.editorCard);
    els.totpView.hidden = true;
    els.watchtowerView.hidden = false;
    await loadWatchtower(false);
    return;
  }

  if (view === 'totp') {
    els.workspaceMain.classList.add('is-full-detail');
    if (isMobile) els.workspaceMain.dataset.mobilePane = 'detail';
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
  els.workspaceMain.classList.remove('is-full-detail');
  if (isMobile && !opts.preserveMobileDetail) {
    els.workspaceMain.dataset.mobilePane = 'list';
  }
  els.watchtowerView.hidden = true;
  els.totpView.hidden = true;
  els.editorCard.hidden = true;
  clear(els.editorCard);

  if ((view === 'cat:passkeys' || view.startsWith('wt:')) && !getState().auditCache) {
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
  setState({ searchQuery: '' });
  if (getState().activeView !== 'all') {
    void switchView('all');
    return;
  }
  applyFilters();
}

const listHeaderRefs = initListHeader({
  container: els.listHeaderSlot,
  sortBy: getState().sortBy,
  onSortChange: (val) => {
    const nextSort = normalizeSortBy(val);
    saveSortBy(nextSort);
    setState({ sortBy: nextSort });
    applyFilters();
  },
  onClearFilter: handleClearListFilter,
});

const itemListHandlers = {
  onSelect: (id) => {
    if (window.matchMedia('(max-width: 720px)').matches) {
      els.workspaceMain.dataset.mobilePane = 'detail';
    }
    const { selectedId, inspectedEntry } = getState();
    if (
      selectedId === id &&
      inspectedEntry?.id === id &&
      els.editorCard.hidden &&
      !els.inspectorCard.hidden
    ) {
      return;
    }
    void selectEntry(id);
  },
  onQuickCopy: (id) => { void copySpecificEntryField(id, 'password', null); },
  onNewItem: () => { openAddDialog(null); },
  onClearFilter: handleClearListFilter,
};

function applyFilters() {
  const {
    allEntries,
    activeView,
    auditCache,
    searchQuery,
    favoriteIds,
    sortBy,
    modifiedTimestamps,
  } = getState();
  const rawQuery = typeof searchQuery === 'string' ? searchQuery : '';
  if (els.searchQuery.value !== rawQuery) {
    els.searchQuery.value = rawQuery;
  }
  const q = rawQuery.trim().toLowerCase();
  els.clearSearchBtn.hidden = !q;
  const favSet = new Set(favoriteIds || []);

  let list = allEntries.filter((e) => {
    if (activeView === 'favorites') {
      if (!favSet.has(e.id) && (e.collection || '').toLowerCase() !== 'favorites') return false;
    } else if (activeView === 'wt:reused') {
      if (!auditCache?.itemsMap.get(e.id)?.reused) return false;
    } else if (activeView === 'wt:weak') {
      const a = auditCache?.itemsMap.get(e.id);
      if (!a || !a.hasPassword || a.strengthScore >= 60) return false;
    } else if (activeView === 'wt:http') {
      if (!auditCache?.itemsMap.get(e.id)?.insecureHttp) return false;
    } else if (activeView === 'wt:no2fa') {
      if (!auditCache?.itemsMap.get(e.id)?.missingTwoFactor) return false;
    } else if (activeView === 'wt:passkey') {
      if (!auditCache?.itemsMap.get(e.id)?.hasPasskey) return false;
    } else if (activeView === 'cat:logins') {
      if (!e.username && !e.url) return false;
    } else if (activeView === 'cat:notes') {
      if (e.username || e.url) return false;
    } else if (activeView === 'cat:passkeys') {
      const a = auditCache?.itemsMap.get(e.id);
      if (!a || !a.hasPasskey) return false;
    } else if (activeView.startsWith('folder:')) {
      if (e.folder !== activeView.slice(7)) return false;
    } else if (activeView.startsWith('col:')) {
      if (e.collection !== activeView.slice(4)) return false;
    }

    if (!q) return true;
    return (
      (e.title || '').toLowerCase().includes(q) ||
      (e.username || '').toLowerCase().includes(q) ||
      (e.url || '').toLowerCase().includes(q) ||
      (e.folder || '').toLowerCase().includes(q) ||
      (e.collection || '').toLowerCase().includes(q)
    );
  });

  const activeSort = normalizeSortBy(sortBy);
  if (activeSort === 'created') {
    list = list.toSorted((a, b) => b.id - a.id);
  } else if (activeSort === 'updated') {
    const tsMap = modifiedTimestamps || {};
    list = list.toSorted((a, b) => {
      const ta = Number(tsMap[String(a.id)] || 0);
      const tb = Number(tsMap[String(b.id)] || 0);
      if (ta !== tb) return tb - ta;
      return b.id - a.id;
    });
  } else {
    list = list.toSorted((a, b) => (a.title || '').localeCompare(b.title || '') || a.id - b.id);
  }

  setState({ filteredEntries: list });
  updateListHeader(listHeaderRefs, {
    count: list.length,
    activeView,
    activeViewLabel: viewDisplayName(activeView),
    searchQuery: rawQuery,
    sortBy: activeSort,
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
    searchQuery,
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
    handlers: itemListHandlers,
  });
}

function syncSelectedRowVisuals() {
  syncSelectedRow(els.entriesList, getState().selectedId);
}

/* ---------------- Inspector & In-Place Editor ---------------- */

async function refreshTotpForCurrent() {
  const { inspectedEntry, totpRefreshing } = getState();
  if (!inspectedEntry || !inspectedEntry.hasTotp || totpRefreshing || !activeInspector) return;
  setState({ totpRefreshing: true });
  const idAtReq = inspectedEntry.id;
  try {
    const data = await api.fetchEntryTotp(idAtReq);
    const current = getState().inspectedEntry;
    if (!current || current.id !== idAtReq || !activeInspector) return;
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
  if (!inspectedEntry || !inspectedEntry.hasTotp || !activeInspector) return;
  totpTickTimer = setInterval(() => {
    const st = getState();
    if (!st.inspectedEntry || !st.inspectedEntry.hasTotp || !activeInspector) return;
    if (st.totpRemaining > 1) {
      const rem = st.totpRemaining - 1;
      setState({ totpRemaining: rem });
      updateTotpCountdownUI(activeInspector, rem);
    } else {
      setState({ totpRemaining: 0 });
      updateTotpCountdownUI(activeInspector, 0);
      void refreshTotpForCurrent();
    }
  }, 1000);
}

function isEntryFavorite(entry, favoriteIds) {
  if (!entry) return false;
  const favSet = new Set(favoriteIds || []);
  return favSet.has(entry.id) || (entry.collection || '').toLowerCase() === 'favorites';
}

async function toggleFavoriteEntry() {
  const entry = getState().inspectedEntry;
  if (!entry) return;
  const currentFavs = new Set(getState().favoriteIds || []);
  const wasColFav = (entry.collection || '').toLowerCase() === 'favorites';
  if (wasColFav && !currentFavs.has(entry.id)) {
    showToast("Remove Collection 'Favorites' in Edit to unstar this item.", 'info');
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
  if (getState().activeView === 'favorites' && !nowFav) {
    const { filteredEntries } = getState();
    if (filteredEntries.length > 0) await selectEntry(filteredEntries[0].id);
    else renderInspector(null);
  }
}

async function toggleRevealTotpSecret() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasTotp || !activeInspector) return;
  const { totpSecret, revealTotpBtn } = activeInspector;
  if (!totpSecret.hidden) {
    if (totpHideTimer) { clearTimeout(totpHideTimer); totpHideTimer = null; }
    totpSecret.hidden = true;
    totpSecret.textContent = '';
    revealTotpBtn.setAttribute('aria-pressed', 'false');
    revealTotpBtn.querySelector('span').textContent = 'Secret';
    return;
  }
  try {
    const data = await api.revealEntryField(entry.id, 'totpSpec');
    totpSecret.textContent = data.value || '';
    totpSecret.hidden = false;
    revealTotpBtn.setAttribute('aria-pressed', 'true');
    revealTotpBtn.querySelector('span').textContent = 'Hide';
    if (totpHideTimer) clearTimeout(totpHideTimer);
    totpHideTimer = setTimeout(() => {
      if (!activeInspector) return;
      activeInspector.totpSecret.hidden = true;
      activeInspector.totpSecret.textContent = '';
      activeInspector.revealTotpBtn.setAttribute('aria-pressed', 'false');
      activeInspector.revealTotpBtn.querySelector('span').textContent = 'Secret';
    }, 15000);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function toggleRevealNotes() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasNotes || !activeInspector) return;
  const { inspNotes, revealNotesBtn } = activeInspector;
  if (inspNotes.dataset.revealed === '1') {
    if (notesHideTimer) { clearTimeout(notesHideTimer); notesHideTimer = null; }
    inspNotes.textContent = '•••••••• (hidden)';
    inspNotes.dataset.revealed = '0';
    revealNotesBtn.setAttribute('aria-pressed', 'false');
    revealNotesBtn.querySelector('span').textContent = 'Reveal';
    return;
  }
  try {
    const data = await api.revealEntryField(entry.id, 'notes');
    inspNotes.textContent = data.value || '';
    inspNotes.dataset.revealed = '1';
    revealNotesBtn.setAttribute('aria-pressed', 'true');
    revealNotesBtn.querySelector('span').textContent = 'Hide';
    if (notesHideTimer) clearTimeout(notesHideTimer);
    notesHideTimer = setTimeout(() => {
      if (!activeInspector) return;
      activeInspector.inspNotes.textContent = '•••••••• (hidden)';
      activeInspector.inspNotes.dataset.revealed = '0';
      activeInspector.revealNotesBtn.setAttribute('aria-pressed', 'false');
      activeInspector.revealNotesBtn.querySelector('span').textContent = 'Reveal';
    }, 15000);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function copyInspectorUrl(btn) {
  const entry = getState().inspectedEntry;
  if (!entry?.url) return;
  try {
    await navigator.clipboard.writeText(entry.url);
    if (btn) reportCopyButton(btn, true);
    showToast('Copied URL to clipboard.', 'success');
  } catch {
    if (btn) reportCopyButton(btn, false);
    showToast('Clipboard permission denied for URL.', 'error');
  }
}

const inspectorHandlers = {
  onBackMobile: () => {
    if (window.matchMedia('(max-width: 720px)').matches) {
      els.workspaceMain.dataset.mobilePane = 'list';
    }
    const targetBtn =
      els.entriesList.querySelector('.entry-row[data-selected="true"] .entry-item-btn')
      || els.entriesList.querySelector('.entry-item-btn');
    if (targetBtn) targetBtn.focus();
  },
  onEdit: () => { void openInPlaceEditor('edit'); },
  onToggleFavorite: () => { void toggleFavoriteEntry(); },
  onDuplicate: () => {
    const entry = getState().inspectedEntry;
    if (entry) void openInPlaceEditor('create', entry);
  },
  onDelete: () => { openDeleteDialog(); },
  onCopyField: (field, btn) => {
    const entry = getState().inspectedEntry;
    if (entry) void copySpecificEntryField(entry.id, field, btn);
  },
  onCopyUrl: (btn) => { void copyInspectorUrl(btn); },
  onToggleRevealPw: () => { void toggleRevealPassword(); },
  onLargeType: () => { void openLargeTypeModal(); },
  onToggleTotpSecret: () => { void toggleRevealTotpSecret(); },
  onToggleNotes: () => { void toggleRevealNotes(); },
  onFilterView: (viewKey) => { void switchView(viewKey); },
};

function renderInspector(entry) {
  if (clipTimer) { clearInterval(clipTimer); clipTimer = null; }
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
    handlers: inspectorHandlers,
  });

  if (entry.hasTotp) {
    const rem = Number(entry.totpRemainingSec || 30);
    setState({ totpRemaining: rem });
    startTotpCountdown();
  }
}

let selectionSeq = 0;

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
    const data = await api.fetchEntry(id);
    if (seq === selectionSeq && getState().selectedId === id) {
      renderInspector(data.entry);
    }
  } catch (err) {
    showToast(err.message, 'error');
    if (err.status === 423) {
      await refreshState();
    }
  }
}

async function loadEntries(preserveSelection = true) {
  const data = await api.fetchEntries();
  const entries = Array.isArray(data.entries) ? data.entries : [];
  setState({ allEntries: entries });
  updateSidebarNavigation();
  applyFilters();

  const { selectedId, filteredEntries, activeView } = getState();
  if (preserveSelection && selectedId && filteredEntries.some((e) => e.id === selectedId)) {
    await selectEntry(selectedId);
  } else if (filteredEntries.length > 0 && activeView !== 'watchtower' && activeView !== 'totp') {
    await selectEntry(filteredEntries[0].id);
  } else {
    setState({ selectedId: null });
    renderInspector(null);
  }

  if (entries.length > 0 && !getState().auditCache) {
    void ensureAuditLoaded(false).catch(() => {});
  }
}

async function toggleRevealPassword() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasPassword || !activeInspector) return;
  const { inspPassword, revealPwBtn } = activeInspector;
  if (inspPassword.dataset.revealed === '1') {
    if (pwHideTimer) { clearTimeout(pwHideTimer); pwHideTimer = null; }
    inspPassword.textContent = `${'•'.repeat(Math.min(18, Math.max(8, entry.passwordLen || 12)))} (${entry.passwordLen} chars)`;
    inspPassword.dataset.revealed = '0';
    revealPwBtn.setAttribute('aria-pressed', 'false');
    revealPwBtn.querySelector('span').textContent = 'Reveal';
    return;
  }
  try {
    const data = await api.revealEntryField(entry.id, 'password');
    renderColoredPassword(inspPassword, data.value || '');
    inspPassword.dataset.revealed = '1';
    revealPwBtn.setAttribute('aria-pressed', 'true');
    revealPwBtn.querySelector('span').textContent = 'Hide';
    if (pwHideTimer) clearTimeout(pwHideTimer);
    pwHideTimer = setTimeout(() => {
      const cur = getState().inspectedEntry;
      if (cur && activeInspector) {
        activeInspector.inspPassword.textContent = `${'•'.repeat(Math.min(18, Math.max(8, cur.passwordLen || 12)))} (${cur.passwordLen} chars)`;
        activeInspector.inspPassword.dataset.revealed = '0';
        activeInspector.revealPwBtn.setAttribute('aria-pressed', 'false');
        activeInspector.revealPwBtn.querySelector('span').textContent = 'Reveal';
      }
    }, 15000);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function openLargeTypeModal() {
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasPassword) return;
  try {
    const data = await api.revealEntryField(entry.id, 'password');
    const pw = data.value || '';
    clear(els.largeTypeGrid);
    let idx = 1;
    const cells = Array.from(pw, (ch) => {
      let cls = 'lt-char pw-ch-sym';
      if (ch >= '0' && ch <= '9') cls = 'lt-char pw-ch-dig';
      else if (/[\p{L}\s]/u.test(ch)) cls = 'lt-char pw-ch-let';
      return el(
        'div',
        { className: 'lt-cell' },
        el('span', { className: cls }, ch === ' ' ? '␣' : ch),
        el('span', { className: 'lt-idx' }, String(idx++)),
      );
    });
    mount(els.largeTypeGrid, cells);
    els.largeTypeDialog.showModal();
    if (largeTypeHideTimer) clearTimeout(largeTypeHideTimer);
    largeTypeHideTimer = setTimeout(() => {
      if (els.largeTypeDialog.open) els.largeTypeDialog.close();
      clear(els.largeTypeGrid);
    }, 20000);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

els.largeTypeDialog.addEventListener('close', () => {
  if (largeTypeHideTimer) { clearTimeout(largeTypeHideTimer); largeTypeHideTimer = null; }
  clear(els.largeTypeGrid);
});

async function copySpecificEntryField(entryId, field, btn) {
  try {
    const res = await api.copyEntryField(entryId, field);
    if (btn) reportCopyButton(btn, true);
    startClipboardCountdown(30);
    showToast(res.message, 'success', 30000, { clipboardSec: 30 });
  } catch (err) {
    if (btn) reportCopyButton(btn, false);
    showToast(err.message, 'error');
    if (err.status === 423) await refreshState();
  }
}

/* ---------------- Watchtower & 2FA Dashboard ---------------- */

async function ensureAuditLoaded(force = false) {
  const existing = getState().auditCache;
  if (existing && !force) return existing;
  if (auditInFlight && !force) return auditInFlight;

  const task = (async () => {
    const data = await api.fetchAudit();
    if (!getState().currentStatus?.unlocked) return null;
    const map = new Map();
    const items = Array.isArray(data.items) ? data.items : [];
    for (const it of items) map.set(it.id, it);
    const nextCache = { summary: data.summary, itemsMap: map, itemsList: items, elapsedUs: data.elapsedUs || 0 };
    setState({ auditCache: nextCache });
    updateSidebarNavigation();
    const { activeView } = getState();
    if (activeView !== 'watchtower' && activeView !== 'totp') renderEntriesList();
    return nextCache;
  })();

  auditInFlight = task;
  try {
    return await task;
  } finally {
    if (auditInFlight === task) auditInFlight = null;
  }
}

const watchtowerHandlers = {
  onRescan: () => { void loadWatchtower(true); },
  onDrillDown: (category) => {
    if (category === 'passkey') {
      void switchView('cat:passkeys');
    } else {
      void switchView(`wt:${category}`);
    }
  },
  onFilterTab: (tabKey) => {
    setState({ wtFilter: tabKey });
    for (const b of els.watchtowerView.querySelectorAll('[data-wt-tab]')) {
      b.setAttribute('aria-selected', b.dataset.wtTab === tabKey ? 'true' : 'false');
    }
    const { auditCache, allEntries } = getState();
    updateWatchtowerFindings({
      listContainer: byId('wt-findings-list'),
      auditCache,
      allEntries,
      wtFilter: tabKey,
      onInspectItem: (id) => {
        setState({ selectedId: id });
        if (window.matchMedia('(max-width: 720px)').matches) {
          els.workspaceMain.dataset.mobilePane = 'detail';
        }
        void switchView('all', { preserveMobileDetail: true });
      },
    });
  },
  onInspectItem: (id) => {
    setState({ selectedId: id });
    if (window.matchMedia('(max-width: 720px)').matches) {
      els.workspaceMain.dataset.mobilePane = 'detail';
    }
    void switchView('all', { preserveMobileDetail: true });
  },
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
      handlers: watchtowerHandlers,
    });
  } catch (err) {
    showToast(err.message, 'error');
    if (err.status === 423) await refreshState();
  }
}

function renderCurrentTotpGrid() {
  const { totpAllItems, allEntries, searchQuery } = getState();
  els.clearSearchBtn.hidden = !(searchQuery || '').trim();
  const entryMetaMap = new Map((allEntries || []).map((e) => [e.id, e]));
  renderTotpGridView({
    container: els.totpView,
    items: totpAllItems,
    entryMetaMap,
    searchQuery,
    handlers: {
      onRefresh: () => { void loadTotpDashboard(); },
      onCopyCode: (id, cardEl) => {
        flashTotpCardCopied(cardEl);
        void copySpecificEntryField(id, 'totp', null);
      },
      onInspectItem: (id) => {
        setState({ selectedId: id });
        if (window.matchMedia('(max-width: 720px)').matches) {
          els.workspaceMain.dataset.mobilePane = 'detail';
        }
        void switchView('all', { preserveMobileDetail: true });
      },
      onClearSearch: () => {
        setState({ searchQuery: '' });
        els.searchQuery.value = '';
        renderCurrentTotpGrid();
        els.searchQuery.focus();
      },
    },
  });
}

async function loadTotpDashboard() {
  if (totpAllTimer) { clearInterval(totpAllTimer); totpAllTimer = null; }
  try {
    const data = await api.fetchAllTotp();
    setState({ totpAllItems: Array.isArray(data.items) ? data.items : [] });
    renderCurrentTotpGrid();

    totpAllTimer = setInterval(() => {
      const st = getState();
      if (st.activeView !== 'totp' || els.vaultShell.hidden) return;
      let needReload = false;
      for (const item of st.totpAllItems) {
        if (item.totpRemainingSec > 1) {
          item.totpRemainingSec -= 1;
        } else {
          needReload = true;
        }
      }
      if (needReload) {
        void loadTotpDashboard();
        return;
      }
      updateTotpGridTimers(byId('totp-grid'), st.totpAllItems);
    }, 1000);
  } catch (err) {
    showToast(err.message, 'error');
    if (err.status === 423) await refreshState();
  }
}

/* ---------------- Quick Access (Ctrl+K) ---------------- */

function toggleThemeFromQuickAccess() {
  const cur = getState().theme;
  const sysDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const isDarkNow = cur === 'dark' || (cur === 'system' && sysDark);
  const next = isDarkNow ? 'light' : 'dark';
  applyThemePreference(next);
  showToast(`Switched to ${next === 'dark' ? 'Dark' : 'Light'} theme.`, 'info', 2600);
}

const quickAccess = initQuickAccess({
  dialog: els.paletteDialog,
  getState,
  onInspectEntry: (id) => {
    setState({ selectedId: id });
    if (window.matchMedia('(max-width: 720px)').matches) {
      els.workspaceMain.dataset.mobilePane = 'detail';
    }
    void switchView('all', { preserveMobileDetail: true });
  },
  onCopyPassword: (id) => {
    void copySpecificEntryField(id, 'password', null);
  },
  onCopyTotp: (id) => {
    void copySpecificEntryField(id, 'totp', null);
  },
  onRunAction: (actionId) => {
    switch (actionId) {
      case 'act:new-login':
        openAddDialog(null, 'login');
        break;
      case 'act:new-note':
        openAddDialog(null, 'note');
        break;
      case 'act:gen':
        openGeneratorDialog();
        break;
      case 'act:watchtower':
        void switchView('watchtower');
        break;
      case 'act:totp':
        void switchView('totp');
        break;
      case 'act:lock':
        void lockVaultNow();
        break;
      case 'act:theme':
        toggleThemeFromQuickAccess();
        break;
      case 'act:favorites':
        void switchView('favorites');
        break;
      case 'act:xfer':
        openTransferDialog('export');
        break;
      case 'act:emerg':
        openEmergencyDialog();
        break;
      case 'act:settings':
        openSettingsDialog();
        break;
      default:
        break;
    }
  },
});

function openPalette() {
  if (els.vaultShell.hidden || !quickAccess) return;
  quickAccess.open();
}

/* ---------------- Auth / Gate / Lock Lifecycle ---------------- */

const lockScreenRefs = renderLockScreen({
  container: els.gateShell,
  handlers: {
    onAuthenticate: async (token) => {
      await api.authenticateToken(token);
      showToast('Session authenticated.', 'success');
      await refreshState();
    },
    onCreateVault: async (password) => {
      await api.createVault(password);
      showToast('Vault created and unlocked.', 'success');
      await refreshState();
    },
    onUnlockVault: async (password) => {
      const data = await api.unlockVault(password);
      setState({ allEntries: Array.isArray(data.entries) ? data.entries : [] });
      await refreshState();
    },
    onRecoverVault: async (shares, newPassword) => {
      const res = await api.recoverVault(shares, newPassword);
      showToast(`Recovered via '${res.matchedSlotLabel || 'keyslot'}' & reset master password.`, 'success');
      await refreshState();
    },
  },
});

let pendingLaunchView = null;
let pendingLaunchAction = null;

function showGateView(which) {
  els.gateShell.hidden = which === 'vault';
  els.vaultShell.hidden = which !== 'vault';
  lockScreenRefs.authSection.hidden = which !== 'auth';
  lockScreenRefs.createSection.hidden = which !== 'create';
  lockScreenRefs.unlockSection.hidden = which !== 'unlock';
  if (which === 'unlock') {
    lockScreenRefs.recoverPanel.hidden = true;
    lockScreenRefs.openRecoverBtn.setAttribute('aria-expanded', 'false');
    lockScreenRefs.recoverError.hidden = true;
    lockScreenRefs.unlockError.hidden = true;
  }
  if (which === 'vault') {
    startIdleTimer();
  } else {
    stopIdleTimer();
  }
}

async function refreshState() {
  try {
    const st = await api.fetchStatus();
    setState({ currentStatus: st });
    els.autoLockToggle.checked = Boolean(st.autoLockOnExit);

    if (!st.initialized) {
      clearAllInMemorySecrets();
      lockScreenRefs.createVaultPath.textContent = st.vaultPath || 'default';
      showGateView('create');
      lockScreenRefs.createPassword.focus();
      return;
    }

    if (st.unlocked) {
      showGateView('vault');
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
        if (nextAct === 'generate') openGeneratorDialog();
        else if (nextAct === 'new-login') openAddDialog(null, 'login');
        else if (nextAct === 'new-note') openAddDialog(null, 'note');
      }
    } else {
      clearAllInMemorySecrets();
      lockScreenRefs.unlockAgentBadge.dataset.state = 'locked';
      lockScreenRefs.unlockAgentBadge.textContent = st.agentRunning ? 'Agent Running · Vault Locked' : 'Agent Stopped';
      lockScreenRefs.unlockVaultPath.textContent = st.vaultPath || 'default';
      showGateView('unlock');
      lockScreenRefs.masterPassword.focus();
    }
  } catch (err) {
    if (err.status === 401) {
      clearAllInMemorySecrets();
      showGateView('auth');
      lockScreenRefs.webTokenInput.focus();
    } else {
      showToast(err.message, 'error');
    }
  }
}

async function lockVaultNow(toastMsg = 'Vault locked and agent DEK wiped.') {
  if (getState().lockingInProgress) return;
  setState({ lockingInProgress: true });
  try {
    for (const dlg of document.querySelectorAll('dialog[open]')) dlg.close();
    await api.lockVault();
    clearAllInMemorySecrets();
    showToast(toastMsg, 'success');
    await refreshState();
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    setState({ lockingInProgress: false });
  }
}

/* ---------------- Entry Add / Edit / Duplicate / Delete ---------------- */

function updateNotesByteCount() {
  const bytes = new TextEncoder().encode(els.entryNotes.value || '').length;
  els.notesByteCount.textContent = `(${bytes} / 511 bytes, single-line)`;
}

function updateEntryStrengthBar() {
  const s = estimatePasswordStrength(els.entryPassword.value);
  els.entryStrengthBar.style.setProperty('--pw-pct', `${s.pct}%`);
  els.entryStrengthBar.style.setProperty('--pw-bar-color', s.color);
}

function openAddDialog(prefill = null, createKind = null) {
  const { activeView } = getState();
  if (prefill) {
    els.entryDialogTitle.textContent = 'Duplicate Item';
  } else if (createKind === 'note') {
    els.entryDialogTitle.textContent = 'New Secure Note';
  } else if (createKind === 'login') {
    els.entryDialogTitle.textContent = 'New Login';
  } else {
    els.entryDialogTitle.textContent = 'New Vault Item';
  }
  els.entryIdHidden.value = '';
  els.entryForm.reset();
  els.entryPwModeRow.hidden = true;
  els.entryTotpModeRow.hidden = true;
  els.entryPasskeyPreserveNote.hidden = true;
  els.entryPassword.disabled = false;
  els.entryGenToggleBtn.disabled = false;
  els.entryInlineGen.hidden = true;
  els.entryPassword.placeholder = 'Enter or generate a strong password';
  els.entryPassword.type = 'password';
  els.entryPwToggleBtn.textContent = 'Show';
  els.entryPwToggleBtn.setAttribute('aria-pressed', 'false');
  els.entryTotp.disabled = false;
  els.entryFormError.hidden = true;
  els.entryTitle.placeholder = createKind === 'note'
    ? 'e.g. Recovery Codes or Wi-Fi Key'
    : 'e.g. GitHub Personal';

  if (prefill) {
    els.entryTitle.value = `${prefill.title || 'Entry'} (Copy)`;
    els.entryUsername.value = prefill.username || '';
    els.entryUrl.value = prefill.url || '';
    els.entryFolder.value = prefill.folder || '';
    els.entryCollection.value = prefill.collection || '';
  } else if (activeView.startsWith('folder:')) {
    els.entryFolder.value = activeView.slice(7);
  } else if (activeView.startsWith('col:')) {
    els.entryCollection.value = activeView.slice(4);
  }

  updateNotesByteCount();
  updateEntryStrengthBar();
  syncSliderVisual(els.inlineGenLen);
  els.entryDialog.showModal();
  if (createKind === 'note') {
    els.entryTitle.focus();
  } else {
    els.entryTitle.focus();
  }
}

async function saveInPlaceEditor(payload) {
  if (payload.mode === 'create') {
    const res = await api.createEntry({
      title: payload.title,
      username: payload.username,
      url: payload.url,
      folder: payload.folder,
      collection: payload.collection,
      password: payload.password,
      notes: payload.notes,
      totp: payload.totp,
    });
    recordEntryModified(res.id);
    setState({ auditCache: null, selectedId: Number(res.id) });
    els.editorCard.hidden = true;
    clear(els.editorCard);
    await loadEntries(true);
    showToast(`Saved item #${res.id}.`, 'success');
    return;
  }

  await api.updateEntry(payload.id, {
    title: payload.title,
    username: payload.username,
    url: payload.url,
    folder: payload.folder,
    collection: payload.collection,
    passwordMode: payload.passwordMode,
    password: payload.password,
    notes: payload.notes,
    totpMode: payload.totpMode,
    totp: payload.totp,
  });
  recordEntryModified(payload.id);
  setState({ auditCache: null });
  els.editorCard.hidden = true;
  clear(els.editorCard);
  await loadEntries(true);
  showToast(`Updated item #${payload.id}.`, 'success');
}

function cancelInPlaceEdit() {
  if (!els.editorCard || els.editorCard.hidden) return;
  els.editorCard.hidden = true;
  clear(els.editorCard);
  renderInspector(getState().inspectedEntry);
  const editBtn = byId('edit-entry-btn');
  if (editBtn) editBtn.focus();
}

async function openInPlaceEditor(mode = 'edit', sourceEntry = null) {
  const seq = ++selectionSeq;
  const entry = mode === 'edit' ? (sourceEntry || getState().inspectedEntry) : sourceEntry;
  if (mode === 'edit' && !entry) return;

  let existingNotes = '';
  if (mode === 'edit' && entry?.hasNotes) {
    try {
      const res = await api.revealEntryField(entry.id, 'notes');
      if (seq !== selectionSeq) return;
      existingNotes = res.value || '';
    } catch (err) {
      showToast(err.message, 'error');
      return;
    }
  }

  if (clipTimer) { clearInterval(clipTimer); clipTimer = null; }
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  clearInspectorSecrets();
  els.inspectorEmpty.hidden = true;
  els.inspectorCard.hidden = true;
  els.editorCard.hidden = false;
  if (window.matchMedia('(max-width: 720px)').matches) {
    els.workspaceMain.dataset.mobilePane = 'detail';
  }

  const refs = renderInPlaceEditor({
    container: els.editorCard,
    mode,
    entry,
    existingNotes,
    onSave: saveInPlaceEditor,
    onCancel: cancelInPlaceEdit,
    onGenerateSecret: (payload) => api.generateSecret(payload),
  });
  if (refs?.titleInput) refs.titleInput.focus();
}

function openDeleteDialog() {
  const entry = getState().inspectedEntry;
  if (!entry) return;
  els.deleteEntryName.textContent = entry.title || `#${entry.id}`;
  els.deleteDialog.showModal();
}

/* ---------------- Full Generator Dialog ---------------- */

async function runGeneratorPreview(mode = getState().genMode) {
  const payload = { mode, copy: false };
  if (mode === 'password') {
    payload.length = Number(els.genPwLen.value) || 24;
    payload.upper = els.genOptUpper.checked;
    payload.lower = els.genOptLower.checked;
    payload.digits = els.genOptDigits.checked;
    payload.symbols = els.genOptSymbols.checked;
    payload.noAmbiguous = els.genOptNoambig.checked;
  } else if (mode === 'passphrase') {
    payload.words = Number(els.genPpWords.value) || 5;
    payload.separator = els.genPpSep.value || '-';
    payload.capitalize = els.genPpCap.checked;
    payload.includeNumber = els.genPpNum.checked;
  } else {
    payload.length = Number(els.genPinLen.value) || 6;
  }

  try {
    const res = await api.generateSecret(payload);
    const secret = res.password || '';
    const curHist = getState().genHistory;
    const nextHist = secret && curHist[0] !== secret ? [secret, ...curHist].slice(0, 8) : curHist;
    setState({ currentGenerated: secret, genHistory: nextHist });

    renderColoredPassword(els.genColoredOutput, secret);
    els.genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${(res.strengthTier || 'strong').toUpperCase()}`;
    els.genEntropyPill.dataset.tier = res.strengthTier || 'strong';
    els.genLatencyPill.textContent = `C11 CSPRNG · ${((res.elapsedUs || 0) / 1000).toFixed(2)} ms`;
    renderGenHistory();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderGenHistory() {
  const { genHistory } = getState();
  clear(els.genHistoryList);
  const items = genHistory.map((item) =>
    el(
      'li',
      { className: 'gen-history-item' },
      el('code', null, item),
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-subtle btn-sm',
          onClick: async () => {
            try {
              await navigator.clipboard.writeText(item);
              showToast('Copied historical secret to clipboard.', 'success');
            } catch {
              showToast('Clipboard permission denied.', 'error');
            }
          },
        },
        'Copy',
      ),
    ),
  );
  mount(els.genHistoryList, items);
}

function openGeneratorDialog() {
  syncSliderVisual(els.genPwLen);
  syncSliderVisual(els.genPpWords);
  syncSliderVisual(els.genPinLen);
  els.genDialog.showModal();
  void runGeneratorPreview();
}

/* ---------------- Import & Export Dialog ---------------- */

function syncExportFormatUI() {
  const fmt = els.exportFormat.value;
  const isEncrypted = ['lockfast', 'bitwarden-enc-json', 'bitwarden-org-enc-json', 'proton-pgp', 'proton-pgp-zip'].includes(fmt);
  els.exportPwField.hidden = !isEncrypted;
  els.exportPassword.required = isEncrypted;
  els.exportPlaintextWarn.hidden = isEncrypted;
  els.exportError.hidden = true;
}

function openTransferDialog(tab = 'export') {
  for (const btn of els.transferDialog.querySelectorAll('[data-xfer-tab]')) {
    btn.setAttribute('aria-selected', btn.dataset.xferTab === tab ? 'true' : 'false');
  }
  els.exportForm.hidden = tab !== 'export';
  els.importForm.hidden = tab !== 'import';
  els.exportError.hidden = true;
  els.importError.hidden = true;
  els.importResult.hidden = true;
  syncExportFormatUI();
  els.transferDialog.showModal();
}

/* ---------------- Emergency Kit & Keyslots Dialog ---------------- */

async function refreshKeyslotsTable() {
  clear(els.keyslotsTbody);
  try {
    const data = await api.fetchKeyslots();
    const slots = Array.isArray(data.keyslots) ? data.keyslots : [];
    if (slots.length === 0) {
      mount(
        els.keyslotsTbody,
        el('tr', null, el('td', { colSpan: 5, className: 'muted' }, 'No emergency keyslots enrolled yet.')),
      );
      return;
    }
    const rows = slots.map((s) =>
      el(
        'tr',
        null,
        el('td', null, `#${s.id}`),
        el('td', null, s.label || '—'),
        el('td', null, s.type === 1 ? '1-of-1 Recovery Key' : `${s.threshold}-of-${s.shares} Shamir`),
        el('td', null, s.createdAt ? new Date(Number(s.createdAt) * 1000).toLocaleDateString() : '—'),
        el(
          'td',
          null,
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-danger-ghost btn-sm',
              onClick: async () => {
                try {
                  await api.revokeKeyslot(s.id);
                  await refreshKeyslotsTable();
                  showToast(`Revoked keyslot #${s.id}.`, 'success');
                } catch (err) {
                  showToast(err.message, 'error');
                }
              },
            },
            'Revoke',
          ),
        ),
      ),
    );
    mount(els.keyslotsTbody, rows);
  } catch (err) {
    mount(
      els.keyslotsTbody,
      el('tr', null, el('td', { colSpan: 5, className: 'form-error' }, err.message)),
    );
  }
}

function openEmergencyDialog() {
  els.ksGeneratedBox.hidden = true;
  clear(els.ksSecretsList);
  els.emergencyDialog.showModal();
  void refreshKeyslotsTable();
}

/* ---------------- Settings Dialog ---------------- */

function openSettingsDialog() {
  const { currentStatus, idleLimitSec } = getState();
  els.idleLockSelect.value = String(idleLimitSec);
  els.masterForm.reset();
  els.masterFormError.hidden = true;

  const st = currentStatus || {};
  const rows = [
    ['Lockfast Core', st.version || 'C11'],
    ['Vault Database', st.vaultPath || 'default'],
    ['Agent Daemon PID', st.agentRunning ? String(st.agentPid || 'active') : 'Stopped'],
    ['Agent Cache', `${st.cachedVaults || 0} vault(s) · ${st.agentIdleTimeoutSec || 900}s idle / ${st.agentMaxTtlSec || 3600}s max`],
    ['Clipboard Backend', st.clipboardAvailable ? 'Wayland/X11 native (30s auto-clear)' : 'Unavailable'],
    ['C11 Last Latency', els.c11LatencyText.textContent],
  ];
  clear(els.engineDiagGrid);
  mount(
    els.engineDiagGrid,
    rows.map(([k, v]) => el('div', { className: 'pk-item' }, el('dt', null, k), el('dd', null, v))),
  );
  els.settingsDialog.showModal();
}

/* ---------------- Event Listeners ---------------- */

for (const btn of document.querySelectorAll('[data-close-dialog]')) {
  btn.addEventListener('click', () => {
    const dlg = byId(btn.dataset.closeDialog);
    if (dlg) dlg.close();
  });
}

els.openSidebarBtn.addEventListener('click', () => {
  els.sidebar.dataset.open = 'true';
  els.openSidebarBtn.setAttribute('aria-expanded', 'true');
  els.sidebarScrim.hidden = false;
  const closeBtn = byId('close-sidebar-btn');
  if (closeBtn) closeBtn.focus();
});
els.sidebarScrim.addEventListener('click', () => { closeMobileSidebar(true); });
els.lockBtn.addEventListener('click', () => { void lockVaultNow(); });

els.openPaletteBtn.addEventListener('click', openPalette);
els.addEntryBtn.addEventListener('click', () => openAddDialog(null));
if (els.addTypeMenu && els.addMenuTrigger) {
  els.addTypeMenu.addEventListener('toggle', (e) => {
    const isOpen = e.newState === 'open';
    els.addMenuTrigger.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
  });
  els.addTypeMenu.addEventListener('click', (e) => {
    const btn = e.target.closest('.add-type-option[data-create-kind]');
    if (!btn) return;
    if (typeof els.addTypeMenu.hidePopover === 'function') {
      els.addTypeMenu.hidePopover();
    }
    openAddDialog(null, btn.dataset.createKind);
  });
}

els.clearClipboardBtn.addEventListener('click', () => {
  void clearClipboardNow();
});

els.searchForm.addEventListener('submit', (e) => e.preventDefault());
els.searchQuery.addEventListener('input', () => {
  const q = els.searchQuery.value;
  setState({ searchQuery: q });
  const { activeView } = getState();
  if (activeView === 'totp') {
    renderCurrentTotpGrid();
    return;
  }
  if (q.trim() && activeView === 'watchtower') {
    void switchView('all');
    return;
  }
  applyFilters();
});
els.clearSearchBtn.addEventListener('click', () => {
  setState({ searchQuery: '' });
  if (getState().activeView === 'totp') {
    els.searchQuery.value = '';
    renderCurrentTotpGrid();
  } else {
    applyFilters();
  }
  els.searchQuery.focus();
});

if (els.listPane && els.listHeaderSlot) {
  els.listPane.addEventListener(
    'scroll',
    () => {
      els.listHeaderSlot.classList.toggle('is-stuck', els.listPane.scrollTop > 2);
    },
    { passive: true },
  );
}

if (els.detailPane) {
  els.detailPane.addEventListener(
    'scroll',
    () => {
      els.detailPane.classList.toggle('is-scrolled', els.detailPane.scrollTop > 2);
    },
    { passive: true },
  );
}

for (const radio of els.entryForm.querySelectorAll('input[name="pw-mode"]')) {
  radio.addEventListener('change', () => {
    const mode = els.entryForm.querySelector('input[name="pw-mode"]:checked').value;
    const enable = mode === 'set';
    els.entryPassword.disabled = !enable;
    els.entryGenToggleBtn.disabled = !enable;
    if (!enable) {
      els.entryPassword.value = '';
      els.entryInlineGen.hidden = true;
    }
    updateEntryStrengthBar();
  });
}

for (const radio of els.entryForm.querySelectorAll('input[name="totp-mode"]')) {
  radio.addEventListener('change', () => {
    const mode = els.entryForm.querySelector('input[name="totp-mode"]:checked').value;
    const enable = mode === 'set';
    els.entryTotp.disabled = !enable;
    if (!enable) els.entryTotp.value = '';
  });
}

els.entryPwToggleBtn.addEventListener('click', () => {
  const showing = els.entryPassword.type === 'text';
  els.entryPassword.type = showing ? 'password' : 'text';
  els.entryPwToggleBtn.textContent = showing ? 'Show' : 'Hide';
  els.entryPwToggleBtn.setAttribute('aria-pressed', showing ? 'false' : 'true');
});

els.entryPassword.addEventListener('input', updateEntryStrengthBar);
els.entryNotes.addEventListener('input', updateNotesByteCount);

els.entryGenToggleBtn.addEventListener('click', () => {
  els.entryInlineGen.hidden = !els.entryInlineGen.hidden;
  if (!els.entryInlineGen.hidden) {
    syncSliderVisual(els.inlineGenLen);
  }
});

els.inlineGenLen.addEventListener('input', () => {
  els.inlineGenLenVal.textContent = els.inlineGenLen.value;
  syncSliderVisual(els.inlineGenLen);
});

async function fillInlineGenerated(mode) {
  try {
    const body =
      mode === 'passphrase'
        ? { mode: 'passphrase', words: 4, separator: '-', capitalize: true, includeNumber: true, copy: false }
        : { mode: 'password', length: Number(els.inlineGenLen.value) || 24, copy: false };
    const res = await api.generateSecret(body);
    els.entryPassword.value = res.password || '';
    els.entryPassword.type = 'text';
    els.entryPwToggleBtn.textContent = 'Hide';
    els.entryPwToggleBtn.setAttribute('aria-pressed', 'true');
    updateEntryStrengthBar();
  } catch (err) {
    els.entryFormError.textContent = err.message;
    els.entryFormError.hidden = false;
  }
}

els.inlineGenRefreshBtn.addEventListener('click', () => { void fillInlineGenerated('password'); });
els.inlineGenPassphraseBtn.addEventListener('click', () => { void fillInlineGenerated('passphrase'); });

els.entryForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.entryFormError.hidden = true;
  const editId = els.entryIdHidden.value;
  els.entrySaveBtn.disabled = true;

  try {
    if (!editId) {
      const res = await api.createEntry({
        title: els.entryTitle.value.trim(),
        username: els.entryUsername.value.trim(),
        url: els.entryUrl.value.trim(),
        folder: els.entryFolder.value.trim(),
        collection: els.entryCollection.value.trim(),
        password: els.entryPassword.value,
        notes: els.entryNotes.value.trim(),
        totp: els.entryTotp.value.trim(),
      });
      recordEntryModified(res.id);
      setState({ auditCache: null, selectedId: Number(res.id) });
      els.entryDialog.close();
      await loadEntries(true);
      showToast(`Saved item #${res.id}.`, 'success');
    } else {
      const pwMode = els.entryForm.querySelector('input[name="pw-mode"]:checked').value;
      const totpMode = els.entryForm.querySelector('input[name="totp-mode"]:checked').value;
      await api.updateEntry(editId, {
        title: els.entryTitle.value.trim(),
        username: els.entryUsername.value.trim(),
        url: els.entryUrl.value.trim(),
        folder: els.entryFolder.value.trim(),
        collection: els.entryCollection.value.trim(),
        passwordMode: pwMode,
        password: pwMode === 'set' ? els.entryPassword.value : '',
        notes: els.entryNotes.value.trim(),
        totpMode,
        totp: totpMode === 'set' ? els.entryTotp.value.trim() : '',
      });
      recordEntryModified(editId);
      setState({ auditCache: null });
      els.entryDialog.close();
      await loadEntries(true);
      showToast(`Updated item #${editId}.`, 'success');
    }
  } catch (err) {
    els.entryFormError.textContent = err.message;
    els.entryFormError.hidden = false;
  } finally {
    els.entrySaveBtn.disabled = false;
  }
});

els.confirmDeleteBtn.addEventListener('click', async () => {
  const entry = getState().inspectedEntry;
  if (!entry) return;
  const id = entry.id;
  els.confirmDeleteBtn.disabled = true;
  try {
    await api.deleteEntry(id);
    setState({ auditCache: null, selectedId: null });
    els.deleteDialog.close();
    await loadEntries(false);
    showToast(`Deleted item #${id}.`, 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    els.confirmDeleteBtn.disabled = false;
  }
});

for (const tabBtn of els.genDialog.querySelectorAll('[data-gen-mode]')) {
  tabBtn.addEventListener('click', () => {
    const mode = tabBtn.dataset.genMode;
    setState({ genMode: mode });
    for (const b of els.genDialog.querySelectorAll('[data-gen-mode]')) {
      b.setAttribute('aria-selected', b === tabBtn ? 'true' : 'false');
    }
    els.genOptsPassword.hidden = mode !== 'password';
    els.genOptsPassphrase.hidden = mode !== 'passphrase';
    els.genOptsPin.hidden = mode !== 'pin';
    void runGeneratorPreview(mode);
  });
}

els.genPwLen.addEventListener('input', () => {
  els.genPwLenVal.textContent = els.genPwLen.value;
  syncSliderVisual(els.genPwLen);
  void runGeneratorPreview('password');
});
els.genPpWords.addEventListener('input', () => {
  els.genPpWordsVal.textContent = els.genPpWords.value;
  syncSliderVisual(els.genPpWords);
  void runGeneratorPreview('passphrase');
});
els.genPinLen.addEventListener('input', () => {
  els.genPinLenVal.textContent = els.genPinLen.value;
  syncSliderVisual(els.genPinLen);
  void runGeneratorPreview('pin');
});

for (const ctrl of [
  els.genOptUpper, els.genOptLower, els.genOptDigits, els.genOptSymbols, els.genOptNoambig,
  els.genPpSep, els.genPpCap, els.genPpNum,
]) {
  ctrl.addEventListener('change', () => { void runGeneratorPreview(); });
}

els.genRegenerateBtn.addEventListener('click', () => { void runGeneratorPreview(); });

els.genCopyBtn.addEventListener('click', async () => {
  const { genMode, currentGenerated } = getState();
  const payload = { mode: genMode, copy: true };
  if (genMode === 'password') {
    payload.length = Number(els.genPwLen.value) || 24;
    payload.upper = els.genOptUpper.checked;
    payload.lower = els.genOptLower.checked;
    payload.digits = els.genOptDigits.checked;
    payload.symbols = els.genOptSymbols.checked;
    payload.noAmbiguous = els.genOptNoambig.checked;
  } else if (genMode === 'passphrase') {
    payload.words = Number(els.genPpWords.value) || 5;
    payload.separator = els.genPpSep.value || '-';
    payload.capitalize = els.genPpCap.checked;
    payload.includeNumber = els.genPpNum.checked;
  } else {
    payload.length = Number(els.genPinLen.value) || 6;
  }
  try {
    const res = await api.generateSecret(payload);
    els.genDialog.close();
    startClipboardCountdown(30);
    showToast(res.message, 'success');
  } catch (err) {
    if (currentGenerated) {
      try {
        await navigator.clipboard.writeText(currentGenerated);
        els.genDialog.close();
        showToast('Copied generated secret to browser clipboard.', 'success');
        return;
      } catch {}
    }
    showToast(err.message, 'error');
  }
});

for (const tabBtn of els.transferDialog.querySelectorAll('[data-xfer-tab]')) {
  tabBtn.addEventListener('click', () => {
    openTransferDialog(tabBtn.dataset.xferTab);
  });
}

els.exportFormat.addEventListener('change', syncExportFormatUI);

els.exportForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.exportError.hidden = true;
  els.exportSubmitBtn.disabled = true;
  try {
    const format = els.exportFormat.value;
    const password = els.exportPwField.hidden ? '' : els.exportPassword.value;
    const { blob, filename, exportedCount } = await api.exportVault(format, password);
    const url = URL.createObjectURL(blob);
    const a = el('a', { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    els.exportPassword.value = '';
    els.transferDialog.close();
    showToast(`Exported ${exportedCount} items to ${filename}.`, 'success');
  } catch (err) {
    els.exportError.textContent = err.message;
    els.exportError.hidden = false;
  } finally {
    els.exportSubmitBtn.disabled = false;
  }
});

els.importForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.importError.hidden = true;
  els.importResult.hidden = true;
  const file = els.importFile.files?.[0];
  if (!file) {
    els.importError.textContent = 'Select a file to import.';
    els.importError.hidden = false;
    return;
  }
  els.importSubmitBtn.disabled = true;
  try {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('format', els.importFormat.value);
    if (els.importPassword.value) {
      formData.append('password', els.importPassword.value);
    }
    const data = await api.importVault(formData);
    els.importPassword.value = '';
    els.importFile.value = '';
    setState({ auditCache: null });
    els.importResult.textContent = `Imported ${data.imported || 0} entries (${data.skipped || 0} skipped) using ${data.format}.`;
    els.importResult.hidden = false;
    await loadEntries(true);
    showToast(`Imported ${data.imported || 0} items.`, 'success');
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

els.ksScheme.addEventListener('change', () => {
  els.ksCustomRow.hidden = els.ksScheme.value !== 'custom';
});

els.keyslotCreateForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  let threshold = 2;
  let shares = 3;
  const val = els.ksScheme.value;
  if (val === '1-1') { threshold = 1; shares = 1; }
  else if (val === '3-5') { threshold = 3; shares = 5; }
  else if (val === 'custom') {
    threshold = Number(els.ksThreshold.value);
    shares = Number(els.ksShares.value);
  }
  els.ksCreateBtn.disabled = true;
  try {
    const res = await api.createKeyslot({
      threshold,
      shares,
      label: els.ksLabel.value.trim(),
    });
    els.ksLabel.value = '';
    els.ksGeneratedTitle.textContent = `${res.label} (${res.threshold}-of-${res.shares})`;
    const secrets = Array.isArray(res.secrets) ? res.secrets : [];

    clear(els.ksSecretsList);
    mount(
      els.ksSecretsList,
      secrets.map((sec, i) => {
        const cpBtn = el(
          'button',
          {
            type: 'button',
            className: 'btn btn-subtle btn-sm',
            onClick: async () => {
              try {
                await navigator.clipboard.writeText(sec);
                cpBtn.textContent = 'Copied';
              } catch {}
            },
          },
          'Copy',
        );
        return el(
          'div',
          { className: 'share-card-row' },
          el('strong', null, secrets.length === 1 ? 'Key:' : `#${i + 1}:`),
          el('code', null, sec),
          cpBtn,
        );
      }),
    );

    els.printKitMeta.textContent = `Kit: ${res.label} · Scheme: ${res.threshold}-of-${res.shares} · Generated: ${new Date().toISOString()}`;
    els.printKitShares.replaceChildren(...secrets.map((sec) => el('li', null, sec)));
    els.ksGeneratedBox.hidden = false;
    await refreshKeyslotsTable();
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    els.ksCreateBtn.disabled = false;
  }
});

els.ksPrintBtn.addEventListener('click', () => {
  window.print();
});

els.rotateDekForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.rotateDekBtn.disabled = true;
  try {
    await api.rotateDek(els.rotateDekPw.value);
    els.rotateDekPw.value = '';
    els.ksGeneratedBox.hidden = true;
    clear(els.ksSecretsList);
    await refreshKeyslotsTable();
    showToast('Rotated vault DEK, re-encrypted all entries, and revoked old keyslots.', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    els.rotateDekBtn.disabled = false;
  }
});

for (const btn of document.querySelectorAll('.theme-opt')) {
  btn.addEventListener('click', () => {
    applyThemePreference(btn.dataset.themeVal);
  });
}

els.autoLockToggle.addEventListener('change', async () => {
  try {
    await api.updateSettings({ autoLockOnExit: els.autoLockToggle.checked });
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.idleLockSelect.addEventListener('change', () => {
  const nextLimit = Number(els.idleLockSelect.value) || 0;
  setState({ idleLimitSec: nextLimit });
  saveIdlePreference(nextLimit);
  startIdleTimer();
});

els.masterForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.masterFormError.hidden = true;
  if (els.newMasterPw.value !== els.confirmMasterPw.value) {
    els.masterFormError.textContent = 'New passwords do not match.';
    els.masterFormError.hidden = false;
    return;
  }
  els.masterSaveBtn.disabled = true;
  try {
    await api.changeMasterPassword(els.curMasterPw.value, els.newMasterPw.value);
    els.masterForm.reset();
    els.settingsDialog.close();
    showToast('Master password updated and agent DEK refreshed.', 'success');
  } catch (err) {
    els.masterFormError.textContent = err.message;
    els.masterFormError.hidden = false;
  } finally {
    els.masterSaveBtn.disabled = false;
  }
});

/* ---------------- Global Keyboard Shortcuts ---------------- */

for (const ev of ['pointerdown', 'keydown', 'scroll']) {
  document.addEventListener(ev, api.touchActivity, { passive: true });
}

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    if (!els.vaultShell.hidden && quickAccess) {
      e.preventDefault();
      if (els.paletteDialog.open) quickAccess.close(true);
      else openPalette();
    }
    return;
  }

  if (document.querySelector('dialog[open]')) return;

  if (e.key === 'Escape' && els.sidebar.dataset.open === 'true') {
    e.preventDefault();
    closeMobileSidebar(true);
    return;
  }

  if (e.key === 'Escape' && !els.editorCard.hidden) {
    if (!document.querySelector('[popover]:popover-open')) {
      e.preventDefault();
      cancelInPlaceEdit();
    }
    return;
  }

  if (!els.editorCard.hidden) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      const form = byId('inline-edit-form');
      if (form) form.requestSubmit();
    }
    return;
  }

  const target = e.target;
  const isTyping =
    target &&
    (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT');

  if (e.key === 'Escape' && target === els.searchQuery) {
    setState({ searchQuery: '' });
    if (getState().activeView === 'totp') {
      els.searchQuery.value = '';
      renderCurrentTotpGrid();
    } else {
      applyFilters();
    }
    els.searchQuery.blur();
    return;
  }
  if (isTyping || els.vaultShell.hidden) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;

  const { activeView, filteredEntries, selectedId, inspectedEntry } = getState();

  if (e.key === '/') {
    e.preventDefault();
    if (activeView === 'watchtower') {
      void switchView('all').then(() => {
        els.searchQuery.focus();
        els.searchQuery.select();
      });
    } else {
      els.searchQuery.focus();
      els.searchQuery.select();
    }
  } else if (e.key === '?') {
    e.preventDefault();
    els.helpDialog.showModal();
  } else if (e.key === 'j' || e.key === 'ArrowDown') {
    if (activeView === 'watchtower' || activeView === 'totp') return;
    e.preventDefault();
    if (filteredEntries.length === 0) return;
    const idx = filteredEntries.findIndex((item) => item.id === selectedId);
    const nextIdx = idx < 0 ? 0 : Math.min(filteredEntries.length - 1, idx + 1);
    void selectEntry(filteredEntries[nextIdx].id);
  } else if (e.key === 'k' || e.key === 'ArrowUp') {
    if (activeView === 'watchtower' || activeView === 'totp') return;
    e.preventDefault();
    if (filteredEntries.length === 0) return;
    const idx = filteredEntries.findIndex((item) => item.id === selectedId);
    const prevIdx = idx <= 0 ? 0 : idx - 1;
    void selectEntry(filteredEntries[prevIdx].id);
  } else if (e.key === 'g') {
    e.preventDefault();
    if (filteredEntries.length > 0) void selectEntry(filteredEntries[0].id);
  } else if (e.key === 'G') {
    e.preventDefault();
    if (filteredEntries.length > 0) void selectEntry(filteredEntries[filteredEntries.length - 1].id);
  } else if (e.key === 'a') {
    e.preventDefault();
    openAddDialog(null);
  } else if (e.key === 'e') {
    e.preventDefault();
    void openInPlaceEditor('edit');
  } else if (e.key === 'd') {
    e.preventDefault();
    openDeleteDialog();
  } else if (e.key === 'r') {
    e.preventDefault();
    void toggleRevealPassword();
  } else if (e.key === 'v') {
    e.preventDefault();
    void openLargeTypeModal();
  } else if (e.key === 'y') {
    e.preventDefault();
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'password', activeInspector?.copyPwBtn);
  } else if (e.key === 'u') {
    e.preventDefault();
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'username', activeInspector?.copyUserBtn);
  } else if (e.key === 't') {
    e.preventDefault();
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'totp', activeInspector?.copyTotpBtn);
  } else if (e.key === 'p') {
    e.preventDefault();
    openGeneratorDialog();
  } else if (e.key === 'L') {
    e.preventDefault();
    void lockVaultNow();
  }
});

/* ---------------- Bootstrapping ---------------- */

async function consumeHashDirectives(triggerNav = false) {
  if (location.hash.length <= 1) return;
  const params = new URLSearchParams(location.hash.slice(1));
  const token = params.get('token');
  const reqView = params.get('view');
  const reqAction = params.get('action');

  if (
    reqView === 'watchtower' ||
    reqView === 'totp' ||
    reqView === 'favorites' ||
    reqView === 'cat:passkeys' ||
    reqView === 'all'
  ) {
    pendingLaunchView = reqView;
  }
  if (reqAction === 'generate' || reqAction === 'new-login' || reqAction === 'new-note') {
    pendingLaunchAction = reqAction;
  }
  if (token || reqView || reqAction) {
    history.replaceState(null, '', '/');
  }
  if (token) {
    try {
      await api.authenticateToken(token);
    } catch (err) {
      showToast(err.message, 'error');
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
      if (nextAct === 'generate') openGeneratorDialog();
      else if (nextAct === 'new-login') openAddDialog(null, 'login');
      else if (nextAct === 'new-note') openAddDialog(null, 'note');
    }
  }
}

async function bootstrap() {
  initThemeUI();
  installDialogPolyfills();
  renderEmptyInspector(els.inspectorEmpty);
  presence.connect();
  window.addEventListener('hashchange', () => {
    void consumeHashDirectives(true);
  });
  await consumeHashDirectives(false);
  await refreshState();
}

void bootstrap();
