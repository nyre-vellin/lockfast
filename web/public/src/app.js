import * as api from './api.js';
import { getCategoryMeta, inferEntryType } from './categories.js';
import {
  ariaNotify,
  byId,
  clear,
  el,
  mount,
  positionAnchoredPopover,
} from './dom.js';
import {
  computeTotpRemaining,
  estimatePasswordStrength,
  formatTotpCode,
  renderColoredPassword,
  renderSafeMarkdown,
} from './format.js';
import { icon, inlineSvgIcon } from './icons.js';
import { createQrSvg } from './qr.js';
import {
  consumeLegacyLocalFavorites,
  entryKey,
  getState,
  loadDensity,
  loadIdlePreference,
  loadSortBy,
  loadSortDir,
  loadStoredTheme,
  normalizeSortBy,
  saveCollapsedSections,
  saveCollapsedTags,
  saveDensity,
  saveIdlePreference,
  saveSortBy,
  saveSortDir,
  setState,
} from './state.js';
import { initQuickAccess } from './views/command-palette.js';
import { renderInPlaceEditor } from './views/editor.js';
import {
  renderEmptyInspector,
  renderInspectorView,
  updateInspectorFavoriteUI,
  updateTotpCountdownUI,
} from './views/inspector.js';
import {
  initListHeader,
  renderBulkActionBar,
  renderItemList,
  syncSelectedRow,
  updateListHeader,
} from './views/item-list.js';
import { renderLockScreen, triggerUnlockShake } from './views/lock-screen.js';
import { renderSidebar } from './views/sidebar.js';
import {
  flashTotpCardCopied,
  renderTotpGridView,
  updateTotpGridTimers,
} from './views/totp-grid.js';
import {
  renderWatchtowerView,
  updateWatchtowerFindings,
} from './views/watchtower.js';

const els = {
  gateShell: byId('gate-shell'),
  vaultShell: byId('vault-shell'),
  sidebarScrim: byId('sidebar-scrim'),
  sidebar: byId('sidebar'),
  openSidebarBtn: byId('open-sidebar-btn'),
  topbarViewTitle: byId('topbar-view-title'),
  searchForm: byId('search-form'),
  searchQuery: byId('search-query'),
  clearSearchBtn: byId('clear-search-btn'),
  openPaletteBtn: byId('open-palette-btn'),
  clipboardPill: byId('clipboard-pill'),
  clipboardSec: byId('clipboard-sec'),
  clearClipboardBtn: byId('clear-clipboard-btn'),
  idlePill: byId('idle-pill'),
  idleRem: byId('idle-rem'),
  latencyText: byId('c11-latency-text'),
  addEntryBtn: byId('add-entry-btn'),
  addMenuTrigger: byId('add-menu-trigger'),
  addTypeMenu: byId('add-type-menu'),
  lockBtn: byId('lock-btn'),

  listPane: byId('list-pane'),
  scopeStatusBanner: byId('scope-status-banner'),
  listHeaderSlot: byId('list-header-slot'),
  bulkActionSlot: byId('bulk-action-slot'),
  entriesList: byId('entries-list'),
  detailPane: byId('detail-pane'),
  inspectorEmpty: byId('inspector-empty'),
  inspectorCard: byId('inspector-card'),
  editorCard: byId('editor-card'),
  watchtowerView: byId('watchtower-view'),
  totpView: byId('totp-view'),
  folderDatalist: byId('folder-datalist'),
  collectionDatalist: byId('collection-datalist'),

  toastRegion: byId('toast-region'),
  vaultSwitcherPopover: byId('vault-switcher-popover'),
  rowContextMenu: byId('row-context-menu'),
  paletteDialog: byId('palette-dialog'),
  largeTypeDialog: byId('large-type-dialog'),
  largeTypeGrid: byId('large-type-grid'),
  deleteDialog: byId('delete-dialog'),
  deleteEntryName: byId('delete-entry-name'),
  deleteDialogCopy: byId('delete-dialog-copy'),
  deleteError: byId('delete-error'),
  confirmDeleteBtn: byId('confirm-delete-btn'),

  genDialog: byId('gen-dialog'),
  genColoredOutput: byId('gen-colored-output'),
  genEntropyPill: byId('gen-entropy-pill'),
  genLatencyPill: byId('gen-latency-pill'),
  genPwLen: byId('gen-pw-len'),
  genPwLenVal: byId('gen-pw-len-val'),
  genOptUpper: byId('gen-opt-upper'),
  genOptLower: byId('gen-opt-lower'),
  genOptDigits: byId('gen-opt-digits'),
  genOptSymbols: byId('gen-opt-symbols'),
  genOptNoAmbig: byId('gen-opt-noambig'),
  genOptsPassword: byId('gen-opts-password'),
  genOptsPassphrase: byId('gen-opts-passphrase'),
  genPpWords: byId('gen-pp-words'),
  genPpWordsVal: byId('gen-pp-words-val'),
  genPpSep: byId('gen-pp-sep'),
  genPpCap: byId('gen-pp-cap'),
  genPpNum: byId('gen-pp-num'),
  genOptsPin: byId('gen-opts-pin'),
  genPinLen: byId('gen-pin-len'),
  genPinLenVal: byId('gen-pin-len-val'),
  genHistoryList: byId('gen-history-list'),
  genError: byId('gen-error'),
  genRegenerateBtn: byId('gen-regenerate-btn'),
  genCopyBtn: byId('gen-copy-btn'),

  transferDialog: byId('transfer-dialog'),
  exportForm: byId('export-form'),
  exportFormat: byId('export-format'),
  exportPwField: byId('export-pw-field'),
  exportPassword: byId('export-password'),
  exportPlaintextWarn: byId('export-plaintext-warn'),
  exportConsentWrap: byId('export-consent-wrap'),
  exportConsent: byId('export-plaintext-consent'),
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
  emergencyError: byId('emergency-error'),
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

  qrDialog: byId('qr-dialog'),
  qrDialogSub: byId('qr-dialog-sub'),
  qrCodeStage: byId('qr-code-stage'),
  qrCopyUriBtn: byId('qr-copy-uri-btn'),

  vaultCreateDialog: byId('vault-create-dialog'),
  vaultCreateForm: byId('vault-create-form'),
  vaultCreateName: byId('vault-create-name'),
  vaultCreateNs: byId('vault-create-ns'),
  vaultCreatePw: byId('vault-create-pw'),
  vaultCreateConfirm: byId('vault-create-confirm'),
  vaultCreateError: byId('vault-create-error'),

  vaultUnlockDialog: byId('vault-unlock-dialog'),
  vaultUnlockForm: byId('vault-unlock-form'),
  vaultUnlockSub: byId('vault-unlock-sub'),
  vaultUnlockPw: byId('vault-unlock-pw'),
  vaultUnlockError: byId('vault-unlock-error'),

  collectionDialog: byId('collection-dialog'),
  collectionForm: byId('collection-form'),
  collectionEditId: byId('collection-edit-id'),
  collectionEditName: byId('collection-edit-name'),
  collectionVaultsList: byId('collection-vaults-list'),
  collectionError: byId('collection-error'),
  collectionDeleteBtn: byId('collection-delete-btn'),

  transferItemDialog: byId('transfer-item-dialog'),
  transferItemForm: byId('transfer-item-form'),
  xferItemSummary: byId('xfer-item-summary'),
  xferItemKind: byId('xfer-item-kind'),
  xferItemDst: byId('xfer-item-dst'),
  xferItemError: byId('xfer-item-error'),
  xferItemSubmit: byId('xfer-item-submit'),

  vaultManageDialog: byId('vault-manage-dialog'),
  vaultManageError: byId('vault-manage-error'),
  vmNewVaultBtn: byId('vm-new-vault-btn'),
  vmVaultsList: byId('vm-vaults-list'),
  vmEnrollForm: byId('vm-enroll-form'),
  vmEnrollPath: byId('vm-enroll-path'),
  vmEnrollNs: byId('vm-enroll-ns'),
  vmNsList: byId('vm-ns-list'),
  vmNsForm: byId('vm-ns-form'),
  vmNsName: byId('vm-ns-name'),
  vmNsKind: byId('vm-ns-kind'),
  vmJournalSec: byId('vm-journal-sec'),
  vmJournalList: byId('vm-journal-list'),

  settingsDialog: byId('settings-dialog'),
  settingsError: byId('settings-error'),
  autoLockToggle: byId('auto-lock-toggle'),
  idleLockSelect: byId('idle-lock-select'),
  masterForm: byId('master-form'),
  curMasterPw: byId('cur-master-pw'),
  newMasterPw: byId('new-master-pw'),
  confirmMasterPw: byId('confirm-master-pw'),
  masterFormError: byId('master-form-error'),
  masterSaveBtn: byId('master-save-btn'),
  engineDiagGrid: byId('engine-diag-grid'),

  unsavedDialog: byId('unsaved-dialog'),
  unsavedKeepBtn: byId('unsaved-keep-btn'),
  unsavedStayBtn: byId('unsaved-stay-btn'),
  unsavedDiscardBtn: byId('unsaved-discard-btn'),
  helpDialog: byId('help-dialog'),
  printKitArea: byId('print-kit-area'),
};

let gateRefs = null;
let listHeaderRefs = null;
let inspectorRefs = null;
let editorCtrl = null;
let pendingUnsavedAction = null;
let watchtowerRefs = null;
let totpGridRefs = null;
let paletteApi = null;

let clipTimer = null;
let clipRemainingSec = 0;
let activeClipboardToast = null;
let secretAutoHideTimer = null;
let totpTimer = null;
let idleTimer = null;
let largeTypeTimer = null;
let searchDebounceTimer = null;
let inspectSeq = 0;
let pendingUnlockVaultUuid = '';
let pendingTransferItems = [];
let pendingDeleteTarget = null;

function activeTargetVaultUuid() {
  const st = getState();
  return st.inspectedEntry?.vaultUuid || st.selectedVaultUuid || st.activeVaultUuid || '';
}

function getSelectedEntryRecord() {
  const st = getState();
  if (st.inspectedEntry) return st.inspectedEntry;
  if (st.selectedKey) {
    const byKey = st.entries.find((e) => entryKey(e) === st.selectedKey);
    if (byKey) return byKey;
  }
  return st.entries.find((e) => e.id === st.selectedId) || null;
}

function vaultLabelForState(v) {
  if (!v) return 'Vault';
  return v.unlocked ? v.displayName || v.filename.replace(/\.db$/i, '') : `Locked (${v.filename})`;
}
let genMode = 'password';
let genHistory = [];
let lastGeneratedSecret = '';
let currentQrUri = '';
let totpFilterQuery = '';
let totpLastStep = new Map();
let pendingDeleteMode = 'permanent'; // 'trash' | 'permanent'
let pendingDeleteId = null;

/* ---------------- Utilities & Theme ---------------- */

function updateLatency(us) {
  if (typeof us !== 'number' || !Number.isFinite(us) || us <= 0) return;
  els.latencyText.textContent = us < 1000 ? `${Math.round(us)}µs` : `${(us / 1000).toFixed(1)}ms`;
}

function showDialogError(node, msg) {
  if (!node) return;
  if (!msg) {
    node.hidden = true;
    node.textContent = '';
    return;
  }
  node.textContent = String(msg);
  node.hidden = false;
}

function applyThemePreference(pref) {
  const mode = pref === 'light' || pref === 'dark' ? pref : 'auto';
  document.documentElement.dataset.theme = mode;
  try {
    localStorage.setItem('lockfast-theme', mode);
  } catch {}
  setState({ theme: mode });
  document.querySelectorAll('.theme-opt').forEach((btn) => {
    const target = btn.dataset.themeVal === 'system' ? 'auto' : btn.dataset.themeVal;
    btn.setAttribute('aria-pressed', target === mode ? 'true' : 'false');
  });
}

function applyDensityPreference(density) {
  const d = density === 'compact' ? 'compact' : 'cozy';
  document.documentElement.dataset.density = d;
  saveDensity(d);
  setState({ density: d });
  document.querySelectorAll('.density-opt').forEach((btn) => {
    btn.setAttribute('aria-pressed', btn.dataset.densityVal === d ? 'true' : 'false');
  });
}

function syncSliderVisual(slider) {
  if (!slider) return;
  const min = Number(slider.min || 0);
  const max = Number(slider.max || 100);
  const val = Number(slider.value || min);
  const pct = max > min ? ((val - min) * 100) / (max - min) : 0;
  slider.style.setProperty('--val-pct', `${pct.toFixed(1)}%`);
}

function setWorkspacePaneMode(mode) {
  const showList = mode !== 'watchtower' && mode !== 'totp';
  els.listPane.hidden = !showList;
  els.inspectorEmpty.hidden = mode !== 'empty';
  els.inspectorCard.hidden = mode !== 'inspector';
  els.editorCard.hidden = mode !== 'editor';
  els.watchtowerView.hidden = mode !== 'watchtower';
  els.totpView.hidden = mode !== 'totp';
}

/* ---------------- Top-Layer Toast Notifications ---------------- */

function syncToastRegionPopover() {
  if (!els.toastRegion) return;
  const hasToasts = els.toastRegion.childElementCount > 0;
  try {
    if (hasToasts) {
      if (els.toastRegion.matches(':popover-open')) {
        els.toastRegion.hidePopover();
      }
      els.toastRegion.showPopover();
    } else if (els.toastRegion.matches(':popover-open')) {
      els.toastRegion.hidePopover();
    }
  } catch {}
}

function dismissToastNode(toast) {
  if (!toast || !toast.parentNode) return;
  if (toast === activeClipboardToast) activeClipboardToast = null;
  toast.remove();
  syncToastRegionPopover();
}

function dismissActiveClipboardToast() {
  if (activeClipboardToast) dismissToastNode(activeClipboardToast);
}

function showToast(message, kind = 'info', durationMs = 4200, opts = {}) {
  if (!message) return;
  const clipTotal = Number(opts.clipboardSec || 0);
  const subText = opts.sub || '';
  ariaNotify(clipTotal > 0 ? `${message} Clears in ${clipTotal} seconds.` : message, kind === 'error' ? 'assertive' : 'polite');

  if (clipTotal > 0) dismissActiveClipboardToast();
  while (els.toastRegion.childElementCount >= 3) {
    dismissToastNode(els.toastRegion.firstElementChild);
  }

  const toast = el('div', { className: `toast ${kind}` });
  const body = el(
    'div',
    { className: 'toast-body' },
    el('div', { className: 'toast-title', textContent: message }),
    subText ? el('div', { className: 'toast-sub muted', textContent: subText }) : null
  );
  toast.appendChild(body);

  let timerId = null;
  const closeNow = () => {
    if (timerId) { clearTimeout(timerId); timerId = null; }
    dismissToastNode(toast);
  };

  if (clipTotal > 0) {
    toast.classList.add('toast-clipboard');
    const countdownSpan = el('span', { className: 'toast-countdown', textContent: `Clears in ${clipTotal}s` });
    const barFill = el('div', { className: 'toast-progress-fill' });
    barFill.style.width = '100%';
    body.appendChild(countdownSpan);
    toast.append(
      el('button', { type: 'button', className: 'toast-action-btn', textContent: 'Clear', onClick: () => void clearClipboardNow() }),
      el('button', { type: 'button', className: 'toast-dismiss', 'aria-label': 'Dismiss', textContent: '×', onClick: closeNow }),
      el('div', { className: 'toast-progress', 'aria-hidden': 'true' }, barFill)
    );
    toast._countdownEl = countdownSpan;
    toast._progressFill = barFill;
    toast._totalSec = clipTotal;
    activeClipboardToast = toast;
  } else {
    toast.appendChild(el('button', { type: 'button', className: 'toast-dismiss', 'aria-label': 'Dismiss', textContent: '×', onClick: closeNow }));
  }

  els.toastRegion.appendChild(toast);
  syncToastRegionPopover();

  const life = clipTotal > 0 ? clipTotal * 1000 + 800 : durationMs;
  if (life > 0) {
    timerId = setTimeout(closeNow, life);
    toast._timerId = timerId;
  }
}

/* ---------------- Browser + C11 Clipboard Helpers ---------------- */

async function clearClipboardNow() {
  if (clipTimer) {
    clearInterval(clipTimer);
    clipTimer = null;
  }
  clipRemainingSec = 0;
  els.clipboardPill.hidden = true;
  dismissActiveClipboardToast();
  try {
    await navigator.clipboard?.writeText?.('');
  } catch {}
  try {
    const res = await api.clearClipboard();
    updateLatency(res.elapsedUs);
    showToast('Clipboard cleared cleanly.', 'info', 2500);
  } catch {
    showToast('Cleared active clipboard session.', 'info', 2500);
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
        const pct = Math.max(0, Math.min(100, (clipRemainingSec / activeClipboardToast._totalSec) * 100));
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
      showToast(`Copied ${label} via browser clipboard.`, 'success', 30000, { clipboardSec: 30 });
      return true;
    }
  } catch {}
  return false;
}

function reportCopyButton(button, ok) {
  if (!button) return;
  const orig = button.dataset.origLabel || button.textContent || 'Copy';
  if (!button.dataset.origLabel) button.dataset.origLabel = orig;
  const span = button.querySelector('.btn-label-inline');
  if (span) span.textContent = ok ? 'Copied' : 'Failed';
  else if (!button.querySelector('.ico')) button.textContent = ok ? 'Copied' : 'Failed';
  button.classList.toggle('is-copied', ok);
  setTimeout(() => {
    button.classList.remove('is-copied');
    if (span) span.textContent = 'Copy';
    else if (!button.querySelector('.ico')) button.textContent = orig;
  }, 1300);
}

/* ---------------- Secret Lifecycle & Idle Timer ---------------- */

function clearInspectorSecrets() {
  if (secretAutoHideTimer) {
    clearTimeout(secretAutoHideTimer);
    secretAutoHideTimer = null;
  }
  if (inspectorRefs) {
    if (inspectorRefs.passwordEl) {
      inspectorRefs.passwordEl.textContent = '••••••••••••';
      inspectorRefs.passwordEl.classList.add('is-masked');
      inspectorRefs.pwRevealed = false;
    }
    if (inspectorRefs.notesEl) {
      inspectorRefs.notesEl.textContent = 'Protected notes hidden — click Show to decrypt.';
      inspectorRefs.notesEl.classList.add('is-masked', 'muted');
      inspectorRefs.notesRevealed = false;
    }
    if (inspectorRefs.totpSecretEl) {
      inspectorRefs.totpSecretEl.textContent = '';
      inspectorRefs.totpSecretEl.hidden = true;
      inspectorRefs.totpSecretRevealed = false;
    }
  }
  if (els.largeTypeDialog.open) els.largeTypeDialog.close();
  clear(els.largeTypeGrid);
  if (els.qrDialog.open) els.qrDialog.close();
  clear(els.qrCodeStage);
  currentQrUri = '';
  if (byId('ed-password')) byId('ed-password').value = '';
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
  lastGeneratedSecret = '';
  genHistory = [];
  if (els.genColoredOutput) els.genColoredOutput.textContent = '';
  renderGenHistory();
  byId('detail-pane')?.querySelectorAll('input, textarea').forEach((node) => {
    if ('value' in node) node.value = '';
  });
  document.querySelectorAll('dialog[open]').forEach((dlg) => {
    if (dlg !== els.helpDialog) dlg.close();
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
    els.vaultCreateConfirm,
  ].forEach((node) => {
    if (node) node.value = '';
  });
}

function scheduleSecretAutoHide() {
  if (secretAutoHideTimer) clearTimeout(secretAutoHideTimer);
  secretAutoHideTimer = setTimeout(() => {
    secretAutoHideTimer = null;
    if (inspectorRefs?.pwRevealed) void toggleRevealPassword(true);
    if (inspectorRefs?.totpSecretRevealed) void toggleRevealTotpSecret(true);
  }, 30000);
}

function startIdleTimer() {
  if (idleTimer) clearInterval(idleTimer);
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
      void lockVaultNow('Vault auto-locked after browser inactivity timeout.');
      return;
    }
    if (rem <= 120) {
      const m = Math.floor(rem / 60);
      const s = String(rem % 60).padStart(2, '0');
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

/* ---------------- Vault Switcher & Preferences ---------------- */

async function persistVaultPrefs(patch) {
  const cur = getState().prefs || {};
  const next = { ...cur, ...patch };
  setState({ prefs: next });
  if (!getState().unlocked) return;
  try {
    await api.savePrefs(next);
  } catch {}
}

function applyVaultPrefs(prefs) {
  if (!prefs || typeof prefs !== 'object') return;
  const patch = { prefs };
  if (prefs.sortBy) {
    patch.sortBy = normalizeSortBy(prefs.sortBy);
    saveSortBy(patch.sortBy);
  }
  if (prefs.sortDir === 'asc' || prefs.sortDir === 'desc') {
    patch.sortDir = prefs.sortDir;
    saveSortDir(prefs.sortDir);
  }
  if (prefs.density === 'compact' || prefs.density === 'cozy') {
    applyDensityPreference(prefs.density);
  }
  if (typeof prefs.idleTimeoutSec === 'number' && prefs.idleTimeoutSec >= 0) {
    patch.idleTimeoutSec = prefs.idleTimeoutSec;
    saveIdlePreference(prefs.idleTimeoutSec);
  }
  setState(patch);
}

function renderScopeStatusBanner() {
  const box = els.scopeStatusBanner;
  if (!box) return;
  clear(box);
  const { registryStatus, registryError, vaults = [], scopeSummary, selection, journal = [] } = getState();
  const blocks = [];

  if (registryStatus && registryStatus !== 'ok') {
    blocks.push(
      el(
        'div',
        { className: 'scope-alert is-danger' },
        el('span', { textContent: registryError || 'Vault registry is corrupt or unsafe.' }),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-danger btn-xs',
            onClick: async () => {
              if (!confirm('Reset corrupted vault registry? Your vault .db files stay on disk and can be re-enrolled.')) return;
              try {
                await api.resetRegistry();
                await refreshState();
                showToast('Vault registry reset cleanly.', 'success');
              } catch (err) {
                showToast(err.message || 'Failed resetting registry', 'error');
              }
            },
          },
          'Reset Registry'
        )
      )
    );
  }

  if (scopeSummary && (scopeSummary.lockedCount > 0 || scopeSummary.missingCount > 0 || scopeSummary.offlineCount > 0 || scopeSummary.corruptCount > 0)) {
    const affected = vaults.filter((v) => v.inScope && !v.unlocked);
    const msgs = [];
    if (scopeSummary.lockedCount > 0) msgs.push(`${scopeSummary.lockedCount} locked`);
    if (scopeSummary.missingCount > 0) msgs.push(`${scopeSummary.missingCount} missing`);
    if (scopeSummary.offlineCount > 0) msgs.push(`${scopeSummary.offlineCount} offline`);
    if (scopeSummary.corruptCount > 0) msgs.push(`${scopeSummary.corruptCount} corrupt`);

    const btns = affected
      .filter((v) => v.state === 'locked')
      .map((v) =>
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-xs',
            onClick: () => openUnlockVaultDialog(v),
          },
          `Unlock ${v.filename}`
        )
      );
    blocks.push(
      el(
        'div',
        { className: 'scope-alert is-warn' },
        el('span', { textContent: `Scope (${selection?.type || 'vault'}): ${msgs.join(', ')} vault(s) unavailable.` }),
        btns.length > 0 ? el('div', { className: 'scope-alert-actions' }, ...btns) : null
      )
    );
  }

  if (journal.length > 0) {
    blocks.push(
      el(
        'div',
        { className: 'scope-alert is-info' },
        el('span', { textContent: `${journal.length} pending cross-vault transfer operation(s) can be resumed.` }),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-xs',
            onClick: () => void openVaultManageDialog(),
          },
          'Review Journal'
        )
      )
    );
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
  pop.appendChild(el('div', { className: 'menu-loading muted', textContent: 'Loading vaults…' }));
  try {
    pop.showPopover();
  } catch {}
  positionAnchoredPopover(anchorEl, pop, { align: 'start', useCssAnchor: false });

  try {
    const res = await api.fetchVaults();
    const vaults = res.vaults || [];
    const namespaces = res.namespaces || [];
    const collections = res.collections || [];
    const selection = res.selection || getState().selection;
    setState({
      vaults,
      namespaces,
      collections,
      selection,
      activeVault: res.activeVault || '',
      activeVaultUuid: res.activeVaultUuid || '',
    });
    clear(pop);
    pop.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: `menu-item${selection?.type === 'all' ? ' active' : ''}`,
          role: 'menuitem',
          onClick: async () => {
            try { pop.hidePopover(); } catch {}
            await handleSelectScope('all', '');
          },
        },
        icon('vault', 'ico ico-sm'),
        el('div', { className: 'vault-menu-label' }, el('strong', { textContent: 'All Vaults' }), el('span', { className: 'muted', textContent: `${vaults.filter((v) => v.unlocked).length}/${vaults.length} unlocked` }))
      )
    );
    for (const col of collections) {
      const isColSel = selection?.type === 'collection' && selection.targetId === col.id;
      pop.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: `menu-item${isColSel ? ' active' : ''}`,
            role: 'menuitem',
            onClick: async () => {
              try { pop.hidePopover(); } catch {}
              await handleSelectScope('collection', col.id);
            },
          },
          icon('tag', 'ico ico-sm'),
          el('div', { className: 'vault-menu-label' }, el('strong', { textContent: col.name }), el('span', { className: 'muted', textContent: `Collection · ${col.vaultUuids?.length || 0} vaults` }))
        )
      );
    }
    if (vaults.length > 0) pop.appendChild(el('hr', { className: 'menu-sep' }));
    for (const v of vaults) {
      const displayName = v.unlocked
        ? v.displayName || (v.filename === 'vault.db' ? 'Personal Vault' : v.filename.replace(/\.db$/i, ''))
        : `Locked (${v.filename})`;
      const isSel = selection?.type === 'vault' && selection.targetId === v.uuid;
      pop.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: `menu-item${isSel ? ' active' : ''}`,
            role: 'menuitem',
            onClick: async () => {
              try {
                pop.hidePopover();
              } catch {}
              await handleSelectScope('vault', v.uuid);
            },
          },
          icon(isSel ? 'check' : v.unlocked ? 'vault' : 'lock', 'ico ico-sm'),
          el(
            'div',
            { className: 'vault-menu-label' },
            el('strong', { textContent: displayName }),
            el('span', { className: 'muted', textContent: `${v.filename} · ${v.state}` })
          )
        )
      );
    }
    pop.append(
      el('hr', { className: 'menu-sep' }),
      el(
        'button',
        {
          type: 'button',
          className: 'menu-item',
          role: 'menuitem',
          onClick: () => {
            try {
              pop.hidePopover();
            } catch {}
            openCreateVaultDialog();
          },
        },
        icon('plus', 'ico ico-sm'),
        el('span', { textContent: 'New Encrypted Vault…' })
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'menu-item',
          role: 'menuitem',
          onClick: () => {
            try { pop.hidePopover(); } catch {}
            void openVaultManageDialog();
          },
        },
        icon('settings', 'ico ico-sm'),
        el('span', { textContent: 'Manage Vaults, Accounts & Journal…' })
      )
    );
    positionAnchoredPopover(anchorEl, pop, { align: 'start', useCssAnchor: false });
  } catch (err) {
    clear(pop);
    pop.appendChild(el('p', { className: 'form-error', textContent: err.message }));
  }
}

async function handleSelectScope(type, targetId) {
  try {
    closeMobileSidebar(false);
    clearAllInMemorySecrets();
    const res = await api.selectScope(type, targetId, '');
    updateLatency(res.elapsedUs);
    setState({
      status: res,
      selection: res.selection || { type, targetId, activeVaultUuid: res.activeVaultUuid || '' },
      activeVault: res.activeVault || '',
      activeVaultUuid: res.activeVaultUuid || '',
      namespaces: res.namespaces || getState().namespaces,
      collections: res.collections || getState().collections,
      unlocked: Boolean(res.unlocked),
      initialized: Boolean(res.initialized),
      entries: [],
      filteredEntries: [],
      selectedId: null,
      selectedVaultUuid: '',
      selectedKey: null,
      selectedIds: new Set(),
      inspectedEntry: null,
      audit: null,
      auditMap: new Map(),
      composerOpen: false,
    });
    await refreshState();
  } catch (err) {
    showToast(err.message || 'Failed switching scope', 'error');
  }
}

async function handleSwitchVault(target) {
  try {
    closeMobileSidebar(false);
    clearAllInMemorySecrets();
    const res = await api.switchVault(target);
    updateLatency(res.elapsedUs);
    setState({
      status: res,
      activeVault: res.activeVault || '',
      activeVaultUuid: res.activeVaultUuid || '',
      selection: res.selection || getState().selection,
      unlocked: Boolean(res.unlocked),
      initialized: Boolean(res.initialized),
      entries: [],
      filteredEntries: [],
      selectedId: null,
      selectedVaultUuid: '',
      selectedKey: null,
      selectedIds: new Set(),
      inspectedEntry: null,
      audit: null,
      auditMap: new Map(),
      composerOpen: false,
    });
    await refreshState();
    showToast(`Switched vault`, 'info');
  } catch (err) {
    showToast(err.message || 'Failed switching vault', 'error');
  }
}

function openCreateVaultDialog() {
  showDialogError(els.vaultCreateError, '');
  els.vaultCreateForm.reset();
  if (els.vaultCreateNs) {
    clear(els.vaultCreateNs);
    for (const ns of getState().namespaces || []) {
      els.vaultCreateNs.appendChild(
        el('option', {
          value: ns.id,
          textContent: `${ns.name} (${ns.kind})`,
          selected: getState().activeNamespaceId === ns.id,
        })
      );
    }
  }
  els.vaultCreateDialog.showModal();
  requestAnimationFrame(() => els.vaultCreateName.focus());
}

function openUnlockVaultDialog(vaultObj) {
  if (!vaultObj) return;
  pendingUnlockVaultUuid = vaultObj.uuid;
  els.vaultUnlockSub.textContent = `Enter master password for ${vaultObj.filename}`;
  showDialogError(els.vaultUnlockError, '');
  els.vaultUnlockForm.reset();
  els.vaultUnlockDialog.showModal();
  requestAnimationFrame(() => els.vaultUnlockPw.focus());
}

async function handleLockSingleVault(vaultUuid) {
  try {
    clearAllInMemorySecrets();
    await api.lockSpecificVault(vaultUuid);
    await refreshState();
    showToast('Vault locked.', 'info');
  } catch (err) {
    showToast(err.message || 'Failed locking vault', 'error');
  }
}

function openCollectionDialog(col = null) {
  showDialogError(els.collectionError, '');
  els.collectionEditId.value = col?.id || '';
  els.collectionEditName.value = col?.name || '';
  els.collectionDeleteBtn.hidden = !col?.id;
  clear(els.collectionVaultsList);
  const memberSet = new Set(col?.vaultUuids || []);
  for (const v of getState().vaults || []) {
    const label = vaultLabelForState(v);
    const cb = el('input', {
      type: 'checkbox',
      value: v.uuid,
      checked: memberSet.has(v.uuid),
    });
    els.collectionVaultsList.appendChild(
      el(
        'label',
        { className: 'coll-vault-opt' },
        cb,
        el('span', { textContent: `${label} (${v.filename})` })
      )
    );
  }
  els.collectionDialog.showModal();
  requestAnimationFrame(() => els.collectionEditName.focus());
}

function openTransferItemDialog(items) {
  pendingTransferItems = (items || []).filter((it) => it && it.id && it.vaultUuid);
  if (pendingTransferItems.length === 0) {
    showToast('Select unlocked item(s) with valid source vault first.', 'error');
    return;
  }
  showDialogError(els.xferItemError, '');
  const srcSet = new Set(pendingTransferItems.map((it) => it.vaultUuid));
  const unlockedDsts = (getState().vaults || []).filter((v) => v.unlocked && !(srcSet.size === 1 && srcSet.has(v.uuid)));
  clear(els.xferItemDst);
  for (const v of unlockedDsts) {
    els.xferItemDst.appendChild(
      el('option', {
        value: v.uuid,
        textContent: `${vaultLabelForState(v)} (${v.filename})`,
      })
    );
  }
  if (unlockedDsts.length === 0) {
    els.xferItemDst.appendChild(el('option', { value: '', textContent: 'Unlock another destination vault first' }));
  }
  els.xferItemSubmit.disabled = unlockedDsts.length === 0;
  els.xferItemSummary.textContent =
    pendingTransferItems.length === 1
      ? `Transfer "${pendingTransferItems[0].title || 'Untitled'}"`
      : `Transfer ${pendingTransferItems.length} selected item(s)`;
  els.transferItemDialog.showModal();
}

async function renderVaultManagerLists() {
  const vaultsRes = await api.fetchVaults().catch(() => null);
  const journalRes = await api.fetchJournal().catch(() => ({ journal: [] }));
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
    const nsSel = el(
      'select',
      {
        className: 'vm-ns-select',
        'aria-label': `Namespace for ${label}`,
        onChange: async (e) => {
          try {
            await api.assignVaultNamespace(v.uuid, e.target.value);
            await renderVaultManagerLists();
            await refreshState();
          } catch (err) {
            showDialogError(els.vaultManageError, err.message);
          }
        },
      },
      ...namespaces.map((ns) => el('option', { value: ns.id, textContent: ns.name, selected: ns.id === v.namespaceId }))
    );

    const rowBtns = [
      v.unlocked
        ? el(
            'button',
            {
              type: 'button',
              className: 'btn btn-ghost btn-xs',
              onClick: async () => {
                const nextName = prompt('New encrypted vault display name:', v.displayName || label);
                if (!nextName || !nextName.trim()) return;
                try {
                  await api.renameVault(v.uuid, nextName.trim());
                  await renderVaultManagerLists();
                  await refreshState();
                } catch (err) {
                  showDialogError(els.vaultManageError, err.message);
                }
              },
            },
            'Rename'
          )
        : el(
            'button',
            {
              type: 'button',
              className: 'btn btn-secondary btn-xs',
              onClick: () => {
                els.vaultManageDialog.close();
                openUnlockVaultDialog(v);
              },
            },
            'Unlock'
          ),
      v.unlocked && vaults.filter((x) => x.unlocked).length > 1
        ? el(
            'button',
            {
              type: 'button',
              className: 'btn btn-ghost btn-xs',
              onClick: async () => {
                await handleLockSingleVault(v.uuid);
                await renderVaultManagerLists();
              },
            },
            'Lock'
          )
        : null,
      vaults.length > 1
        ? el(
            'button',
            {
              type: 'button',
              className: 'btn btn-danger btn-xs',
              onClick: async () => {
                if (!confirm(`Remove "${label}" (${v.filename}) from registry? File remains on disk unless deleted manually.`)) return;
                try {
                  await api.removeVault(v.uuid, false);
                  await renderVaultManagerLists();
                  await refreshState();
                } catch (err) {
                  showDialogError(els.vaultManageError, err.message);
                }
              },
            },
            'Unenroll'
          )
        : null,
    ].filter(Boolean);

    els.vmVaultsList.appendChild(
      el(
        'div',
        { className: 'vm-row' },
        el(
          'div',
          { className: 'vm-row-meta' },
          el('strong', { textContent: label }),
          el('span', { className: 'muted', textContent: `${v.filename} · ${v.state}` })
        ),
        nsSel,
        el('div', { className: 'vm-row-actions' }, ...rowBtns)
      )
    );
  }

  clear(els.vmEnrollNs);
  for (const ns of namespaces) {
    els.vmEnrollNs.appendChild(el('option', { value: ns.id, textContent: ns.name }));
  }

  clear(els.vmNsList);
  for (const ns of namespaces) {
    els.vmNsList.appendChild(
      el(
        'div',
        { className: 'vm-row' },
        el('div', { className: 'vm-row-meta' }, el('strong', { textContent: ns.name }), el('span', { className: 'muted', textContent: ns.kind })),
        el(
          'div',
          { className: 'vm-row-actions' },
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-ghost btn-xs',
              onClick: async () => {
                const nn = prompt('Rename namespace:', ns.name);
                if (!nn || !nn.trim()) return;
                try {
                  await api.renameNamespace(ns.id, nn.trim(), ns.kind);
                  await renderVaultManagerLists();
                  await refreshState();
                } catch (err) {
                  showDialogError(els.vaultManageError, err.message);
                }
              },
            },
            'Rename'
          ),
          namespaces.length > 1
            ? el(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-danger btn-xs',
                  onClick: async () => {
                    try {
                      await api.deleteNamespace(ns.id);
                      await renderVaultManagerLists();
                      await refreshState();
                    } catch (err) {
                      showDialogError(els.vaultManageError, err.message);
                    }
                  },
                },
                'Delete'
              )
            : null
        )
      )
    );
  }

  els.vmJournalSec.hidden = journal.length === 0;
  clear(els.vmJournalList);
  for (const op of journal) {
    els.vmJournalList.appendChild(
      el(
        'div',
        { className: 'vm-row' },
        el(
          'div',
          { className: 'vm-row-meta' },
          el('strong', { textContent: `${op.kind.toUpperCase()} (${op.completedItems}/${op.totalItems})` }),
          el('span', { className: 'muted mono-text', textContent: op.opId })
        ),
        el(
          'div',
          { className: 'vm-row-actions' },
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-primary btn-xs',
              onClick: async () => {
                try {
                  await api.resumeJournal(op.opId);
                  await renderVaultManagerLists();
                  await refreshState();
                  showToast('Resumed transfer completed.', 'success');
                } catch (err) {
                  showDialogError(els.vaultManageError, err.message);
                }
              },
            },
            'Resume'
          ),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-ghost btn-xs',
              onClick: async () => {
                try {
                  await api.discardJournal(op.opId);
                  await renderVaultManagerLists();
                  renderScopeStatusBanner();
                } catch (err) {
                  showDialogError(els.vaultManageError, err.message);
                }
              },
            },
            'Discard'
          )
        )
      )
    );
  }
}

async function openVaultManageDialog() {
  showDialogError(els.vaultManageError, '');
  els.vaultManageDialog.showModal();
  await renderVaultManagerLists();
}

/* ---------------- Sidebar, Filters, Context Menu, Bulk ---------------- */

function syncMobileSidebarInert() {
  const isCompact = window.matchMedia('(max-width: 980px)').matches;
  const open = getState().sidebarOpen;
  if (els.sidebar) {
    els.sidebar.classList.toggle('open', isCompact && open);
    els.sidebar.inert = isCompact ? !open : false;
  }
  const frame = els.vaultShell?.querySelector('.workspace-frame');
  if (frame) {
    frame.inert = isCompact && open;
  }
  if (els.sidebarScrim) {
    els.sidebarScrim.hidden = !(isCompact && open);
  }
  if (els.openSidebarBtn) {
    els.openSidebarBtn.setAttribute('aria-expanded', isCompact && open ? 'true' : 'false');
  }
}

function closeMobileSidebar(restoreFocus = false) {
  setState({ sidebarOpen: false });
  syncMobileSidebarInert();
  if (restoreFocus && els.openSidebarBtn) els.openSidebarBtn.focus();
}

function viewDisplayName(view) {
  if (view === 'all') return 'All Items';
  if (view === 'favorites') return 'Favorites';
  if (view === 'watchtower') return 'Watchtower';
  if (view === 'totp') return '2FA Verification Codes';
  if (view === 'archive') return 'Archive';
  if (view === 'trash') return 'Trash';
  if (view.startsWith('cat:')) return getCategoryMeta(view.slice(4)).plural;
  if (view.startsWith('folder:')) return view.slice(7);
  if (view.startsWith('col:')) return view.slice(4);
  if (view.startsWith('tag:')) return `#${view.slice(4)}`;
  return 'All Items';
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
        if (next.has(id)) next.delete(id);
        else next.add(id);
        saveCollapsedSections(next);
        setState({ collapsedSections: next });
        updateSidebarNavigation();
      },
      onToggleTagNode: (tagPath) => {
        const next = new Set(getState().collapsedTags);
        if (next.has(tagPath)) next.delete(tagPath);
        else next.add(tagPath);
        saveCollapsedTags(next);
        setState({ collapsedTags: next });
        updateSidebarNavigation();
      },
      onOpenVaultSwitcher: (btn) => void openVaultSwitcherMenu(btn),
      onSelectScope: (t, tid) => void handleSelectScope(t, tid),
      onSelectNamespace: (nsId) => {
        setState({ activeNamespaceId: nsId || 'all' });
        updateSidebarNavigation();
      },
      onPromptUnlockVault: (v) => openUnlockVaultDialog(v),
      onLockSingleVault: (vu) => void handleLockSingleVault(vu),
      onOpenCollectionDialog: (c) => openCollectionDialog(c),
      onOpenVaultManager: () => void openVaultManageDialog(),
      onOpenGenerator: openGeneratorDialog,
      onOpenTransfer: () => openTransferDialog('export'),
      onOpenEmergency: openEmergencyDialog,
      onOpenSettings: openSettingsDialog,
      onOpenHelp: () => els.helpDialog.showModal(),
      onCloseMobile: () => closeMobileSidebar(true),
    },
  });

  clear(els.folderDatalist);
  for (const [name] of res.folders) els.folderDatalist.appendChild(el('option', { value: name }));
  clear(els.collectionDatalist);
  for (const [name] of res.collections) els.collectionDatalist.appendChild(el('option', { value: name }));
}

function applyFilters() {
  const { entries, activeNav, searchQuery, sortBy, sortDir, auditMap } = getState();
  const q = (searchQuery || '').trim().toLowerCase();

  const matches = entries.filter((e) => {
    const trashed = Number(e.trashedAt || 0) > 0;
    const archived = Boolean(e.archived);

    if (activeNav === 'trash') {
      if (!trashed) return false;
    } else {
      if (trashed) return false;
      if (activeNav === 'archive') {
        if (!archived) return false;
      } else if (archived) {
        return false;
      }
    }

    if (activeNav === 'favorites' && !e.favorite) return false;
    if (activeNav.startsWith('cat:') && inferEntryType(e) !== activeNav.slice(4)) return false;
    if (activeNav.startsWith('folder:') && (e.folder || '') !== activeNav.slice(7)) return false;
    if (activeNav.startsWith('col:') && (e.collection || '') !== activeNav.slice(4)) return false;
    if (activeNav.startsWith('tag:')) {
      const targetTag = activeNav.slice(4);
      const prefix = `${targetTag}/`;
      if (!(Array.isArray(e.tags) && e.tags.some((t) => t === targetTag || String(t).startsWith(prefix)))) {
        return false;
      }
    }

    if (q) {
      if (q.startsWith('vault:')) {
        const vf = q.slice(6).trim();
        const vn = (e.vaultName || '').toLowerCase();
        const vu = (e.vaultUuid || '').toLowerCase();
        if (!vf || (vn !== vf && vu !== vf && !vn.includes(vf))) return false;
      } else {
        const hay = `${e.title || ''} ${e.username || ''} ${e.url || ''} ${e.folder || ''} ${e.collection || ''} ${e.vaultName || ''} ${(e.tags || []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
    }
    return true;
  });

  const dirMul = sortDir === 'desc' ? -1 : 1;
  matches.sort((a, b) => {
    let cmp = 0;
    if (sortBy === 'username') {
      cmp = (a.username || '').localeCompare(b.username || '', undefined, { sensitivity: 'base' });
    } else if (sortBy === 'modified' || sortBy === 'recent') {
      cmp = (Number(a.updatedAt || 0) - Number(b.updatedAt || 0));
    } else if (sortBy === 'strength') {
      const sa = auditMap.get(entryKey(a))?.strengthScore ?? -1;
      const sb = auditMap.get(entryKey(b))?.strengthScore ?? -1;
      cmp = sa - sb;
    } else {
      cmp = (a.title || '').localeCompare(b.title || '', undefined, { sensitivity: 'base' });
    }
    if (cmp !== 0) return cmp * dirMul;
    return (a.id - b.id);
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
      setState({ selectedIds: new Set() });
      renderEntriesList();
      renderBulkToolbarNow();
    },
    onBulkAction: (action) => void runBulkAction(action),
  });
}

async function runBulkAction(action) {
  const selKeys = getState().selectedIds;
  const targets = getState().entries.filter((e) => selKeys.has(entryKey(e)));
  if (targets.length === 0) return;
  if (action === 'transfer') {
    openTransferItemDialog(targets);
    return;
  }
  if (action === 'delete') {
    const confirmed = confirm(`Permanently delete ${targets.length} item(s) from vault? This cannot be undone.`);
    if (!confirmed) return;
  }
  try {
    const uniqueVaults = new Set(targets.map((t) => t.vaultUuid || activeTargetVaultUuid()));
    const res =
      uniqueVaults.size <= 1
        ? await api.bulkEntries(
            action,
            targets.map((t) => t.id),
            '',
            targets[0].vaultUuid || activeTargetVaultUuid()
          )
        : await api.bulkEntries(
            action,
            targets.map((t) => ({ vaultUuid: t.vaultUuid || activeTargetVaultUuid(), id: t.id }))
          );
    updateLatency(res.elapsedUs);
    setState({ selectedIds: new Set() });
    await loadEntries(true);
    void ensureAuditLoaded(true);
    showToast(`${action}: updated ${res.affected} item(s).`, 'success');
  } catch (err) {
    showToast(err.message || 'Bulk action failed', 'error');
  }
}

async function emptyTrashNow() {
  const trashCount = getState().entries.filter((e) => Number(e.trashedAt || 0) > 0).length;
  if (trashCount === 0) return;
  if (!confirm(`Permanently erase all ${trashCount} trashed item(s)? This cannot be undone.`)) return;
  try {
    const res = await api.emptyTrash();
    updateLatency(res.elapsedUs);
    await loadEntries(false);
    void ensureAuditLoaded(true);
    showToast(`Emptied trash (${res.deleted} erased).`, 'success');
  } catch (err) {
    showToast(err.message || 'Failed to empty trash', 'error');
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
    void fn();
  };

  clear(menu);
  mount(
    menu,
    el(
      'button',
      { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => selectEntry(entry)) },
      icon('eye', 'ico ico-sm'),
      el('span', { textContent: 'Inspect' })
    ),
    !isTrashed
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(async () => { await selectEntry(entry); await openInPlaceEditor('edit', getState().inspectedEntry); }) },
          icon('edit', 'ico ico-sm'),
          el('span', { textContent: 'Edit Item' })
        )
      : null,
    entry.username
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => copySpecificEntryField(entry.id, 'username', null, vu)) },
          icon('copy', 'ico ico-sm'),
          el('span', { textContent: 'Copy Username' })
        )
      : null,
    el(
      'button',
      { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => copySpecificEntryField(entry.id, 'password', null, vu)) },
      icon('key', 'ico ico-sm'),
      el('span', { textContent: 'Copy Password' })
    ),
    aud?.hasTotp
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => copySpecificEntryField(entry.id, 'totp', null, vu)) },
          icon('clock', 'ico ico-sm'),
          el('span', { textContent: 'Copy 2FA Code' })
        )
      : null,
    el('hr', { className: 'menu-sep' }),
    !isTrashed
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => toggleFavoriteForId(entry.id, !entry.favorite, vu)) },
          inlineSvgIcon(entry.favorite ? 'star-filled' : 'star', 'ico ico-sm'),
          el('span', { textContent: entry.favorite ? 'Remove Favorite' : 'Add to Favorites' })
        )
      : null,
    !isTrashed
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => duplicateEntryById(entry.id, vu)) },
          inlineSvgIcon('duplicate', 'ico ico-sm'),
          el('span', { textContent: 'Duplicate Item' })
        )
      : null,
    !isTrashed
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => openTransferItemDialog([{ ...entry, vaultUuid: vu }])) },
          icon('transfer', 'ico ico-sm'),
          el('span', { textContent: 'Copy / Move to Vault…' })
        )
      : null,
    !isTrashed
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => setEntryArchived(entry.id, !entry.archived, vu)) },
          inlineSvgIcon('archive', 'ico ico-sm'),
          el('span', { textContent: entry.archived ? 'Unarchive' : 'Archive' })
        )
      : null,
    isTrashed
      ? el(
          'button',
          { type: 'button', className: 'menu-item', role: 'menuitem', onClick: closeAndRun(() => restoreEntryById(entry.id, vu)) },
          inlineSvgIcon('restore', 'ico ico-sm'),
          el('span', { textContent: 'Restore' })
        )
      : null,
    el(
      'button',
      {
        type: 'button',
        className: 'menu-item text-danger',
        role: 'menuitem',
        onClick: closeAndRun(() => (isTrashed ? promptDeletePermanent(entry) : moveEntryToTrash(entry.id, vu))),
      },
      icon('trash', 'ico ico-sm'),
      el('span', { textContent: isTrashed ? 'Delete Permanently' : 'Move to Trash' })
    )
  );

  try {
    menu.showPopover();
  } catch {}
  positionAnchoredPopover(targetOpts?.anchorEl || null, menu, {
    align: 'end',
    point: targetOpts?.point || null,
  });
}

function renderEntriesList() {
  const { filteredEntries, entries, selectedId, selectedKey, selectedIds, activeNav, searchQuery, auditMap, sortBy, sortDir, selection } = getState();
  const showVaultBadge = selection?.type === 'all' || selection?.type === 'collection';

  updateListHeader(listHeaderRefs, {
    count: filteredEntries.length,
    activeView: activeNav,
    activeViewLabel: viewDisplayName(activeNav),
    searchQuery,
    sortBy,
    sortDir,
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
        if (next.has(k)) next.delete(k);
        else next.add(k);
        setState({ selectedIds: next });
        renderEntriesList();
      },
      onQuickCopy: (entry) => void copySpecificEntryField(entry.id, 'password', null, entry.vaultUuid),
      onContextMenu: (entry, opts) => openRowContextMenu(entry, opts),
      onClearFilter: handleClearListFilter,
      onNewItem: () => openInPlaceEditor('create', null, 'login'),
      onOpenImport: () => openTransferDialog('import'),
    },
  });
}

function handleClearListFilter() {
  els.searchQuery.value = '';
  els.clearSearchBtn.hidden = true;
  setState({ searchQuery: '' });
  void switchView('all');
}

async function switchView(view, opts = {}) {
  if (!opts.bypassUnsavedGuard && getState().composerOpen && editorCtrl?.isDirty?.()) {
    guardUnsavedEditor(() => void switchView(view, { ...opts, bypassUnsavedGuard: true }));
    return;
  }
  editorCtrl?.markClean?.();
  editorCtrl = null;
  const prevNav = getState().activeNav;
  setState({ activeNav: view, composerOpen: false, selectedIds: new Set() });
  closeMobileSidebar(false);

  const label = viewDisplayName(view);
  els.topbarViewTitle.textContent = label;
  els.searchQuery.placeholder = `Search ${label}…`;
  updateSidebarNavigation();

  if (view === 'watchtower') {
    setWorkspacePaneMode('watchtower');
    clearInspectorSecrets();
    await loadWatchtower(Boolean(opts.force));
    return;
  }

  if (view === 'totp') {
    setWorkspacePaneMode('totp');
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
    const needsFetch = !match || !inspectedEntry || entryKey(inspectedEntry) !== targetKey || prevNav === 'watchtower' || prevNav === 'totp';
    if (needsFetch) {
      await selectEntry(target);
    } else {
      setWorkspacePaneMode('inspector');
    }
  } else {
    setState({ selectedId: null, selectedVaultUuid: '', selectedKey: null, inspectedEntry: null });
    renderInspector(null);
  }
}

/* ---------------- Inspector, TOTP, Actions, & QR ---------------- */

async function selectEntry(entryOrId, optVaultUuid = '') {
  const id = typeof entryOrId === 'object' ? entryOrId.id : entryOrId;
  const vu = (typeof entryOrId === 'object' ? entryOrId.vaultUuid : optVaultUuid) || activeTargetVaultUuid();
  const k = entryKey({ id, vaultUuid: vu });
  const seq = ++inspectSeq;
  setState({ selectedId: id, selectedVaultUuid: vu, selectedKey: k, composerOpen: false });
  syncSelectedRow(els.entriesList, k);
  els.detailPane.classList.add('mobile-active');

  try {
    const res = await api.inspectEntry(id, vu);
    if (seq !== inspectSeq) return;
    updateLatency(res.elapsedUs);
    const fullEntry = { ...res.entry, vaultUuid: res.entry.vaultUuid || vu };
    if (!fullEntry.vaultName && fullEntry.vaultUuid) {
      const vObj = (getState().vaults || []).find((x) => x.uuid === fullEntry.vaultUuid);
      if (vObj) fullEntry.vaultName = vaultLabelForState(vObj);
    }
    setState({ inspectedEntry: fullEntry });
    renderInspector(fullEntry);
  } catch (err) {
    if (seq !== inspectSeq) return;
    if (err.status === 423) {
      await refreshState();
      return;
    }
    showToast(err.message || 'Failed loading item', 'error');
  }
}

function renderInspector(entry) {
  clearInspectorSecrets();

  if (!entry) {
    setWorkspacePaneMode('empty');
    renderEmptyInspector(els.inspectorEmpty);
    return;
  }

  const { auditMap, inspectorTab } = getState();
  const vu = entry.vaultUuid || activeTargetVaultUuid();
  const auditInfo = auditMap.get(entryKey(entry)) || auditMap.get(entry.id) || null;
  setWorkspacePaneMode('inspector');

  inspectorRefs = renderInspectorView({
    container: els.inspectorCard,
    entry,
    auditInfo,
    activeTab: inspectorTab,
    availableEntries: getState().entries,
    handlers: {
      onBackMobile: () => els.detailPane.classList.remove('mobile-active'),
      onOpenReference: (target) => {
        if (target && typeof target === 'object') {
          guardUnsavedEditor(() => void selectEntry(target));
        }
      },
      onEdit: () => void openInPlaceEditor('edit', entry),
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
          const r = await api.revealField(entry.id, field, vu);
          updateLatency(r.elapsedUs);
          scheduleSecretAutoHide();
          return r.value ?? '';
        } catch (err) {
          showToast(err.message || 'Reveal failed', 'error');
          return null;
        }
      },
      onFilterView: (v) => void switchView(v),
      onTabChange: (tab) => {
        setState({ inspectorTab: tab });
        if (inspectorRefs?.detailsPanel && inspectorRefs?.securityPanel) {
          inspectorRefs.detailsPanel.hidden = tab !== 'details';
          inspectorRefs.securityPanel.hidden = tab !== 'security';
          inspectorRefs.detailsTabBtn?.classList.toggle('active', tab === 'details');
          inspectorRefs.detailsTabBtn?.setAttribute('aria-selected', tab === 'details' ? 'true' : 'false');
          inspectorRefs.securityTabBtn?.classList.toggle('active', tab === 'security');
          inspectorRefs.securityTabBtn?.setAttribute('aria-selected', tab === 'security' ? 'true' : 'false');
        }
      },
      onToggleRevealPw: () => void toggleRevealPassword(),
      onToggleTotpSecret: () => void toggleRevealTotpSecret(),
      onToggleNotes: () => void toggleRevealNotes(),
      onQuickReplacePassword: (ent, btn) => void quickReplacePassword(ent, btn),
    },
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
    showToast(`Copied ${label} to browser clipboard.`, 'success');
  } catch {
    reportCopyButton(btn, false);
    showToast(`Clipboard blocked — select and copy manually.`, 'error');
  }
}

async function copySpecificEntryField(entryId, field, btn, optVaultUuid = '') {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await api.copyField(entryId, field, vu);
    updateLatency(res.elapsedUs);
    reportCopyButton(btn, true);
    startClipboardCountdown(30);
    showToast(res.message || 'Copied to system clipboard.', 'success', 30000, { clipboardSec: 30 });
  } catch (err) {
    // Fallback to browser clipboard if X11/Wayland clipboard tools are missing in headless env
    try {
      const fKey = field === 'totp' ? 'totp' : field;
      const valRes =
        fKey === 'totp'
          ? await api.fetchTotp(entryId, false, vu).then((t) => ({ value: t.totpCode }))
          : await api.revealField(entryId, fKey, vu);
      if (valRes?.value && (await fallbackBrowserCopy(valRes.value, field))) {
        reportCopyButton(btn, true);
        return;
      }
    } catch {}
    reportCopyButton(btn, false);
    showToast(err.message || 'Copy failed', 'error');
  }
}

async function toggleRevealPassword(forceHide = false) {
  const entry = getState().inspectedEntry;
  if (!entry || !inspectorRefs?.passwordEl) return;
  if (forceHide || inspectorRefs.pwRevealed) {
    inspectorRefs.passwordEl.textContent = '•'.repeat(Math.min(Math.max(entry.passwordLen || 12, 8), 22));
    inspectorRefs.passwordEl.classList.add('is-masked');
    inspectorRefs.pwRevealed = false;
    inspectorRefs.revealPwBtn?.setAttribute('aria-pressed', 'false');
    const lbl = inspectorRefs.revealPwBtn?.querySelector('.btn-label-inline');
    if (lbl) lbl.textContent = 'Show';
    return;
  }
  try {
    const res = await api.revealField(entry.id, 'password', entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    renderColoredPassword(inspectorRefs.passwordEl, res.value || '');
    inspectorRefs.passwordEl.classList.remove('is-masked');
    inspectorRefs.pwRevealed = true;
    inspectorRefs.revealPwBtn?.setAttribute('aria-pressed', 'true');
    const lbl = inspectorRefs.revealPwBtn?.querySelector('.btn-label-inline');
    if (lbl) lbl.textContent = 'Hide';
    scheduleSecretAutoHide();
  } catch (err) {
    showToast(err.message || 'Failed to reveal password', 'error');
  }
}

async function toggleRevealNotes(forceHide = false) {
  const entry = getState().inspectedEntry;
  if (!entry || !inspectorRefs?.notesEl) return;
  if (forceHide || inspectorRefs.notesRevealed) {
    inspectorRefs.notesEl.replaceChildren();
    inspectorRefs.notesEl.textContent = 'Protected notes hidden — click Show to decrypt.';
    inspectorRefs.notesEl.classList.remove('notes-md');
    inspectorRefs.notesEl.classList.add('is-masked', 'muted');
    inspectorRefs.notesRevealed = false;
    inspectorRefs.revealNotesBtn?.setAttribute('aria-pressed', 'false');
    const lbl = inspectorRefs.revealNotesBtn?.querySelector('.btn-label-inline');
    if (lbl) lbl.textContent = 'Show';
    ariaNotify('Notes hidden');
    return;
  }
  try {
    const res = await api.revealField(entry.id, 'notes', entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    inspectorRefs.notesEl.classList.remove('is-masked', 'muted');
    inspectorRefs.notesEl.classList.add('notes-md');
    renderSafeMarkdown(inspectorRefs.notesEl, res.value || '');
    inspectorRefs.notesRevealed = true;
    inspectorRefs.revealNotesBtn?.setAttribute('aria-pressed', 'true');
    const lbl = inspectorRefs.revealNotesBtn?.querySelector('.btn-label-inline');
    if (lbl) lbl.textContent = 'Hide';
    ariaNotify('Encrypted notes revealed cleanly');
  } catch (err) {
    showToast(err.message || 'Failed to reveal notes', 'error');
  }
}

async function toggleRevealTotpSecret(forceHide = false) {
  const entry = getState().inspectedEntry;
  if (!entry || !inspectorRefs?.totpSecretEl) return;
  if (forceHide || inspectorRefs.totpSecretRevealed) {
    inspectorRefs.totpSecretEl.textContent = '';
    inspectorRefs.totpSecretEl.hidden = true;
    inspectorRefs.totpSecretRevealed = false;
    inspectorRefs.revealTotpSecretBtn?.setAttribute('aria-pressed', 'false');
    return;
  }
  try {
    const res = await api.revealField(entry.id, 'totpSpec', entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    inspectorRefs.totpSecretEl.textContent = res.value || '';
    inspectorRefs.totpSecretEl.hidden = false;
    inspectorRefs.totpSecretRevealed = true;
    inspectorRefs.revealTotpSecretBtn?.setAttribute('aria-pressed', 'true');
    scheduleSecretAutoHide();
  } catch (err) {
    showToast(err.message || 'Failed to reveal TOTP secret', 'error');
  }
}

async function openLargeTypeModal() {
  const entry = getState().inspectedEntry;
  if (!entry) return;
  try {
    const res = await api.revealField(entry.id, 'password', entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    const pw = res.value || '';
    clear(els.largeTypeGrid);
    Array.from(pw).forEach((ch, idx) => {
      let cls = 'lt-letter';
      let disp = ch;
      let title = `Character ${idx + 1}`;
      if (ch === ' ') {
        cls = 'lt-space';
        disp = '␣';
        title = `Space at position ${idx + 1}`;
      } else if (/[0-9]/.test(ch)) {
        cls = 'lt-digit';
        title = `Digit at position ${idx + 1}`;
      } else if (/[^a-zA-Z0-9]/.test(ch)) {
        cls = 'lt-sym';
        title = `Symbol at position ${idx + 1}`;
      }
      els.largeTypeGrid.appendChild(
        el(
          'div',
          { className: `lt-cell ${cls}`, title },
          el('span', { className: 'lt-char', textContent: disp }),
          el('span', { className: 'lt-idx', textContent: String(idx + 1) })
        )
      );
    });
    if (largeTypeTimer) clearTimeout(largeTypeTimer);
    els.largeTypeDialog.showModal();
    largeTypeTimer = setTimeout(() => {
      if (els.largeTypeDialog.open) els.largeTypeDialog.close();
      clear(els.largeTypeGrid);
    }, 20000);
  } catch (err) {
    showToast(err.message || 'Failed to reveal password', 'error');
  }
}

async function openQrModal(entry) {
  if (!entry) return;
  try {
    const res = await api.revealField(entry.id, 'totpUri', entry.vaultUuid || activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    const uri = res.value || '';
    if (!uri) {
      showToast('No TOTP URI available for this item', 'error');
      return;
    }
    currentQrUri = uri;
    clear(els.qrCodeStage);
    const svg = createQrSvg(uri, { pixelSize: 204, label: `2FA QR Code for ${entry.title}` });
    if (svg) {
      els.qrCodeStage.appendChild(svg);
    } else {
      els.qrCodeStage.appendChild(el('p', { className: 'muted', textContent: 'URI too long for QR Version 10; copy URI below instead.' }));
    }
    els.qrDialogSub.textContent = `${entry.title || 'Account'} · ${entry.username || ''}`;
    els.qrDialog.showModal();
  } catch (err) {
    showToast(err.message || 'Failed to build 2FA QR', 'error');
  }
}

function startTotpCountdown() {
  if (totpTimer) clearInterval(totpTimer);
  const entry = getState().inspectedEntry;
  if (!entry || !entry.hasTotp) return;
  const period = Math.max(15, Number(entry.totpPeriodSec || 30));
  let prevRem = computeTotpRemaining(period);
  updateTotpCountdownUI(inspectorRefs, prevRem, period);

  totpTimer = setInterval(async () => {
    const cur = getState().inspectedEntry;
    if (!cur || !cur.hasTotp || getState().composerOpen || getState().activeNav !== 'all' && els.inspectorCard.hidden) {
      return;
    }
    const p = Math.max(15, Number(cur.totpPeriodSec || 30));
    const rem = computeTotpRemaining(p);
    updateTotpCountdownUI(inspectorRefs, rem, p);
    if (rem > prevRem) {
      try {
        const res = await api.fetchTotp(cur.id, true, cur.vaultUuid || activeTargetVaultUuid());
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

/* ---------------- Item Meta / Trash / Duplicate / Editor ---------------- */

async function toggleFavoriteForId(id, fav, optVaultUuid = '') {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await api.patchEntryMeta(id, { favorite: fav, ...(vu ? { vaultUuid: vu } : {}) });
    updateLatency(res.elapsedUs);
    const cur = getState().inspectedEntry;
    if (cur && cur.id === id && (!vu || cur.vaultUuid === vu)) {
      cur.favorite = fav;
      updateInspectorFavoriteUI(inspectorRefs, fav);
    }
    await loadEntries(true);
    showToast(fav ? 'Added to Favorites' : 'Removed from Favorites', 'info', 2200);
  } catch (err) {
    showToast(err.message || 'Failed updating favorite', 'error');
  }
}

async function setEntryArchived(id, archived, optVaultUuid = '') {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await api.patchEntryMeta(id, { archived, ...(vu ? { vaultUuid: vu } : {}) });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    void ensureAuditLoaded(true);
    showToast(archived ? 'Moved to Archive' : 'Restored from Archive', 'success');
  } catch (err) {
    showToast(err.message || 'Failed updating archive state', 'error');
  }
}

async function moveEntryToTrash(id, optVaultUuid = '') {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await api.patchEntryMeta(id, { trashed: true, favorite: false, ...(vu ? { vaultUuid: vu } : {}) });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    void ensureAuditLoaded(true);
    showToast('Moved item to Trash', 'info');
  } catch (err) {
    showToast(err.message || 'Failed moving item to Trash', 'error');
  }
}

async function restoreEntryById(id, optVaultUuid = '') {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await api.patchEntryMeta(id, { trashed: false, ...(vu ? { vaultUuid: vu } : {}) });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    void ensureAuditLoaded(true);
    showToast('Restored item from Trash', 'success');
  } catch (err) {
    showToast(err.message || 'Failed restoring item', 'error');
  }
}

async function duplicateEntryById(id, optVaultUuid = '') {
  const vu = optVaultUuid || activeTargetVaultUuid();
  try {
    const res = await api.duplicateEntry(id, vu);
    updateLatency(res.elapsedUs);
    await loadEntries(false);
    if (res.id) await selectEntry(res.id, res.vaultUuid || vu);
    void ensureAuditLoaded(true);
    showToast('Item duplicated cleanly inside encrypted vault.', 'success');
  } catch (err) {
    showToast(err.message || 'Failed to duplicate item', 'error');
  }
}

function promptDeletePermanent(entry) {
  if (!entry) return;
  pendingDeleteMode = 'permanent';
  pendingDeleteId = entry.id;
  pendingDeleteTarget = { id: entry.id, vaultUuid: entry.vaultUuid || activeTargetVaultUuid() };
  els.deleteEntryName.textContent = entry.title || 'this item';
  showDialogError(els.deleteError, '');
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

async function openInPlaceEditor(mode = 'edit', sourceEntry = null, initialType = 'login') {
  if (getState().composerOpen && editorCtrl?.isDirty?.()) {
    guardUnsavedEditor(() => {
      editorCtrl?.markClean?.();
      editorCtrl = null;
      void openInPlaceEditor(mode, sourceEntry, initialType);
    });
    return;
  }
  const { activeNav } = getState();
  if (activeNav === 'watchtower' || activeNav === 'totp') {
    setState({ activeNav: 'all' });
    updateSidebarNavigation();
    applyFilters();
    renderEntriesList();
  }

  let prefill = null;
  if (mode === 'edit' && sourceEntry) {
    const vu = sourceEntry.vaultUuid || activeTargetVaultUuid();
    try {
      const secrets = await api.revealField(sourceEntry.id, 'all-edit', vu);
      updateLatency(secrets.elapsedUs);
      prefill = {
        ...sourceEntry,
        vaultUuid: vu,
        password: secrets.password || '',
        notes: secrets.notes || '',
        totpSpec: secrets.totpSpec || '',
        sections: Array.isArray(secrets.sections) ? secrets.sections : sourceEntry.sections || [],
      };
    } catch (err) {
      showToast(err.message || 'Failed loading secrets for editing', 'error');
      return;
    }
  } else {
    const folder = activeNav.startsWith('folder:') ? activeNav.slice(7) : getState().lastUsedFolder || '';
    const collection = activeNav.startsWith('col:') ? activeNav.slice(4) : '';
    const tags = activeNav.startsWith('tag:') ? [activeNav.slice(4)] : [];
    const unlockedV = (getState().vaults || []).find((v) => v.uuid === getState().activeVaultUuid && v.unlocked) ||
                      (getState().vaults || []).find((v) => v.unlocked);
    prefill = {
      vaultUuid: unlockedV?.uuid || activeTargetVaultUuid(),
      itemType: initialType,
      folder,
      collection,
      tags,
      favorite: activeNav === 'favorites',
    };
  }

  setState({ composerOpen: true, composerMode: mode });
  setWorkspacePaneMode('editor');

  editorCtrl = renderInPlaceEditor({
    container: els.editorCard,
    mode,
    entry: prefill,
    initialType,
    availableEntries: getState().entries,
    onSave: async (data) => await saveInPlaceEditor({ ...data, revision: prefill.revision, vaultUuid: data.vaultUuid || prefill.vaultUuid }),
    onCancel: () => guardUnsavedEditor(cancelInPlaceEdit),
    onGenerate: async ({ mode: gm, length, words }) => {
      const res = await api.generateSecret({
        mode: gm || 'password',
        length: length || 24,
        words: words || 5,
        separator: '-',
        upper: true,
        lower: true,
        digits: true,
        symbols: true,
      });
      updateLatency(res.elapsedUs);
      return res.password || '';
    },
    onPreviewTotp: async (spec) => await api.previewTotp(spec),
  });
}

async function saveInPlaceEditor(data) {
  if (!data.title) throw new Error('Title is required');
  if (data.folder) setState({ lastUsedFolder: data.folder });
  const vu = data.vaultUuid || activeTargetVaultUuid();

  if (data.mode === 'edit' && data.id) {
    const res = await api.updateEntry(data.id, {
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
      passwordMode: data.password ? 'set' : 'clear',
      password: data.password || '',
      notes: data.notes,
      totpMode: data.totp ? 'set' : 'clear',
      totp: data.totp || '',
    });
    updateLatency(res.elapsedUs);
    setState({ composerOpen: false });
    await loadEntries(true);
    await selectEntry(data.id, res.vaultUuid || vu);
    void ensureAuditLoaded(true);
    showToast('Item updated in encrypted vault.', 'success');
    return;
  }

  const res = await api.createEntry({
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
    password: data.password || '',
    notes: data.notes || '',
    totp: data.totp || '',
  });
  updateLatency(res.elapsedUs);
  setState({ composerOpen: false });
  await loadEntries(false);
  if (res.id) await selectEntry(res.id, res.vaultUuid || vu);
  void ensureAuditLoaded(true);
  showToast('Item encrypted & saved to vault.', 'success');
}

function cancelInPlaceEdit() {
  editorCtrl?.markClean?.();
  editorCtrl = null;
  setState({ composerOpen: false });
  const cur = getState().inspectedEntry;
  renderInspector(cur);
}

async function quickReplacePassword(entry, btn) {
  if (!entry) return;
  const vu = entry.vaultUuid || activeTargetVaultUuid();
  if (btn) btn.disabled = true;
  try {
    // Audit summaries contain fewer fields than the inspector. Use a complete snapshot.
    if (!entry.revision) entry = (await api.inspectEntry(entry.id, vu)).entry;
    const gen = await api.generateSecret({
      mode: 'password',
      length: 24,
      upper: true,
      lower: true,
      digits: true,
      symbols: true,
      noAmbiguous: false,
    });
    const newPw = gen.password || '';
    if (!newPw) throw new Error('Generator returned empty secret');
    const res = await api.updateEntry(entry.id, {
      vaultUuid: vu || undefined,
      revision: entry.revision,
      title: entry.title,
      username: entry.username || '',
      url: entry.url || '',
      folder: entry.folder || '',
      collection: entry.collection || '',
      passwordMode: 'set',
      password: newPw,
      totpMode: 'keep',
    });
    updateLatency(res.elapsedUs);
    await loadEntries(true);
    await loadWatchtower(true);
    showToast(`Rotated password for "${entry.title}" (previous saved to history).`, 'success');
  } catch (err) {
    showToast(err.message || 'Password rotation failed', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ---------------- Data Loading, Watchtower, & 2FA Dashboard ---------------- */

async function loadEntries(preserveSelection = true) {
  const res = await api.fetchEntries();
  updateLatency(res.elapsedUs);
  const entries = (res.entries || []).map((e) => ({
    ...e,
    itemType: inferEntryType(e),
  }));
  setState({ entries, scopeSummary: res.scopeSummary || null });
  renderScopeStatusBanner();
  updateSidebarNavigation();
  applyFilters();
  renderEntriesList();

  const { activeNav, filteredEntries, selectedKey, composerOpen } = getState();
  if (activeNav === 'watchtower' || activeNav === 'totp' || composerOpen) return;

  if (filteredEntries.length > 0) {
    const match = preserveSelection && selectedKey && filteredEntries.find((e) => entryKey(e) === selectedKey);
    const target = match || filteredEntries[0];
    await selectEntry(target);
  } else {
    setState({ selectedId: null, selectedVaultUuid: '', selectedKey: null, inspectedEntry: null });
    renderInspector(null);
  }
}

async function ensureAuditLoaded(force = false) {
  const cur = getState().audit;
  if (cur && !force) return cur;
  try {
    const res = await api.fetchAudit();
    updateLatency(res.elapsedUs);
    const auditMap = new Map();
    for (const item of res.items || []) {
      auditMap.set(entryKey(item), item);
      if (!item.vaultUuid) auditMap.set(item.id, item);
    }
    setState({ audit: res, auditMap });
    updateSidebarNavigation();
    if (getState().activeNav !== 'watchtower' && getState().activeNav !== 'totp') {
      renderEntriesList();
    }
    return res;
  } catch {
    return null;
  }
}

async function loadWatchtower(force = true) {
  const audit = await ensureAuditLoaded(force);
  if (!audit) return;
  const { entries, watchtowerFilter } = getState();
  const inspectTarget = (entOrId) => {
    const obj = typeof entOrId === 'object' ? entOrId : entries.find((x) => x.id === entOrId);
    if (obj) {
      setState({ selectedId: obj.id, selectedVaultUuid: obj.vaultUuid || '', selectedKey: entryKey(obj) });
    } else {
      setState({ selectedId: entOrId, selectedKey: entryKey(entOrId, activeTargetVaultUuid()) });
    }
    void switchView('all');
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
          els.watchtowerView.querySelectorAll('.wt-pill').forEach((p) => {
            const act = p.dataset.wtFilter === f;
            p.classList.toggle('active', act);
            p.setAttribute('aria-selected', act ? 'true' : 'false');
          });
          els.watchtowerView.querySelectorAll('.wt-metric-card').forEach((c) => c.classList.remove('active'));
          updateWatchtowerFindings({
            listContainer: watchtowerRefs.findingsContainer,
            auditCache: getState().audit,
            allEntries: getState().entries,
            wtFilter: f,
            onInspectItem: inspectTarget,
            onQuickReplacePassword: (ent, btn) => void quickReplacePassword(ent, btn),
          });
        }
      },
      onInspectItem: inspectTarget,
      onQuickReplacePassword: (ent, btn) => void quickReplacePassword(ent, btn),
      onRefresh: () => void loadWatchtower(true),
    },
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
      const inp = byId('totp-view-search');
      if (inp) {
        inp.focus();
        inp.setSelectionRange(q.length, q.length);
      }
    },
    handlers: {
      onRefresh: () => void loadTotpDashboard(),
      onClearSearch: () => {
        totpFilterQuery = '';
        renderCurrentTotpGrid();
      },
      onCopyCode: async (id, cardEl, item) => {
        await copySpecificEntryField(id, 'totp', null, item?.vaultUuid || activeTargetVaultUuid());
        flashTotpCardCopied(cardEl);
      },
      onInspectItem: (itemOrId) => {
        const obj = typeof itemOrId === 'object' ? itemOrId : getState().entries.find((e) => e.id === itemOrId);
        if (obj) {
          setState({ selectedId: obj.id, selectedVaultUuid: obj.vaultUuid || '', selectedKey: entryKey(obj) });
        } else {
          setState({ selectedId: itemOrId, selectedKey: entryKey(itemOrId, activeTargetVaultUuid()) });
        }
        void switchView('all');
      },
    },
  });
}

async function loadTotpDashboard() {
  try {
    const res = await api.fetchAllTotp();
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
    showToast(err.message || 'Failed loading 2FA codes', 'error');
  }
}

let totpGridInterval = null;
function startTotpDashboardTimer() {
  if (totpGridInterval) clearInterval(totpGridInterval);
  totpGridInterval = setInterval(async () => {
    if (getState().activeNav !== 'totp' || !getState().unlocked) {
      clearInterval(totpGridInterval);
      totpGridInterval = null;
      return;
    }
    const items = getState().totpItems || [];
    let needsFetch = false;
    for (const it of items) {
      const rem = computeTotpRemaining(it.totpPeriodSec || 30);
      const prev = totpLastStep.get(it.id) ?? rem;
      if (rem > prev) needsFetch = true;
      totpLastStep.set(it.id, rem);
    }
    if (needsFetch) {
      try {
        const res = await api.fetchAllTotp();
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

/* ---------------- Generator, Transfer, Emergency Kit, Settings ---------------- */

async function runGeneratorPreview(mode = genMode) {
  genMode = mode;
  showDialogError(els.genError, '');
  const payload =
    mode === 'passphrase'
      ? {
          mode: 'passphrase',
          words: Number(els.genPpWords.value || 5),
          separator: els.genPpSep.value || '-',
          cap: els.genPpCap.checked,
          includeNum: els.genPpNum.checked,
        }
      : mode === 'pin'
        ? { mode: 'pin', length: Number(els.genPinLen.value || 6) }
        : {
            mode: 'password',
            length: Number(els.genPwLen.value || 24),
            upper: els.genOptUpper.checked,
            lower: els.genOptLower.checked,
            digits: els.genOptDigits.checked,
            symbols: els.genOptSymbols.checked,
            noAmbiguous: els.genOptNoAmbig.checked,
          };

  try {
    const res = await api.generateSecret(payload);
    updateLatency(res.elapsedUs);
    lastGeneratedSecret = res.password || '';
    renderColoredPassword(els.genColoredOutput, lastGeneratedSecret);
    els.genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${res.strengthTier || ''}`;
    els.genLatencyPill.textContent = res.elapsedUs ? `${res.elapsedUs}µs` : '';
    if (lastGeneratedSecret && genHistory[0] !== lastGeneratedSecret) {
      genHistory = [lastGeneratedSecret, ...genHistory].slice(0, 6);
      renderGenHistory();
    }
  } catch (err) {
    showDialogError(els.genError, err.message || 'Generator failed');
  }
}

function renderGenHistory() {
  if (!els.genHistoryList) return;
  clear(els.genHistoryList);
  for (const secret of genHistory.slice(1)) {
    els.genHistoryList.appendChild(
      el(
        'li',
        { className: 'gen-hist-item' },
        el('code', { className: 'mono-text truncate', textContent: secret }),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-ghost btn-xs',
            textContent: 'Copy',
            onClick: () => void fallbackBrowserCopy(secret, 'generated secret'),
          }
        )
      )
    );
  }
}

function openGeneratorDialog() {
  els.genDialog.showModal();
  [els.genPwLen, els.genPpWords, els.genPinLen].forEach(syncSliderVisual);
  void runGeneratorPreview(genMode);
}

function syncExportFormatUI() {
  const fmt = els.exportFormat.value;
  const needsPw = ['lockfast', 'bitwarden-enc-json', 'bitwarden-org-enc-json', 'proton-pgp', 'proton-pgp-zip'].includes(fmt);
  els.exportPwField.hidden = !needsPw;
  els.exportPassword.required = needsPw;
  els.exportPlaintextWarn.hidden = needsPw;
  if (els.exportConsentWrap && els.exportConsent) {
    els.exportConsentWrap.hidden = needsPw;
    els.exportConsent.required = !needsPw;
    if (needsPw) els.exportConsent.checked = false;
  }
}

function openTransferDialog(tab = 'export') {
  els.transferDialog.querySelectorAll('[data-xfer-tab]').forEach((t) => {
    const active = t.dataset.xferTab === tab;
    t.setAttribute('aria-selected', active ? 'true' : 'false');
    t.classList.toggle('active', active);
  });
  els.exportForm.hidden = tab !== 'export';
  els.importForm.hidden = tab !== 'import';
  showDialogError(els.exportError, '');
  showDialogError(els.importError, '');
  els.importResult.hidden = true;
  syncExportFormatUI();
  els.transferDialog.showModal();
}

async function refreshKeyslotsTable() {
  showDialogError(els.emergencyError, '');
  try {
    const res = await api.fetchKeyslots(activeTargetVaultUuid());
    updateLatency(res.elapsedUs);
    const slots = res.keyslots || [];
    setState({ keyslots: slots });
    clear(els.keyslotsTbody);
    if (slots.length === 0) {
      els.keyslotsTbody.appendChild(
        el('tr', null, el('td', { colspan: '5', className: 'muted', textContent: 'No recovery keyslots minted yet.' }))
      );
      return;
    }
    for (const sl of slots) {
      els.keyslotsTbody.appendChild(
        el(
          'tr',
          null,
          el('td', null, `#${sl.id}`),
          el('td', null, sl.label || 'Recovery Kit'),
          el('td', null, sl.type === 1 ? '1-of-1 Recovery Key' : `${sl.threshold}-of-${sl.shares} Shamir`),
          el('td', null, String(sl.createdAt || '')),
          el(
            'td',
            null,
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn-danger btn-xs',
                textContent: 'Revoke',
                onClick: async () => {
                  try {
                    await api.revokeKeyslot(sl.id, activeTargetVaultUuid());
                    await refreshKeyslotsTable();
                    showToast('Keyslot revoked.', 'info');
                  } catch (err) {
                    showDialogError(els.emergencyError, err.message);
                  }
                },
              }
            )
          )
        )
      );
    }
  } catch (err) {
    showDialogError(els.emergencyError, err.message || 'Failed loading keyslots');
  }
}

function openEmergencyDialog() {
  els.ksGeneratedBox.hidden = true;
  showDialogError(els.emergencyError, '');
  els.emergencyDialog.showModal();
  void refreshKeyslotsTable();
}

function openSettingsDialog() {
  const st = getState().status || {};
  showDialogError(els.settingsError, '');
  showDialogError(els.masterFormError, '');
  els.autoLockToggle.checked = st.autoLockOnExit !== false;
  els.idleLockSelect.value = String(getState().idleTimeoutSec ?? 900);
  applyThemePreference(getState().theme);
  applyDensityPreference(getState().density);

  clear(els.engineDiagGrid);
  const diag = [
    ['Engine', st.version || 'C11'],
    ['Vault Path', st.vaultPath || '—'],
    ['Agent PID', st.agentPid ? String(st.agentPid) : '—'],
    ['Agent Idle TTL', `${st.agentIdleTimeoutSec || 0}s`],
    ['Entries', String(getState().entries.length)],
    ['Clipboard Tool', st.clipboardAvailable ? 'Available' : 'Browser fallback'],
  ];
  for (const [k, v] of diag) {
    els.engineDiagGrid.append(el('dt', null, k), el('dd', { className: 'mono-text', textContent: v }));
  }
  els.settingsDialog.showModal();
}

/* ---------------- Auth / Gate / Lock Lifecycle ---------------- */

function renderGateScreen() {
  gateRefs = renderLockScreen({
    container: els.gateShell,
    handlers: {
      onAuthenticate: async (token) => {
        await api.authenticate(token);
        await refreshState();
      },
      onCreateVault: async (password) => {
        const res = await api.createVault(password);
        updateLatency(res.elapsedUs);
        await refreshState();
        showToast('Encrypted vault created.', 'success');
      },
      onUnlockVault: async (password) => {
        const res = await api.unlockVault(password);
        updateLatency(res.elapsedUs);
        await refreshState();
      },
      onRecoverVault: async (shares, newPassword) => {
        const res = await api.recoverVault(shares, newPassword);
        updateLatency(res.elapsedUs);
        await refreshState();
        showToast(`Recovered via "${res.matchedSlotLabel}".`, 'success');
      },
      onSwitchVaultGate: async (target) => {
        await handleSwitchVault(target);
      },
      onResetRegistry: async () => {
        if (!confirm('Reset corrupted vault registry? Your vault .db files stay on disk and can be re-enrolled.')) return;
        try {
          await api.resetRegistry();
          await refreshState();
          showToast('Vault registry reset.', 'success');
        } catch (err) {
          showToast(err.message || 'Registry reset failed', 'error');
        }
      },
    },
  });
}

function showGateView(which) {
  if (!gateRefs) renderGateScreen();
  els.vaultShell.hidden = true;
  els.gateShell.hidden = false;
  gateRefs.authCard.hidden = which !== 'auth';
  gateRefs.createCard.hidden = which !== 'create';
  gateRefs.unlockCard.hidden = which !== 'unlock';

  const { vaults = [], registryStatus, registryError } = getState();
  if (gateRefs.registryBanner) {
    const regBad = Boolean(registryStatus && registryStatus !== 'ok');
    gateRefs.registryBanner.hidden = !(which === 'unlock' && regBad);
    if (regBad) {
      gateRefs.registryMsg.textContent = registryError || 'Vault registry is corrupt or unsafe.';
    }
  }
  if (which === 'unlock' && vaults.length > 1) {
    gateRefs.vaultSelectWrap.hidden = false;
    clear(gateRefs.vaultSelect);
    for (const v of vaults) {
      gateRefs.vaultSelect.appendChild(
        el('option', {
          value: v.uuid || v.filename,
          textContent: `Locked Vault (${v.filename})`,
          selected: v.active,
        })
      );
    }
  } else {
    gateRefs.vaultSelectWrap.hidden = true;
  }

  requestAnimationFrame(() => {
    if (which === 'auth') gateRefs.webTokenInput.focus();
    else if (which === 'create') gateRefs.createPassword.focus();
    else gateRefs.masterPassword.focus();
  });
}

async function lockVaultNow(toastMsg = 'Vault locked and agent DEK wiped.') {
  clearAllInMemorySecrets();
  stopIdleTimer();
  try {
    await api.lockVault();
  } catch (err) {
    handleExternalLockDetected();
    showToast(err.message || 'Could not confirm agent lock', 'error');
    return;
  }
  setState({
    unlocked: false,
    entries: [],
    filteredEntries: [],
    selectedId: null,
    selectedVaultUuid: '',
    selectedKey: null,
    selectedIds: new Set(),
    inspectedEntry: null,
    audit: null,
    auditMap: new Map(),
    totpItems: [],
    composerOpen: false,
  });
  await refreshState();
  if (toastMsg) showToast(toastMsg, 'info');
}

function handleExternalLockDetected() {
  if (!getState().unlocked) return;
  clearAllInMemorySecrets();
  stopIdleTimer();
  setState({
    unlocked: false,
    entries: [],
    filteredEntries: [],
    selectedId: null,
    selectedVaultUuid: '',
    selectedKey: null,
    selectedIds: new Set(),
    inspectedEntry: null,
    audit: null,
    auditMap: new Map(),
    totpItems: [],
    composerOpen: false,
  });
  showGateView('unlock');
  showToast('Vault locked externally by agent timeout or CLI.', 'info');
}

async function refreshState() {
  try {
    const [statusRes, vaultsRes, journalRes] = await Promise.all([
      api.fetchStatus(),
      api.fetchVaults().catch((e) => e?.data || { vaults: [], namespaces: [], collections: [], activeVault: '' }),
      api.fetchJournal().catch(() => ({ journal: [] })),
    ]);
    updateLatency(statusRes.elapsedUs);
    const anyUnlocked = Boolean(statusRes.unlocked) || Number(statusRes.slotsUsed || 0) > 0;
    const regStatus = statusRes.registryStatus || vaultsRes.registryStatus || 'ok';
    const regErr = statusRes.registryError || vaultsRes.registryError || '';
    setState({
      status: statusRes,
      unlocked: anyUnlocked,
      initialized: Boolean(statusRes.initialized),
      activeVault: statusRes.activeVault || vaultsRes.activeVault || '',
      activeVaultUuid: statusRes.activeVaultUuid || vaultsRes.activeVaultUuid || '',
      registryStatus: regStatus,
      registryError: regErr,
      namespaces: statusRes.namespaces || vaultsRes.namespaces || [],
      vaults: vaultsRes.vaults || [],
      collections: statusRes.collections || vaultsRes.collections || [],
      selection: statusRes.selection || vaultsRes.selection || { type: 'vault', targetId: '', activeVaultUuid: statusRes.activeVaultUuid || '' },
      journal: journalRes.journal || [],
    });

    if (gateRefs) {
      gateRefs.agentBadge.textContent = statusRes.agentRunning ? `Agent PID ${statusRes.agentPid}` : 'Agent offline';
      gateRefs.versionBadge.textContent = statusRes.activeVault || 'Lockfast C11';
    }

    if (!statusRes.initialized && (vaultsRes.vaults || []).length <= 1 && !anyUnlocked && regStatus === 'ok') {
      stopIdleTimer();
      showGateView('create');
      return;
    }
    if (!anyUnlocked) {
      stopIdleTimer();
      showGateView('unlock');
      return;
    }

    els.gateShell.hidden = true;
    els.vaultShell.hidden = false;
    if (statusRes.prefs) applyVaultPrefs(statusRes.prefs);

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
          void persistVaultPrefs({ sortBy: next });
        },
        onSortDirChange: () => {
          const nextDir = getState().sortDir === 'desc' ? 'asc' : 'desc';
          saveSortDir(nextDir);
          setState({ sortDir: nextDir });
          applyFilters();
          renderEntriesList();
          void persistVaultPrefs({ sortDir: nextDir });
        },
        onClearFilter: handleClearListFilter,
        onEmptyTrash: () => void emptyTrashNow(),
      });
    }

    await loadEntries(true);

    // One-time silent migration of legacy client-only favorites into encrypted SQLite
    const legacyFavs = consumeLegacyLocalFavorites();
    if (legacyFavs.length > 0) {
      try {
        await api.bulkEntries('favorite', legacyFavs);
        await loadEntries(true);
      } catch {}
    }

    startIdleTimer();
    void ensureAuditLoaded(false);
    await consumeHashDirectives(true);
  } catch (err) {
    if (err.status === 401) {
      stopIdleTimer();
      showGateView('auth');
      return;
    }
    showToast(err.message || 'Connection error', 'error');
  }
}

/* ---------------- Hash Directives & Event Wiring ---------------- */

async function consumeHashToken() {
  const hash = window.location.hash || '';
  if (!hash.startsWith('#')) return;
  const params = new URLSearchParams(hash.slice(1));
  const token = (params.get('token') || '').trim();
  if (!token) return;
  params.delete('token');
  const rem = params.toString();
  history.replaceState(null, '', location.pathname + location.search + (rem ? `#${rem}` : ''));
  try {
    await api.authenticate(token);
  } catch {
    // Fallback cleanly to manual token gate in refreshState()
  }
}

async function consumeHashDirectives(triggerNav = false) {
  const hash = window.location.hash || '';
  if (!hash.startsWith('#')) return;
  const params = new URLSearchParams(hash.slice(1));
  const rawView = (params.get('view') || '').trim();
  const action = (params.get('action') || '').trim();
  if (!rawView && !action) return;
  if (!triggerNav || !getState().unlocked) return;

  params.delete('view');
  params.delete('action');
  const rem = params.toString();
  history.replaceState(null, '', location.pathname + location.search + (rem ? `#${rem}` : ''));

  const mappedView = rawView === 'cat:passkeys' ? 'cat:passkey' : rawView;
  if (
    mappedView === 'all' ||
    mappedView === 'favorites' ||
    mappedView === 'watchtower' ||
    mappedView === 'totp' ||
    mappedView === 'archive' ||
    mappedView === 'trash' ||
    mappedView.startsWith('cat:')
  ) {
    await switchView(mappedView);
  }

  if (action === 'generator' || action === 'generate') openGeneratorDialog();
  else if (action === 'new' || action === 'new-login') await openInPlaceEditor('create', null, 'login');
  else if (action === 'new-note') await openInPlaceEditor('create', null, 'note');
  else if (action === 'import') openTransferDialog('import');
  else if (action === 'export') openTransferDialog('export');
  else if (!rawView) {
    if (action === 'watchtower') await switchView('watchtower');
    else if (action === 'totp') await switchView('totp');
  }
}

function wireEvents() {
  window.addEventListener('resize', syncMobileSidebarInert);
  els.openSidebarBtn.addEventListener('click', () => {
    setState({ sidebarOpen: !getState().sidebarOpen });
    syncMobileSidebarInert();
  });
  els.sidebarScrim.addEventListener('click', () => closeMobileSidebar(true));

  els.searchForm.addEventListener('submit', (e) => e.preventDefault());
  els.searchQuery.addEventListener('input', () => {
    const val = els.searchQuery.value;
    els.clearSearchBtn.hidden = !val;
    setState({ searchQuery: val });
    if (searchDebounceTimer) clearTimeout(searchDebounceTimer);
    searchDebounceTimer = setTimeout(() => {
      if (getState().activeNav === 'watchtower' || getState().activeNav === 'totp') {
        void switchView('all');
      } else {
        applyFilters();
        renderEntriesList();
      }
    }, 110);
  });
  els.clearSearchBtn.addEventListener('click', () => {
    els.searchQuery.value = '';
    els.clearSearchBtn.hidden = true;
    setState({ searchQuery: '' });
    applyFilters();
    renderEntriesList();
    els.searchQuery.focus();
  });

  els.openPaletteBtn.addEventListener('click', () => paletteApi?.open('all'));
  els.clearClipboardBtn.addEventListener('click', () => void clearClipboardNow());
  els.addEntryBtn.addEventListener('click', () => void openInPlaceEditor('create', null, 'login'));
  els.addMenuTrigger.addEventListener('click', () => {
    positionAnchoredPopover(els.addMenuTrigger, els.addTypeMenu, { align: 'end', useCssAnchor: true });
  });
  els.addTypeMenu.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-create-kind]');
    if (!btn) return;
    try {
      els.addTypeMenu.hidePopover();
    } catch {}
    void openInPlaceEditor('create', null, btn.dataset.createKind);
  });
  els.lockBtn.addEventListener('click', () => void lockVaultNow());

  // List arrow-key navigation
  els.entriesList.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    const { filteredEntries, selectedKey } = getState();
    if (!filteredEntries.length) return;
    const curIdx = filteredEntries.findIndex((item) => entryKey(item) === selectedKey);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = filteredEntries[Math.min(filteredEntries.length - 1, Math.max(0, curIdx + 1))];
      if (next) {
        void selectEntry(next);
        els.entriesList.querySelector(`.entry-row[data-key="${CSS.escape(entryKey(next))}"]`)?.focus();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = filteredEntries[Math.max(0, curIdx - 1)];
      if (prev) {
        void selectEntry(prev);
        els.entriesList.querySelector(`.entry-row[data-key="${CSS.escape(entryKey(prev))}"]`)?.focus();
      }
    }
  });

  // Delete confirmation dialog
  els.confirmDeleteBtn.addEventListener('click', async () => {
    const delTarget = pendingDeleteTarget || (pendingDeleteId ? { id: pendingDeleteId, vaultUuid: activeTargetVaultUuid() } : null);
    if (!delTarget) return;
    els.confirmDeleteBtn.disabled = true;
    showDialogError(els.deleteError, '');
    try {
      const res = await api.deleteEntry(delTarget.id, delTarget.vaultUuid);
      updateLatency(res.elapsedUs);
      els.deleteDialog.close();
      await loadEntries(true);
      void ensureAuditLoaded(true);
      showToast('Item permanently deleted from vault.', 'info');
    } catch (err) {
      showDialogError(els.deleteError, err.message || 'Delete failed');
    } finally {
      els.confirmDeleteBtn.disabled = false;
    }
  });

  // Close-dialog delegate buttons
  document.addEventListener('click', (e) => {
    const closeTarget = e.target.closest('[data-close-dialog]');
    if (closeTarget) {
      const dlg = byId(closeTarget.dataset.closeDialog);
      if (dlg?.open) dlg.close();
    }
  });

  // QR URI copy
  els.qrCopyUriBtn.addEventListener('click', () => {
    if (currentQrUri) void fallbackBrowserCopy(currentQrUri, '2FA setup URI');
  });

  // Generator controls
  els.genDialog.querySelectorAll('[data-gen-mode]').forEach((tab) => {
    tab.addEventListener('click', () => {
      const m = tab.dataset.genMode;
      els.genDialog.querySelectorAll('[data-gen-mode]').forEach((b) => {
        b.setAttribute('aria-selected', b === tab ? 'true' : 'false');
        b.classList.toggle('active', b === tab);
      });
      els.genOptsPassword.hidden = m !== 'password';
      els.genOptsPassphrase.hidden = m !== 'passphrase';
      els.genOptsPin.hidden = m !== 'pin';
      void runGeneratorPreview(m);
    });
  });
  [
    [els.genPwLen, els.genPwLenVal],
    [els.genPpWords, els.genPpWordsVal],
    [els.genPinLen, els.genPinLenVal],
  ].forEach(([slider, valEl]) => {
    slider?.addEventListener('input', () => {
      valEl.textContent = slider.value;
      syncSliderVisual(slider);
      void runGeneratorPreview(genMode);
    });
  });
  [els.genOptUpper, els.genOptLower, els.genOptDigits, els.genOptSymbols, els.genOptNoAmbig, els.genPpSep, els.genPpCap, els.genPpNum]
    .forEach((ctrl) => ctrl?.addEventListener('change', () => void runGeneratorPreview(genMode)));
  els.genRegenerateBtn.addEventListener('click', () => void runGeneratorPreview(genMode));
  els.genCopyBtn.addEventListener('click', async () => {
    if (!lastGeneratedSecret) return;
    await fallbackBrowserCopy(lastGeneratedSecret, 'generated password');
  });

  // Transfer dialog
  els.transferDialog.querySelectorAll('[data-xfer-tab]').forEach((tab) => {
    tab.addEventListener('click', () => openTransferDialog(tab.dataset.xferTab));
  });
  els.exportFormat.addEventListener('change', syncExportFormatUI);
  els.exportForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.exportError, '');
    els.exportSubmitBtn.disabled = true;
    try {
      const { blob, filename, exported, elapsedUs } = await api.exportVault(
        els.exportFormat.value,
        els.exportPassword.value,
        Boolean(els.exportConsent?.checked),
        activeTargetVaultUuid()
      );
      updateLatency(elapsedUs);
      const url = URL.createObjectURL(blob);
      const a = el('a', { href: url, download: filename });
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      els.exportPassword.value = '';
      showToast(`Exported ${exported} item(s) to ${filename}.`, 'success');
    } catch (err) {
      showDialogError(els.exportError, err.message || 'Export failed');
    } finally {
      els.exportSubmitBtn.disabled = false;
    }
  });

  els.importForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.importError, '');
    els.importResult.hidden = true;
    const file = els.importFile.files?.[0];
    if (!file) return;
    els.importSubmitBtn.disabled = true;
    try {
      const fd = new FormData();
      fd.set('file', file);
      fd.set('format', els.importFormat.value);
      const targetVu = activeTargetVaultUuid();
      if (targetVu) fd.set('vaultUuid', targetVu);
      if (els.importPassword.value) fd.set('password', els.importPassword.value);
      const res = await api.importVault(fd);
      updateLatency(res.elapsedUs);
      els.importPassword.value = '';
      els.importResult.textContent = `Imported ${res.imported} item(s), skipped ${res.skipped} duplicate(s) (${res.format}).`;
      els.importResult.hidden = false;
      await loadEntries(true);
      void ensureAuditLoaded(true);
    } catch (err) {
      if (err.data?.needsPassword && err.data?.detectedFormat) {
        els.importFormat.value = err.data.detectedFormat;
        showDialogError(els.importError, err.data.error);
        els.importPassword.focus();
      } else {
        showDialogError(els.importError, err.message || 'Import failed');
      }
    } finally {
      els.importSubmitBtn.disabled = false;
    }
  });

  // Emergency Kit & Keyslots
  els.ksScheme.addEventListener('change', () => {
    els.ksCustomRow.hidden = els.ksScheme.value !== 'custom';
  });
  els.keyslotCreateForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.emergencyError, '');
    const scheme = els.ksScheme.value;
    let threshold = 2;
    let shares = 3;
    if (scheme === 'recovery') { threshold = 1; shares = 1; }
    else if (scheme === '2of3') { threshold = 2; shares = 3; }
    else if (scheme === '3of5') { threshold = 3; shares = 5; }
    else {
      threshold = Number(els.ksThreshold.value || 2);
      shares = Number(els.ksShares.value || 3);
    }
    els.ksCreateBtn.disabled = true;
    try {
      const vu = activeTargetVaultUuid();
      const res = await api.createKeyslot({
        threshold,
        shares,
        label: els.ksLabel.value.trim(),
        ...(vu ? { vaultUuid: vu } : {}),
      });
      updateLatency(res.elapsedUs);
      els.ksGeneratedTitle.textContent = `${res.label} (${res.threshold}-of-${res.shares})`;
      clear(els.ksSecretsList);
      clear(els.printKitArea);
      els.printKitArea.append(
        el('h1', { textContent: `Lockfast Emergency Recovery Kit · ${res.label}` }),
        el('p', { textContent: `Scheme: ${res.threshold}-of-${res.shares} · Created ${new Date().toISOString()}` })
      );
      (res.secrets || []).forEach((s, idx) => {
        els.ksSecretsList.appendChild(
          el(
            'div',
            { className: 'ks-secret-row' },
            el('code', { className: 'mono-text', textContent: s }),
            el('button', { type: 'button', className: 'btn btn-ghost btn-xs', textContent: 'Copy', onClick: () => void fallbackBrowserCopy(s, `Share #${idx + 1}`) })
          )
        );
        els.printKitArea.appendChild(el('p', { className: 'mono-text', textContent: `Share ${idx + 1}: ${s}` }));
      });
      els.ksGeneratedBox.hidden = false;
      els.ksLabel.value = '';
      await refreshKeyslotsTable();
    } catch (err) {
      showDialogError(els.emergencyError, err.message || 'Failed minting keyslot');
    } finally {
      els.ksCreateBtn.disabled = false;
    }
  });
  els.ksPrintBtn.addEventListener('click', () => window.print());

  els.rotateDekForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.emergencyError, '');
    els.rotateDekBtn.disabled = true;
    try {
      const res = await api.rotateDek(els.rotateDekPw.value, activeTargetVaultUuid());
      updateLatency(res.elapsedUs);
      els.rotateDekPw.value = '';
      els.ksGeneratedBox.hidden = true;
      await refreshKeyslotsTable();
      showToast('Vault DEK rotated & old keyslots revoked.', 'success');
    } catch (err) {
      showDialogError(els.emergencyError, err.message || 'DEK rotation failed');
    } finally {
      els.rotateDekBtn.disabled = false;
    }
  });

  // Vault Create Form
  els.vaultCreateForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.vaultCreateError, '');
    if (els.vaultCreatePw.value !== els.vaultCreateConfirm.value) {
      showDialogError(els.vaultCreateError, 'Passwords do not match');
      return;
    }
    const name = els.vaultCreateName.value.trim();
    const pw = els.vaultCreatePw.value;
    const nsId = els.vaultCreateNs?.value || '';
    try {
      const res = await api.createNamedVault(name, pw, nsId ? { namespaceId: nsId } : {});
      updateLatency(res.elapsedUs);
      els.vaultCreatePw.value = '';
      els.vaultCreateConfirm.value = '';
      els.vaultCreateDialog.close();
      await refreshState();
      showToast(`Created & unlocked vault "${res.displayName || res.filename}"`, 'success');
    } catch (err) {
      showDialogError(els.vaultCreateError, err.message || 'Vault creation failed');
    }
  });

  // Peer Vault Unlock Form
  els.vaultUnlockForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.vaultUnlockError, '');
    try {
      const res = await api.unlockSpecificVault(pendingUnlockVaultUuid, els.vaultUnlockPw.value);
      updateLatency(res.elapsedUs);
      els.vaultUnlockPw.value = '';
      els.vaultUnlockDialog.close();
      await refreshState();
      showToast('Peer vault unlocked.', 'success');
    } catch (err) {
      showDialogError(els.vaultUnlockError, err.message || 'Unlock failed');
    }
  });

  // Collection Create / Edit / Delete
  els.collectionForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.collectionError, '');
    const vaultUuids = [...els.collectionVaultsList.querySelectorAll('input[type="checkbox"]:checked')].map((cb) => cb.value);
    if (vaultUuids.length === 0) {
      showDialogError(els.collectionError, 'Select at least one vault for this collection.');
      return;
    }
    try {
      const res = await api.saveCollection({
        id: els.collectionEditId.value || undefined,
        name: els.collectionEditName.value.trim(),
        vaultUuids,
      });
      els.collectionDialog.close();
      await handleSelectScope('collection', res.id);
      showToast('Collection saved.', 'success');
    } catch (err) {
      showDialogError(els.collectionError, err.message || 'Failed saving collection');
    }
  });

  els.collectionDeleteBtn.addEventListener('click', async () => {
    const cid = els.collectionEditId.value;
    if (!cid) return;
    try {
      await api.deleteCollection(cid);
      els.collectionDialog.close();
      await refreshState();
      showToast('Collection removed.', 'info');
    } catch (err) {
      showDialogError(els.collectionError, err.message || 'Failed deleting collection');
    }
  });

  // Cross-vault Item Transfer
  els.transferItemForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.xferItemError, '');
    const dstU = els.xferItemDst.value;
    const kind = els.xferItemKind.value;
    if (!dstU || pendingTransferItems.length === 0) return;
    const bySrc = new Map();
    for (const it of pendingTransferItems) {
      if (it.vaultUuid === dstU) continue;
      if (!bySrc.has(it.vaultUuid)) bySrc.set(it.vaultUuid, []);
      bySrc.get(it.vaultUuid).push(it.id);
    }
    if (bySrc.size === 0) {
      showDialogError(els.xferItemError, 'Destination vault must differ from source vault.');
      return;
    }
    els.xferItemSubmit.disabled = true;
    try {
      let totalDone = 0;
      for (const [srcU, itemIds] of bySrc) {
        const res = await api.transferEntries({ kind, srcVaultUuid: srcU, dstVaultUuid: dstU, itemIds });
        totalDone += Number(res.completedItems || itemIds.length);
      }
      els.transferItemDialog.close();
      setState({ selectedIds: new Set() });
      await loadEntries(true);
      void ensureAuditLoaded(true);
      showToast(`${kind === 'move' ? 'Moved' : 'Copied'} ${totalDone} item(s).`, 'success');
    } catch (err) {
      showDialogError(els.xferItemError, err.message || 'Transfer failed');
    } finally {
      els.xferItemSubmit.disabled = false;
    }
  });

  // Vault Manager forms
  els.vmNewVaultBtn.addEventListener('click', () => {
    els.vaultManageDialog.close();
    openCreateVaultDialog();
  });
  els.vmEnrollForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.vaultManageError, '');
    try {
      await api.enrollVault(els.vmEnrollPath.value.trim(), els.vmEnrollNs.value);
      els.vmEnrollPath.value = '';
      await renderVaultManagerLists();
      await refreshState();
      showToast('Enrolled existing vault into registry.', 'success');
    } catch (err) {
      showDialogError(els.vaultManageError, err.message || 'Enroll failed');
    }
  });
  els.vmNsForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.vaultManageError, '');
    try {
      await api.createNamespace(els.vmNsName.value.trim(), els.vmNsKind.value);
      els.vmNsName.value = '';
      await renderVaultManagerLists();
      await refreshState();
      showToast('Namespace created.', 'success');
    } catch (err) {
      showDialogError(els.vaultManageError, err.message || 'Namespace creation failed');
    }
  });

  // Settings
  els.settingsDialog.querySelectorAll('.theme-opt').forEach((btn) => {
    btn.addEventListener('click', () => applyThemePreference(btn.dataset.themeVal));
  });
  els.settingsDialog.querySelectorAll('.density-opt').forEach((btn) => {
    btn.addEventListener('click', () => {
      applyDensityPreference(btn.dataset.densityVal);
      void persistVaultPrefs({ density: btn.dataset.densityVal });
    });
  });
  els.autoLockToggle.addEventListener('change', async () => {
    try {
      await api.updateSettings({ autoLockOnExit: els.autoLockToggle.checked });
      setState((s) => ({ status: { ...(s.status || {}), autoLockOnExit: els.autoLockToggle.checked } }));
    } catch (err) {
      showDialogError(els.settingsError, err.message);
    }
  });
  els.idleLockSelect.addEventListener('change', () => {
    const sec = Number(els.idleLockSelect.value || 0);
    saveIdlePreference(sec);
    setState({ idleTimeoutSec: sec });
    startIdleTimer();
    void persistVaultPrefs({ idleTimeoutSec: sec });
  });
  els.masterForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showDialogError(els.masterFormError, '');
    if (els.newMasterPw.value !== els.confirmMasterPw.value) {
      showDialogError(els.masterFormError, 'New passwords do not match');
      return;
    }
    els.masterSaveBtn.disabled = true;
    try {
      const res = await api.changeMasterPassword(els.curMasterPw.value, els.newMasterPw.value, activeTargetVaultUuid());
      updateLatency(res.elapsedUs);
      els.curMasterPw.value = '';
      els.newMasterPw.value = '';
      els.confirmMasterPw.value = '';
      showToast('Master password updated across Argon2id slot.', 'success');
    } catch (err) {
      showDialogError(els.masterFormError, err.message || 'Password change failed');
    } finally {
      els.masterSaveBtn.disabled = false;
    }
  });

  // Global keyboard shortcuts & activity clock
  const bumpActivity = () => setState({ lastActivityAt: Date.now() });
  ['pointerdown', 'keydown', 'scroll'].forEach((ev) => window.addEventListener(ev, bumpActivity, { passive: true }));

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && getState().unlocked) {
      const { idleTimeoutSec, lastActivityAt } = getState();
      if (idleTimeoutSec > 0 && (Date.now() - lastActivityAt) >= idleTimeoutSec * 1000) {
        void lockVaultNow('Vault auto-locked after browser inactivity timeout.');
        return;
      }
      void api.fetchStatus().then((st) => {
        if (!st.unlocked) handleExternalLockDetected();
      }).catch(() => {});
      if (getState().activeNav === 'totp') void loadTotpDashboard();
      else if (getState().inspectedEntry?.hasTotp) startTotpCountdown();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    const mod = e.metaKey || e.ctrlKey;
    if (mod && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      paletteApi?.open('all');
      return;
    }
    if (document.querySelector('dialog[open]')) return;
    if (!getState().unlocked) return;

    const tag = document.activeElement?.tagName;
    const isTyping = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || document.activeElement?.isContentEditable;
    if (isTyping) {
      if (e.key === 'Escape' && document.activeElement === els.searchQuery && els.searchQuery.value) {
        els.clearSearchBtn.click();
      }
      return;
    }

    if (e.key === '/' || (mod && e.key.toLowerCase() === 'f')) {
      e.preventDefault();
      els.searchQuery.focus();
    } else if (e.key === '?' || (mod && e.key === '/')) {
      e.preventDefault();
      els.helpDialog.showModal();
    } else if (e.key === 'a' && !mod && !getState().composerOpen) {
      e.preventDefault();
      void openInPlaceEditor('create', null, 'login');
    } else if (e.key === 'e' && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      void openInPlaceEditor('edit', getState().inspectedEntry);
    } else if (e.key === 'f' && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      void toggleFavoriteForId(ent.id, !ent.favorite, ent.vaultUuid);
    } else if ((e.key === 'y' || e.key === 'c') && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      void copySpecificEntryField(ent.id, 'password', null, ent.vaultUuid);
    } else if (e.key === 'u' && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      if (ent.username) void copyRawText(ent.username, null, 'Username');
    } else if (e.key === 't' && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      if (ent.hasTotp) void copySpecificEntryField(ent.id, 'totp', null, ent.vaultUuid);
    } else if (e.key === 'r' && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      void toggleRevealPassword();
    } else if (e.key === 'v' && !mod && !e.shiftKey && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      void openLargeTypeModal();
    } else if (e.key === 'd' && !mod && getState().inspectedEntry && !getState().composerOpen) {
      e.preventDefault();
      const ent = getState().inspectedEntry;
      if (Number(ent.trashedAt || 0) > 0) promptDeletePermanent(ent);
      else void moveEntryToTrash(ent.id, ent.vaultUuid);
    } else if (e.key === 'p' && !mod && !getState().composerOpen) {
      e.preventDefault();
      openGeneratorDialog();
    } else if ((e.key === 'j' || e.key === 'k' || e.key === 'g' || e.key === 'G') && !mod && !getState().composerOpen) {
      const list = getState().filteredEntries;
      if (!list || list.length === 0) return;
      e.preventDefault();
      const curK = getState().selectedKey;
      const curIdx = list.findIndex((item) => entryKey(item) === curK);
      let nextIdx = 0;
      if (e.key === 'j') nextIdx = curIdx < 0 ? 0 : Math.min(list.length - 1, curIdx + 1);
      else if (e.key === 'k') nextIdx = curIdx <= 0 ? 0 : curIdx - 1;
      else if (e.key === 'G') nextIdx = list.length - 1;
      void selectEntry(list[nextIdx]);
    } else if (e.key === 'T' && !mod && e.shiftKey) {
      e.preventDefault();
      const cur = getState().theme;
      const next = cur === 'dark' ? 'light' : cur === 'light' ? 'auto' : 'dark';
      applyThemePreference(next);
      void persistVaultPrefs({ theme: next });
    } else if (e.key === 'L' && !mod && e.shiftKey) {
      e.preventDefault();
      void lockVaultNow();
    }
  });

  window.addEventListener('beforeunload', (e) => {
    if (getState().composerOpen && editorCtrl?.isDirty?.()) {
      e.preventDefault();
    }
  });

  const closeUnsavedKeep = () => {
    pendingUnsavedAction = null;
    els.unsavedDialog?.close();
  };
  els.unsavedKeepBtn?.addEventListener('click', closeUnsavedKeep);
  els.unsavedStayBtn?.addEventListener('click', closeUnsavedKeep);
  els.unsavedDiscardBtn?.addEventListener('click', () => {
    const fn = pendingUnsavedAction;
    pendingUnsavedAction = null;
    editorCtrl?.markClean?.();
    editorCtrl = null;
    els.unsavedDialog?.close();
    fn?.();
  });
}

/* ---------------- Bootstrap ---------------- */

async function bootstrap() {
  applyThemePreference(loadStoredTheme());
  applyDensityPreference(loadDensity());
  setState({
    sortBy: loadSortBy(),
    sortDir: loadSortDir(),
    idleTimeoutSec: loadIdlePreference(),
  });
  syncMobileSidebarInert();

  paletteApi = initQuickAccess({
    dialog: els.paletteDialog,
    getEntries: () => getState().entries,
    getAuditMap: () => getState().auditMap,
    getTotpMap: () => new Map((getState().totpItems || []).map((t) => [entryKey(t), t])),
    isUnlocked: () => getState().unlocked,
    onSelectEntry: (entOrId) => {
      const obj = typeof entOrId === 'object' ? entOrId : getSelectedEntryRecord();
      if (obj) {
        setState({ selectedId: obj.id, selectedVaultUuid: obj.vaultUuid || '', selectedKey: entryKey(obj) });
      } else {
        setState({ selectedId: entOrId });
      }
      void switchView('all');
    },
    onCopyEntryField: (id, field, ent) => void copySpecificEntryField(id, field, null, ent?.vaultUuid),
    onAction: (action) => {
      if (action === 'toggle-theme') {
        const cur = getState().theme;
        applyThemePreference(cur === 'dark' ? 'light' : cur === 'light' ? 'auto' : 'dark');
      } else if (action === 'open-generator') openGeneratorDialog();
      else if (action === 'open-help') els.helpDialog.showModal();
      else if (action === 'new-login') void openInPlaceEditor('create', null, 'login');
      else if (action === 'new-note') void openInPlaceEditor('create', null, 'note');
      else if (action === 'open-watchtower') void switchView('watchtower');
      else if (action === 'open-totp') void switchView('totp');
      else if (action === 'open-transfer') openTransferDialog('export');
      else if (action === 'open-emergency') openEmergencyDialog();
      else if (action === 'open-settings') openSettingsDialog();
      else if (action === 'lock-vault') void lockVaultNow();
    },
  });

  wireEvents();
  await consumeHashToken();

  const presence = api.createPresenceClient({
    onAuthExpired: () => {
      handleExternalLockDetected();
    },
    onSync: (msg) => {
      if (msg?.type !== 'status') return;
      if (msg.unlocked === false && getState().unlocked) {
        handleExternalLockDetected();
      } else if (msg.reason === 'vault-switched' || (msg.unlocked === true && !getState().unlocked)) {
        void refreshState();
      }
    },
  });
  presence.connect();

  await refreshState();
}

void bootstrap();
