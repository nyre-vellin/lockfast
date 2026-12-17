(() => {
  'use strict';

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

  const AVATAR_PALETTE = [
    ['#0572EC', '#0284C7'],
    ['#0F766E', '#0D9488'],
    ['#4F46E5', '#6366F1'],
    ['#7C3AED', '#9333EA'],
    ['#BE185D', '#DB2777'],
    ['#B45309', '#D97706'],
    ['#0369A1', '#0891B2'],
    ['#15803D', '#059669'],
    ['#B91C1C', '#DC2626'],
    ['#334155', '#475569'],
    ['#1D4ED8', '#2563EB'],
    ['#6D28D9', '#7C3AED'],
  ];

  const byId = (id) => document.getElementById(id);

  const els = {
    liveAnnouncer: byId('live-announcer'),
    toastRegion: byId('toast-region'),

    gateShell: byId('gate-shell'),
    authSection: byId('auth-section'),
    tokenForm: byId('token-form'),
    webTokenInput: byId('web-token'),
    authError: byId('auth-error'),

    createSection: byId('create-section'),
    createVaultPath: byId('create-vault-path'),
    createForm: byId('create-form'),
    createPassword: byId('create-password'),
    createPwToggle: byId('create-pw-toggle'),
    createStrengthBar: byId('create-strength-bar'),
    createStrengthLabel: byId('create-strength-label'),
    createConfirm: byId('create-confirm'),
    createError: byId('create-error'),
    createSubmitBtn: byId('create-submit-btn'),

    unlockSection: byId('unlock-section'),
    unlockAgentBadge: byId('unlock-agent-badge'),
    unlockVaultPath: byId('unlock-vault-path'),
    unlockForm: byId('unlock-form'),
    masterPassword: byId('master-password'),
    toggleMasterBtn: byId('toggle-master-btn'),
    unlockError: byId('unlock-error'),
    unlockSubmitBtn: byId('unlock-submit-btn'),
    openRecoverBtn: byId('open-recover-btn'),

    vaultShell: byId('vault-shell'),
    sidebar: byId('sidebar'),
    sidebarScrim: byId('sidebar-scrim'),
    openSidebarBtn: byId('open-sidebar-btn'),
    closeSidebarBtn: byId('close-sidebar-btn'),
    c11LatencyText: byId('c11-latency-text'),
    agentDot: byId('agent-dot'),
    agentPill: byId('agent-pill'),
    lockBtn: byId('lock-btn'),
    openHelpBtn: byId('open-help-btn'),

    countAll: byId('count-all'),
    countWatchtower: byId('count-watchtower'),
    countTotp: byId('count-totp'),
    countLogins: byId('count-logins'),
    countPasskeys: byId('count-passkeys'),
    countNotes: byId('count-notes'),
    sidebarFolders: byId('sidebar-folders'),
    sidebarCollections: byId('sidebar-collections'),

    navGenBtn: byId('nav-gen-btn'),
    navTransferBtn: byId('nav-transfer-btn'),
    navEmergencyBtn: byId('nav-emergency-btn'),
    navSettingsBtn: byId('nav-settings-btn'),

    openPaletteBtn: byId('open-palette-btn'),
    clipboardPill: byId('clipboard-pill'),
    clipboardSec: byId('clipboard-sec'),
    clearClipboardBtn: byId('clear-clipboard-btn'),
    idlePill: byId('idle-pill'),
    idleRem: byId('idle-rem'),
    addEntryBtn: byId('add-entry-btn'),

    workspaceMain: byId('workspace-main'),
    listPane: byId('list-pane'),
    searchForm: byId('search-form'),
    searchQuery: byId('search-query'),
    clearSearchBtn: byId('clear-search-btn'),
    activeViewTitle: byId('active-view-title'),
    entriesCount: byId('entries-count'),
    entriesTotal: byId('entries-total'),
    sortSelect: byId('sort-select'),
    entriesList: byId('entries-list'),

    detailPane: byId('detail-pane'),
    inspectorEmpty: byId('inspector-empty'),
    inspectorCard: byId('inspector-card'),
    inspAvatar: byId('insp-avatar'),
    inspTitle: byId('insp-title'),
    inspId: byId('insp-id'),
    inspTags: byId('insp-tags'),
    duplicateEntryBtn: byId('duplicate-entry-btn'),
    editEntryBtn: byId('edit-entry-btn'),
    deleteEntryBtn: byId('delete-entry-btn'),
    inspUsername: byId('insp-username'),
    copyUserBtn: byId('copy-user-btn'),
    inspStrengthBadge: byId('insp-strength-badge'),
    inspPassword: byId('insp-password'),
    revealPwBtn: byId('reveal-pw-btn'),
    largeTypeBtn: byId('large-type-btn'),
    copyPwBtn: byId('copy-pw-btn'),
    inspTotpRow: byId('insp-totp-row'),
    inspTotpCode: byId('insp-totp-code'),
    inspTotpRing: byId('insp-totp-ring'),
    inspTotpRem: byId('insp-totp-rem'),
    inspTotpSecret: byId('insp-totp-secret'),
    revealTotpBtn: byId('reveal-totp-btn'),
    copyTotpBtn: byId('copy-totp-btn'),
    inspPasskeyCard: byId('insp-passkey-card'),
    inspPasskeyGrid: byId('insp-passkey-grid'),
    inspUrlSecurity: byId('insp-url-security'),
    inspUrlSlot: byId('insp-url-slot'),
    openUrlBtn: byId('open-url-btn'),
    copyUrlBtn: byId('copy-url-btn'),
    inspFolder: byId('insp-folder'),
    inspCollection: byId('insp-collection'),
    inspNotesCard: byId('insp-notes-card'),
    inspNotes: byId('insp-notes'),
    revealNotesBtn: byId('reveal-notes-btn'),
    copyNotesBtn: byId('copy-notes-btn'),
    inspCreated: byId('insp-created'),

    watchtowerView: byId('watchtower-view'),
    wtRefreshBtn: byId('wt-refresh-btn'),
    wtScoreRing: byId('wt-score-ring'),
    wtScoreNum: byId('wt-score-num'),
    wtScoreVerdict: byId('wt-score-verdict'),
    wtBenchmark: byId('wt-benchmark'),
    wtReusedCount: byId('wt-reused-count'),
    wtReusedSub: byId('wt-reused-sub'),
    wtWeakCount: byId('wt-weak-count'),
    wtNo2faCount: byId('wt-no2fa-count'),
    wtHttpCount: byId('wt-http-count'),
    wtFindingsList: byId('wt-findings-list'),

    totpView: byId('totp-view'),
    totpRefreshBtn: byId('totp-refresh-btn'),
    totpGrid: byId('totp-grid'),

    paletteDialog: byId('palette-dialog'),
    paletteInput: byId('palette-input'),
    paletteResults: byId('palette-results'),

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

    recoverDialog: byId('recover-dialog'),
    recoverForm: byId('recover-form'),
    recoverSharesInput: byId('recover-shares-input'),
    recoverNewPw: byId('recover-new-pw'),
    recoverConfirmPw: byId('recover-confirm-pw'),
    recoverError: byId('recover-error'),
    recoverSubmitBtn: byId('recover-submit-btn'),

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

  /* ---------------- Runtime State ---------------- */
  let currentStatus = null;
  let allEntries = [];
  let filteredEntries = [];
  let selectedId = null;
  let inspectedEntry = null;
  let activeView = 'all'; // 'all' | 'watchtower' | 'totp' | 'cat:logins' | 'cat:passkeys' | 'cat:notes' | 'folder:X' | 'col:X'

  let auditCache = null; // { summary, itemsMap: Map<id, item>, itemsList: [] }
  let wtFilter = 'issues';
  let totpAllItems = [];
  let totpAllTimer = null;

  let genMode = 'password';
  let currentGenerated = '';
  let genHistory = [];

  let pwHideTimer = null;
  let notesHideTimer = null;
  let totpHideTimer = null;
  let largeTypeHideTimer = null;
  let totpTickTimer = null;
  let totpRemaining = 0;
  let totpRefreshing = false;

  let clipTimer = null;
  let clipRemSec = 0;

  let idleLimitSec = loadIdlePreference();
  let idleLastActivity = Date.now();
  let idleTickTimer = null;
  let lockingInProgress = false;

  let paletteMatches = [];
  let paletteActiveIdx = 0;

  let ws = null;
  let reconnectTimer = null;
  let byeController = null;

  const copyTipTimers = new WeakMap();
  let lastCopyMsg = '';

  /* ---------------- Utilities & Guidance Compliance ---------------- */

  function loadIdlePreference() {
    try {
      const raw = localStorage.getItem('lockfast-idle-sec');
      if (raw !== null) {
        const n = Number(raw);
        if ([0, 60, 300, 900, 1800].includes(n)) return n;
      }
    } catch {}
    return 300;
  }

  function applyThemePreference(pref) {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (!meta) return;
    if (pref === 'light' || pref === 'dark') {
      meta.setAttribute('content', pref);
      try { localStorage.setItem('lockfast-color-scheme', pref); } catch {}
    } else {
      meta.setAttribute('content', 'light dark');
      try { localStorage.removeItem('lockfast-color-scheme'); } catch {}
    }
    for (const btn of document.querySelectorAll('.theme-opt')) {
      btn.setAttribute('aria-pressed', btn.dataset.themeVal === pref ? 'true' : 'false');
    }
  }

  function initThemeUI() {
    let pref = 'system';
    try {
      const stored = localStorage.getItem('lockfast-color-scheme');
      if (stored === 'light' || stored === 'dark') pref = stored;
    } catch {}
    applyThemePreference(pref);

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

  function setProgressRing(el, value, max) {
    if (!el) return;
    const safeMax = Math.max(1, Number(max) || 100);
    const safeVal = Math.min(safeMax, Math.max(0, Number(value) || 0));
    const pct = Math.round((safeVal / safeMax) * 100);
    el.max = safeMax;
    el.value = safeVal;
    el.style.setProperty('--value', String(pct));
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
        const dlg = document.getElementById(btn.getAttribute('commandfor'));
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

  function showToast(message, kind = 'info', durationMs = 4500) {
    if (!message) return;
    announce(message);
    if (document.querySelector('dialog[open]')) {
      return;
    }
    const toast = document.createElement('div');
    toast.className = 'toast-item';
    toast.dataset.kind = kind;
    toast.setAttribute('role', 'status');

    const span = document.createElement('span');
    span.textContent = message;

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost btn-sm';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.textContent = '×';

    let timer = null;
    const dismiss = () => {
      clearTimeout(timer);
      toast.remove();
    };
    closeBtn.addEventListener('click', dismiss);

    toast.append(span, closeBtn);
    els.toastRegion.appendChild(toast);

    while (els.toastRegion.children.length > 3) {
      els.toastRegion.firstElementChild.remove();
    }

    if (durationMs > 0) {
      const startTimer = () => {
        clearTimeout(timer);
        timer = setTimeout(() => {
          if (toast.contains(document.activeElement)) return;
          dismiss();
        }, durationMs);
      };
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

  function recordC11Latency(elapsedUs) {
    if (typeof elapsedUs !== 'number' || Number.isNaN(elapsedUs)) return;
    const ms = elapsedUs / 1000;
    els.c11LatencyText.textContent = ms < 1 ? `${ms.toFixed(2)} ms` : `${ms.toFixed(1)} ms`;
  }

  function touchUserActivity() {
    idleLastActivity = Date.now();
  }

  async function apiFetch(url, options = {}) {
    touchUserActivity();
    const headers = Object.assign(
      { 'X-Requested-With': 'lockfast-web' },
      options.headers || {}
    );
    if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, Object.assign({}, options, {
      credentials: 'same-origin',
      headers,
    }));
    const data = await res.json().catch(() => ({}));
    if (typeof data.elapsedUs === 'number') {
      recordC11Latency(data.elapsedUs);
    }
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function safeHttpUrl(raw) {
    if (!raw) return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed;
      }
    } catch {}
    return null;
  }

  function extractHost(url) {
    const parsed = safeHttpUrl(url);
    return parsed ? parsed.hostname.replace(/^www\./, '') : '';
  }

  function isInsecureHttp(parsedUrl) {
    if (!parsedUrl || parsedUrl.protocol !== 'http:') return false;
    const h = parsedUrl.hostname;
    return h !== 'localhost' && h !== '127.0.0.1' && h !== '::1' && h !== '[::1]';
  }

  function avatarData(title, url) {
    const host = extractHost(url);
    const seedStr = (host || title || 'L').toLowerCase();
    let hash = 2166136261;
    for (let i = 0; i < seedStr.length; i++) {
      hash ^= seedStr.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    const colors = AVATAR_PALETTE[(hash >>> 0) % AVATAR_PALETTE.length];
    const clean = (title || host || '?').trim();
    const parts = clean.split(/[\s._/-]+/).filter(Boolean);
    let initials = clean.slice(0, 2).toUpperCase();
    if (parts.length >= 2) {
      initials = (parts[0][0] + parts[1][0]).toUpperCase();
    } else if (parts.length === 1 && parts[0].length >= 2) {
      initials = parts[0].slice(0, 2).toUpperCase();
    }
    return { initials: initials || 'L', c1: colors[0], c2: colors[1] };
  }

  function styleAvatar(el, title, url) {
    const av = avatarData(title, url);
    el.textContent = av.initials;
    el.style.setProperty('--av-c1', av.c1);
    el.style.setProperty('--av-c2', av.c2);
  }

  function renderColoredPassword(container, pw) {
    const frag = document.createDocumentFragment();
    for (const ch of pw) {
      const span = document.createElement('span');
      if (ch >= '0' && ch <= '9') {
        span.className = 'pw-ch-dig';
      } else if (/[\p{L}\s]/u.test(ch)) {
        span.className = 'pw-ch-let';
      } else {
        span.className = 'pw-ch-sym';
      }
      span.textContent = ch;
      frag.appendChild(span);
    }
    container.replaceChildren(frag);
  }

  function estimatePasswordStrength(pw) {
    if (!pw) return { score: 0, tier: 'empty', bits: 0, pct: 0, color: 'var(--border)' };
    let hasLower = false, hasUpper = false, hasDig = false, hasSym = false;
    for (const ch of pw) {
      if (ch >= 'a' && ch <= 'z') hasLower = true;
      else if (ch >= 'A' && ch <= 'Z') hasUpper = true;
      else if (ch >= '0' && ch <= '9') hasDig = true;
      else hasSym = true;
    }
    const pool = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDig ? 10 : 0) + (hasSym ? 32 : 0) || 2;
    const bits = Math.round(pw.length * Math.log2(pool));
    let score = Math.min(100, Math.round((bits / 110) * 100));
    if (pw.length < 8) score = Math.min(score, 30);
    else if (pw.length < 12) score = Math.min(score, 58);

    const tier = score >= 80 ? 'strong' : score >= 60 ? 'good' : score >= 38 ? 'fair' : 'weak';
    const color =
      tier === 'strong'
        ? 'var(--ok)'
        : tier === 'good'
          ? 'var(--brand)'
          : tier === 'fair'
            ? 'var(--warn)'
            : 'var(--danger)';
    return { score, tier, bits, pct: Math.max(8, score), color };
  }

  function formatTotpCode(code) {
    if (!code) return '--- ---';
    if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
    if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
    return code;
  }

  /* ---------------- Secret & Clipboard Timers ---------------- */

  function clearInspectorSecrets() {
    if (pwHideTimer) { clearTimeout(pwHideTimer); pwHideTimer = null; }
    if (notesHideTimer) { clearTimeout(notesHideTimer); notesHideTimer = null; }
    if (totpHideTimer) { clearTimeout(totpHideTimer); totpHideTimer = null; }
    if (totpTickTimer) { clearInterval(totpTickTimer); totpTickTimer = null; }
    els.inspPassword.textContent = '—';
    els.inspPassword.dataset.revealed = '0';
    els.revealPwBtn.setAttribute('aria-pressed', 'false');
    els.revealPwBtn.querySelector('span').textContent = 'Reveal';
    els.inspNotes.textContent = '•••••••• (hidden)';
    els.inspNotes.dataset.revealed = '0';
    els.revealNotesBtn.textContent = 'Reveal';
    els.inspTotpSecret.textContent = '';
    els.inspTotpSecret.hidden = true;
    els.revealTotpBtn.textContent = 'Secret';
  }

  function clearAllInMemorySecrets() {
    allEntries = [];
    filteredEntries = [];
    selectedId = null;
    inspectedEntry = null;
    auditCache = null;
    totpAllItems = [];
    currentGenerated = '';
    genHistory = [];
    if (totpAllTimer) { clearInterval(totpAllTimer); totpAllTimer = null; }
    if (largeTypeHideTimer) { clearTimeout(largeTypeHideTimer); largeTypeHideTimer = null; }
    clearInspectorSecrets();
    els.entriesList.replaceChildren();
    els.totpGrid.replaceChildren();
    els.wtFindingsList.replaceChildren();
    els.genColoredOutput.replaceChildren();
    els.genHistoryList.replaceChildren();
    els.largeTypeGrid.replaceChildren();
  }

  function startClipboardCountdown(sec = 30) {
    if (clipTimer) clearInterval(clipTimer);
    clipRemSec = sec;
    els.clipboardSec.textContent = `${clipRemSec}s`;
    els.clipboardPill.hidden = false;
    clipTimer = setInterval(() => {
      clipRemSec -= 1;
      if (clipRemSec <= 0) {
        clearInterval(clipTimer);
        clipTimer = null;
        els.clipboardPill.hidden = true;
      } else {
        els.clipboardSec.textContent = `${clipRemSec}s`;
      }
    }, 1000);
  }

  function startIdleTimer() {
    if (idleTickTimer) clearInterval(idleTickTimer);
    idleLastActivity = Date.now();
    if (idleLimitSec <= 0) {
      els.idlePill.hidden = true;
      return;
    }
    els.idlePill.hidden = false;
    const update = () => {
      if (els.vaultShell.hidden) return;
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

  function updateSidebarNavigation() {
    const folders = new Map();
    const cols = new Map();
    let loginCount = 0;
    let noteCount = 0;

    for (const e of allEntries) {
      if (e.folder) folders.set(e.folder, (folders.get(e.folder) || 0) + 1);
      if (e.collection) cols.set(e.collection, (cols.get(e.collection) || 0) + 1);
      if (e.username || e.url) loginCount += 1;
      else noteCount += 1;
    }

    els.countAll.textContent = String(allEntries.length);
    els.countLogins.textContent = String(loginCount);
    els.countNotes.textContent = String(noteCount);

    if (auditCache) {
      const s = auditCache.summary;
      const issues = s.weakCount + s.reusedEntryCount + s.insecureUrlCount;
      els.countWatchtower.textContent = String(issues);
      els.countWatchtower.hidden = issues === 0;
      els.countTotp.textContent = String(s.totpCount);
      els.countTotp.hidden = s.totpCount === 0;
      els.countPasskeys.textContent = String(s.passkeyCount);
      els.countPasskeys.hidden = s.passkeyCount === 0;
    } else {
      els.countWatchtower.hidden = true;
      els.countTotp.hidden = true;
      els.countPasskeys.hidden = true;
    }

    const renderDynamicGroup = (container, map, prefix, icoId) => {
      const frag = document.createDocumentFragment();
      const sorted = Array.from(map.entries()).toSorted((a, b) => a[0].localeCompare(b[0]));
      if (sorted.length === 0) {
        const empty = document.createElement('span');
        empty.className = 'nav-section-header';
        empty.textContent = 'None';
        frag.appendChild(empty);
      } else {
        for (const [name, count] of sorted) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'nav-item';
          const viewKey = `${prefix}${name}`;
          btn.dataset.view = viewKey;
          if (activeView === viewKey) btn.setAttribute('aria-current', 'page');

          const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
          svg.setAttribute('class', 'ico');
          svg.setAttribute('aria-hidden', 'true');
          const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
          use.setAttribute('href', `#${icoId}`);
          svg.appendChild(use);

          const lbl = document.createElement('span');
          lbl.className = 'nav-label';
          lbl.textContent = name;

          const cnt = document.createElement('span');
          cnt.className = 'nav-count';
          cnt.textContent = String(count);

          btn.append(svg, lbl, cnt);
          frag.appendChild(btn);
        }
      }
      container.replaceChildren(frag);
    };

    renderDynamicGroup(els.sidebarFolders, folders, 'folder:', 'ico-folder');
    renderDynamicGroup(els.sidebarCollections, cols, 'col:', 'ico-tag');

    // Update datalists for Add/Edit
    const fOpts = Array.from(folders.keys()).toSorted().map((f) => {
      const o = document.createElement('option');
      o.value = f;
      return o;
    });
    els.folderDatalist.replaceChildren(...fOpts);

    const cOpts = Array.from(cols.keys()).toSorted().map((c) => {
      const o = document.createElement('option');
      o.value = c;
      return o;
    });
    els.collectionDatalist.replaceChildren(...cOpts);

    // Sync aria-current across all nav items
    for (const btn of els.sidebar.querySelectorAll('.nav-item[data-view]')) {
      if (btn.dataset.view === activeView) {
        btn.setAttribute('aria-current', 'page');
      } else {
        btn.removeAttribute('aria-current');
      }
    }
  }

  function viewDisplayName(view) {
    if (view === 'all') return 'All Items';
    if (view === 'watchtower') return 'Watchtower';
    if (view === 'totp') return '2FA Authenticator';
    if (view === 'cat:logins') return 'Logins';
    if (view === 'cat:passkeys') return 'Passkeys';
    if (view === 'cat:notes') return 'Secure Notes';
    if (view.startsWith('folder:')) return `Folder: ${view.slice(7)}`;
    if (view.startsWith('col:')) return `Collection: ${view.slice(4)}`;
    return 'Vault';
  }

  function closeMobileSidebar() {
    els.sidebar.dataset.open = 'false';
    els.sidebarScrim.hidden = true;
  }

  async function switchView(view) {
    activeView = view;
    closeMobileSidebar();
    updateSidebarNavigation();

    if (view === 'watchtower') {
      els.workspaceMain.classList.add('is-full-detail');
      els.inspectorEmpty.hidden = true;
      els.inspectorCard.hidden = true;
      els.totpView.hidden = true;
      els.watchtowerView.hidden = false;
      await loadWatchtower(false);
      return;
    }

    if (view === 'totp') {
      els.workspaceMain.classList.add('is-full-detail');
      els.inspectorEmpty.hidden = true;
      els.inspectorCard.hidden = true;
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
    els.watchtowerView.hidden = true;
    els.totpView.hidden = true;

    if (view === 'cat:passkeys' && !auditCache) {
      await ensureAuditLoaded();
    }

    els.activeViewTitle.textContent = viewDisplayName(view);
    applyFilters();

    if (filteredEntries.length > 0) {
      if (!selectedId || !filteredEntries.some((e) => e.id === selectedId)) {
        await selectEntry(filteredEntries[0].id);
      } else {
        els.inspectorEmpty.hidden = true;
        els.inspectorCard.hidden = false;
      }
    } else {
      selectedId = null;
      renderInspector(null);
    }
  }

  function applyFilters() {
    const q = els.searchQuery.value.trim().toLowerCase();
    els.clearSearchBtn.hidden = !q;

    let list = allEntries.filter((e) => {
      if (activeView === 'cat:logins') {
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

    const sortMode = els.sortSelect.value;
    if (sortMode === 'title-desc') {
      list = list.toSorted((a, b) => (b.title || '').localeCompare(a.title || '') || b.id - a.id);
    } else if (sortMode === 'id-desc') {
      list = list.toSorted((a, b) => b.id - a.id);
    } else if (sortMode === 'id-asc') {
      list = list.toSorted((a, b) => a.id - b.id);
    } else {
      list = list.toSorted((a, b) => (a.title || '').localeCompare(b.title || '') || a.id - b.id);
    }

    filteredEntries = list;
    els.entriesCount.textContent = String(filteredEntries.length);
    els.entriesTotal.textContent = String(allEntries.length);
    renderEntriesList();
  }

  function renderEntriesList() {
    const frag = document.createDocumentFragment();
    if (filteredEntries.length === 0) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = allEntries.length === 0 ? 'Vault is empty. Press a to add an item.' : 'No matching items.';
      frag.appendChild(p);
      els.entriesList.replaceChildren(frag);
      return;
    }

    for (const entry of filteredEntries) {
      const row = document.createElement('div');
      row.className = 'entry-row';
      row.dataset.id = String(entry.id);
      row.dataset.selected = entry.id === selectedId ? 'true' : 'false';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'entry-item-btn';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', entry.id === selectedId ? 'true' : 'false');

      const avatar = document.createElement('div');
      avatar.className = 'item-avatar';
      avatar.setAttribute('aria-hidden', 'true');
      styleAvatar(avatar, entry.title, entry.url);

      const textCol = document.createElement('div');
      textCol.className = 'entry-text-col';

      const titleRow = document.createElement('div');
      titleRow.className = 'entry-title-row';

      const titleEl = document.createElement('span');
      titleEl.className = 'entry-title';
      titleEl.textContent = entry.title || `#${entry.id}`;
      titleRow.appendChild(titleEl);

      const aInfo = auditCache?.itemsMap.get(entry.id);
      if (aInfo && (aInfo.hasTotp || aInfo.hasPasskey)) {
        const badges = document.createElement('span');
        badges.className = 'entry-row-badges';
        if (aInfo.hasTotp) {
          const ico = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
          ico.setAttribute('class', 'ico ico-xs');
          ico.setAttribute('aria-hidden', 'true');
          const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
          u.setAttribute('href', '#ico-clock');
          ico.appendChild(u);
          badges.appendChild(ico);
        }
        if (aInfo.hasPasskey) {
          const ico = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
          ico.setAttribute('class', 'ico ico-xs');
          ico.setAttribute('aria-hidden', 'true');
          const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
          u.setAttribute('href', '#ico-passkey');
          ico.appendChild(u);
          badges.appendChild(ico);
        }
        titleRow.appendChild(badges);
      }

      const subEl = document.createElement('span');
      subEl.className = 'entry-subtitle';
      subEl.textContent = entry.username || extractHost(entry.url) || entry.folder || `#${entry.id}`;

      textCol.append(titleRow, subEl);
      btn.append(avatar, textCol);
      btn.addEventListener('click', () => {
        void selectEntry(entry.id);
      });

      const quickCopy = document.createElement('button');
      quickCopy.type = 'button';
      quickCopy.className = 'entry-quick-copy';
      quickCopy.setAttribute('aria-label', `Copy password for ${entry.title || `#${entry.id}`}`);
      quickCopy.title = 'Copy password';
      const cSvg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      cSvg.setAttribute('class', 'ico ico-sm');
      cSvg.setAttribute('aria-hidden', 'true');
      const cUse = document.createElementNS('http://www.w3.org/2000/svg', 'use');
      cUse.setAttribute('href', '#ico-copy');
      cSvg.appendChild(cUse);
      quickCopy.appendChild(cSvg);
      quickCopy.addEventListener('click', (ev) => {
        ev.stopPropagation();
        void copySpecificEntryField(entry.id, 'password', null);
      });

      row.append(btn, quickCopy);
      frag.appendChild(row);
    }
    els.entriesList.replaceChildren(frag);
  }

  function syncSelectedRowVisuals() {
    for (const row of els.entriesList.querySelectorAll('.entry-row')) {
      const isSel = Number(row.dataset.id) === selectedId;
      row.dataset.selected = isSel ? 'true' : 'false';
      const btn = row.querySelector('.entry-item-btn');
      if (btn) btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
      if (isSel) row.scrollIntoView({ block: 'nearest' });
    }
  }

  /* ---------------- Inspector ---------------- */

  async function refreshTotpForCurrent() {
    if (!inspectedEntry || !inspectedEntry.hasTotp || totpRefreshing) return;
    totpRefreshing = true;
    const idAtReq = inspectedEntry.id;
    try {
      const data = await apiFetch(`/api/entries/${idAtReq}/totp`);
      if (!inspectedEntry || inspectedEntry.id !== idAtReq) return;
      totpRemaining = Number(data.totpRemainingSec || 30);
      els.inspTotpCode.textContent = formatTotpCode(data.totpCode);
      els.inspTotpCode.dataset.expiring = totpRemaining <= 5 ? 'true' : 'false';
      els.inspTotpRem.textContent = String(totpRemaining);
      setProgressRing(els.inspTotpRing, totpRemaining, 30);
      els.inspTotpRing.dataset.urgent = totpRemaining <= 5 ? 'true' : 'false';
    } catch {} finally {
      totpRefreshing = false;
    }
  }

  function startTotpCountdown() {
    if (totpTickTimer) {
      clearInterval(totpTickTimer);
      totpTickTimer = null;
    }
    if (!inspectedEntry || !inspectedEntry.hasTotp) return;
    totpTickTimer = setInterval(() => {
      if (!inspectedEntry || !inspectedEntry.hasTotp) return;
      if (totpRemaining > 1) {
        totpRemaining -= 1;
        els.inspTotpRem.textContent = String(totpRemaining);
        els.inspTotpCode.dataset.expiring = totpRemaining <= 5 ? 'true' : 'false';
        setProgressRing(els.inspTotpRing, totpRemaining, 30);
        els.inspTotpRing.dataset.urgent = totpRemaining <= 5 ? 'true' : 'false';
      } else {
        totpRemaining = 0;
        els.inspTotpRem.textContent = '0';
        setProgressRing(els.inspTotpRing, 0, 30);
        void refreshTotpForCurrent();
      }
    }, 1000);
  }

  function renderPasskeyDetails(pk) {
    if (!pk) {
      els.inspPasskeyCard.hidden = true;
      els.inspPasskeyGrid.replaceChildren();
      return;
    }
    els.inspPasskeyCard.hidden = false;
    const fields = [
      ['Relying Party', pk.rpName ? `${pk.rpName} (${pk.rpId})` : pk.rpId],
      ['User Handle / Name', pk.userDisplayName || pk.userName || pk.userHandle || '—'],
      ['Algorithm / Curve', [pk.keyAlgorithm, pk.keyCurve].filter(Boolean).join(' · ') || pk.keyType || '—'],
      ['Discoverable', pk.discoverable || '—'],
      ['Credential ID', pk.credentialId || '—'],
      ['Created', pk.creationDate || '—'],
    ];
    const frag = document.createDocumentFragment();
    for (const [label, val] of fields) {
      const wrap = document.createElement('div');
      wrap.className = 'pk-item';
      const dt = document.createElement('dt');
      dt.textContent = label;
      const dd = document.createElement('dd');
      dd.textContent = val;
      wrap.append(dt, dd);
      frag.appendChild(wrap);
    }
    els.inspPasskeyGrid.replaceChildren(frag);
  }

  function renderInspector(entry) {
    clearInspectorSecrets();
    inspectedEntry = entry;
    if (!entry) {
      els.inspectorEmpty.hidden = false;
      els.inspectorCard.hidden = true;
      return;
    }
    els.inspectorEmpty.hidden = true;
    els.inspectorCard.hidden = false;

    styleAvatar(els.inspAvatar, entry.title, entry.url);
    els.inspTitle.textContent = entry.title || `#${entry.id}`;
    els.inspId.textContent = `#${entry.id}`;

    const tags = document.createDocumentFragment();
    if (entry.folder) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'tag-pill';
      b.textContent = `Folder: ${entry.folder}`;
      b.addEventListener('click', () => { void switchView(`folder:${entry.folder}`); });
      tags.appendChild(b);
    }
    if (entry.collection) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'tag-pill';
      b.textContent = `Collection: ${entry.collection}`;
      b.addEventListener('click', () => { void switchView(`col:${entry.collection}`); });
      tags.appendChild(b);
    }
    if (entry.hasPasskey) {
      const s = document.createElement('span');
      s.className = 'tag-pill';
      s.textContent = 'Passkey';
      tags.appendChild(s);
    }
    els.inspTags.replaceChildren(tags);

    els.inspUsername.textContent = entry.username || '—';
    els.inspUsername.dataset.empty = entry.username ? 'false' : 'true';
    els.copyUserBtn.disabled = !entry.username;

    if (entry.hasPassword) {
      els.inspPassword.textContent = `${'•'.repeat(Math.min(18, Math.max(8, entry.passwordLen || 12)))} (${entry.passwordLen} chars)`;
      els.revealPwBtn.disabled = false;
      els.largeTypeBtn.disabled = false;
      els.copyPwBtn.disabled = false;

      if (entry.strengthTier && entry.strengthTier !== 'empty') {
        els.inspStrengthBadge.hidden = false;
        els.inspStrengthBadge.dataset.tier = entry.strengthTier;
        const label = entry.strengthTier.charAt(0).toUpperCase() + entry.strengthTier.slice(1);
        els.inspStrengthBadge.textContent = `${label} · ${entry.entropyBits} bits`;
      } else {
        els.inspStrengthBadge.hidden = true;
      }
    } else {
      els.inspPassword.textContent = '— (not set)';
      els.revealPwBtn.disabled = true;
      els.largeTypeBtn.disabled = true;
      els.copyPwBtn.disabled = true;
      els.inspStrengthBadge.hidden = true;
    }

    if (entry.hasTotp) {
      els.inspTotpRow.hidden = false;
      totpRemaining = Number(entry.totpRemainingSec || 30);
      els.inspTotpCode.textContent = formatTotpCode(entry.totpCode);
      els.inspTotpCode.dataset.expiring = totpRemaining <= 5 ? 'true' : 'false';
      els.inspTotpRem.textContent = String(totpRemaining);
      setProgressRing(els.inspTotpRing, totpRemaining, 30);
      els.inspTotpRing.dataset.urgent = totpRemaining <= 5 ? 'true' : 'false';
      startTotpCountdown();
    } else {
      els.inspTotpRow.hidden = true;
    }

    renderPasskeyDetails(entry.hasPasskey ? entry.passkey : null);

    const parsedUrl = safeHttpUrl(entry.url);
    els.inspUrlSlot.replaceChildren();
    if (parsedUrl) {
      const a = document.createElement('a');
      a.href = parsedUrl.toString();
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = entry.url;
      els.inspUrlSlot.appendChild(a);
      els.openUrlBtn.href = parsedUrl.toString();
      els.openUrlBtn.hidden = false;
      els.inspUrlSecurity.hidden = false;
      if (isInsecureHttp(parsedUrl)) {
        els.inspUrlSecurity.dataset.sec = 'http';
        els.inspUrlSecurity.textContent = 'HTTP (Unencrypted)';
      } else {
        els.inspUrlSecurity.dataset.sec = 'https';
        els.inspUrlSecurity.textContent = 'HTTPS';
      }
    } else {
      const span = document.createElement('span');
      span.className = entry.url ? 'mono-text' : 'muted';
      span.textContent = entry.url || '—';
      els.inspUrlSlot.appendChild(span);
      els.openUrlBtn.hidden = true;
      els.inspUrlSecurity.hidden = true;
    }
    els.copyUrlBtn.hidden = !entry.url;

    els.inspFolder.textContent = entry.folder || '—';
    els.inspFolder.className = entry.folder ? 'meta-value' : 'meta-value muted';
    els.inspCollection.textContent = entry.collection || '—';
    els.inspCollection.className = entry.collection ? 'meta-value' : 'meta-value muted';

    if (entry.hasNotes) {
      els.inspNotesCard.hidden = false;
      els.inspNotes.textContent = '•••••••• (hidden)';
    } else {
      els.inspNotesCard.hidden = true;
    }

    els.inspCreated.textContent = entry.createdAt ? `Added ${entry.createdAt} UTC` : `Vault Entry #${entry.id}`;
  }

  async function selectEntry(id) {
    selectedId = id;
    syncSelectedRowVisuals();
    if (!id) {
      renderInspector(null);
      return;
    }
    try {
      const data = await apiFetch(`/api/entries/${id}`);
      if (selectedId === id) {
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
    const data = await apiFetch('/api/entries');
    allEntries = Array.isArray(data.entries) ? data.entries : [];
    updateSidebarNavigation();
    applyFilters();

    if (preserveSelection && selectedId && filteredEntries.some((e) => e.id === selectedId)) {
      await selectEntry(selectedId);
    } else if (filteredEntries.length > 0 && activeView !== 'watchtower' && activeView !== 'totp') {
      await selectEntry(filteredEntries[0].id);
    } else {
      selectedId = null;
      renderInspector(null);
    }
  }

  async function toggleRevealPassword() {
    if (!inspectedEntry || !inspectedEntry.hasPassword) return;
    if (els.inspPassword.dataset.revealed === '1') {
      if (pwHideTimer) { clearTimeout(pwHideTimer); pwHideTimer = null; }
      els.inspPassword.textContent = `${'•'.repeat(Math.min(18, Math.max(8, inspectedEntry.passwordLen || 12)))} (${inspectedEntry.passwordLen} chars)`;
      els.inspPassword.dataset.revealed = '0';
      els.revealPwBtn.setAttribute('aria-pressed', 'false');
      els.revealPwBtn.querySelector('span').textContent = 'Reveal';
      return;
    }
    try {
      const data = await apiFetch(`/api/entries/${inspectedEntry.id}/reveal`, {
        method: 'POST',
        body: JSON.stringify({ field: 'password' }),
      });
      renderColoredPassword(els.inspPassword, data.value || '');
      els.inspPassword.dataset.revealed = '1';
      els.revealPwBtn.setAttribute('aria-pressed', 'true');
      els.revealPwBtn.querySelector('span').textContent = 'Hide';
      if (pwHideTimer) clearTimeout(pwHideTimer);
      pwHideTimer = setTimeout(() => {
        if (inspectedEntry) {
          els.inspPassword.textContent = `${'•'.repeat(Math.min(18, Math.max(8, inspectedEntry.passwordLen || 12)))} (${inspectedEntry.passwordLen} chars)`;
          els.inspPassword.dataset.revealed = '0';
          els.revealPwBtn.setAttribute('aria-pressed', 'false');
          els.revealPwBtn.querySelector('span').textContent = 'Reveal';
        }
      }, 15000);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function openLargeTypeModal() {
    if (!inspectedEntry || !inspectedEntry.hasPassword) return;
    try {
      const data = await apiFetch(`/api/entries/${inspectedEntry.id}/reveal`, {
        method: 'POST',
        body: JSON.stringify({ field: 'password' }),
      });
      const pw = data.value || '';
      const frag = document.createDocumentFragment();
      let idx = 1;
      for (const ch of pw) {
        const cell = document.createElement('div');
        cell.className = 'lt-cell';
        const charEl = document.createElement('span');
        charEl.className = 'lt-char';
        if (ch >= '0' && ch <= '9') charEl.classList.add('pw-ch-dig');
        else if (/[\p{L}\s]/u.test(ch)) charEl.classList.add('pw-ch-let');
        else charEl.classList.add('pw-ch-sym');
        charEl.textContent = ch === ' ' ? '␣' : ch;

        const idxEl = document.createElement('span');
        idxEl.className = 'lt-idx';
        idxEl.textContent = String(idx++);
        cell.append(charEl, idxEl);
        frag.appendChild(cell);
      }
      els.largeTypeGrid.replaceChildren(frag);
      els.largeTypeDialog.showModal();
      if (largeTypeHideTimer) clearTimeout(largeTypeHideTimer);
      largeTypeHideTimer = setTimeout(() => {
        if (els.largeTypeDialog.open) els.largeTypeDialog.close();
        els.largeTypeGrid.replaceChildren();
      }, 20000);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  els.largeTypeDialog.addEventListener('close', () => {
    if (largeTypeHideTimer) { clearTimeout(largeTypeHideTimer); largeTypeHideTimer = null; }
    els.largeTypeGrid.replaceChildren();
  });

  async function copySpecificEntryField(entryId, field, btn) {
    try {
      const res = await apiFetch(`/api/entries/${entryId}/copy`, {
        method: 'POST',
        body: JSON.stringify({ field }),
      });
      if (res.clipboardValue && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(res.clipboardValue).catch(() => {});
      }
      if (btn) reportCopyButton(btn, true);
      startClipboardCountdown(30);
      showToast(res.message, 'success');
    } catch (err) {
      if (btn) reportCopyButton(btn, false);
      showToast(err.message, 'error');
      if (err.status === 423) await refreshState();
    }
  }

  /* ---------------- Watchtower & 2FA Dashboard ---------------- */

  async function ensureAuditLoaded(force = false) {
    if (auditCache && !force) return auditCache;
    const data = await apiFetch('/api/audit');
    const map = new Map();
    const items = Array.isArray(data.items) ? data.items : [];
    for (const it of items) map.set(it.id, it);
    auditCache = { summary: data.summary, itemsMap: map, itemsList: items, elapsedUs: data.elapsedUs || 0 };
    updateSidebarNavigation();
    if (activeView !== 'watchtower' && activeView !== 'totp') renderEntriesList();
    return auditCache;
  }

  function renderWatchtowerFindings() {
    if (!auditCache) return;
    const entryMap = new Map(allEntries.map((e) => [e.id, e]));
    const findings = [];

    for (const it of auditCache.itemsList) {
      const meta = entryMap.get(it.id);
      if (!meta) continue;
      const isWeak = it.hasPassword && it.strengthScore < 60;
      const isReused = Boolean(it.reused);
      const isNo2fa = Boolean(it.missingTwoFactor);
      const isHttp = Boolean(it.insecureHttp);

      if (wtFilter === 'reused' && !isReused) continue;
      if (wtFilter === 'weak' && !isWeak) continue;
      if (wtFilter === 'no2fa' && !isNo2fa) continue;
      if (wtFilter === 'http' && !isHttp) continue;
      if (wtFilter === 'issues' && !isWeak && !isReused && !isNo2fa && !isHttp) continue;

      findings.push({ meta, audit: it, isWeak, isReused, isNo2fa, isHttp });
    }

    const frag = document.createDocumentFragment();
    if (findings.length === 0) {
      const p = document.createElement('p');
      p.className = 'success-box';
      p.textContent = 'No security issues matched in this category.';
      frag.appendChild(p);
      els.wtFindingsList.replaceChildren(frag);
      return;
    }

    for (const f of findings) {
      const row = document.createElement('div');
      row.className = 'wt-finding-row';

      const left = document.createElement('div');
      left.className = 'wt-finding-left';

      const av = document.createElement('div');
      av.className = 'item-avatar';
      av.setAttribute('aria-hidden', 'true');
      styleAvatar(av, f.meta.title, f.meta.url);

      const info = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = f.meta.title || `#${f.meta.id}`;
      const sub = document.createElement('div');
      sub.className = 'muted';
      sub.textContent = f.meta.username || extractHost(f.meta.url) || `#${f.meta.id}`;

      const tags = document.createElement('div');
      tags.className = 'wt-finding-tags';
      const addChip = (text, kind) => {
        const c = document.createElement('span');
        c.className = 'issue-chip';
        c.dataset.kind = kind;
        c.textContent = text;
        tags.appendChild(c);
      };
      if (f.isReused) addChip(`Reused password (cluster ${f.audit.reuseTag.slice(0, 6)})`, 'danger');
      if (f.isWeak) addChip(`Weak (${f.audit.entropyBits} bits)`, 'danger');
      if (f.isHttp) addChip('Unencrypted HTTP URL', 'danger');
      if (f.isNo2fa) addChip('No 2FA / Passkey', 'warn');

      info.append(title, sub, tags);
      left.append(av, info);

      const actionBtn = document.createElement('button');
      actionBtn.type = 'button';
      actionBtn.className = 'btn btn-secondary btn-sm';
      actionBtn.textContent = 'Inspect & Fix';
      actionBtn.addEventListener('click', () => {
        selectedId = f.meta.id;
        void switchView('all');
      });

      row.append(left, actionBtn);
      frag.appendChild(row);
    }
    els.wtFindingsList.replaceChildren(frag);
  }

  async function loadWatchtower(force = false) {
    try {
      const data = await ensureAuditLoaded(force);
      const s = data.summary;
      setProgressRing(els.wtScoreRing, s.healthScore, 100);
      els.wtScoreRing.dataset.urgent = s.healthScore < 60 ? 'true' : 'false';
      els.wtScoreNum.textContent = String(s.healthScore);
      els.wtScoreVerdict.textContent =
        s.healthScore >= 85
          ? 'Excellent Vault Hygiene'
          : s.healthScore >= 65
            ? 'Good — A Few Improvements Recommended'
            : 'Action Needed — Weak or Reused Passwords Found';
      const ms = (data.elapsedUs / 1000).toFixed(2);
      els.wtBenchmark.textContent = `Audited ${s.total} entries in ${ms} ms inside C11 locked memory (${s.totpCount} with 2FA, ${s.passkeyCount} passkeys).`;
      els.wtReusedCount.textContent = String(s.reusedEntryCount);
      els.wtReusedSub.textContent = `${s.reusedGroupCount} duplicate cluster${s.reusedGroupCount === 1 ? '' : 's'}`;
      els.wtWeakCount.textContent = String(s.weakCount);
      els.wtNo2faCount.textContent = String(s.missing2faCount);
      els.wtHttpCount.textContent = String(s.insecureUrlCount);

      renderWatchtowerFindings();
    } catch (err) {
      showToast(err.message, 'error');
      if (err.status === 423) await refreshState();
    }
  }

  function renderTotpDashboardCards() {
    const frag = document.createDocumentFragment();
    if (totpAllItems.length === 0) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'No entries with 2FA (TOTP) secrets configured yet.';
      frag.appendChild(p);
      els.totpGrid.replaceChildren(frag);
      return;
    }

    for (const item of totpAllItems) {
      const card = document.createElement('div');
      card.className = 'totp-card';
      card.dataset.id = String(item.id);

      const head = document.createElement('div');
      head.className = 'totp-card-head';
      const av = document.createElement('div');
      av.className = 'item-avatar';
      av.setAttribute('aria-hidden', 'true');
      styleAvatar(av, item.title, item.url);

      const meta = document.createElement('div');
      meta.className = 'entry-text-col';
      const t = document.createElement('strong');
      t.className = 'entry-title';
      t.textContent = item.title || `#${item.id}`;
      const u = document.createElement('span');
      u.className = 'entry-subtitle';
      u.textContent = item.username || extractHost(item.url) || `#${item.id}`;
      meta.append(t, u);
      head.append(av, meta);

      const body = document.createElement('div');
      body.className = 'totp-card-body';

      const inline = document.createElement('div');
      inline.className = 'totp-inline';
      const codeEl = document.createElement('code');
      codeEl.className = 'totp-code';
      codeEl.textContent = formatTotpCode(item.totpCode);
      codeEl.dataset.expiring = item.totpRemainingSec <= 5 ? 'true' : 'false';

      const ringWrap = document.createElement('div');
      ringWrap.className = 'progress-ring-wrap';
      const prog = document.createElement('progress');
      prog.className = 'progress-ring';
      prog.setAttribute('aria-label', `TOTP remaining for ${item.title}`);
      setProgressRing(prog, item.totpRemainingSec, 30);
      prog.dataset.urgent = item.totpRemainingSec <= 5 ? 'true' : 'false';
      const remSpan = document.createElement('span');
      remSpan.className = 'progress-ring-text';
      remSpan.setAttribute('aria-hidden', 'true');
      remSpan.textContent = String(item.totpRemainingSec);
      ringWrap.append(prog, remSpan);

      inline.append(codeEl, ringWrap);

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-secondary btn-sm';
      copyBtn.textContent = 'Copy';
      copyBtn.addEventListener('click', () => {
        void copySpecificEntryField(item.id, 'totp', null);
      });

      body.append(inline, copyBtn);
      card.append(head, body);
      frag.appendChild(card);
    }
    els.totpGrid.replaceChildren(frag);
  }

  async function loadTotpDashboard() {
    if (totpAllTimer) { clearInterval(totpAllTimer); totpAllTimer = null; }
    try {
      const data = await apiFetch('/api/totp-all');
      totpAllItems = Array.isArray(data.items) ? data.items : [];
      renderTotpDashboardCards();

      totpAllTimer = setInterval(() => {
        if (activeView !== 'totp' || els.vaultShell.hidden) return;
        let needReload = false;
        for (const item of totpAllItems) {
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
        for (const card of els.totpGrid.querySelectorAll('.totp-card')) {
          const item = totpAllItems.find((x) => x.id === Number(card.dataset.id));
          if (!item) continue;
          const prog = card.querySelector('progress.progress-ring');
          const remEl = card.querySelector('.progress-ring-text');
          const codeEl = card.querySelector('.totp-code');
          if (prog) {
            setProgressRing(prog, item.totpRemainingSec, 30);
            prog.dataset.urgent = item.totpRemainingSec <= 5 ? 'true' : 'false';
          }
          if (remEl) remEl.textContent = String(item.totpRemainingSec);
          if (codeEl) codeEl.dataset.expiring = item.totpRemainingSec <= 5 ? 'true' : 'false';
        }
      }, 1000);
    } catch (err) {
      showToast(err.message, 'error');
      if (err.status === 423) await refreshState();
    }
  }

  /* ---------------- Command Palette (Ctrl+K) ---------------- */

  const PALETTE_ACTIONS = [
    { kind: 'action', id: 'act:new', title: 'Create New Item', sub: 'Shortcut: a', run: () => openAddDialog() },
    { kind: 'action', id: 'act:watchtower', title: 'Open Watchtower Security Audit', sub: 'Analyze weak, reused, HTTP, and missing 2FA', run: () => switchView('watchtower') },
    { kind: 'action', id: 'act:totp', title: 'Open 2FA Authenticator Codes', sub: 'Live TOTP dashboard', run: () => switchView('totp') },
    { kind: 'action', id: 'act:gen', title: 'Open Password & Passphrase Generator', sub: 'Shortcut: p', run: () => openGeneratorDialog() },
    { kind: 'action', id: 'act:xfer', title: 'Open Import & Export Center', sub: 'Lockfast, Bitwarden JSON, Proton Pass PGP, CSV', run: () => openTransferDialog('export') },
    { kind: 'action', id: 'act:emerg', title: 'Emergency Recovery Kit & Shamir Keyslots', sub: 'Manage M-of-N Shamir shares & DEK rotation', run: () => openEmergencyDialog() },
    { kind: 'action', id: 'act:settings', title: 'Open Settings & Master Password', sub: 'Theme, auto-lock, diagnostics', run: () => openSettingsDialog() },
    { kind: 'action', id: 'act:lock', title: 'Lock Vault & Wipe Agent DEK', sub: 'Shortcut: L', run: () => lockVaultNow() },
  ];

  function renderPaletteResults() {
    const q = els.paletteInput.value.trim().toLowerCase();
    const matchedEntries = allEntries
      .filter((e) =>
        !q ||
        (e.title || '').toLowerCase().includes(q) ||
        (e.username || '').toLowerCase().includes(q) ||
        (e.url || '').toLowerCase().includes(q) ||
        (e.folder || '').toLowerCase().includes(q)
      )
      .slice(0, 14)
      .map((e) => ({ kind: 'entry', entry: e }));

    const matchedActions = PALETTE_ACTIONS.filter(
      (a) => !q || a.title.toLowerCase().includes(q) || a.sub.toLowerCase().includes(q)
    );

    paletteMatches = [...matchedEntries, ...matchedActions];
    paletteActiveIdx = Math.min(paletteActiveIdx, Math.max(0, paletteMatches.length - 1));

    const frag = document.createDocumentFragment();
    if (paletteMatches.length === 0) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'No matching entries or commands.';
      frag.appendChild(p);
      els.paletteResults.replaceChildren(frag);
      return;
    }

    paletteMatches.forEach((item, idx) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'palette-item';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', idx === paletteActiveIdx ? 'true' : 'false');

      const left = document.createElement('div');
      left.className = 'palette-item-left';

      const av = document.createElement('div');
      av.className = 'item-avatar';
      av.setAttribute('aria-hidden', 'true');

      const col = document.createElement('div');
      col.className = 'entry-text-col';
      const title = document.createElement('span');
      title.className = 'entry-title';
      const sub = document.createElement('span');
      sub.className = 'entry-subtitle';

      const right = document.createElement('kbd');

      if (item.kind === 'entry') {
        styleAvatar(av, item.entry.title, item.entry.url);
        title.textContent = item.entry.title || `#${item.entry.id}`;
        sub.textContent = item.entry.username || extractHost(item.entry.url) || item.entry.folder || `#${item.entry.id}`;
        right.textContent = 'Inspect';
      } else {
        av.textContent = '⌘';
        av.style.setProperty('--av-c1', '#334155');
        av.style.setProperty('--av-c2', '#1e293b');
        title.textContent = item.title;
        sub.textContent = item.sub;
        right.textContent = 'Action';
      }

      col.append(title, sub);
      left.append(av, col);
      btn.append(left, right);

      btn.addEventListener('click', () => { executePaletteItem(item); });
      frag.appendChild(btn);
    });
    els.paletteResults.replaceChildren(frag);
  }

  function executePaletteItem(item) {
    els.paletteDialog.close();
    if (!item) return;
    if (item.kind === 'entry') {
      selectedId = item.entry.id;
      void switchView('all');
    } else {
      void item.run();
    }
  }

  function openPalette() {
    if (els.vaultShell.hidden) return;
    els.paletteInput.value = '';
    paletteActiveIdx = 0;
    renderPaletteResults();
    els.paletteDialog.showModal();
    els.paletteInput.focus();
  }

  /* ---------------- Auth / Gate / Lock Lifecycle ---------------- */

  function showGateView(which) {
    els.gateShell.hidden = which === 'vault';
    els.vaultShell.hidden = which !== 'vault';
    els.authSection.hidden = which !== 'auth';
    els.createSection.hidden = which !== 'create';
    els.unlockSection.hidden = which !== 'unlock';
    if (which === 'vault') {
      startIdleTimer();
    } else {
      stopIdleTimer();
    }
  }

  async function refreshState() {
    try {
      const st = await apiFetch('/api/status');
      currentStatus = st;
      els.autoLockToggle.checked = Boolean(st.autoLockOnExit);

      if (!st.initialized) {
        clearAllInMemorySecrets();
        els.createVaultPath.textContent = st.vaultPath || 'default';
        showGateView('create');
        els.createPassword.focus();
        return;
      }

      if (st.unlocked) {
        els.agentDot.dataset.state = 'unlocked';
        els.agentPill.textContent = st.agentRunning
          ? `Agent ON · ${Math.round((st.agentIdleTimeoutSec || 900) / 60)}m TTL`
          : 'Unlocked';
        showGateView('vault');
        await loadEntries(true);
      } else {
        clearAllInMemorySecrets();
        els.unlockAgentBadge.dataset.state = 'locked';
        els.unlockAgentBadge.textContent = st.agentRunning ? 'Agent Running · Vault Locked' : 'Agent Stopped';
        els.unlockVaultPath.textContent = st.vaultPath || 'default';
        showGateView('unlock');
        els.masterPassword.focus();
      }
    } catch (err) {
      if (err.status === 401) {
        clearAllInMemorySecrets();
        showGateView('auth');
        els.webTokenInput.focus();
      } else {
        showToast(err.message, 'error');
      }
    }
  }

  async function lockVaultNow(toastMsg = 'Vault locked and agent DEK wiped.') {
    if (lockingInProgress) return;
    lockingInProgress = true;
    try {
      for (const dlg of document.querySelectorAll('dialog[open]')) dlg.close();
      await apiFetch('/api/lock', { method: 'POST', body: '{}' });
      clearAllInMemorySecrets();
      showToast(toastMsg, 'success');
      await refreshState();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      lockingInProgress = false;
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

  function openAddDialog(prefill = null) {
    els.entryDialogTitle.textContent = prefill ? 'Duplicate Item' : 'New Vault Item';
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
    els.entryTitle.focus();
  }

  async function openEditDialog() {
    if (!inspectedEntry) return;
    let existingNotes = '';
    if (inspectedEntry.hasNotes) {
      try {
        const res = await apiFetch(`/api/entries/${inspectedEntry.id}/reveal`, {
          method: 'POST',
          body: JSON.stringify({ field: 'notes' }),
        });
        existingNotes = res.value || '';
      } catch (err) {
        showToast(err.message, 'error');
        return;
      }
    }

    els.entryDialogTitle.textContent = `Edit Item #${inspectedEntry.id}`;
    els.entryIdHidden.value = String(inspectedEntry.id);
    els.entryTitle.value = inspectedEntry.title || '';
    els.entryUsername.value = inspectedEntry.username || '';
    els.entryUrl.value = inspectedEntry.url || '';
    els.entryFolder.value = inspectedEntry.folder || '';
    els.entryCollection.value = inspectedEntry.collection || '';
    els.entryNotes.value = existingNotes;
    updateNotesByteCount();

    els.entryPwModeRow.hidden = false;
    els.entryTotpModeRow.hidden = false;
    els.entryPasskeyPreserveNote.hidden = !inspectedEntry.hasPasskey;
    els.entryForm.querySelector('input[name="pw-mode"][value="keep"]').checked = true;
    els.entryForm.querySelector('input[name="totp-mode"][value="keep"]').checked = true;
    els.entryPassword.value = '';
    els.entryPassword.disabled = true;
    els.entryGenToggleBtn.disabled = true;
    els.entryInlineGen.hidden = true;
    els.entryPassword.placeholder = inspectedEntry.hasPassword ? '(keeping existing password)' : '(no password set)';
    els.entryPassword.type = 'password';
    els.entryPwToggleBtn.textContent = 'Show';
    els.entryPwToggleBtn.setAttribute('aria-pressed', 'false');
    updateEntryStrengthBar();

    els.entryTotp.value = '';
    els.entryTotp.disabled = true;
    els.entryTotp.placeholder = inspectedEntry.hasTotp ? '(keeping existing TOTP)' : 'JBSWY3DPEHPK3PXP or otpauth://totp/...';
    els.entryFormError.hidden = true;
    syncSliderVisual(els.inlineGenLen);
    els.entryDialog.showModal();
    els.entryTitle.focus();
  }

  function openDeleteDialog() {
    if (!inspectedEntry) return;
    els.deleteEntryName.textContent = inspectedEntry.title || `#${inspectedEntry.id}`;
    els.deleteDialog.showModal();
  }

  /* ---------------- Full Generator Dialog ---------------- */

  async function runGeneratorPreview(mode = genMode) {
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
      const res = await apiFetch('/api/generate', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      currentGenerated = res.password || '';
      renderColoredPassword(els.genColoredOutput, currentGenerated);
      els.genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${(res.strengthTier || 'strong').toUpperCase()}`;
      els.genEntropyPill.dataset.tier = res.strengthTier || 'strong';
      els.genLatencyPill.textContent = `C11 CSPRNG · ${((res.elapsedUs || 0) / 1000).toFixed(2)} ms`;

      if (currentGenerated && genHistory[0] !== currentGenerated) {
        genHistory.unshift(currentGenerated);
        if (genHistory.length > 8) genHistory.pop();
        renderGenHistory();
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function renderGenHistory() {
    const frag = document.createDocumentFragment();
    for (const item of genHistory) {
      const li = document.createElement('li');
      li.className = 'gen-history-item';
      const code = document.createElement('code');
      code.textContent = item;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-subtle btn-sm';
      btn.textContent = 'Copy';
      btn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(item);
          showToast('Copied historical secret to clipboard.', 'success');
        } catch {
          showToast('Clipboard permission denied.', 'error');
        }
      });
      li.append(code, btn);
      frag.appendChild(li);
    }
    els.genHistoryList.replaceChildren(frag);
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
    els.keyslotsTbody.replaceChildren();
    try {
      const data = await apiFetch('/api/keyslots');
      const slots = Array.isArray(data.keyslots) ? data.keyslots : [];
      const frag = document.createDocumentFragment();
      if (slots.length === 0) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 5;
        td.className = 'muted';
        td.textContent = 'No emergency keyslots enrolled yet.';
        tr.appendChild(td);
        frag.appendChild(tr);
      } else {
        for (const s of slots) {
          const tr = document.createElement('tr');
          const c1 = document.createElement('td');
          c1.textContent = `#${s.id}`;
          const c2 = document.createElement('td');
          c2.textContent = s.label || '—';
          const c3 = document.createElement('td');
          c3.textContent = s.type === 1 ? '1-of-1 Recovery Key' : `${s.threshold}-of-${s.shares} Shamir`;
          const c4 = document.createElement('td');
          c4.textContent = s.createdAt ? new Date(Number(s.createdAt) * 1000).toLocaleDateString() : '—';
          const c5 = document.createElement('td');
          const revBtn = document.createElement('button');
          revBtn.type = 'button';
          revBtn.className = 'btn btn-danger-ghost btn-sm';
          revBtn.textContent = 'Revoke';
          revBtn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/keyslots/${s.id}`, { method: 'DELETE' });
              await refreshKeyslotsTable();
              showToast(`Revoked keyslot #${s.id}.`, 'success');
            } catch (err) {
              showToast(err.message, 'error');
            }
          });
          c5.appendChild(revBtn);
          tr.append(c1, c2, c3, c4, c5);
          frag.appendChild(tr);
        }
      }
      els.keyslotsTbody.replaceChildren(frag);
    } catch (err) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.className = 'form-error';
      td.textContent = err.message;
      tr.appendChild(td);
      els.keyslotsTbody.replaceChildren(tr);
    }
  }

  function openEmergencyDialog() {
    els.ksGeneratedBox.hidden = true;
    els.ksSecretsList.replaceChildren();
    els.emergencyDialog.showModal();
    void refreshKeyslotsTable();
  }

  /* ---------------- Settings Dialog ---------------- */

  function openSettingsDialog() {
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
    const frag = document.createDocumentFragment();
    for (const [k, v] of rows) {
      const div = document.createElement('div');
      div.className = 'pk-item';
      const dt = document.createElement('dt');
      dt.textContent = k;
      const dd = document.createElement('dd');
      dd.textContent = v;
      div.append(dt, dd);
      frag.appendChild(div);
    }
    els.engineDiagGrid.replaceChildren(frag);
    els.settingsDialog.showModal();
  }

  /* ---------------- Event Listeners ---------------- */

  for (const btn of document.querySelectorAll('[data-close-dialog]')) {
    btn.addEventListener('click', () => {
      const dlg = document.getElementById(btn.dataset.closeDialog);
      if (dlg) dlg.close();
    });
  }

  // Sidebar navigation
  els.sidebar.addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-item[data-view]');
    if (!btn) return;
    void switchView(btn.dataset.view);
  });

  els.openSidebarBtn.addEventListener('click', () => {
    els.sidebar.dataset.open = 'true';
    els.sidebarScrim.hidden = false;
  });
  els.closeSidebarBtn.addEventListener('click', closeMobileSidebar);
  els.sidebarScrim.addEventListener('click', closeMobileSidebar);

  els.navGenBtn.addEventListener('click', () => { closeMobileSidebar(); openGeneratorDialog(); });
  els.navTransferBtn.addEventListener('click', () => { closeMobileSidebar(); openTransferDialog('export'); });
  els.navEmergencyBtn.addEventListener('click', () => { closeMobileSidebar(); openEmergencyDialog(); });
  els.navSettingsBtn.addEventListener('click', () => { closeMobileSidebar(); openSettingsDialog(); });
  els.openHelpBtn.addEventListener('click', () => { els.helpDialog.showModal(); });
  els.lockBtn.addEventListener('click', () => { void lockVaultNow(); });

  // Topbar & Search
  els.openPaletteBtn.addEventListener('click', openPalette);
  els.addEntryBtn.addEventListener('click', () => openAddDialog(null));
  els.clearClipboardBtn.addEventListener('click', async () => {
    try {
      await apiFetch('/api/clipboard/clear', { method: 'POST', body: '{}' });
      if (clipTimer) { clearInterval(clipTimer); clipTimer = null; }
      els.clipboardPill.hidden = true;
      showToast('Clipboard cleared.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  els.searchForm.addEventListener('submit', (e) => e.preventDefault());
  els.searchQuery.addEventListener('input', applyFilters);
  els.sortSelect.addEventListener('change', applyFilters);
  els.clearSearchBtn.addEventListener('click', () => {
    els.searchQuery.value = '';
    applyFilters();
    els.searchQuery.focus();
  });

  // Inspector actions
  els.editEntryBtn.addEventListener('click', () => { void openEditDialog(); });
  els.duplicateEntryBtn.addEventListener('click', () => {
    if (inspectedEntry) openAddDialog(inspectedEntry);
  });
  els.deleteEntryBtn.addEventListener('click', openDeleteDialog);

  els.copyUserBtn.addEventListener('click', () => {
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'username', els.copyUserBtn);
  });
  els.copyPwBtn.addEventListener('click', () => {
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'password', els.copyPwBtn);
  });
  els.copyTotpBtn.addEventListener('click', () => {
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'totp', els.copyTotpBtn);
  });
  els.copyNotesBtn.addEventListener('click', () => {
    if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'notes', null);
  });
  els.copyUrlBtn.addEventListener('click', async () => {
    if (!inspectedEntry?.url) return;
    try {
      await navigator.clipboard.writeText(inspectedEntry.url);
      showToast('Copied URL to clipboard.', 'success');
    } catch {
      showToast('Clipboard permission denied for URL.', 'error');
    }
  });

  els.revealPwBtn.addEventListener('click', () => { void toggleRevealPassword(); });
  els.largeTypeBtn.addEventListener('click', () => { void openLargeTypeModal(); });

  els.revealTotpBtn.addEventListener('click', async () => {
    if (!inspectedEntry || !inspectedEntry.hasTotp) return;
    if (!els.inspTotpSecret.hidden) {
      if (totpHideTimer) { clearTimeout(totpHideTimer); totpHideTimer = null; }
      els.inspTotpSecret.hidden = true;
      els.inspTotpSecret.textContent = '';
      els.revealTotpBtn.textContent = 'Secret';
      return;
    }
    try {
      const data = await apiFetch(`/api/entries/${inspectedEntry.id}/reveal`, {
        method: 'POST',
        body: JSON.stringify({ field: 'totpSpec' }),
      });
      els.inspTotpSecret.textContent = data.value || '';
      els.inspTotpSecret.hidden = false;
      els.revealTotpBtn.textContent = 'Hide';
      if (totpHideTimer) clearTimeout(totpHideTimer);
      totpHideTimer = setTimeout(() => {
        els.inspTotpSecret.hidden = true;
        els.inspTotpSecret.textContent = '';
        els.revealTotpBtn.textContent = 'Secret';
      }, 15000);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  els.revealNotesBtn.addEventListener('click', async () => {
    if (!inspectedEntry || !inspectedEntry.hasNotes) return;
    if (els.inspNotes.dataset.revealed === '1') {
      if (notesHideTimer) { clearTimeout(notesHideTimer); notesHideTimer = null; }
      els.inspNotes.textContent = '•••••••• (hidden)';
      els.inspNotes.dataset.revealed = '0';
      els.revealNotesBtn.textContent = 'Reveal';
      return;
    }
    try {
      const data = await apiFetch(`/api/entries/${inspectedEntry.id}/reveal`, {
        method: 'POST',
        body: JSON.stringify({ field: 'notes' }),
      });
      els.inspNotes.textContent = data.value || '';
      els.inspNotes.dataset.revealed = '1';
      els.revealNotesBtn.textContent = 'Hide';
      if (notesHideTimer) clearTimeout(notesHideTimer);
      notesHideTimer = setTimeout(() => {
        els.inspNotes.textContent = '•••••••• (hidden)';
        els.inspNotes.dataset.revealed = '0';
        els.revealNotesBtn.textContent = 'Reveal';
      }, 15000);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Watchtower & 2FA Dashboard listeners
  els.wtRefreshBtn.addEventListener('click', () => { void loadWatchtower(true); });
  els.totpRefreshBtn.addEventListener('click', () => { void loadTotpDashboard(); });

  for (const tabBtn of document.querySelectorAll('[data-wt-tab]')) {
    tabBtn.addEventListener('click', () => {
      wtFilter = tabBtn.dataset.wtTab;
      for (const b of document.querySelectorAll('[data-wt-tab]')) {
        b.setAttribute('aria-selected', b === tabBtn ? 'true' : 'false');
      }
      renderWatchtowerFindings();
    });
  }

  for (const kpi of document.querySelectorAll('[data-wt-filter]')) {
    kpi.addEventListener('click', () => {
      wtFilter = kpi.dataset.wtFilter;
      for (const b of document.querySelectorAll('[data-wt-tab]')) {
        b.setAttribute('aria-selected', b.dataset.wtTab === wtFilter ? 'true' : 'false');
      }
      renderWatchtowerFindings();
    });
  }

  // Palette events
  els.paletteInput.addEventListener('input', () => {
    paletteActiveIdx = 0;
    renderPaletteResults();
  });

  els.paletteInput.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (paletteMatches.length > 0) {
        paletteActiveIdx = (paletteActiveIdx + 1) % paletteMatches.length;
        renderPaletteResults();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (paletteMatches.length > 0) {
        paletteActiveIdx = (paletteActiveIdx - 1 + paletteMatches.length) % paletteMatches.length;
        renderPaletteResults();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      executePaletteItem(paletteMatches[paletteActiveIdx]);
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c') {
      const sel = paletteMatches[paletteActiveIdx];
      if (sel && sel.kind === 'entry') {
        e.preventDefault();
        els.paletteDialog.close();
        void copySpecificEntryField(sel.entry.id, 'password', null);
      }
    }
  });

  // Add / Edit form controls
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
      const res = await apiFetch('/api/generate', {
        method: 'POST',
        body: JSON.stringify(body),
      });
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
        const res = await apiFetch('/api/entries', {
          method: 'POST',
          body: JSON.stringify({
            title: els.entryTitle.value.trim(),
            username: els.entryUsername.value.trim(),
            url: els.entryUrl.value.trim(),
            folder: els.entryFolder.value.trim(),
            collection: els.entryCollection.value.trim(),
            password: els.entryPassword.value,
            notes: els.entryNotes.value.trim(),
            totp: els.entryTotp.value.trim(),
          }),
        });
        auditCache = null;
        els.entryDialog.close();
        selectedId = Number(res.id);
        await loadEntries(true);
        showToast(`Saved item #${res.id}.`, 'success');
      } else {
        const pwMode = els.entryForm.querySelector('input[name="pw-mode"]:checked').value;
        const totpMode = els.entryForm.querySelector('input[name="totp-mode"]:checked').value;
        await apiFetch(`/api/entries/${editId}`, {
          method: 'PUT',
          body: JSON.stringify({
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
          }),
        });
        auditCache = null;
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
    if (!inspectedEntry) return;
    const id = inspectedEntry.id;
    els.confirmDeleteBtn.disabled = true;
    try {
      await apiFetch(`/api/entries/${id}`, { method: 'DELETE' });
      auditCache = null;
      els.deleteDialog.close();
      selectedId = null;
      await loadEntries(false);
      showToast(`Deleted item #${id}.`, 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      els.confirmDeleteBtn.disabled = false;
    }
  });

  // Full Generator events
  for (const tabBtn of els.genDialog.querySelectorAll('[data-gen-mode]')) {
    tabBtn.addEventListener('click', () => {
      genMode = tabBtn.dataset.genMode;
      for (const b of els.genDialog.querySelectorAll('[data-gen-mode]')) {
        b.setAttribute('aria-selected', b === tabBtn ? 'true' : 'false');
      }
      els.genOptsPassword.hidden = genMode !== 'password';
      els.genOptsPassphrase.hidden = genMode !== 'passphrase';
      els.genOptsPin.hidden = genMode !== 'pin';
      void runGeneratorPreview(genMode);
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
      const res = await apiFetch('/api/generate', { method: 'POST', body: JSON.stringify(payload) });
      if (res.clipboardValue && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(res.clipboardValue).catch(() => {});
      }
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

  // Import & Export events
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
      const res = await fetch('/api/export', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'lockfast-web',
        },
        body: JSON.stringify({ format, password }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error || `Export failed (${res.status})`);
      }
      const disp = res.headers.get('content-disposition') || '';
      const fnMatch = disp.match(/filename="([^"]+)"/);
      const filename = fnMatch ? fnMatch[1] : `lockfast-export-${format}`;
      const exportedCount = res.headers.get('x-lockfast-exported') || '?';
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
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
      const data = await apiFetch('/api/import', {
        method: 'POST',
        body: formData,
      });
      els.importPassword.value = '';
      els.importFile.value = '';
      auditCache = null;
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

  // Emergency Keyslots & Shamir Recovery
  els.ksScheme.addEventListener('change', () => {
    els.ksCustomRow.hidden = els.ksScheme.value !== 'custom';
  });

  els.keyslotCreateForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    let threshold = 2, shares = 3;
    const val = els.ksScheme.value;
    if (val === '1-1') { threshold = 1; shares = 1; }
    else if (val === '3-5') { threshold = 3; shares = 5; }
    else if (val === 'custom') {
      threshold = Number(els.ksThreshold.value);
      shares = Number(els.ksShares.value);
    }
    els.ksCreateBtn.disabled = true;
    try {
      const res = await apiFetch('/api/keyslots', {
        method: 'POST',
        body: JSON.stringify({
          threshold,
          shares,
          label: els.ksLabel.value.trim(),
        }),
      });
      els.ksLabel.value = '';
      els.ksGeneratedTitle.textContent = `${res.label} (${res.threshold}-of-${res.shares})`;
      const frag = document.createDocumentFragment();
      const printFrag = document.createDocumentFragment();
      const secrets = Array.isArray(res.secrets) ? res.secrets : [];
      secrets.forEach((sec, i) => {
        const row = document.createElement('div');
        row.className = 'share-card-row';
        const label = document.createElement('strong');
        label.textContent = secrets.length === 1 ? 'Key:' : `#${i + 1}:`;
        const code = document.createElement('code');
        code.textContent = sec;
        const cp = document.createElement('button');
        cp.type = 'button';
        cp.className = 'btn btn-subtle btn-sm';
        cp.textContent = 'Copy';
        cp.addEventListener('click', async () => {
          try {
            await navigator.clipboard.writeText(sec);
            cp.textContent = 'Copied';
          } catch {}
        });
        row.append(label, code, cp);
        frag.appendChild(row);

        const li = document.createElement('li');
        li.textContent = sec;
        printFrag.appendChild(li);
      });
      els.ksSecretsList.replaceChildren(frag);
      els.printKitMeta.textContent = `Kit: ${res.label} · Scheme: ${res.threshold}-of-${res.shares} · Generated: ${new Date().toISOString()}`;
      els.printKitShares.replaceChildren(printFrag);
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
      await apiFetch('/api/emergency/rotate-dek', {
        method: 'POST',
        body: JSON.stringify({ password: els.rotateDekPw.value }),
      });
      els.rotateDekPw.value = '';
      els.ksGeneratedBox.hidden = true;
      els.ksSecretsList.replaceChildren();
      await refreshKeyslotsTable();
      showToast('Rotated vault DEK, re-encrypted all entries, and revoked old keyslots.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      els.rotateDekBtn.disabled = false;
    }
  });

  // Unlock Screen Recovery
  els.openRecoverBtn.addEventListener('click', () => {
    els.recoverForm.reset();
    els.recoverError.hidden = true;
    els.recoverDialog.showModal();
    els.recoverSharesInput.focus();
  });

  els.recoverForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.recoverError.hidden = true;
    if (els.recoverNewPw.value !== els.recoverConfirmPw.value) {
      els.recoverError.textContent = 'New passwords do not match.';
      els.recoverError.hidden = false;
      return;
    }
    const shares = els.recoverSharesInput.value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (shares.length === 0) {
      els.recoverError.textContent = 'Paste at least 1 recovery key or M Shamir shares.';
      els.recoverError.hidden = false;
      return;
    }
    els.recoverSubmitBtn.disabled = true;
    try {
      const res = await apiFetch('/api/emergency/recover', {
        method: 'POST',
        body: JSON.stringify({ shares, newPassword: els.recoverNewPw.value }),
      });
      els.recoverForm.reset();
      els.recoverDialog.close();
      showToast(`Recovered via '${res.matchedSlotLabel || 'keyslot'}' & reset master password.`, 'success');
      await refreshState();
    } catch (err) {
      els.recoverError.textContent = err.message;
      els.recoverError.hidden = false;
    } finally {
      els.recoverSubmitBtn.disabled = false;
    }
  });

  // Settings & Gate Forms
  for (const btn of document.querySelectorAll('.theme-opt')) {
    btn.addEventListener('click', () => {
      applyThemePreference(btn.dataset.themeVal);
    });
  }

  els.autoLockToggle.addEventListener('change', async () => {
    try {
      await apiFetch('/api/settings', {
        method: 'POST',
        body: JSON.stringify({ autoLockOnExit: els.autoLockToggle.checked }),
      });
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  els.idleLockSelect.addEventListener('change', () => {
    idleLimitSec = Number(els.idleLockSelect.value) || 0;
    try { localStorage.setItem('lockfast-idle-sec', String(idleLimitSec)); } catch {}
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
      await apiFetch('/api/change-master', {
        method: 'POST',
        body: JSON.stringify({
          currentPassword: els.curMasterPw.value,
          newPassword: els.newMasterPw.value,
        }),
      });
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

  els.toggleMasterBtn.addEventListener('click', () => {
    const showing = els.masterPassword.type === 'text';
    els.masterPassword.type = showing ? 'password' : 'text';
    els.toggleMasterBtn.setAttribute('aria-pressed', showing ? 'false' : 'true');
    els.toggleMasterBtn.setAttribute('aria-label', showing ? 'Show master password' : 'Hide master password');
  });

  els.createPwToggle.addEventListener('click', () => {
    const showing = els.createPassword.type === 'text';
    els.createPassword.type = showing ? 'password' : 'text';
    els.createPwToggle.setAttribute('aria-pressed', showing ? 'false' : 'true');
    els.createPwToggle.setAttribute('aria-label', showing ? 'Show master password' : 'Hide master password');
  });

  els.createPassword.addEventListener('input', () => {
    const s = estimatePasswordStrength(els.createPassword.value);
    els.createStrengthBar.style.setProperty('--pw-pct', `${s.pct}%`);
    els.createStrengthBar.style.setProperty('--pw-bar-color', s.color);
    els.createStrengthLabel.textContent = els.createPassword.value
      ? `Strength: ${s.tier.toUpperCase()} (${s.bits} bits)`
      : '';
  });

  els.tokenForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.authError.hidden = true;
    try {
      await apiFetch('/api/auth', {
        method: 'POST',
        headers: { 'X-Lockfast-Token': els.webTokenInput.value.trim() },
        body: '{}',
      });
      els.webTokenInput.value = '';
      showToast('Session authenticated.', 'success');
      await refreshState();
    } catch (err) {
      els.authError.textContent = err.message;
      els.authError.hidden = false;
    }
  });

  els.createForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.createError.hidden = true;
    if (els.createPassword.value !== els.createConfirm.value) {
      els.createError.textContent = 'Master passwords do not match.';
      els.createError.hidden = false;
      return;
    }
    els.createSubmitBtn.disabled = true;
    try {
      const pw = els.createPassword.value;
      await apiFetch('/api/create', {
        method: 'POST',
        body: JSON.stringify({ password: pw }),
      });
      els.createPassword.value = '';
      els.createConfirm.value = '';
      showToast('Vault created and unlocked.', 'success');
      await refreshState();
    } catch (err) {
      els.createError.textContent = err.message;
      els.createError.hidden = false;
    } finally {
      els.createSubmitBtn.disabled = false;
    }
  });

  els.unlockForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.unlockError.hidden = true;
    els.unlockSubmitBtn.disabled = true;
    try {
      const pw = els.masterPassword.value;
      const data = await apiFetch('/api/unlock', {
        method: 'POST',
        body: JSON.stringify({ password: pw }),
      });
      els.masterPassword.value = '';
      allEntries = Array.isArray(data.entries) ? data.entries : [];
      await refreshState();
    } catch (err) {
      els.unlockError.textContent = err.message;
      els.unlockError.hidden = false;
    } finally {
      els.unlockSubmitBtn.disabled = false;
    }
  });

  /* ---------------- Global Keyboard Shortcuts ---------------- */

  for (const ev of ['pointerdown', 'keydown', 'scroll']) {
    document.addEventListener(ev, touchUserActivity, { passive: true });
  }

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if (!els.vaultShell.hidden) {
        e.preventDefault();
        if (els.paletteDialog.open) els.paletteDialog.close();
        else openPalette();
      }
      return;
    }

    if (document.querySelector('dialog[open]')) return;

    const target = e.target;
    const isTyping =
      target &&
      (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT');

    if (e.key === 'Escape' && target === els.searchQuery) {
      els.searchQuery.value = '';
      applyFilters();
      els.searchQuery.blur();
      return;
    }
    if (isTyping || els.vaultShell.hidden) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === '/') {
      e.preventDefault();
      if (activeView === 'watchtower' || activeView === 'totp') {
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
      void openEditDialog();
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
      if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'password', els.copyPwBtn);
    } else if (e.key === 'u') {
      e.preventDefault();
      if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'username', els.copyUserBtn);
    } else if (e.key === 't') {
      e.preventDefault();
      if (inspectedEntry) void copySpecificEntryField(inspectedEntry.id, 'totp', els.copyTotpBtn);
    } else if (e.key === 'p') {
      e.preventDefault();
      openGeneratorDialog();
    } else if (e.key === 'L') {
      e.preventDefault();
      void lockVaultNow();
    }
  });

  /* ---------------- WebSocket Tab Presence ---------------- */

  function scheduleBye() {
    if (byeController) byeController.abort();
    byeController = new AbortController();
    try {
      fetchLater('/__webapp_bye', {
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

  function connectPresence() {
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    try {
      ws = new WebSocket(proto + location.host + '/__webapp_ws');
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
            connectPresence();
          }, 1500);
        }
      });
    } catch {}
  }

  window.addEventListener('pagehide', () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      try { ws.close(1000, 'pagehide'); } catch {}
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && (!ws || ws.readyState === WebSocket.CLOSED)) {
      connectPresence();
    }
  });

  async function bootstrap() {
    initThemeUI();
    installDialogPolyfills();
    connectPresence();
    if (location.hash.startsWith('#token=')) {
      const token = decodeURIComponent(location.hash.slice('#token='.length));
      history.replaceState(null, '', '/');
      try {
        await apiFetch('/api/auth', {
          method: 'POST',
          headers: { 'X-Lockfast-Token': token },
          body: '{}',
        });
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
    await refreshState();
  }

  void bootstrap();
})();
