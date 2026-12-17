import { el, clear, mount } from '../dom.js';
import { inlineSvgIcon, extractHost } from '../icons.js';
import { createSquircleAvatar, classifyEntry } from '../format.js';

function fuzzySubsequenceScore(text, query) {
  if (!text || !query) return 0;
  let ti = 0;
  let qi = 0;
  let consecutive = 0;
  let score = 0;

  while (ti < text.length && qi < query.length) {
    if (text[ti] === query[qi]) {
      consecutive += 1;
      score += 2 + consecutive * 2;
      if (ti === 0 || text[ti - 1] === ' ' || text[ti - 1] === '.' || text[ti - 1] === '-' || text[ti - 1] === '@') {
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
  if (!q) return 100;
  const title = (entry.title || '').toLowerCase();
  const user = (entry.username || '').toLowerCase();
  const domain = extractHost(entry.url || '').toLowerCase();
  const url = (entry.url || '').toLowerCase();
  const folder = (entry.folder || '').toLowerCase();

  if (title === q) return 500;
  if (title.startsWith(q)) return 420;
  if (title.includes(` ${q}`)) return 370;
  if (title.includes(q)) return 320;
  if (user.startsWith(q) || domain.startsWith(q)) return 260;
  if (user.includes(q) || domain.includes(q) || url.includes(q)) return 210;
  if (folder.includes(q)) return 160;

  const fuzzy = Math.max(
    fuzzySubsequenceScore(title, q),
    fuzzySubsequenceScore(user, q),
    fuzzySubsequenceScore(domain, q),
  );
  return fuzzy > 0 ? Math.min(140, fuzzy) : 0;
}

function scoreActionMatch(action, q) {
  if (!q) return 50;
  const title = action.title.toLowerCase();
  const sub = action.sub.toLowerCase();
  const kw = (action.keywords || '').toLowerCase();

  if (title.startsWith(q)) return 380;
  if (title.includes(q)) return 300;
  if (sub.includes(q) || kw.includes(q)) return 220;

  const fuzzy = fuzzySubsequenceScore(title, q);
  return fuzzy > 0 ? Math.min(120, fuzzy) : 0;
}

function createActionAvatar(iconName) {
  return el(
    'div',
    { className: 'item-avatar item-avatar-sm item-avatar-action', ariaHidden: 'true' },
    inlineSvgIcon(iconName || 'bolt', 'ico ico-xs'),
  );
}

function formatFooterHint(keys, label) {
  return el(
    'span',
    { className: 'palette-hint-chip' },
    el('kbd', null, keys),
    el('span', null, label),
  );
}

export function initQuickAccess({
  dialog,
  getState,
  onInspectEntry,
  onCopyPassword,
  onCopyTotp,
  onRunAction,
}) {
  if (!dialog) return null;

  let matches = [];
  let activeIdx = 0;
  let lastFocusedEl = null;
  let restoreFocusOnClose = true;

  const input = el('input', {
    id: 'palette-input',
    type: 'text',
    inputMode: 'search',
    role: 'combobox',
    ariaExpanded: 'true',
    ariaAutocomplete: 'list',
    ariaControls: 'palette-results',
    ariaLabel: 'Search Quick Access',
    placeholder: 'Search items, domains, usernames, or commands…',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    autofocus: true,
  });

  const closeBtn = el(
    'button',
    {
      type: 'button',
      id: 'palette-close-btn',
      className: 'btn btn-ghost btn-xs',
      ariaLabel: 'Close Quick Access',
      onClick: () => close(true),
    },
    'Esc',
  );

  const resultsEl = el('div', {
    id: 'palette-results',
    className: 'palette-results',
    role: 'listbox',
    ariaLabel: 'Quick Access results',
  });

  const footerEl = el(
    'div',
    { className: 'palette-footer' },
    formatFooterHint('↵', 'Open'),
    formatFooterHint('⇧↵', 'Copy Password'),
    formatFooterHint('⌥↵', 'Copy 2FA'),
    formatFooterHint('Esc', 'Close'),
  );

  const box = el(
    'div',
    { className: 'palette-box' },
    el('h1', { id: 'palette-title', className: 'visually-hidden' }, 'Quick Access'),
    el(
      'div',
      { className: 'palette-input-row' },
      inlineSvgIcon('search', 'ico palette-search-ico'),
      input,
      closeBtn,
    ),
    resultsEl,
    footerEl,
  );

  clear(dialog);
  mount(dialog, box);

  const ACTIONS = [
    { kind: 'action', id: 'act:new-login', icon: 'plus', title: 'New Login', sub: 'Add a login credential', kbd: 'a', keywords: 'create add login credential password', restoresFocus: false },
    { kind: 'action', id: 'act:new-note', icon: 'note', title: 'New Secure Note', sub: 'Add an encrypted note', kbd: '', keywords: 'create add note memo', restoresFocus: false },
    { kind: 'action', id: 'act:gen', icon: 'dice', title: 'Generate Password', sub: 'C11 CSPRNG password, passphrase & PIN', kbd: 'p', keywords: 'random generator passphrase pin', restoresFocus: false },
    { kind: 'action', id: 'act:watchtower', icon: 'shield', title: 'Watchtower', sub: 'Security audit: weak, reused & HTTP', kbd: '', keywords: 'audit weak reused security health', restoresFocus: false },
    { kind: 'action', id: 'act:totp', icon: 'clock', title: '2FA Codes', sub: 'Live TOTP authenticator dashboard', kbd: '', keywords: 'totp authenticator otp two-factor', restoresFocus: false },
    { kind: 'action', id: 'act:lock', icon: 'lock', title: 'Lock Vault', sub: 'Lock vault and wipe agent DEK', kbd: 'L', keywords: 'lock close security wipe', restoresFocus: false },
    { kind: 'action', id: 'act:theme', icon: 'bolt', title: 'Toggle Theme', sub: 'Switch between Light and Dark appearance', kbd: '', keywords: 'dark light theme color appearance', restoresFocus: true },
    { kind: 'action', id: 'act:favorites', icon: 'star', title: 'Show Favorites', sub: 'Filter starred vault items', kbd: '', keywords: 'starred favorites filter', restoresFocus: false },
    { kind: 'action', id: 'act:xfer', icon: 'transfer', title: 'Import & Export', sub: 'Bitwarden JSON, Proton PGP, CSV, Lockfast', kbd: '', keywords: 'import export backup migrate', restoresFocus: false },
    { kind: 'action', id: 'act:emerg', icon: 'lifebuoy', title: 'Emergency Kit', sub: 'Shamir M-of-N shares & DEK rotation', kbd: '', keywords: 'shamir recovery backup kit keyslots', restoresFocus: false },
    { kind: 'action', id: 'act:settings', icon: 'settings', title: 'Open Settings', sub: 'Auto-lock timer, master password & diagnostics', kbd: '', keywords: 'settings preferences master password', restoresFocus: false },
  ];

  function buildResults() {
    const state = getState();
    const allEntries = state.allEntries || [];
    const auditMap = state.auditCache?.itemsMap || null;
    const q = input.value.trim().toLowerCase();

    const matchedEntries = allEntries
      .map((entry) => ({ entry, score: scoreEntryMatch(entry, q) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => (q ? b.score - a.score : 0) || (b.entry.updatedAt || 0) - (a.entry.updatedAt || 0))
      .slice(0, q ? 12 : 8)
      .map((x) => ({
        kind: 'entry',
        entry: x.entry,
        auditInfo: auditMap ? auditMap.get(x.entry.id) || null : null,
      }));

    const matchedActions = ACTIONS
      .map((action) => ({ action, score: scoreActionMatch(action, q) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => (q ? b.score - a.score : 0))
      .map((x) => x.action);

    matches = [...matchedEntries, ...matchedActions];
    activeIdx = matches.length === 0 ? -1 : Math.min(Math.max(0, activeIdx), matches.length - 1);

    clear(resultsEl);
    if (matches.length === 0) {
      input.removeAttribute('aria-activedescendant');
      mount(
        resultsEl,
        el(
          'div',
          { className: 'palette-empty' },
          el('p', { className: 'muted' }, 'No matching items or actions.'),
        ),
      );
      return;
    }

    const nodes = [];
    let renderedEntriesHeader = false;
    let renderedActionsHeader = false;

    matches.forEach((item, idx) => {
      if (item.kind === 'entry' && !renderedEntriesHeader) {
        renderedEntriesHeader = true;
        nodes.push(el('div', { className: 'palette-group-label', ariaHidden: 'true' }, 'Vault Items'));
      } else if (item.kind === 'action' && !renderedActionsHeader) {
        renderedActionsHeader = true;
        nodes.push(el('div', { className: 'palette-group-label', ariaHidden: 'true' }, 'Actions'));
      }

      const isSelected = idx === activeIdx;
      const optId = `palette-opt-${idx}`;
      if (isSelected) input.setAttribute('aria-activedescendant', optId);

      if (item.kind === 'entry') {
        const entry = item.entry;
        const aInfo = item.auditInfo;
        const kind = classifyEntry(entry, aInfo);
        const typeLabel = kind === 'passkey' ? 'Passkey' : kind === 'note' ? 'Secure Note' : 'Login';
        const av = createSquircleAvatar({ entry, auditInfo: aInfo, sizeClass: 'item-avatar-sm' });
        const domain = extractHost(entry.url || '');
        const subParts = [entry.username, domain].filter(Boolean);
        const subText = subParts.join(' · ') || entry.folder || typeLabel;

        const badges = [];
        if (aInfo?.hasTotp) {
          badges.push(
            el(
              'span',
              { className: 'palette-mini-badge', dataset: { kind: 'totp' }, title: '2FA configured (Alt+Enter to copy)' },
              inlineSvgIcon('clock', 'ico ico-xs'),
              el('span', null, '2FA'),
            ),
          );
        }
        if (aInfo?.hasPasskey && kind !== 'passkey') {
          badges.push(
            el(
              'span',
              { className: 'palette-mini-badge', dataset: { kind: 'passkey' }, title: 'Passkey stored' },
              inlineSvgIcon('passkey', 'ico ico-xs'),
            ),
          );
        }
        badges.push(el('span', { className: 'palette-type-pill' }, typeLabel));

        nodes.push(
          el(
            'button',
            {
              id: optId,
              type: 'button',
              className: 'palette-item',
              role: 'option',
              dataset: { kind: 'entry', index: String(idx) },
              ariaSelected: isSelected ? 'true' : 'false',
              onMouseEnter: () => setActiveIndex(idx, false),
              onClick: () => executeItem(item),
            },
            el(
              'div',
              { className: 'palette-item-left' },
              av,
              el(
                'div',
                { className: 'entry-text-col' },
                el('span', { className: 'entry-title' }, entry.title || `#${entry.id}`),
                el('span', { className: 'entry-subtitle' }, subText),
              ),
            ),
            el('div', { className: 'palette-item-right', ariaHidden: 'true' }, ...badges),
          ),
        );
      } else {
        nodes.push(
          el(
            'button',
            {
              id: optId,
              type: 'button',
              className: 'palette-item',
              role: 'option',
              dataset: { kind: 'action', index: String(idx) },
              ariaSelected: isSelected ? 'true' : 'false',
              onMouseEnter: () => setActiveIndex(idx, false),
              onClick: () => executeItem(item),
            },
            el(
              'div',
              { className: 'palette-item-left' },
              createActionAvatar(item.icon),
              el(
                'div',
                { className: 'entry-text-col' },
                el('span', { className: 'entry-title' }, item.title),
                el('span', { className: 'entry-subtitle' }, item.sub),
              ),
            ),
            el(
              'div',
              { className: 'palette-item-right', ariaHidden: 'true' },
              item.kbd ? el('kbd', null, item.kbd) : el('span', { className: 'palette-type-pill' }, 'Action'),
            ),
          ),
        );
      }
    });

    mount(resultsEl, nodes);
  }

  function setActiveIndex(nextIdx, scroll = true) {
    if (matches.length === 0) return;
    const bounded = ((nextIdx % matches.length) + matches.length) % matches.length;
    activeIdx = bounded;
    const optionButtons = resultsEl.querySelectorAll('.palette-item');
    optionButtons.forEach((btn, i) => {
      const active = i === bounded;
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      if (active) {
        input.setAttribute('aria-activedescendant', btn.id);
        if (scroll) btn.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  function close(restoreFocus = true) {
    restoreFocusOnClose = restoreFocus;
    if (dialog.open) dialog.close();
  }

  function executeItem(item) {
    if (!item) return;
    if (item.kind === 'entry') {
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
    input.value = '';
    activeIdx = 0;
    buildResults();
    if (!dialog.open) dialog.showModal();
    input.focus();
  }

  dialog.addEventListener('cancel', () => {
    restoreFocusOnClose = true;
  });

  dialog.addEventListener('close', () => {
    if (restoreFocusOnClose && lastFocusedEl && lastFocusedEl.isConnected) {
      requestAnimationFrame(() => {
        if (lastFocusedEl && lastFocusedEl.isConnected && !document.querySelector('dialog[open]')) {
          lastFocusedEl.focus();
        }
      });
    }
    restoreFocusOnClose = true;
  });

  input.addEventListener('input', () => {
    activeIdx = 0;
    buildResults();
  });

  dialog.addEventListener('keydown', (e) => {
    const key = e.key;
    if (key === 'Escape') {
      e.preventDefault();
      close(true);
      return;
    }

    const isCtrlN = e.ctrlKey && !e.metaKey && !e.altKey && key.toLowerCase() === 'n';
    const isCtrlP = e.ctrlKey && !e.metaKey && !e.altKey && key.toLowerCase() === 'p';

    if (key === 'ArrowDown' || isCtrlN) {
      e.preventDefault();
      if (matches.length > 0) setActiveIndex(activeIdx + 1, true);
      return;
    }

    if (key === 'ArrowUp' || isCtrlP) {
      e.preventDefault();
      if (matches.length > 0) setActiveIndex(activeIdx - 1, true);
      return;
    }

    if (key === 'Enter') {
      const sel = matches[activeIdx];
      if (!sel) return;
      e.preventDefault();
      if (e.shiftKey && sel.kind === 'entry') {
        close(true);
        onCopyPassword(sel.entry.id);
      } else if (e.altKey && sel.kind === 'entry') {
        close(true);
        onCopyTotp(sel.entry.id);
      } else {
        executeItem(sel);
      }
      return;
    }

    if ((e.ctrlKey || e.metaKey) && key.toLowerCase() === 'c') {
      const sel = matches[activeIdx];
      if (sel && sel.kind === 'entry' && !window.getSelection()?.toString()) {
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
      if (dialog.open) buildResults();
    },
  };
}
