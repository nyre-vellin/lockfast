import { clear, el, mount } from '../dom.js';
import { createSquircleAvatar, formatTotpCode } from '../format.js';
import { icon } from '../icons.js';
import { entryKey } from '../state.js';

function fuzzyScore(query, target) {
  const q = (query || '').trim().toLowerCase();
  if (!q) return 10;
  const t = (target || '').toLowerCase();
  if (!t) return 0;
  if (t.startsWith(q)) return 100;
  const idx = t.indexOf(q);
  if (idx >= 0) return 60 - Math.min(30, idx);
  let qi = 0;
  for (let i = 0; i < t.length && qi < q.length; i++) {
    if (t[i] === q[qi]) qi++;
  }
  return qi === q.length ? 25 : 0;
}

export function initQuickAccess({
  dialog,
  getEntries,
  getAuditMap,
  getTotpMap,
  isUnlocked,
  onSelectEntry,
  onCopyEntryField,
  onAction,
  onClose,
}) {
  let activeTab = 'all'; // all | totp | commands
  let activeIndex = 0;
  let visibleResults = [];

  const input = el('input', {
    id: 'palette-input',
    type: 'search',
    placeholder: 'Search items, type > for commands, fav:, 2fa:, or tag:…',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    role: 'combobox',
    'aria-autocomplete': 'list',
    'aria-controls': 'palette-results',
    'aria-expanded': 'true',
  });

  const tabsWrap = el('div', { className: 'qa-tabs', role: 'tablist', 'aria-label': 'Quick Access filter' });
  const resultsList = el('div', { id: 'palette-results', className: 'palette-results', role: 'listbox', 'aria-label': 'Quick Access results' });

  const tabDefs = [
    ['all', 'All Items'],
    ['totp', '2FA Codes'],
    ['commands', 'Commands'],
  ];
  const tabBtns = new Map();
  for (const [key, label] of tabDefs) {
    const btn = el('button', {
      type: 'button',
      role: 'tab',
      className: `qa-tab${activeTab === key ? ' active' : ''}`,
      'aria-selected': activeTab === key ? 'true' : 'false',
      textContent: label,
      onClick: () => {
        activeTab = key;
        refresh();
        input.focus();
      },
    });
    tabBtns.set(key, btn);
    tabsWrap.appendChild(btn);
  }

  function buildCommandsList() {
    const unlocked = isUnlocked();
    const list = [
      { id: 'cmd-theme', title: 'Toggle Light / Dark Theme', sub: 'Appearance · Cycles Light / Dark / System', icon: 'settings', run: () => onAction('toggle-theme') },
      { id: 'cmd-gen', title: 'Open Password & Passphrase Generator', sub: 'Tools · Generate random passwords, passphrases, or PINs', icon: 'dice', run: () => onAction('open-generator') },
      { id: 'cmd-help', title: 'Keyboard Shortcuts', sub: 'Help · View single-key and palette shortcuts', icon: 'bolt', run: () => onAction('open-help') },
    ];
    if (unlocked) {
      list.unshift(
        { id: 'cmd-new-login', title: 'New Login Item', sub: 'Create login · Shortcut: a', icon: 'plus', run: () => onAction('new-login') },
        { id: 'cmd-new-note', title: 'New Secure Note', sub: 'Create multi-line encrypted note', icon: 'note', run: () => onAction('new-note') },
        { id: 'cmd-wt', title: 'Open Watchtower Security Audit', sub: 'Check weak, reused, stale passwords & 2FA', icon: 'shield', run: () => onAction('open-watchtower') },
        { id: 'cmd-2fa', title: 'Open 2FA Verification Codes', sub: 'View live authenticator codes', icon: 'clock', run: () => onAction('open-totp') },
        { id: 'cmd-transfer', title: 'Import or Export Vault (.1pux, CSV, Bitwarden, Proton)', sub: 'Backup & cross-platform migration', icon: 'transfer', run: () => onAction('open-transfer') },
        { id: 'cmd-emergency', title: 'Emergency Recovery Kit & Shamir Keyslots', sub: 'Manage GF(2⁸) shares or rotate DEK', icon: 'lifebuoy', run: () => onAction('open-emergency') },
        { id: 'cmd-settings', title: 'Vault Settings & Master Password', sub: 'Theme, density, idle lock, diagnostics', icon: 'settings', run: () => onAction('open-settings') },
        { id: 'cmd-lock', title: 'Lock Vault Immediately', sub: 'Wipe DEK from lockfast-agent & clear UI · Shortcut: L', icon: 'lock', run: () => onAction('lock-vault') }
      );
    }
    return list;
  }

  function computeResults() {
    const raw = input.value.trim();
    const isCmdPrefix = raw.startsWith('>');
    const cleanQ = isCmdPrefix ? raw.slice(1).trim() : raw;
    const lowerQ = cleanQ.toLowerCase();

    if (activeTab === 'commands' || isCmdPrefix) {
      return buildCommandsList()
        .map((c) => ({ kind: 'command', score: fuzzyScore(cleanQ, `${c.title} ${c.sub}`), data: c }))
        .filter((x) => x.score > 0)
        .sort((a, b) => b.score - a.score);
    }

    if (!isUnlocked()) {
      return buildCommandsList()
        .map((c) => ({ kind: 'command', score: fuzzyScore(cleanQ, `${c.title} ${c.sub}`), data: c }))
        .filter((x) => x.score > 0);
    }

    let entries = (getEntries() || []).filter((e) => !e.trashedAt && !e.archived);
    const auditMap = getAuditMap();
    const totpMap = getTotpMap();

    let effectiveQ = lowerQ;
    if (lowerQ.startsWith('fav:')) {
      entries = entries.filter((e) => e.favorite);
      effectiveQ = lowerQ.slice(4).trim();
    } else if (lowerQ.startsWith('2fa:') || activeTab === 'totp') {
      entries = entries.filter((e) => auditMap?.get(entryKey(e))?.hasTotp || totpMap?.has(entryKey(e)) || auditMap?.get(e.id)?.hasTotp || totpMap?.has(e.id));
      if (lowerQ.startsWith('2fa:')) effectiveQ = lowerQ.slice(4).trim();
    } else if (lowerQ.startsWith('tag:')) {
      const t = lowerQ.slice(4).trim();
      entries = entries.filter((e) => Array.isArray(e.tags) && e.tags.some((tg) => tg.toLowerCase().includes(t)));
      effectiveQ = '';
    } else if (lowerQ.startsWith('folder:')) {
      const f = lowerQ.slice(7).trim();
      entries = entries.filter((e) => (e.folder || '').toLowerCase().includes(f));
      effectiveQ = '';
    }

    const out = entries
      .map((e) => {
        const hay = `${e.title || ''} ${e.username || ''} ${e.url || ''} ${e.folder || ''} ${(e.tags || []).join(' ')}`;
        const score = effectiveQ ? fuzzyScore(effectiveQ, hay) + (e.favorite ? 8 : 0) : e.favorite ? 30 : 10;
        return { kind: 'entry', score, data: e };
      })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 32);

    if (cleanQ && out.length < 6) {
      const cmdMatches = buildCommandsList()
        .map((c) => ({ kind: 'command', score: fuzzyScore(cleanQ, c.title) - 10, data: c }))
        .filter((x) => x.score > 10);
      out.push(...cmdMatches.slice(0, 4));
    }
    return out;
  }

  function renderResults() {
    clear(resultsList);
    if (visibleResults.length === 0) {
      resultsList.appendChild(
        el('div', { className: 'palette-empty muted', textContent: 'No matching vault entries or commands.' })
      );
      input.removeAttribute('aria-activedescendant');
      return;
    }

    activeIndex = Math.max(0, Math.min(activeIndex, visibleResults.length - 1));
    const totpMap = getTotpMap();
    const auditMap = getAuditMap();

    visibleResults.forEach((item, idx) => {
      const isSelected = idx === activeIndex;
      const optId = `qa-opt-${idx}`;
      if (isSelected) input.setAttribute('aria-activedescendant', optId);

      if (item.kind === 'command') {
        const cmd = item.data;
        resultsList.appendChild(
          el(
            'div',
            {
              id: optId,
              role: 'option',
              tabindex: '-1',
              className: `palette-row${isSelected ? ' active' : ''}`,
              'aria-selected': isSelected ? 'true' : 'false',
              onClick: () => runResult(item),
            },
            el('div', { className: 'palette-cmd-icon' }, icon(cmd.icon, 'ico ico-sm')),
            el(
              'div',
              { className: 'palette-row-body' },
              el('strong', { textContent: cmd.title }),
              el('span', { className: 'muted', textContent: cmd.sub })
            ),
            el('span', { className: 'palette-type-tag', textContent: 'Command' })
          )
        );
        return;
      }

      const entry = item.data;
      const k = entryKey(entry);
      const totp = totpMap?.get(k) || totpMap?.get(entry.id);
      const aud = auditMap?.get(k) || auditMap?.get(entry.id);
      const copyActions = [];
      if (entry.username) {
        copyActions.push(
          el(
            'button',
            {
              type: 'button',
              className: 'qa-quick-btn',
              tabindex: -1,
              title: 'Copy Username',
              onClick: (e) => {
                e.stopPropagation();
                onCopyEntryField(entry.id, 'username', entry);
                close();
              },
            },
            'User'
          )
        );
      }
      if (aud?.hasPassword) {
        copyActions.push(
          el(
            'button',
            {
              type: 'button',
              className: 'qa-quick-btn qa-primary',
              tabindex: -1,
              title: 'Copy Password',
              onClick: (e) => {
                e.stopPropagation();
                onCopyEntryField(entry.id, 'password', entry);
                close();
              },
            },
            'Pass'
          )
        );
      }
      if (totp) {
        copyActions.push(
          el(
            'button',
            {
              type: 'button',
              className: 'qa-quick-btn qa-totp',
              tabindex: -1,
              title: 'Copy 2FA Code',
              textContent: formatTotpCode(totp.totpCode),
              onClick: (e) => {
                e.stopPropagation();
                onCopyEntryField(entry.id, 'totp', entry);
                close();
              },
            }
          )
        );
      }

      resultsList.appendChild(
        el(
          'div',
          {
            id: optId,
            role: 'option',
            tabindex: '-1',
            className: `palette-row${isSelected ? ' active' : ''}`,
            'aria-selected': isSelected ? 'true' : 'false',
            onClick: () => runResult(item),
          },
          createSquircleAvatar({ entry, auditInfo: aud }),
          el(
            'div',
            { className: 'palette-row-body' },
            el('strong', { textContent: entry.title || 'Untitled' }),
            el('span', { className: 'muted', textContent: entry.username || entry.url || entry.folder || 'Vault Item' })
          ),
          copyActions.length > 0 ? el('div', { className: 'qa-row-actions' }, ...copyActions) : null
        )
      );
    });
  }

  function runResult(item) {
    close();
    if (!item) return;
    if (item.kind === 'command') {
      item.data.run();
    } else if (activeTab === 'totp' || input.value.trim().toLowerCase().startsWith('2fa:')) {
      onCopyEntryField(item.data.id, 'totp', item.data);
    } else {
      onSelectEntry(item.data);
    }
  }

  function refresh() {
    for (const [k, btn] of tabBtns) {
      const sel = activeTab === k;
      btn.classList.toggle('active', sel);
      btn.setAttribute('aria-selected', sel ? 'true' : 'false');
    }
    visibleResults = computeResults();
    renderResults();
  }

  input.addEventListener('input', () => {
    activeIndex = 0;
    refresh();
  });

  dialog.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (visibleResults.length > 0) {
        activeIndex = (activeIndex + 1) % visibleResults.length;
        renderResults();
        resultsList.children[activeIndex]?.scrollIntoView({ block: 'nearest' });
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (visibleResults.length > 0) {
        activeIndex = (activeIndex - 1 + visibleResults.length) % visibleResults.length;
        renderResults();
        resultsList.children[activeIndex]?.scrollIntoView({ block: 'nearest' });
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (visibleResults[activeIndex]) {
        runResult(visibleResults[activeIndex]);
      }
    }
  });

  clear(dialog);
  mount(
    dialog,
    el(
      'div',
      { className: 'palette-shell' },
      el('h1', { id: 'palette-title', className: 'visually-hidden', textContent: 'Quick Access Command Palette' }),
      el('div', { className: 'palette-search-row' }, icon('search', 'ico ico-sm'), input),
      tabsWrap,
      resultsList,
      el(
        'div',
        { className: 'palette-footer muted' },
        el('span', null, el('kbd', null, '↑ ↓'), ' Navigate'),
        el('span', null, el('kbd', null, 'Enter'), ' Open'),
        el('span', null, el('kbd', null, '>'), ' Commands'),
        el('span', null, el('kbd', null, '2fa:'), ' Quick 2FA'),
        el('span', null, el('kbd', null, 'Esc'), ' Close')
      )
    )
  );

  function open(initialMode = 'all') {
    activeTab = initialMode;
    input.value = '';
    activeIndex = 0;
    refresh();
    if (!dialog.open) dialog.showModal();
    requestAnimationFrame(() => input.focus());
  }

  function close() {
    if (dialog.open) dialog.close();
    onClose?.();
  }

  dialog.addEventListener('close', () => {
    onClose?.();
  });

  return { open, close, refresh };
}
