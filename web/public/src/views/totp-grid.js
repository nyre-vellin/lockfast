import { clear, el, mount } from '../dom.js';
import {
  computeTotpRemaining,
  createSquircleAvatar,
  createTotpSvgRing,
  formatTotpCode,
  totpUrgencyLevel,
} from '../format.js';
import { icon } from '../icons.js';
import { entryKey } from '../state.js';

export function flashTotpCardCopied(cardEl) {
  if (!cardEl) return;
  const badge = cardEl.querySelector('.totp-card-copied');
  if (!badge) return;
  badge.hidden = false;
  setTimeout(() => {
    badge.hidden = true;
  }, 1500);
}

export function updateTotpGridTimers(gridContainer, items) {
  if (!gridContainer || !items?.length) return;
  const nowMs = Date.now();
  const byId = new Map(items.map((it) => [entryKey(it), it]));

  for (const card of gridContainer.querySelectorAll('.totp-card')) {
    const item = byId.get(card.dataset.key || card.dataset.id);
    if (!item) continue;
    const period = Math.max(15, Number(item.totpPeriodSec || 30));
    const rem = computeTotpRemaining(period, nowMs);
    const urgency = totpUrgencyLevel(rem, period);
    const numEl = card.querySelector('.totp-card-sec');
    if (numEl) numEl.textContent = `${rem}s`;
    const arc = card.querySelector('.totp-ring-progress');
    if (arc) {
      const r = parseFloat(arc.getAttribute('r') || '12');
      const circ = 2 * Math.PI * r;
      arc.style.strokeDashoffset = (circ * (1 - rem / period)).toFixed(2);
      arc.classList.remove('urgency-ok', 'urgency-warn', 'urgency-critical');
      arc.classList.add(`urgency-${urgency}`);
    }
    const copyBtn = card.querySelector('.totp-card-copy-area');
    if (copyBtn) {
      copyBtn.setAttribute('aria-label', `${item.title}, code ${formatTotpCode(item.totpCode)}, ${rem} seconds remaining. Click to copy.`);
    }
  }
}

export function renderTotpGridView({ container, items, searchQuery, onFilterInput, handlers }) {
  const cleanSearch = (searchQuery || '').trim().toLowerCase();
  const visible = cleanSearch
    ? items.filter(
        (it) =>
          (it.title || '').toLowerCase().includes(cleanSearch) ||
          (it.username || '').toLowerCase().includes(cleanSearch) ||
          (it.folder || '').toLowerCase().includes(cleanSearch)
      )
    : items;

  const searchInput = el('input', {
    type: 'search',
    id: 'totp-view-search',
    className: 'totp-filter-input',
    value: searchQuery || '',
    placeholder: 'Filter authenticator codes…',
    'aria-label': 'Filter 2FA codes',
    onInput: (e) => onFilterInput?.(e.target.value),
  });

  const header = el(
    'header',
    { className: 'dash-header' },
    el(
      'div',
      null,
      el('h1', { id: 'totp-view-heading', className: 'dash-title', textContent: '2FA Verification Codes' }),
      el('p', {
        className: 'muted',
        textContent: 'Live RFC 6238 tokens across 30s and custom periods. Click any card to copy.',
      })
    ),
    el(
      'div',
      { className: 'totp-header-actions' },
      searchInput,
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: handlers.onRefresh,
        },
        'Refresh'
      )
    )
  );

  if (visible.length === 0) {
    clear(container);
    mount(
      container,
      header,
      el(
        'div',
        { className: 'empty-list-card dash-empty' },
        icon('clock', 'ico'),
        el('h3', { textContent: cleanSearch ? 'No matching 2FA codes' : 'No 2FA secrets stored yet' }),
        el('p', {
          className: 'muted',
          textContent: cleanSearch
            ? `No TOTP items match "${searchQuery}".`
            : 'Add a TOTP secret or otpauth:// URI to any vault item to track live codes here.',
        }),
        cleanSearch
          ? el(
              'button',
              { type: 'button', className: 'btn btn-secondary btn-sm', onClick: handlers.onClearSearch },
              'Show All Codes'
            )
          : null
      )
    );
    return { grid: null };
  }

  const nowMs = Date.now();
  const cards = visible.map((item) => {
    const period = Math.max(15, Number(item.totpPeriodSec || 30));
    const rem = computeTotpRemaining(period, nowMs);
    const urgency = totpUrgencyLevel(rem, period);
    const formattedCode = formatTotpCode(item.totpCode);
    const k = entryKey(item);
    const cardEl = el('div', {
      className: 'totp-card',
      dataset: { key: k, id: String(item.id), vaultUuid: item.vaultUuid || '' },
    });

    const copyBtn = el(
      'button',
      {
        type: 'button',
        className: 'totp-card-copy-area',
        'aria-label': `${item.title}, code ${formattedCode}, ${rem} seconds remaining. Click to copy.`,
        onClick: () => handlers.onCopyCode(item.id, cardEl, item),
      },
      el(
        'div',
        { className: 'totp-card-top' },
        createSquircleAvatar({ entry: item }),
        el(
          'div',
          { className: 'totp-card-meta' },
          el('div', { className: 'totp-card-title', textContent: item.title || 'Untitled' }),
          el('div', { className: 'totp-card-sub', textContent: item.username || item.folder || 'Authenticator' })
        ),
        el(
          'div',
          { className: 'totp-ring-wrap' },
          createTotpSvgRing({ remaining: rem, period, size: 32, strokeWidth: 2.8, urgency }),
          el('span', { className: 'totp-card-sec', textContent: `${rem}s` })
        )
      ),
      el(
        'div',
        { className: 'totp-card-code-row' },
        el('span', { className: 'totp-card-code mono-text', textContent: formattedCode }),
        el('span', { className: 'totp-card-copied', hidden: true, textContent: 'Copied' })
      )
    );

    const footRow = el(
      'div',
      { className: 'totp-card-foot' },
      el('span', { className: 'muted', textContent: `${item.totpDigits || 6}-digit · ${period}s` }),
      el(
        'div',
        { className: 'totp-card-foot-btns' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn-text-xs',
            onClick: () => handlers.onInspectItem(item),
          },
          'Inspect'
        )
      )
    );

    cardEl.append(copyBtn, footRow);
    return cardEl;
  });

  const grid = el('div', { className: 'totp-cards-grid' }, ...cards);
  clear(container);
  mount(container, header, grid);
  return { grid };
}
