import { el, clear, mount } from '../dom.js';
import { inlineSvgIcon, extractHost } from '../icons.js';
import {
  createSquircleAvatar,
  createTotpSvgRing,
  totpUrgencyLevel,
  formatTotpCode,
} from '../format.js';

const copyFeedbackTimers = new WeakMap();

export function flashTotpCardCopied(cardEl) {
  if (!cardEl) return;
  clearTimeout(copyFeedbackTimers.get(cardEl));
  cardEl.dataset.copied = 'true';
  copyFeedbackTimers.set(
    cardEl,
    setTimeout(() => {
      delete cardEl.dataset.copied;
    }, 1600),
  );
}

export function updateTotpGridTimers(gridContainer, items) {
  if (!gridContainer || !Array.isArray(items)) return;
  const byId = new Map(items.map((x) => [x.id, x]));
  for (const card of gridContainer.querySelectorAll('.totp-card')) {
    const item = byId.get(Number(card.dataset.id));
    if (!item) continue;
    const rem = Math.max(0, Math.min(30, Number(item.totpRemainingSec || 0)));
    const urgency = totpUrgencyLevel(rem);
    const circ = Number(card.dataset.circ || (2 * Math.PI * 10));
    const offset = (circ * (1 - rem / 30)).toFixed(2);

    const arc = card.querySelector('.totp-svg-arc');
    const remEl = card.querySelector('.totp-rem-sec');
    const timerEl = card.querySelector('.totp-timer-pill');
    const codeEl = card.querySelector('.totp-code');
    if (arc) arc.style.setProperty('stroke-dashoffset', offset);
    if (remEl) remEl.textContent = `${rem}s`;
    if (timerEl) timerEl.dataset.urgency = urgency;
    if (codeEl) {
      codeEl.dataset.urgency = urgency;
      codeEl.dataset.expiring = rem < 5 ? 'true' : 'false';
    }
  }
}

export function renderTotpGridView({
  container,
  items,
  entryMetaMap,
  searchQuery,
  handlers,
}) {
  if (!container) return;

  const q = (searchQuery || '').trim().toLowerCase();
  const filtered = (items || []).filter((item) => {
    if (!q) return true;
    const meta = entryMetaMap?.get(item.id);
    const folder = meta?.folder || item.folder || '';
    const collection = meta?.collection || item.collection || '';
    return (
      (item.title || '').toLowerCase().includes(q) ||
      (item.username || '').toLowerCase().includes(q) ||
      (item.url || '').toLowerCase().includes(q) ||
      folder.toLowerCase().includes(q) ||
      collection.toLowerCase().includes(q)
    );
  });

  const subText = q
    ? `Showing ${filtered.length} of ${items.length} authenticator codes`
    : `${items.length} live RFC 6238 authenticator${items.length === 1 ? '' : 's'}`;

  const header = el(
    'header',
    { className: 'dashboard-header' },
    el(
      'div',
      null,
      el('h1', { id: 'totp-view-heading' }, '2FA Codes'),
      el('p', { id: 'totp-view-sub', className: 'muted' }, subText),
    ),
    el(
      'button',
      {
        type: 'button',
        id: 'totp-refresh-btn',
        className: 'btn btn-secondary btn-sm',
        onClick: handlers.onRefresh,
      },
      inlineSvgIcon('refresh', 'ico ico-xs'),
      el('span', null, 'Refresh'),
    ),
  );

  let gridContent;
  if (items.length === 0) {
    gridContent = el(
      'div',
      { className: 'totp-empty-box' },
      el('p', { className: 'list-empty-title' }, 'No 2FA secrets configured yet'),
      el('p', { className: 'list-empty-copy' }, 'Add a TOTP secret or otpauth:// URI to any login to generate live codes here.'),
    );
  } else if (filtered.length === 0) {
    gridContent = el(
      'div',
      { className: 'totp-empty-box' },
      el('p', { className: 'list-empty-title' }, 'No matching 2FA codes'),
      el('p', { className: 'list-empty-copy' }, `No authenticators match “${(searchQuery || '').trim()}”.`),
      el(
        'button',
        { type: 'button', className: 'btn btn-secondary btn-sm', onClick: handlers.onClearSearch },
        'Clear search',
      ),
    );
  } else {
    gridContent = filtered.map((item) => {
      const av = createSquircleAvatar({ entry: item });
      const rem = Math.max(0, Math.min(30, Number(item.totpRemainingSec || 30)));
      const urgency = totpUrgencyLevel(rem);
      const { svg, circ } = createTotpSvgRing({ size: 24, radius: 10, strokeWidth: 2.3, rem });

      let cardEl = null;
      const copyBtn = el(
        'button',
        {
          type: 'button',
          className: 'totp-card-copy-trigger',
          ariaLabel: `Copy 2FA code for ${item.title || `#${item.id}`}`,
          onClick: () => handlers.onCopyCode(item.id, cardEl),
        },
        el(
          'code',
          {
            className: 'totp-code mono-text',
            dataset: { urgency, expiring: rem < 5 ? 'true' : 'false' },
          },
          formatTotpCode(item.totpCode),
        ),
        el('span', { className: 'totp-copied-badge', role: 'status' }, 'Copied'),
      );

      const inspectBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn-icon btn-totp-inspect',
          ariaLabel: `Open ${item.title || `#${item.id}`} in inspector`,
          title: 'Open in inspector',
          onClick: (ev) => {
            ev.stopPropagation();
            handlers.onInspectItem(item.id);
          },
        },
        inlineSvgIcon('external', 'ico ico-xs'),
      );

      cardEl = el(
        'article',
        {
          className: 'totp-card',
          dataset: { id: String(item.id), circ: String(circ) },
        },
        el(
          'div',
          { className: 'totp-card-head' },
          av,
          el(
            'div',
            { className: 'entry-text-col' },
            el('strong', { className: 'entry-title' }, item.title || `#${item.id}`),
            el(
              'span',
              { className: 'entry-subtitle' },
              item.username || extractHost(item.url) || 'Authenticator',
            ),
          ),
          inspectBtn,
        ),
        el(
          'div',
          { className: 'totp-card-body' },
          copyBtn,
          el(
            'div',
            { className: 'totp-timer-pill', dataset: { urgency }, title: 'Seconds remaining' },
            svg,
            el('span', { className: 'totp-rem-sec' }, `${rem}s`),
          ),
        ),
      );

      return cardEl;
    });
  }

  const grid = el(
    'div',
    { id: 'totp-grid', className: 'totp-cards-grid' },
    ...(Array.isArray(gridContent) ? gridContent : [gridContent]),
  );

  clear(container);
  mount(container, header, grid);
}
