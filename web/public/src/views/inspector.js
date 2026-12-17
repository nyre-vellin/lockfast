import { el, svgEl, clear, mount } from '../dom.js';
import { getSquircleAvatarData, safeHttpUrl, isInsecureHttp, inlineSvgIcon } from '../icons.js';
import { classifyEntry, formatTotpCode } from '../format.js';

const TOTP_RING_RADIUS = 9.5;
const TOTP_RING_CIRC = 2 * Math.PI * TOTP_RING_RADIUS;

function buildHeroStarIcon(isFavorite) {
  return svgEl(
    'svg',
    {
      className: 'ico ico-sm',
      viewBox: '0 0 24 24',
      fill: isFavorite ? 'currentColor' : 'none',
      stroke: 'currentColor',
      'stroke-width': '1.8',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
    },
    svgEl('path', {
      d: 'm12 3.2 2.7 5.5 6 .9-4.3 4.2 1 6-5.4-2.8-5.4 2.8 1-6-4.3-4.2 6-.9L12 3.2Z',
    }),
  );
}

function buildInspectorSquircle(entry) {
  const kind = classifyEntry(entry);
  if (kind === 'passkey') {
    return el(
      'div',
      {
        id: 'insp-avatar',
        className: 'item-avatar item-avatar-hero item-avatar-glyph',
        dataset: { kind: 'passkey' },
        ariaHidden: 'true',
      },
      inlineSvgIcon('passkey', 'ico'),
    );
  }
  if (kind === 'note') {
    return el(
      'div',
      {
        id: 'insp-avatar',
        className: 'item-avatar item-avatar-hero item-avatar-glyph',
        dataset: { kind: 'note' },
        ariaHidden: 'true',
      },
      inlineSvgIcon('note', 'ico'),
    );
  }
  const av = getSquircleAvatarData(entry.title, entry.url);
  return el(
    'div',
    {
      id: 'insp-avatar',
      className: 'item-avatar item-avatar-hero',
      dataset: { kind: 'login' },
      ariaHidden: 'true',
      style: {
        '--av-c1': av.c1,
        '--av-c2': av.c2,
        '--av-pastel-bg': av.pastelBg,
        '--av-pastel-fg': av.pastelFg,
      },
    },
    av.initials,
  );
}

function buildTotpRingSvg(rem) {
  const frac = Math.max(0, Math.min(1, Number(rem || 0) / 30));
  const offset = (TOTP_RING_CIRC * (1 - frac)).toFixed(2);
  const arc = svgEl('circle', {
    id: 'insp-totp-arc',
    className: 'totp-svg-arc',
    cx: '12',
    cy: '12',
    r: String(TOTP_RING_RADIUS),
    fill: 'none',
    'stroke-width': '2.4',
    'stroke-linecap': 'round',
    'stroke-dasharray': TOTP_RING_CIRC.toFixed(2),
    'stroke-dashoffset': offset,
  });
  const svg = svgEl(
    'svg',
    {
      id: 'insp-totp-svg',
      className: 'totp-svg-ring',
      viewBox: '0 0 24 24',
      width: '22',
      height: '22',
      'aria-hidden': 'true',
    },
    svgEl('circle', {
      className: 'totp-svg-track',
      cx: '12',
      cy: '12',
      r: String(TOTP_RING_RADIUS),
      fill: 'none',
      'stroke-width': '2.4',
    }),
    arc,
  );
  return { svg, arc };
}

function buildCopyWrap(btn) {
  return el(
    'span',
    { className: 'copy-wrap' },
    btn,
    el('span', { className: 'copy-tip', role: 'status' }),
  );
}

export function totpUrgencyLevel(rem) {
  if (rem < 5) return 'danger';
  if (rem < 10) return 'warning';
  return 'normal';
}

export function updateTotpCountdownUI(refs, rem) {
  if (!refs) return;
  const sec = Math.max(0, Math.min(30, Number(rem || 0)));
  const urgency = totpUrgencyLevel(sec);
  const frac = sec / 30;
  const offset = (TOTP_RING_CIRC * (1 - frac)).toFixed(2);

  if (refs.totpCode) {
    refs.totpCode.dataset.urgency = urgency;
    refs.totpCode.dataset.expiring = sec < 5 ? 'true' : 'false';
  }
  if (refs.totpTimer) {
    refs.totpTimer.dataset.urgency = urgency;
  }
  if (refs.totpRem) {
    refs.totpRem.textContent = `${sec}s`;
  }
  if (refs.totpArc) {
    refs.totpArc.style.setProperty('stroke-dashoffset', offset);
  }
  if (refs.totpA11y) {
    refs.totpA11y.value = sec;
    refs.totpA11y.setAttribute('aria-valuetext', `${sec} seconds remaining`);
  }
}

export function updateInspectorFavoriteUI(refs, isFavorite) {
  if (!refs?.favBtn) return;
  refs.favBtn.setAttribute('aria-pressed', isFavorite ? 'true' : 'false');
  const label = isFavorite ? 'Remove from favorites' : 'Add to favorites';
  refs.favBtn.setAttribute('aria-label', label);
  refs.favBtn.title = label;
  refs.favBtn.replaceChildren(buildHeroStarIcon(isFavorite));
}

export function renderEmptyInspector(container) {
  if (!container) return;
  clear(container);
  mount(
    container,
    el('div', { className: 'empty-emblem', ariaHidden: 'true' }, inlineSvgIcon('vault', 'ico ico-xl')),
    el('h2', null, 'Select an item to inspect'),
    el(
      'p',
      { className: 'muted' },
      'Select an item or press ',
      el('kbd', null, 'Ctrl+K'),
      ' to jump anywhere, ',
      el('kbd', null, 'j'),
      '/',
      el('kbd', null, 'k'),
      ' to navigate, or ',
      el('kbd', null, 'a'),
      ' to create.',
    ),
  );
}

function buildPasskeyFields(pk) {
  return [
    ['Relying Party (rpId)', pk.rpName ? `${pk.rpName} · ${pk.rpId || '—'}` : (pk.rpId || '—')],
    ['User Name', pk.userName || pk.userDisplayName || pk.userHandle || '—'],
    ['Key Algorithm', pk.keyAlgorithm || pk.keyType || '—'],
    ['Key Curve', pk.keyCurve || '—'],
    ['Discoverable', pk.discoverable || '—'],
    ['Credential ID', pk.credentialId || '—'],
    ['Created', pk.creationDate || '—'],
  ];
}

export function renderInspectorView({
  container,
  entry,
  isFavorite,
  modifiedAt,
  handlers,
}) {
  if (!container || !entry) return null;

  const entryKind = classifyEntry(entry);
  const kindLabel = entryKind === 'passkey'
    ? 'Passkey'
    : entryKind === 'note'
      ? 'Secure Note'
      : entry.hasPasskey
        ? 'Login · Passkey'
        : 'Login';

  const backBtn = el(
    'button',
    {
      type: 'button',
      id: 'insp-back-btn',
      className: 'btn btn-ghost btn-sm detail-back-btn',
      onClick: handlers.onBackMobile,
    },
    inlineSvgIcon('chevron-left', 'ico ico-sm'),
    el('span', null, 'Items'),
  );

  const editBtn = el(
    'button',
    {
      type: 'button',
      id: 'edit-entry-btn',
      className: 'btn btn-secondary btn-sm',
      onClick: handlers.onEdit,
    },
    inlineSvgIcon('edit', 'ico ico-xs'),
    el('span', null, 'Edit'),
    el('kbd', null, 'e'),
  );

  const favBtn = el(
    'button',
    {
      type: 'button',
      id: 'toggle-favorite-btn',
      className: 'btn-icon btn-star-toggle',
      ariaPressed: isFavorite ? 'true' : 'false',
      ariaLabel: isFavorite ? 'Remove from favorites' : 'Add to favorites',
      title: isFavorite ? 'Remove from favorites' : 'Add to favorites',
      onClick: handlers.onToggleFavorite,
    },
    buildHeroStarIcon(isFavorite),
  );

  const moreBtn = el(
    'button',
    {
      type: 'button',
      id: 'insp-more-btn',
      className: 'btn-icon btn-more-toggle',
      popovertarget: 'insp-more-menu',
      ariaLabel: 'More item actions',
      ariaExpanded: 'false',
      title: 'More actions',
    },
    inlineSvgIcon('more', 'ico ico-sm'),
  );

  const closeMenuAndRun = (fn) => () => {
    if (typeof moreMenu.hidePopover === 'function') moreMenu.hidePopover();
    fn();
  };

  const moreMenu = el(
    'div',
    {
      id: 'insp-more-menu',
      className: 'insp-more-menu',
      popover: 'auto',
      onToggle: (e) => {
        moreBtn.setAttribute('aria-expanded', e.newState === 'open' ? 'true' : 'false');
      },
    },
    el(
      'button',
      {
        type: 'button',
        id: 'duplicate-entry-btn',
        className: 'more-menu-option',
        onClick: closeMenuAndRun(handlers.onDuplicate),
      },
      inlineSvgIcon('plus', 'ico ico-xs'),
      el('span', null, 'Duplicate Item'),
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'more-menu-option',
        disabled: !entry.username,
        onClick: closeMenuAndRun(() => handlers.onCopyField('username', null)),
      },
      inlineSvgIcon('copy', 'ico ico-xs'),
      el('span', null, 'Copy Username'),
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'more-menu-option',
        disabled: !entry.hasPassword,
        onClick: closeMenuAndRun(() => handlers.onCopyField('password', null)),
      },
      inlineSvgIcon('copy', 'ico ico-xs'),
      el('span', null, 'Copy Password'),
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'more-menu-option',
        disabled: !entry.hasPassword,
        onClick: closeMenuAndRun(handlers.onLargeType),
      },
      inlineSvgIcon('expand', 'ico ico-xs'),
      el('span', null, 'Show Large Type'),
    ),
    el('hr', { className: 'menu-divider' }),
    el(
      'button',
      {
        type: 'button',
        id: 'delete-entry-btn',
        className: 'more-menu-option is-danger',
        onClick: closeMenuAndRun(handlers.onDelete),
      },
      inlineSvgIcon('trash', 'ico ico-xs'),
      el('span', null, 'Delete Item'),
    ),
  );

  const stickyBar = el(
    'header',
    { className: 'detail-sticky-bar' },
    el('div', { className: 'detail-sticky-left' }, backBtn),
    el('div', { className: 'detail-sticky-actions' }, editBtn, favBtn, moreBtn, moreMenu),
  );

  const tagPills = [
    el('span', { className: 'tag-pill tag-kind' }, kindLabel),
    entry.folder
      ? el(
          'button',
          {
            type: 'button',
            className: 'tag-pill tag-pill-btn',
            onClick: () => handlers.onFilterView(`folder:${entry.folder}`),
          },
          entry.folder,
        )
      : null,
    entry.collection
      ? el(
          'button',
          {
            type: 'button',
            className: 'tag-pill tag-pill-btn',
            onClick: () => handlers.onFilterView(`col:${entry.collection}`),
          },
          entry.collection,
        )
      : null,
  ];

  const hero = el(
    'header',
    { className: 'inspector-hero' },
    el(
      'div',
      { className: 'hero-identity' },
      buildInspectorSquircle(entry),
      el(
        'div',
        { className: 'hero-titles' },
        el(
          'div',
          { className: 'hero-title-row' },
          el('h1', { id: 'insp-title' }, entry.title || `#${entry.id}`),
          el('span', { id: 'insp-id', className: 'id-chip' }, `#${entry.id}`),
        ),
        el('div', { id: 'insp-tags', className: 'tags-row' }, ...tagPills),
      ),
    ),
  );

  // Card 1: Credentials
  const copyUserBtn = el(
    'button',
    {
      type: 'button',
      id: 'copy-user-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      disabled: !entry.username,
      onClick: () => handlers.onCopyField('username', copyUserBtn),
    },
    inlineSvgIcon('copy', 'ico ico-xs'),
    el('span', null, 'Copy'),
    el('kbd', null, 'u'),
  );

  const usernameRow = el(
    'div',
    { className: 'insp-field-row' },
    el(
      'div',
      { className: 'field-row-meta' },
      el('span', { className: 'field-label' }, 'Username'),
      el(
        'span',
        {
          id: 'insp-username',
          className: 'field-value mono-text',
          dataset: { empty: entry.username ? 'false' : 'true' },
        },
        entry.username || '—',
      ),
    ),
    el('div', { className: 'field-row-actions' }, buildCopyWrap(copyUserBtn)),
  );

  let strengthBadge = null;
  let strengthMeter = null;
  if (entry.hasPassword && entry.strengthTier && entry.strengthTier !== 'empty') {
    const label = entry.strengthTier.charAt(0).toUpperCase() + entry.strengthTier.slice(1);
    strengthBadge = el(
      'span',
      {
        id: 'insp-strength-badge',
        className: 'strength-pill',
        dataset: { tier: entry.strengthTier },
      },
      `${label} · ${entry.entropyBits} bits`,
    );
    const barColor =
      entry.strengthTier === 'strong'
        ? 'var(--ok)'
        : entry.strengthTier === 'good'
          ? 'var(--accent)'
          : entry.strengthTier === 'fair'
            ? 'var(--warning)'
            : 'var(--danger)';
    const barPct = Math.max(8, Math.min(100, Number(entry.strengthScore || 50)));
    strengthMeter = el(
      'div',
      { className: 'strength-meter strength-meter-compact', ariaHidden: 'true' },
      el('div', {
        className: 'strength-bar',
        style: { '--pw-pct': `${barPct}%`, '--pw-bar-color': barColor },
      }),
    );
  }

  const maskedPwText = entry.hasPassword
    ? `${'•'.repeat(Math.min(18, Math.max(8, entry.passwordLen || 12)))} (${entry.passwordLen} chars)`
    : '— (not set)';
  const inspPassword = el(
    'div',
    {
      id: 'insp-password',
      className: 'pw-display mono-text',
      dataset: { revealed: '0', empty: entry.hasPassword ? 'false' : 'true' },
    },
    maskedPwText,
  );

  const revealPwBtn = el(
    'button',
    {
      type: 'button',
      id: 'reveal-pw-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      ariaPressed: 'false',
      disabled: !entry.hasPassword,
      onClick: handlers.onToggleRevealPw,
    },
    inlineSvgIcon('eye', 'ico ico-xs'),
    el('span', null, 'Reveal'),
    el('kbd', null, 'r'),
  );

  const largeTypeBtn = el(
    'button',
    {
      type: 'button',
      id: 'large-type-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      title: 'Show in Large Type (v)',
      disabled: !entry.hasPassword,
      onClick: handlers.onLargeType,
    },
    inlineSvgIcon('expand', 'ico ico-xs'),
    el('span', null, 'Large Type'),
    el('kbd', null, 'v'),
  );

  const copyPwBtn = el(
    'button',
    {
      type: 'button',
      id: 'copy-pw-btn',
      className: 'btn btn-primary btn-xs action-pill',
      disabled: !entry.hasPassword,
      onClick: () => handlers.onCopyField('password', copyPwBtn),
    },
    inlineSvgIcon('copy', 'ico ico-xs'),
    el('span', null, 'Copy'),
    el('kbd', null, 'y'),
  );

  const passwordRow = el(
    'div',
    { className: 'insp-field-row', dataset: { field: 'password' } },
    el(
      'div',
      { className: 'field-row-meta' },
      el(
        'div',
        { className: 'field-label-bar' },
        el('span', { className: 'field-label' }, 'Password'),
        strengthBadge,
      ),
      inspPassword,
      strengthMeter,
    ),
    el(
      'div',
      { className: 'field-row-actions' },
      revealPwBtn,
      largeTypeBtn,
      buildCopyWrap(copyPwBtn),
    ),
  );

  const initialRem = Number(entry.totpRemainingSec || 30);
  const { svg: totpSvg, arc: totpArc } = buildTotpRingSvg(initialRem);
  const totpA11y = el('progress', {
    id: 'insp-totp-a11y',
    className: 'visually-hidden',
    max: '30',
    value: String(initialRem),
    ariaLabel: 'One-Time Password seconds remaining',
  });
  const totpCode = el(
    'code',
    { id: 'insp-totp-code', className: 'totp-code mono-text' },
    formatTotpCode(entry.totpCode),
  );
  const totpRem = el('span', { id: 'insp-totp-rem', className: 'totp-rem-sec' }, `${initialRem}s`);
  const totpTimer = el(
    'div',
    { className: 'totp-timer-pill', dataset: { urgency: totpUrgencyLevel(initialRem) }, title: 'Seconds remaining' },
    totpA11y,
    totpSvg,
    totpRem,
  );
  const totpSecret = el('code', { id: 'insp-totp-secret', className: 'secret-inline', hidden: true });
  const revealTotpBtn = el(
    'button',
    {
      type: 'button',
      id: 'reveal-totp-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      ariaPressed: 'false',
      onClick: handlers.onToggleTotpSecret,
    },
    el('span', null, 'Secret'),
  );
  const copyTotpBtn = el(
    'button',
    {
      type: 'button',
      id: 'copy-totp-btn',
      className: 'btn btn-secondary btn-xs action-pill',
      onClick: () => handlers.onCopyField('totp', copyTotpBtn),
    },
    inlineSvgIcon('copy', 'ico ico-xs'),
    el('span', null, 'Copy'),
    el('kbd', null, 't'),
  );

  const totpRow = el(
    'div',
    { id: 'insp-totp-row', className: 'insp-field-row', hidden: !entry.hasTotp },
    el(
      'div',
      { className: 'field-row-meta' },
      el('span', { className: 'field-label' }, 'One-Time Password'),
      el('div', { className: 'totp-inline' }, totpCode, totpTimer),
      totpSecret,
    ),
    el('div', { className: 'field-row-actions' }, revealTotpBtn, buildCopyWrap(copyTotpBtn)),
  );

  const credsCard = el(
    'section',
    { className: 'detail-card detail-card-grouped', ariaLabelledby: 'card-creds-heading' },
    el('h2', { id: 'card-creds-heading', className: 'card-section-title' }, 'Credentials'),
    usernameRow,
    passwordRow,
    totpRow,
  );

  // Card 2: Websites & Passkeys
  const parsedUrl = safeHttpUrl(entry.url);
  let urlBadge = null;
  let urlSlotChild = null;
  let openUrlBtn = null;
  if (parsedUrl) {
    const isHttp = isInsecureHttp(parsedUrl);
    urlBadge = el(
      'span',
      { id: 'insp-url-security', className: 'url-sec-badge', dataset: { sec: isHttp ? 'http' : 'https' } },
      isHttp ? 'HTTP (Unencrypted)' : 'HTTPS',
    );
    urlSlotChild = el(
      'a',
      { href: parsedUrl.toString(), target: '_blank', rel: 'noopener noreferrer' },
      entry.url,
    );
    openUrlBtn = el(
      'a',
      {
        id: 'open-url-btn',
        className: 'btn btn-subtle btn-xs action-pill',
        href: parsedUrl.toString(),
        target: '_blank',
        rel: 'noopener noreferrer',
      },
      inlineSvgIcon('external', 'ico ico-xs'),
      el('span', null, 'Open'),
    );
  } else {
    urlSlotChild = el(
      'span',
      { className: entry.url ? 'mono-text field-value' : 'field-value', dataset: { empty: entry.url ? 'false' : 'true' } },
      entry.url || '—',
    );
  }

  const copyUrlBtn = el(
    'button',
    {
      type: 'button',
      id: 'copy-url-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      hidden: !entry.url,
      onClick: () => handlers.onCopyUrl(copyUrlBtn),
    },
    inlineSvgIcon('copy', 'ico ico-xs'),
    el('span', null, 'Copy'),
  );

  const websiteRow = el(
    'div',
    { className: 'insp-field-row' },
    el(
      'div',
      { className: 'field-row-meta' },
      el('div', { className: 'field-label-bar' }, el('span', { className: 'field-label' }, 'Website'), urlBadge),
      el('div', { id: 'insp-url-slot', className: 'url-slot' }, urlSlotChild),
    ),
    el('div', { className: 'field-row-actions' }, openUrlBtn, entry.url ? buildCopyWrap(copyUrlBtn) : null),
  );

  const hasPasskey = Boolean(entry.hasPasskey && entry.passkey);
  const passkeySection = hasPasskey
    ? el(
        'div',
        { id: 'insp-passkey-card', className: 'insp-passkey-section' },
        el('div', { className: 'field-label-bar' }, el('span', { className: 'field-label' }, 'Passkey (FIDO2 / WebAuthn)')),
        el(
          'dl',
          { id: 'insp-passkey-grid', className: 'pk-grid' },
          ...buildPasskeyFields(entry.passkey).map(([lbl, val]) =>
            el('div', { className: 'pk-item' }, el('dt', null, lbl), el('dd', null, val)),
          ),
        ),
      )
    : null;

  const webPasskeysCard = el(
    'section',
    { className: 'detail-card detail-card-grouped', ariaLabelledby: 'card-web-heading' },
    el('h2', { id: 'card-web-heading', className: 'card-section-title' }, hasPasskey ? 'Websites & Passkeys' : 'Website'),
    websiteRow,
    passkeySection,
  );

  // Card 3: Notes & Metadata
  const inspNotes = el(
    'p',
    { id: 'insp-notes', className: 'notes-display', dataset: { revealed: '0' } },
    '•••••••• (hidden)',
  );
  const revealNotesBtn = el(
    'button',
    {
      type: 'button',
      id: 'reveal-notes-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      ariaPressed: 'false',
      onClick: handlers.onToggleNotes,
    },
    inlineSvgIcon('eye', 'ico ico-xs'),
    el('span', null, 'Reveal'),
  );
  const copyNotesBtn = el(
    'button',
    {
      type: 'button',
      id: 'copy-notes-btn',
      className: 'btn btn-subtle btn-xs action-pill',
      onClick: () => handlers.onCopyField('notes', copyNotesBtn),
    },
    inlineSvgIcon('copy', 'ico ico-xs'),
    el('span', null, 'Copy'),
  );

  const notesRow = entry.hasNotes
    ? el(
        'div',
        { id: 'insp-notes-card', className: 'insp-field-row', dataset: { field: 'notes' } },
        el(
          'div',
          { className: 'field-row-meta' },
          el('span', { className: 'field-label' }, 'Notes'),
          inspNotes,
        ),
        el('div', { className: 'field-row-actions' }, revealNotesBtn, buildCopyWrap(copyNotesBtn)),
      )
    : null;

  const orgRow = el(
    'div',
    { className: 'field-row-split insp-org-split' },
    el(
      'div',
      { className: 'meta-cell' },
      el('span', { className: 'field-label' }, 'Folder'),
      el('span', { id: 'insp-folder', className: entry.folder ? 'meta-value' : 'meta-value muted' }, entry.folder || '—'),
    ),
    el(
      'div',
      { className: 'meta-cell' },
      el('span', { className: 'field-label' }, 'Collection'),
      el('span', { id: 'insp-collection', className: entry.collection ? 'meta-value' : 'meta-value muted' }, entry.collection || '—'),
    ),
  );

  const notesMetaCard = el(
    'section',
    { className: 'detail-card detail-card-grouped', ariaLabelledby: 'card-meta-heading' },
    el('h2', { id: 'card-meta-heading', className: 'card-section-title' }, entry.hasNotes ? 'Notes & Details' : 'Details'),
    notesRow,
    orgRow,
  );

  const createdStr = entry.createdAt ? `Added ${entry.createdAt} UTC` : `Entry #${entry.id}`;
  const modStr = modifiedAt ? ` · Edited ${new Date(modifiedAt).toLocaleDateString()}` : '';
  const metaFooter = el(
    'footer',
    { className: 'inspector-meta-footer' },
    el('span', { id: 'insp-created' }, `${createdStr}${modStr}`),
    el('span', null, 'XChaCha20-Poly1305 · Per-Entry UUID AAD'),
  );

  const body = el(
    'div',
    { className: 'detail-canvas-body' },
    hero,
    el('div', { className: 'detail-cards' }, credsCard, webPasskeysCard, notesMetaCard, metaFooter),
  );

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
    favBtn,
  };

  if (entry.hasTotp) {
    updateTotpCountdownUI(refs, initialRem);
  }

  return refs;
}
