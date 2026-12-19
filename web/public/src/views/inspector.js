import { clear, el, mount, positionAnchoredPopover } from '../dom.js';
import { getCategoryMeta, inferEntryType } from '../categories.js';
import {
  classifyEntry,
  computeTotpRemaining,
  createSquircleAvatar,
  createTotpSvgRing,
  formatRelativeDate,
  formatTotpCode,
  renderColoredPassword,
  totpUrgencyLevel,
} from '../format.js';
import { icon, inlineSvgIcon, isInsecureHttp, safeHttpUrl } from '../icons.js';

function buildCopyBtn({ id = null, title, label = 'Copy', onClick }) {
  return el(
    'button',
    {
      type: 'button',
      id,
      className: 'btn-icon btn-xs',
      title,
      'aria-label': title,
      onClick,
    },
    icon('copy', 'ico ico-xs'),
    label ? el('span', { className: 'btn-label-inline', textContent: label }) : null
  );
}

function buildFieldRow({
  label,
  valueEl,
  subEl = null,
  actions = [],
  className = '',
  clickableCopy = null,
}) {
  return el(
    'div',
    { className: `field-card ${className}`.trim() },
    el(
      'div',
      { className: 'field-card-head' },
      el('span', { className: 'field-card-label', textContent: label }),
      actions.length > 0 ? el('div', { className: 'field-card-actions' }, ...actions) : null
    ),
    clickableCopy
      ? el(
          'button',
          {
            type: 'button',
            className: 'field-click-copy',
            title: `Click to copy ${label.toLowerCase()}`,
            onClick: (e) => clickableCopy(e.currentTarget),
          },
          el('div', { className: 'field-card-val' }, valueEl)
        )
      : el('div', { className: 'field-card-val' }, valueEl),
    subEl ? el('div', { className: 'field-card-sub' }, subEl) : null
  );
}

export function updateTotpCountdownUI(refs, rem, period = null) {
  if (!refs || !refs.totpCountdownEl) return;
  const p = Math.max(15, Number(period || refs.totpPeriod || 30));
  const val = Math.max(0, Math.min(p, Number(rem || 0)));
  const urgency = totpUrgencyLevel(val, p);
  refs.totpCountdownEl.textContent = `${val}s`;
  refs.totpCountdownEl.className = `totp-sec-text urgency-${urgency}`;
  if (refs.totpRingArc) {
    const r = parseFloat(refs.totpRingArc.getAttribute('r') || '12');
    const circ = 2 * Math.PI * r;
    refs.totpRingArc.style.strokeDashoffset = (circ * (1 - val / p)).toFixed(2);
    refs.totpRingArc.classList.remove('urgency-ok', 'urgency-warn', 'urgency-critical');
    refs.totpRingArc.classList.add(`urgency-${urgency}`);
  }
}

export function updateInspectorFavoriteUI(refs, isFavorite) {
  if (!refs || !refs.favBtn) return;
  refs.favBtn.setAttribute('aria-pressed', isFavorite ? 'true' : 'false');
  refs.favBtn.classList.toggle('is-favorited', Boolean(isFavorite));
  refs.favBtn.title = isFavorite ? 'Remove from Favorites' : 'Add to Favorites';
  const ic = refs.favBtn.querySelector('.ico');
  if (ic) {
    ic.replaceWith(inlineSvgIcon(isFavorite ? 'star-filled' : 'star', 'ico ico-sm'));
  }
}

export function renderEmptyInspector(container) {
  clear(container);
  mount(
    container,
    el(
      'div',
      { className: 'empty-state-inner' },
      el('div', { className: 'empty-glyph' }, icon('vault', 'ico')),
      el('h2', { textContent: 'Select an item to inspect' }),
      el('p', {
        className: 'muted',
        textContent:
          'Browse logins, notes, cards, passkeys, and 2FA codes using arrow keys or Ctrl+K Quick Access.',
      }),
      el(
        'div',
        { className: 'empty-hints' },
        el('span', null, el('kbd', null, 'Ctrl K'), ' Quick Access'),
        el('span', null, el('kbd', null, 'a'), ' New Item'),
        el('span', null, el('kbd', null, '?'), ' Shortcuts')
      )
    )
  );
}

export function renderInspectorView({
  container,
  entry,
  auditInfo = null,
  activeTab = 'details',
  availableEntries = [],
  handlers,
}) {
  const isFavorite = Boolean(entry.favorite);
  const isArchived = Boolean(entry.archived);
  const isTrashed = Number(entry.trashedAt || 0) > 0;
  const itemType = inferEntryType(entry);
  const catMeta = getCategoryMeta(itemType);
  const cls = classifyEntry(entry, auditInfo);
  const parsedUrl = safeHttpUrl(entry.url);
  const insecure = isInsecureHttp(parsedUrl);

  const favBtn = el(
    'button',
    {
      type: 'button',
      id: 'insp-fav-btn',
      className: `btn-icon insp-fav-btn${isFavorite ? ' is-favorited' : ''}`,
      'aria-label': 'Toggle favorite',
      'aria-pressed': isFavorite ? 'true' : 'false',
      title: isFavorite ? 'Remove from Favorites' : 'Add to Favorites',
      onClick: handlers.onToggleFavorite,
    },
    inlineSvgIcon(isFavorite ? 'star-filled' : 'star', 'ico ico-sm')
  );

  const moreMenu = el('div', {
    id: 'insp-more-menu',
    className: 'more-menu popover-menu',
    popover: 'auto',
    role: 'menu',
  });

  const moreBtn = el(
    'button',
    {
      type: 'button',
      id: 'insp-more-btn',
      className: 'btn-icon',
      popovertarget: 'insp-more-menu',
      'aria-label': 'More item actions',
      'aria-haspopup': 'menu',
      onClick: (e) => {
        positionAnchoredPopover(e.currentTarget, moreMenu, { align: 'end', useCssAnchor: true });
      },
    },
    inlineSvgIcon('dots', 'ico ico-sm')
  );

  const closeMenuAndRun = (fn) => () => {
    try {
      moreMenu.hidePopover();
    } catch {}
    fn?.();
  };

  moreMenu.append(
    el(
      'button',
      {
        type: 'button',
        className: 'menu-item',
        role: 'menuitem',
        onClick: closeMenuAndRun(handlers.onDuplicate),
      },
      inlineSvgIcon('duplicate', 'ico ico-sm'),
      el('span', { textContent: 'Duplicate Item' })
    ),
    entry.username
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(() => handlers.onCopyField('username', null)),
          },
          icon('copy', 'ico ico-sm'),
          el('span', { textContent: 'Copy Username' })
        )
      : null,
    entry.hasPassword
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(() => handlers.onCopyField('password', null)),
          },
          icon('key', 'ico ico-sm'),
          el('span', { textContent: 'Copy Password' })
        )
      : null,
    entry.hasPassword
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(handlers.onLargeType),
          },
          icon('expand', 'ico ico-sm'),
          el('span', { textContent: 'Show Large Type' })
        )
      : null,
    entry.hasTotp
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(handlers.onOpenQr),
          },
          inlineSvgIcon('qr', 'ico ico-sm'),
          el('span', { textContent: 'Show 2FA QR Code' })
        )
      : null,
    el('hr', { className: 'menu-sep' }),
    !isTrashed && handlers.onTransferItem
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(() => handlers.onTransferItem(entry)),
          },
          icon('transfer', 'ico ico-sm'),
          el('span', { textContent: 'Copy / Move to Vault…' })
        )
      : null,
    !isTrashed
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(() => handlers.onToggleArchive?.(!isArchived)),
          },
          inlineSvgIcon('archive', 'ico ico-sm'),
          el('span', { textContent: isArchived ? 'Move out of Archive' : 'Move to Archive' })
        )
      : null,
    isTrashed
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item',
            role: 'menuitem',
            onClick: closeMenuAndRun(handlers.onRestore),
          },
          inlineSvgIcon('restore', 'ico ico-sm'),
          el('span', { textContent: 'Restore Item' })
        )
      : el(
          'button',
          {
            type: 'button',
            className: 'menu-item text-danger',
            role: 'menuitem',
            onClick: closeMenuAndRun(handlers.onMoveToTrash),
          },
          icon('trash', 'ico ico-sm'),
          el('span', { textContent: 'Move to Trash' })
        ),
    isTrashed
      ? el(
          'button',
          {
            type: 'button',
            className: 'menu-item text-danger',
            role: 'menuitem',
            onClick: closeMenuAndRun(handlers.onDelete),
          },
          icon('trash', 'ico ico-sm'),
          el('span', { textContent: 'Delete Permanently' })
        )
      : null
  );

  const trashBanner = isTrashed
    ? el(
        'div',
        { className: 'insp-status-banner is-trash' },
        el('div', null, el('strong', { textContent: 'In Trash' }), el('span', { className: 'muted', textContent: ` · ${formatRelativeDate(entry.trashedAt)}` })),
        el(
          'div',
          { className: 'insp-banner-actions' },
          el('button', { type: 'button', className: 'btn btn-secondary btn-xs', onClick: handlers.onRestore }, 'Restore'),
          el('button', { type: 'button', className: 'btn btn-danger btn-xs', onClick: handlers.onDelete }, 'Delete')
        )
      )
    : isArchived
      ? el(
          'div',
          { className: 'insp-status-banner is-archive' },
          el('span', { textContent: 'Archived item — excluded from active Watchtower score.' }),
          el('button', { type: 'button', className: 'btn btn-secondary btn-xs', onClick: () => handlers.onToggleArchive?.(false) }, 'Unarchive')
        )
      : null;

  const headerBar = el(
    'div',
    { className: 'inspector-toolbar' },
    el(
      'button',
      {
        type: 'button',
        id: 'insp-back-btn',
        className: 'btn btn-ghost btn-sm mobile-back-btn',
        onClick: handlers.onBackMobile,
      },
      '← Back'
    ),
    el('div', { className: 'inspector-toolbar-spacer' }),
    el(
      'div',
      { className: 'inspector-actions-row' },
      !isTrashed
        ? el(
            'button',
            {
              type: 'button',
              id: 'insp-edit-btn',
              className: 'btn btn-secondary btn-sm',
              onClick: handlers.onEdit,
              title: 'Edit item (e)',
            },
            icon('edit', 'ico ico-sm'),
            el('span', { textContent: 'Edit' })
          )
        : null,
      favBtn,
      moreBtn,
      moreMenu
    )
  );

  const metaPills = el(
    'div',
    { className: 'insp-meta-pills' },
    el('span', { className: 'meta-pill meta-type' }, icon(catMeta.icon, 'ico ico-xs'), el('span', { textContent: catMeta.label })),
    entry.vaultName
      ? el('span', { className: 'meta-pill meta-vault' }, icon('vault', 'ico ico-xs'), el('span', { textContent: entry.vaultName }))
      : null,
    entry.folder
      ? el(
          'button',
          {
            type: 'button',
            className: 'meta-pill meta-link',
            onClick: () => handlers.onFilterView(`folder:${entry.folder}`),
          },
          icon('folder', 'ico ico-xs'),
          el('span', { textContent: entry.folder })
        )
      : null,
    entry.collection
      ? el(
          'button',
          {
            type: 'button',
            className: 'meta-pill meta-link',
            onClick: () => handlers.onFilterView(`col:${entry.collection}`),
          },
          icon('tag', 'ico ico-xs'),
          el('span', { textContent: entry.collection })
        )
      : null,
    ...(Array.isArray(entry.tags)
      ? entry.tags.map((t) =>
          el(
            'button',
            {
              type: 'button',
              className: 'meta-pill meta-tag meta-link',
              onClick: () => handlers.onFilterView(`tag:${t}`),
            },
            icon('tag', 'ico ico-xs'),
            el('span', { textContent: t })
          )
        )
      : [])
  );

  const hero = el(
    'header',
    { className: 'insp-hero' },
    createSquircleAvatar({ entry, auditInfo, sizeClass: 'lg' }),
    el(
      'div',
      { className: 'insp-hero-text' },
      el('h1', { className: 'insp-title', textContent: entry.title || 'Untitled Item' }),
      entry.username ? el('p', { className: 'insp-subtitle', textContent: entry.username }) : null,
      metaPills
    )
  );

  // Tabs (with arrow-key tablist support)
  const detailsTabBtn = el('button', {
    type: 'button',
    id: 'tab-details-btn',
    role: 'tab',
    className: `seg-tab${activeTab === 'details' ? ' active' : ''}`,
    'aria-selected': activeTab === 'details' ? 'true' : 'false',
    'aria-controls': 'insp-panel-details',
    tabindex: activeTab === 'details' ? '0' : '-1',
    textContent: 'Details',
    onClick: () => handlers.onTabChange('details'),
  });
  const securityTabBtn = el('button', {
    type: 'button',
    id: 'tab-security-btn',
    role: 'tab',
    className: `seg-tab${activeTab === 'security' ? ' active' : ''}`,
    'aria-selected': activeTab === 'security' ? 'true' : 'false',
    'aria-controls': 'insp-panel-security',
    tabindex: activeTab === 'security' ? '0' : '-1',
    textContent: 'Security',
    onClick: () => handlers.onTabChange('security'),
  });

  const tabsBar = el(
    'div',
    {
      className: 'insp-tabs',
      role: 'tablist',
      'aria-label': 'Item sections',
      onKeydown: (e) => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
          e.preventDefault();
          const next = activeTab === 'details' ? 'security' : 'details';
          handlers.onTabChange(next);
          (next === 'details' ? detailsTabBtn : securityTabBtn).focus();
        }
      },
    },
    detailsTabBtn,
    securityTabBtn
  );

  // -------- Details Panel Fields --------
  const refs = {
    favBtn,
    passwordEl: null,
    revealPwBtn: null,
    pwRevealed: false,
    notesEl: null,
    revealNotesBtn: null,
    notesRevealed: false,
    totpCodeEl: null,
    totpCountdownEl: null,
    totpRingArc: null,
    totpPeriod: Number(entry.totpPeriodSec || 30),
    totpSecretEl: null,
    revealTotpSecretBtn: null,
    totpSecretRevealed: false,
    detailsPanel: null,
    securityPanel: null,
    detailsTabBtn,
    securityTabBtn,
  };

  const detailBlocks = [];

  if (entry.username) {
    const copyUserBtn = buildCopyBtn({
      id: 'insp-copy-user-btn',
      title: 'Copy username',
      label: 'Copy',
      onClick: () => handlers.onCopyField('username', copyUserBtn),
    });
    detailBlocks.push(
      buildFieldRow({
        label: catMeta.primaryUserLabel || 'Username',
        valueEl: el('span', { className: 'mono-text selectable', textContent: entry.username }),
        actions: [copyUserBtn],
        clickableCopy: (btn) => handlers.onCopyField('username', copyUserBtn || btn),
      })
    );
  }

  if (entry.hasPassword) {
    const dots = '•'.repeat(Math.min(Math.max(entry.passwordLen || 12, 8), 22));
    const pwEl = el('div', { id: 'insp-pw-value', className: 'mono-text pw-display is-masked', textContent: dots });
    const revealBtn = el(
      'button',
      {
        type: 'button',
        id: 'insp-reveal-pw-btn',
        className: 'btn-icon btn-xs',
        'aria-pressed': 'false',
        title: 'Reveal or hide password',
        onClick: handlers.onToggleRevealPw,
      },
      icon('eye', 'ico ico-xs'),
      el('span', { className: 'btn-label-inline', textContent: 'Show' })
    );
    const largeBtn = el(
      'button',
      {
        type: 'button',
        id: 'insp-large-type-btn',
        className: 'btn-icon btn-xs',
        title: 'Large Type character view',
        onClick: handlers.onLargeType,
      },
      icon('expand', 'ico ico-xs')
    );
    const copyPwBtn = buildCopyBtn({
      id: 'insp-copy-pw-btn',
      title: 'Copy password (Ctrl+C)',
      label: 'Copy',
      onClick: () => handlers.onCopyField('password', copyPwBtn),
    });

    refs.passwordEl = pwEl;
    refs.revealPwBtn = revealBtn;

    detailBlocks.push(
      buildFieldRow({
        label: catMeta.primarySecretLabel || 'Password',
        valueEl: pwEl,
        subEl: el(
          'div',
          { className: 'pw-meta-row' },
          el('span', {
            className: `badge badge-${entry.strengthScore >= 70 ? 'good' : entry.strengthScore >= 50 ? 'warn' : 'bad'}`,
            textContent: `${entry.strengthTier || 'unknown'} · ${entry.entropyBits || 0} bits`,
          }),
          auditInfo?.reused ? el('span', { className: 'badge badge-bad', textContent: 'Reused Password' }) : null
        ),
        actions: [revealBtn, largeBtn, copyPwBtn],
      })
    );
  }

  if (entry.hasTotp) {
    const period = Math.max(15, Number(entry.totpPeriodSec || 30));
    const rem = computeTotpRemaining(period);
    const urgency = totpUrgencyLevel(rem, period);
    const ringSvg = createTotpSvgRing({ remaining: rem, period, size: 30, strokeWidth: 2.8, urgency });
    const ringArc = ringSvg.querySelector('.totp-ring-progress');
    const secText = el('span', {
      id: 'insp-totp-sec',
      className: `totp-sec-text urgency-${urgency}`,
      textContent: `${rem}s`,
    });
    const codeSpan = el('span', {
      id: 'insp-totp-code',
      className: 'totp-code mono-text',
      textContent: formatTotpCode(entry.totpCode),
    });
    const totpSecretEl = el('div', { className: 'totp-secret-inline mono-text muted', hidden: true });
    const revealTotpSecretBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn-icon btn-xs',
        'aria-pressed': 'false',
        title: 'Reveal raw TOTP secret',
        onClick: handlers.onToggleTotpSecret,
      },
      el('span', { className: 'btn-label-inline', textContent: 'Secret' })
    );
    const qrBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn-icon btn-xs',
        title: 'Show authenticator QR code',
        onClick: () => handlers.onOpenQr?.(),
      },
      inlineSvgIcon('qr', 'ico ico-xs')
    );
    const copyTotpBtn = buildCopyBtn({
      id: 'insp-copy-totp-btn',
      title: 'Copy 2FA code',
      label: 'Copy',
      onClick: () => handlers.onCopyField('totp', copyTotpBtn),
    });

    refs.totpCodeEl = codeSpan;
    refs.totpCountdownEl = secText;
    refs.totpRingArc = ringArc;
    refs.totpSecretEl = totpSecretEl;
    refs.revealTotpSecretBtn = revealTotpSecretBtn;

    detailBlocks.push(
      buildFieldRow({
        label: `One-Time Password (${entry.totpDigits || 6}-digit · ${period}s)`,
        valueEl: el(
          'button',
          {
            type: 'button',
            className: 'totp-display-row totp-click-copy',
            title: 'Click to copy current 2FA code',
            onClick: () => handlers.onCopyField('totp', copyTotpBtn),
          },
          codeSpan,
          el('div', { className: 'totp-ring-inline' }, ringSvg, secText)
        ),
        subEl: totpSecretEl,
        actions: [qrBtn, revealTotpSecretBtn, copyTotpBtn],
      })
    );
  }

  // Dynamic Custom Sections (all 23 categories + 11 canonical field types)
  if (Array.isArray(entry.sections)) {
    entry.sections.forEach((sec, si) => {
      if (!sec?.fields?.length) return;
      const fieldNodes = sec.fields.map((fld, fi) => {
        const key = fld.id ? `sec:${fld.id}` : `sec:${si}:${fi}`;
        const copyFldBtn = buildCopyBtn({
          title: `Copy ${fld.label}`,
          label: 'Copy',
          onClick: () => handlers.onCopyField(key, copyFldBtn),
        });

        const isSecretField = Boolean(
          fld.masked || fld.type === 'concealed' || fld.type === 'totp' || fld.type === 'sshKey'
        );
        if (isSecretField) {
          const valSpan = el('span', {
            className: 'mono-text is-masked pre-wrap-text',
            textContent: '•'.repeat(Math.min(Math.max(fld.valueLen || 10, 8), 20)),
          });
          let shown = false;
          const toggleBtn = el(
            'button',
            {
              type: 'button',
              className: 'btn-icon btn-xs',
              'aria-pressed': 'false',
              onClick: async () => {
                if (shown) {
                  shown = false;
                  valSpan.textContent = '•'.repeat(Math.min(Math.max(fld.valueLen || 10, 8), 20));
                  valSpan.classList.add('is-masked');
                  toggleBtn.setAttribute('aria-pressed', 'false');
                  toggleBtn.querySelector('.btn-label-inline').textContent = 'Show';
                  return;
                }
                const secret = await handlers.onRevealRawField?.(key);
                if (secret != null) {
                  shown = true;
                  valSpan.textContent = secret || '(empty)';
                  valSpan.classList.remove('is-masked');
                  toggleBtn.setAttribute('aria-pressed', 'true');
                  toggleBtn.querySelector('.btn-label-inline').textContent = 'Hide';
                }
              },
            },
            icon('eye', 'ico ico-xs'),
            el('span', { className: 'btn-label-inline', textContent: 'Show' })
          );
          return buildFieldRow({
            label: fld.label || 'Secret Field',
            valueEl: valSpan,
            actions: [toggleBtn, copyFldBtn],
          });
        }

        const fieldUrl = fld.type === 'url' ? safeHttpUrl(fld.value) : null;
        const refMatch = fld.type === 'reference' && fld.value
          ? availableEntries.find((it) => it?.uuid === String(fld.value).trim())
          : null;
        return buildFieldRow({
          label: fld.label || 'Field',
          valueEl: fieldUrl
            ? el('a', {
                href: fieldUrl.href,
                target: '_blank',
                rel: 'noopener noreferrer',
                className: 'field-url-link',
                textContent: fld.value,
              })
            : refMatch
              ? el(
                  'button',
                  {
                    type: 'button',
                    className: 'fld-ref-link',
                    title: `Open ${refMatch.title}`,
                    onClick: () => handlers.onOpenReference?.(refMatch),
                  },
                  icon(getCategoryMeta(inferEntryType(refMatch)).icon, 'ico ico-xs'),
                  el('span', { textContent: refMatch.title || refMatch.uuid })
                )
              : el('span', {
                  className: `mono-text selectable${fld.type === 'address' || String(fld.value || '').includes('\n') ? ' pre-wrap-text' : ''}`,
                  textContent: fld.value,
                }),
          actions: [copyFldBtn],
          clickableCopy: fieldUrl || refMatch ? null : (b) => handlers.onCopyField(key, copyFldBtn || b),
        });
      });

      detailBlocks.push(
        el(
          'div',
          { className: 'insp-custom-section stack' },
          el('h3', { className: 'section-subhead', textContent: sec.title || 'Details' }),
          ...fieldNodes
        )
      );
    });
  }

  // Primary & Extra Websites
  const allUrls = [];
  if (entry.url) allUrls.push(entry.url);
  if (Array.isArray(entry.extraUrls)) {
    for (const u of entry.extraUrls) {
      if (u && !allUrls.includes(u)) allUrls.push(u);
    }
  }
  allUrls.forEach((rawUrl, idx) => {
    const pUrl = safeHttpUrl(rawUrl);
    const copyUrlBtn = buildCopyBtn({
      id: idx === 0 ? 'insp-copy-url-btn' : null,
      title: 'Copy URL',
      label: 'Copy',
      onClick: () => handlers.onCopyRawText(rawUrl, copyUrlBtn, 'Website URL'),
    });
    detailBlocks.push(
      buildFieldRow({
        label: idx === 0 ? 'Website' : `Website ${idx + 1}`,
        valueEl: pUrl
          ? el(
              'a',
              {
                href: pUrl.href,
                target: '_blank',
                rel: 'noopener noreferrer',
                className: 'field-url-link',
              },
              el('span', { textContent: rawUrl }),
              icon('external', 'ico ico-xs')
            )
          : el('span', { className: 'mono-text', textContent: rawUrl }),
        subEl:
          idx === 0 && insecure
            ? el('span', { className: 'badge badge-warn', textContent: 'Unencrypted HTTP link' })
            : null,
        actions: [copyUrlBtn],
      })
    );
  });

  if (entry.hasPasskey && entry.passkey) {
    const pk = entry.passkey;
    const pkDl = el('dl', { className: 'pk-grid' });
    const pkFields = [
      ['RP ID', pk.rpId || '—'],
      ['RP Name', pk.rpName || '—'],
      ['User Name', pk.userName || '—'],
      ['Algorithm / Curve', `${pk.keyAlgorithm || 'ES256'} / ${pk.keyCurve || 'P-256'}`],
      ['Sign Counter', pk.counter || '0'],
      ['Discoverable', pk.discoverable || 'true'],
      ['Credential ID', pk.credentialId || '—'],
    ];
    for (const [k, v] of pkFields) {
      pkDl.append(el('dt', null, k), el('dd', { className: 'mono-text', textContent: v }));
    }
    detailBlocks.push(
      buildFieldRow({
        label: 'FIDO2 / WebAuthn Passkey',
        className: 'passkey-card',
        valueEl: pkDl,
      })
    );
  }

  if (entry.hasNotes || entry.hasLongNotes) {
    const notesEl = el('div', {
      id: 'insp-notes-val',
      className: 'notes-display muted is-masked',
      textContent: 'Protected notes hidden — click Show to decrypt.',
    });
    const revealNotesBtn = el(
      'button',
      {
        type: 'button',
        id: 'insp-reveal-notes-btn',
        className: 'btn-icon btn-xs',
        'aria-pressed': 'false',
        onClick: handlers.onToggleNotes,
      },
      icon('eye', 'ico ico-xs'),
      el('span', { className: 'btn-label-inline', textContent: 'Show' })
    );
    const copyNotesBtn = buildCopyBtn({
      id: 'insp-copy-notes-btn',
      title: 'Copy notes',
      label: 'Copy',
      onClick: () => handlers.onCopyField('notes', copyNotesBtn),
    });

    refs.notesEl = notesEl;
    refs.revealNotesBtn = revealNotesBtn;

    detailBlocks.push(
      buildFieldRow({
        label: 'Notes',
        valueEl: notesEl,
        actions: [revealNotesBtn, copyNotesBtn],
      })
    );
  }

  // Password History (<details> collapsible card)
  if (Array.isArray(entry.pwHistory) && entry.pwHistory.length > 0) {
    const histItems = entry.pwHistory.map((h, hi) => {
      const hKey = `hist:${hi}`;
      const valSpan = el('span', { className: 'mono-text is-masked', textContent: '••••••••••••' });
      let shown = false;
      const revBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-ghost btn-xs',
          onClick: async () => {
            if (shown) {
              shown = false;
              valSpan.textContent = '••••••••••••';
              valSpan.classList.add('is-masked');
              revBtn.textContent = 'Show';
              return;
            }
            const secret = await handlers.onRevealRawField?.(hKey);
            if (secret != null) {
              shown = true;
              renderColoredPassword(valSpan, secret);
              valSpan.classList.remove('is-masked');
              revBtn.textContent = 'Hide';
            }
          },
        },
        'Show'
      );
      const cpBtn = buildCopyBtn({
        title: 'Copy historical password',
        label: '',
        onClick: () => handlers.onCopyField(hKey, cpBtn),
      });
      return el(
        'div',
        { className: 'pw-hist-row' },
        el(
          'div',
          { className: 'pw-hist-left' },
          valSpan,
          el('span', { className: 'muted pw-hist-date', textContent: formatRelativeDate(h.changedAt) || 'Previous' })
        ),
        el('div', { className: 'pw-hist-actions' }, revBtn, cpBtn)
      );
    });

    detailBlocks.push(
      el(
        'details',
        { className: 'field-card pw-history-details' },
        el('summary', { className: 'pw-history-summary' }, `Password History (${entry.pwHistory.length})`),
        el('div', { className: 'pw-history-list' }, ...histItems)
      )
    );
  }

  detailBlocks.push(
    el(
      'div',
      { className: 'insp-timestamps muted' },
      entry.updatedAt
        ? el('span', { textContent: `Modified ${formatRelativeDate(entry.updatedAt)}` })
        : null,
      entry.createdAt ? el('span', { textContent: `Created ${formatRelativeDate(entry.createdAt)}` }) : null,
      el('span', { className: 'mono-text', textContent: entry.uuid ? `ID #${entry.id} · ${entry.uuid.slice(0, 8)}` : `ID #${entry.id}` })
    )
  );

  const detailsPanel = el(
    'div',
    {
      id: 'insp-panel-details',
      className: 'insp-panel stack',
      role: 'tabpanel',
      'aria-labelledby': 'tab-details-btn',
      hidden: activeTab !== 'details',
    },
    ...detailBlocks
  );

  // -------- Security Panel --------
  const secItems = [];
  if (entry.hasPassword) {
    const score = entry.strengthScore || 0;
    const isStrong = score >= 70;
    secItems.push(
      el(
        'div',
        { className: 'sec-card' },
        el('h3', { textContent: 'Password Hygiene' }),
        el(
          'div',
          { className: 'sec-score-row' },
          el('span', {
            className: `badge badge-${isStrong ? 'good' : score >= 50 ? 'warn' : 'bad'}`,
            textContent: `${entry.strengthTier} (${score}/100)`,
          }),
          el('span', { className: 'muted', textContent: `${entry.entropyBits || 0} bits · ${entry.passwordLen || 0} chars` })
        ),
        auditInfo?.reused
          ? el('p', { className: 'warn-box', textContent: 'This password is reused by other vault items. Generate a unique password immediately.' })
          : null,
        auditInfo?.isStale
          ? el('p', { className: 'warn-box', textContent: `Password has not been rotated in ${auditInfo.ageDays} days.` })
          : null,
        score < 60 || auditInfo?.reused || auditInfo?.isStale
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn btn-primary btn-sm',
                onClick: (e) => handlers.onQuickReplacePassword?.(entry, e.currentTarget),
              },
              'Generate & Replace Password Now'
            )
          : null
      )
    );
  }
  if (insecure) {
    secItems.push(
      el(
        'div',
        { className: 'sec-card' },
        el('h3', { textContent: 'Transport Security' }),
        el('p', { className: 'warn-box', textContent: 'Saved URL uses unencrypted http://. Update it to https:// if supported.' })
      )
    );
  }
  if (auditInfo?.missingTwoFactor) {
    secItems.push(
      el(
        'div',
        { className: 'sec-card' },
        el('h3', { textContent: 'Two-Factor Authentication' }),
        el('p', { className: 'muted', textContent: 'No TOTP authenticator secret or Passkey attached to this login.' }),
        el('button', { type: 'button', className: 'btn btn-secondary btn-sm', onClick: handlers.onEdit }, 'Configure 2FA in Editor')
      )
    );
  }
  if (secItems.length === 0) {
    secItems.push(
      el(
        'div',
        { className: 'sec-card' },
        el('h3', { textContent: 'No Watchtower Alerts' }),
        el('p', { className: 'muted', textContent: 'This item meets offline hygiene criteria cleanly.' })
      )
    );
  }

  const securityPanel = el(
    'div',
    {
      id: 'insp-panel-security',
      className: 'insp-panel stack',
      role: 'tabpanel',
      'aria-labelledby': 'tab-security-btn',
      hidden: activeTab !== 'security',
    },
    ...secItems
  );

  refs.detailsPanel = detailsPanel;
  refs.securityPanel = securityPanel;

  clear(container);
  mount(container, headerBar, trashBanner, hero, tabsBar, detailsPanel, securityPanel);
  return refs;
}
