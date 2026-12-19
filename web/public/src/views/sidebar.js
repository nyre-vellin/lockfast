import { clear, el, mount } from '../dom.js';
import { getCategoryMeta, inferEntryType, ITEM_CATEGORIES } from '../categories.js';
import { icon, inlineSvgIcon } from '../icons.js';

function computeSidebarStats(entries, auditSummary) {
  const nonTrashed = [];
  let activeCount = 0;
  let favCount = 0;
  let archiveCount = 0;
  let trashCount = 0;
  const catCounts = new Map();
  const folderCounts = new Map();
  const colCounts = new Map();
  const tagCounts = new Map();

  for (const e of entries) {
    if (Number(e.trashedAt || 0) > 0) {
      trashCount++;
      continue;
    }
    nonTrashed.push(e);
    if (e.archived) {
      archiveCount++;
      continue;
    }
    activeCount++;
    if (e.favorite) favCount++;

    const type = inferEntryType(e);
    catCounts.set(type, (catCounts.get(type) || 0) + 1);
    if (e.folder) folderCounts.set(e.folder, (folderCounts.get(e.folder) || 0) + 1);
    if (e.collection) colCounts.set(e.collection, (colCounts.get(e.collection) || 0) + 1);
    if (Array.isArray(e.tags)) {
      for (const t of e.tags) {
        if (t) tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
      }
    }
  }

  let watchtowerAlerts = 0;
  if (auditSummary) {
    watchtowerAlerts =
      Number(auditSummary.weakCount || 0) +
      Number(auditSummary.reusedGroupCount || 0) +
      Number(auditSummary.insecureUrlCount || 0) +
      Number(auditSummary.staleCount || 0);
  }

  return {
    all: activeCount,
    favorites: favCount,
    archive: archiveCount,
    trash: trashCount,
    totp: Number(auditSummary?.totpCount || 0),
    watchtowerAlerts,
    catCounts,
    folders: [...folderCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    collections: [...colCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    tags: [...tagCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
  };
}

function buildNavItem({
  viewKey,
  iconName,
  label,
  countId = null,
  countVal = null,
  badgeVal = null,
  activeView,
  onSelect,
}) {
  const isActive = activeView === viewKey;
  const hideCount = countVal == null;
  const ic = icon(iconName, 'ico nav-ico');
  return el(
    'button',
    {
      type: 'button',
      className: `nav-item${isActive ? ' active' : ''}`,
      dataset: { view: viewKey },
      'aria-current': isActive ? 'page' : null,
      onClick: () => onSelect(viewKey),
    },
    ic,
    el('span', { className: 'nav-label', textContent: label }),
    el('span', {
      id: countId,
      className: 'nav-count',
      hidden: hideCount || (viewKey === 'trash' && countVal === 0),
      textContent: countVal != null ? String(countVal) : '',
    }),
    badgeVal != null && badgeVal > 0
      ? el('span', {
          id: countId ? `${countId}-alert` : null,
          className: 'nav-alert-badge',
          textContent: String(badgeVal),
          title: `${badgeVal} Watchtower security recommendations`,
        })
      : null
  );
}

function buildCollapsibleSection({ id, title, isCollapsed, onToggle, children }) {
  return el(
    'section',
    { className: `nav-section${isCollapsed ? ' collapsed' : ''}` },
    el(
      'button',
      {
        type: 'button',
        className: 'nav-section-head',
        'aria-expanded': isCollapsed ? 'false' : 'true',
        onClick: () => onToggle(id),
      },
      inlineSvgIcon('chevron-down', 'ico ico-xs nav-chevron'),
      el('span', { textContent: title })
    ),
    el('div', { className: 'nav-section-body', hidden: isCollapsed }, ...children)
  );
}

function formatVaultDisplayName(filename) {
  if (!filename) return 'Personal Vault';
  const base = String(filename).replace(/\.db$/i, '');
  if (base === 'vault') return 'Personal Vault';
  return base.charAt(0).toUpperCase() + base.slice(1);
}

export function renderSidebar({ container, state, handlers }) {
  const savedScroll = container.scrollTop;
  const stats = computeSidebarStats(state.entries, state.audit?.summary);
  const { activeNav, collapsedSections, activeVault } = state;

  const vaultBtn = el(
    'button',
    {
      type: 'button',
      id: 'vault-switcher-btn',
      className: 'vault-switcher-btn',
      popovertarget: 'vault-switcher-popover',
      'aria-haspopup': 'menu',
      'aria-expanded': 'false',
      title: 'Switch or create encrypted vaults',
      onClick: (e) => handlers.onOpenVaultSwitcher?.(e.currentTarget),
    },
    el(
      'div',
      { className: 'brand-mark' },
      el('span', { className: 'brand-squircle' }, icon('vault', 'ico'))
    ),
    el(
      'div',
      { className: 'brand-meta' },
      el('span', { className: 'brand-name', textContent: formatVaultDisplayName(activeVault) }),
      el('span', {
        className: 'brand-sub',
        textContent: activeVault || 'Lockfast C11',
      })
    ),
    inlineSvgIcon('chevron-down', 'ico ico-xs vault-caret')
  );

  const primaryBlock = el(
    'div',
    { className: 'nav-group' },
    buildNavItem({
      viewKey: 'all',
      iconName: 'vault',
      label: 'All Items',
      countId: 'nav-count-all',
      countVal: stats.all,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'favorites',
      iconName: 'star',
      label: 'Favorites',
      countId: 'nav-count-favorites',
      countVal: stats.favorites,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'watchtower',
      iconName: 'shield',
      label: 'Watchtower',
      countId: 'nav-count-watchtower',
      countVal: null,
      badgeVal: stats.watchtowerAlerts,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'totp',
      iconName: 'clock',
      label: '2FA Codes',
      countId: 'nav-count-totp',
      countVal: stats.totp,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'archive',
      iconName: 'archive',
      label: 'Archive',
      countId: 'nav-count-archive',
      countVal: stats.archive,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'trash',
      iconName: 'trash',
      label: 'Trash',
      countId: 'nav-count-trash',
      countVal: stats.trash,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    })
  );

  const coreCatSet = new Set(['login', 'note', 'card', 'identity', 'passkey']);
  const categoryItems = ITEM_CATEGORIES.filter(
    (c) => coreCatSet.has(c.id) || (stats.catCounts.get(c.id) || 0) > 0
  ).map((c) => {
    const cnt = stats.catCounts.get(c.id) || 0;
    return buildNavItem({
      viewKey: `cat:${c.id}`,
      iconName: c.icon,
      label: c.plural,
      countVal: cnt,
      activeView: activeNav,
      onSelect: handlers.onSelectView,
    });
  });

  const categoriesBlock = buildCollapsibleSection({
    id: 'categories',
    title: 'Categories',
    isCollapsed: collapsedSections.has('categories'),
    onToggle: handlers.onToggleSection,
    children: categoryItems,
  });

  const tagsBlock =
    stats.tags.length > 0
      ? buildCollapsibleSection({
          id: 'tags',
          title: 'Tags',
          isCollapsed: collapsedSections.has('tags'),
          onToggle: handlers.onToggleSection,
          children: stats.tags.map(([name, cnt]) =>
            buildNavItem({
              viewKey: `tag:${name}`,
              iconName: 'tag',
              label: name,
              countVal: cnt,
              activeView: activeNav,
              onSelect: handlers.onSelectView,
            })
          ),
        })
      : null;

  const foldersBlock =
    stats.folders.length > 0
      ? buildCollapsibleSection({
          id: 'folders',
          title: 'Folders',
          isCollapsed: collapsedSections.has('folders'),
          onToggle: handlers.onToggleSection,
          children: stats.folders.map(([name, cnt]) =>
            buildNavItem({
              viewKey: `folder:${name}`,
              iconName: 'folder',
              label: name,
              countVal: cnt,
              activeView: activeNav,
              onSelect: handlers.onSelectView,
            })
          ),
        })
      : null;

  const collectionsBlock =
    stats.collections.length > 0
      ? buildCollapsibleSection({
          id: 'collections',
          title: 'Collections',
          isCollapsed: collapsedSections.has('collections'),
          onToggle: handlers.onToggleSection,
          children: stats.collections.map(([name, cnt]) =>
            buildNavItem({
              viewKey: `col:${name}`,
              iconName: 'tag',
              label: name,
              countVal: cnt,
              activeView: activeNav,
              onSelect: handlers.onSelectView,
            })
          ),
        })
      : null;

  const utilsBlock = el(
    'div',
    { className: 'nav-group nav-utilities' },
    el('span', { className: 'nav-util-label', textContent: 'Tools & Vault' }),
    el(
      'button',
      { type: 'button', id: 'nav-gen-btn', className: 'utility-item', onClick: handlers.onOpenGenerator },
      icon('dice', 'ico nav-ico'),
      el('span', { textContent: 'Generator' })
    ),
    el(
      'button',
      { type: 'button', id: 'nav-transfer-btn', className: 'utility-item', onClick: handlers.onOpenTransfer },
      icon('transfer', 'ico nav-ico'),
      el('span', { textContent: 'Import & Export' })
    ),
    el(
      'button',
      { type: 'button', id: 'nav-emergency-btn', className: 'utility-item', onClick: handlers.onOpenEmergency },
      icon('lifebuoy', 'ico nav-ico'),
      el('span', { textContent: 'Emergency Kit' })
    ),
    el(
      'button',
      { type: 'button', id: 'nav-settings-btn', className: 'utility-item', onClick: handlers.onOpenSettings },
      icon('settings', 'ico nav-ico'),
      el('span', { textContent: 'Settings' })
    )
  );

  const sidebarHeader = el(
    'div',
    { className: 'sidebar-header' },
    vaultBtn,
    el(
      'button',
      {
        type: 'button',
        id: 'close-sidebar-btn',
        className: 'btn-icon mobile-close-btn',
        'aria-label': 'Close sidebar',
        onClick: handlers.onCloseMobile,
      },
      icon('x', 'ico ico-sm')
    )
  );

  const footer = el(
    'div',
    { className: 'sidebar-footer' },
    el('span', { className: 'engine-chip', textContent: 'C11 · XChaCha20' }),
    el(
      'button',
      {
        type: 'button',
        id: 'help-shortcuts-btn',
        className: 'btn-text-xs',
        onClick: handlers.onOpenHelp,
        title: 'Keyboard shortcuts (?)',
      },
      'Shortcuts ?'
    )
  );

  clear(container);
  mount(
    container,
    sidebarHeader,
    el('nav', { className: 'sidebar-nav', 'aria-label': 'Vault collections' }, primaryBlock, categoriesBlock, tagsBlock, foldersBlock, collectionsBlock, utilsBlock),
    footer
  );
  container.scrollTop = savedScroll;

  return {
    folders: stats.folders,
    collections: stats.collections,
    tags: stats.tags,
  };
}
