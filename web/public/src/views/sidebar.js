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
  const tagItemKeys = new Map();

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
    const eKey = `${e.vaultUuid || 'default'}:${e.id}`;
    if (Array.isArray(e.tags)) {
      for (const rawT of e.tags) {
        const t = String(rawT || '').trim();
        if (!t) continue;
        tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
        const segs = t.split('/').filter(Boolean).slice(0, 8);
        let acc = '';
        for (const seg of segs) {
          acc = acc ? `${acc}/${seg}` : seg;
          if (!tagItemKeys.has(acc)) tagItemKeys.set(acc, new Set());
          tagItemKeys.get(acc).add(eKey);
        }
      }
    }
  }

  // Build hierarchical tag tree sorted lexicographically at each level
  const tagRoot = { children: new Map() };
  for (const [fullPath, keysSet] of tagItemKeys.entries()) {
    const parts = fullPath.split('/');
    let cur = tagRoot;
    let curPath = '';
    for (const part of parts) {
      curPath = curPath ? `${curPath}/${part}` : part;
      if (!cur.children.has(part)) {
        cur.children.set(part, {
          name: part,
          fullPath: curPath,
          count: 0,
          children: new Map(),
        });
      }
      cur = cur.children.get(part);
      if (curPath === fullPath) {
        cur.count = keysSet.size;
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
    tagRoot,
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
  const {
    activeNav,
    collapsedSections,
    activeVault,
    activeVaultUuid,
    vaults = [],
    namespaces = [],
    collections = [],
    selection = { type: 'vault', targetId: '', activeVaultUuid: '' },
    activeNamespaceId = 'all',
    journal = [],
  } = state;

  const unlockedVaults = vaults.filter((v) => v.unlocked);
  const activeVaultObj =
    vaults.find((v) => v.uuid === activeVaultUuid) ||
    vaults.find((v) => v.active) ||
    vaults.find((v) => v.filename === activeVault);
  const activeCollection =
    selection?.type === 'collection'
      ? collections.find((c) => c.id === selection.targetId)
      : null;

  let switchTitle = 'Personal Vault';
  let switchSub = activeVault || 'Lockfast C11';
  if (selection?.type === 'all') {
    switchTitle = 'All Vaults';
    switchSub = `${unlockedVaults.length}/${vaults.length} unlocked`;
  } else if (activeCollection) {
    switchTitle = activeCollection.name;
    switchSub = `Collection · ${activeCollection.vaultUuids?.length || 0} vaults`;
  } else if (activeVaultObj) {
    switchTitle = activeVaultObj.unlocked
      ? activeVaultObj.displayName || formatVaultDisplayName(activeVaultObj.filename)
      : `Locked (${activeVaultObj.filename})`;
    switchSub = activeVaultObj.filename || 'Lockfast C11';
  } else {
    switchTitle = formatVaultDisplayName(activeVault);
  }

  const vaultBtn = el(
    'button',
    {
      type: 'button',
      id: 'vault-switcher-btn',
      className: 'vault-switcher-btn',
      popovertarget: 'vault-switcher-popover',
      'aria-haspopup': 'menu',
      'aria-expanded': 'false',
      title: 'Switch vault scope or create vaults',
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
      el('span', { className: 'brand-name', textContent: switchTitle }),
      el('span', {
        className: 'brand-sub',
        textContent: switchSub,
      })
    ),
    inlineSvgIcon('chevron-down', 'ico ico-xs vault-caret')
  );

  const visibleVaults =
    activeNamespaceId && activeNamespaceId !== 'all'
      ? vaults.filter((v) => v.namespaceId === activeNamespaceId)
      : vaults;

  const scopeChildren = [];
  if (namespaces.length > 0) {
    scopeChildren.push(
      el(
        'select',
        {
          id: 'sidebar-ns-select',
          className: 'sidebar-ns-select',
          'aria-label': 'Filter vaults by account namespace',
          onChange: (e) => handlers.onSelectNamespace?.(e.target.value),
        },
        el('option', { value: 'all', textContent: `All Accounts (${vaults.length})`, selected: activeNamespaceId === 'all' }),
        ...namespaces.map((ns) =>
          el('option', {
            value: ns.id,
            textContent: `${ns.name} (${ns.kind})`,
            selected: activeNamespaceId === ns.id,
          })
        )
      )
    );
  }

  scopeChildren.push(
    el(
      'button',
      {
        type: 'button',
        className: `nav-item${selection?.type === 'all' ? ' active' : ''}`,
        dataset: { scopeType: 'all' },
        onClick: () => handlers.onSelectScope?.('all', ''),
      },
      icon('vault', 'ico nav-ico'),
      el('span', { className: 'nav-label', textContent: 'All Vaults' }),
      el('span', { className: 'nav-count', textContent: `${unlockedVaults.length}/${vaults.length}` })
    )
  );

  for (const col of collections) {
    const isSel = selection?.type === 'collection' && selection.targetId === col.id;
    scopeChildren.push(
      el(
        'div',
        { className: 'scope-row' },
        el(
          'button',
          {
            type: 'button',
            className: `nav-item scope-main-btn${isSel ? ' active' : ''}`,
            dataset: { scopeType: 'collection', targetId: col.id },
            onClick: () => handlers.onSelectScope?.('collection', col.id),
          },
          icon('tag', 'ico nav-ico'),
          el('span', { className: 'nav-label', textContent: col.name }),
          el('span', { className: 'nav-count', textContent: String(col.vaultUuids?.length || 0) })
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn-icon btn-xs',
            title: `Edit collection "${col.name}"`,
            'aria-label': `Edit collection ${col.name}`,
            onClick: () => handlers.onOpenCollectionDialog?.(col),
          },
          icon('edit', 'ico ico-xs')
        )
      )
    );
  }

  for (const v of visibleVaults) {
    const isSel = selection?.type === 'vault' && selection.targetId === v.uuid;
    const label = v.unlocked
      ? v.displayName || formatVaultDisplayName(v.filename)
      : `Locked (${v.filename})`;
    const stateTag =
      v.state === 'unlocked'
        ? String(v.entryCount ?? 0)
        : v.state === 'missing' || v.state === 'offline' || v.state === 'corrupt'
          ? v.state
          : 'locked';
    scopeChildren.push(
      el(
        'div',
        { className: 'scope-row' },
        el(
          'button',
          {
            type: 'button',
            className: `nav-item scope-main-btn${isSel ? ' active' : ''}`,
            dataset: { scopeType: 'vault', vaultUuid: v.uuid },
            onClick: () => handlers.onSelectScope?.('vault', v.uuid),
          },
          icon(v.unlocked ? 'vault' : 'lock', 'ico nav-ico'),
          el('span', { className: 'nav-label', textContent: label }),
          el('span', { className: `nav-count scope-state-${v.state}`, textContent: stateTag })
        ),
        v.state === 'locked'
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn-icon btn-xs',
                title: `Unlock ${v.filename}`,
                'aria-label': `Unlock ${v.filename}`,
                onClick: () => handlers.onPromptUnlockVault?.(v),
              },
              icon('unlock', 'ico ico-xs')
            )
          : v.unlocked && unlockedVaults.length > 1
            ? el(
                'button',
                {
                  type: 'button',
                  className: 'btn-icon btn-xs',
                  title: `Lock ${label}`,
                  'aria-label': `Lock ${label}`,
                  onClick: () => handlers.onLockSingleVault?.(v.uuid),
                },
                icon('lock', 'ico ico-xs')
              )
            : null
      )
    );
  }

  scopeChildren.push(
    el(
      'div',
      { className: 'scope-actions-bar' },
      el(
        'button',
        {
          type: 'button',
          id: 'new-collection-btn',
          className: 'btn-text-xs',
          onClick: () => handlers.onOpenCollectionDialog?.(null),
        },
        '+ Collection'
      ),
      el(
        'button',
        {
          type: 'button',
          id: 'manage-vaults-btn',
          className: 'btn-text-xs',
          onClick: () => handlers.onOpenVaultManager?.(),
        },
        journal.length > 0 ? `Manage (${journal.length} pending)` : 'Manage Vaults…'
      )
    )
  );

  const scopesBlock = buildCollapsibleSection({
    id: 'vaults',
    title: 'Vaults & Collections',
    isCollapsed: collapsedSections.has('vaults'),
    onToggle: handlers.onToggleSection,
    children: scopeChildren,
  });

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

  const collapsedTags = state.collapsedTags || new Set();
  const tagRows = [];
  function appendTagTreeRows(nodeMap, depth) {
    const sorted = [...nodeMap.values()].sort((a, b) => a.name.localeCompare(b.name));
    for (const node of sorted) {
      const hasChildren = node.children.size > 0;
      const isNodeCollapsed = collapsedTags.has(node.fullPath);
      const navItem = buildNavItem({
        viewKey: `tag:${node.fullPath}`,
        iconName: 'tag',
        label: node.name,
        countVal: node.count,
        activeView: activeNav,
        onSelect: handlers.onSelectView,
      });
      navItem.classList.add('nav-tag-btn');
      navItem.title = node.fullPath;

      const row = el(
        'div',
        { className: 'nav-tag-row', style: { '--tag-depth': String(depth) } },
        hasChildren
          ? el(
              'button',
              {
                type: 'button',
                className: 'nav-tree-toggle',
                'aria-expanded': isNodeCollapsed ? 'false' : 'true',
                'aria-label': `${isNodeCollapsed ? 'Expand' : 'Collapse'} tag ${node.fullPath}`,
                onClick: (ev) => {
                  ev.stopPropagation();
                  handlers.onToggleTagNode?.(node.fullPath);
                },
              },
              el('span', { 'aria-hidden': 'true', textContent: isNodeCollapsed ? '▸' : '▾' })
            )
          : el('span', { className: 'nav-tree-spacer', 'aria-hidden': 'true' }),
        navItem
      );
      tagRows.push(row);
      if (hasChildren && !isNodeCollapsed) {
        appendTagTreeRows(node.children, depth + 1);
      }
    }
  }
  appendTagTreeRows(stats.tagRoot.children, 0);

  const tagsBlock =
    tagRows.length > 0
      ? buildCollapsibleSection({
          id: 'tags',
          title: 'Tags',
          isCollapsed: collapsedSections.has('tags'),
          onToggle: handlers.onToggleSection,
          children: tagRows,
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
    el('nav', { className: 'sidebar-nav', 'aria-label': 'Vault collections' }, scopesBlock, primaryBlock, categoriesBlock, tagsBlock, foldersBlock, collectionsBlock, utilsBlock),
    footer
  );
  container.scrollTop = savedScroll;

  return {
    folders: stats.folders,
    collections: stats.collections,
    tags: stats.tags,
  };
}
