import { el, clear, mount } from '../dom.js';
import { icon } from '../icons.js';

function computeSidebarStats(allEntries, auditCache, favoriteIds) {
  const favSet = new Set(favoriteIds || []);
  const folders = new Map();
  const cols = new Map();
  let loginCount = 0;
  let noteCount = 0;
  let favCount = 0;

  for (const e of allEntries) {
    if (e.folder) folders.set(e.folder, (folders.get(e.folder) || 0) + 1);
    if (e.collection) cols.set(e.collection, (cols.get(e.collection) || 0) + 1);
    if (e.username || e.url) loginCount += 1;
    else noteCount += 1;
    if (favSet.has(e.id) || (e.collection || '').toLowerCase() === 'favorites') {
      favCount += 1;
    }
  }

  const summary = auditCache?.summary || null;
  const watchtowerIssues = summary
    ? summary.weakCount + summary.reusedEntryCount + summary.insecureUrlCount
    : 0;

  return {
    total: allEntries.length,
    favCount,
    loginCount,
    noteCount,
    watchtowerIssues,
    totpCount: summary ? summary.totpCount : 0,
    passkeyCount: summary ? summary.passkeyCount : 0,
    folders,
    collections: cols,
  };
}

function buildNavItem({ viewKey, iconName, label, countId = null, countVal = null, badgeVal = null, activeView, onSelect }) {
  const isCurrent = activeView === viewKey;
  let trailing = null;
  if (badgeVal !== null) {
    trailing = el(
      'span',
      { id: countId, className: 'nav-badge', hidden: badgeVal <= 0 },
      String(badgeVal),
    );
  } else if (countVal !== null) {
    const hideCount = countId === 'count-totp' || countId === 'count-passkeys' || countId === 'count-favorites';
    trailing = el(
      'span',
      { id: countId, className: 'nav-count', hidden: hideCount && countVal <= 0 },
      String(countVal),
    );
  }

  return el(
    'button',
    {
      type: 'button',
      className: 'nav-item',
      dataset: { view: viewKey },
      ariaCurrent: isCurrent ? 'page' : null,
      onClick: () => { onSelect(viewKey); },
    },
    icon(iconName, 'ico nav-ico'),
    el('span', { className: 'nav-label' }, label),
    trailing,
  );
}

function buildCollapsibleSection({ id, title, isCollapsed, onToggle, children }) {
  const bodyId = `sidebar-sec-${id}`;
  return el(
    'section',
    { className: 'nav-section', dataset: { collapsed: isCollapsed ? 'true' : 'false' } },
    el(
      'button',
      {
        type: 'button',
        className: 'nav-section-toggle',
        ariaExpanded: isCollapsed ? 'false' : 'true',
        'aria-controls': bodyId,
        onClick: () => { onToggle(id); },
      },
      el('span', { className: 'nav-section-label' }, title),
      icon('chevron-down', 'ico ico-xs nav-chevron'),
    ),
    el(
      'div',
      { id: bodyId, className: 'nav-section-body', hidden: isCollapsed },
      el('div', { className: 'nav-group' }, ...children),
    ),
  );
}

export function renderSidebar({ container, state, handlers }) {
  if (!container) return;
  const { allEntries, auditCache, activeView, collapsedSections, favoriteIds, currentStatus } = state;
  const stats = computeSidebarStats(allEntries, auditCache, favoriteIds);
  const collapsed = collapsedSections || { categories: false, folders: false, collections: false };

  const header = el(
    'div',
    { className: 'sidebar-header' },
    el(
      'div',
      { className: 'sidebar-vault-id' },
      el('img', { src: '/icon.svg', alt: '', width: '24', height: '24', className: 'sidebar-vault-logo' }),
      el(
        'div',
        { className: 'sidebar-vault-meta' },
        el('span', { className: 'sidebar-title' }, 'Personal Vault'),
        el('span', { className: 'sidebar-vault-sub' }, 'Lockfast C11'),
      ),
    ),
    el(
      'div',
      { className: 'sidebar-header-right' },
      el('span', { id: 'sidebar-total-badge', className: 'vault-count-pill', title: 'Total items' }, String(stats.total)),
      el(
        'button',
        {
          type: 'button',
          id: 'close-sidebar-btn',
          className: 'btn-icon sidebar-close-btn',
          ariaLabel: 'Close navigation sidebar',
          onClick: handlers.onCloseMobile,
        },
        icon('x'),
      ),
    ),
  );

  const primaryGroup = el(
    'div',
    { className: 'nav-group nav-group-primary' },
    buildNavItem({
      viewKey: 'all',
      iconName: 'vault',
      label: 'All Items',
      countId: 'count-all',
      countVal: stats.total,
      activeView,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'favorites',
      iconName: 'star',
      label: 'Favorites',
      countId: 'count-favorites',
      countVal: stats.favCount,
      activeView,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'watchtower',
      iconName: 'shield',
      label: 'Watchtower',
      countId: 'count-watchtower',
      badgeVal: stats.watchtowerIssues,
      activeView,
      onSelect: handlers.onSelectView,
    }),
    buildNavItem({
      viewKey: 'totp',
      iconName: 'clock',
      label: '2FA Codes',
      countId: 'count-totp',
      countVal: stats.totpCount,
      activeView,
      onSelect: handlers.onSelectView,
    }),
  );

  const categoriesSec = buildCollapsibleSection({
    id: 'categories',
    title: 'Categories',
    isCollapsed: collapsed.categories,
    onToggle: handlers.onToggleSection,
    children: [
      buildNavItem({
        viewKey: 'cat:logins',
        iconName: 'key',
        label: 'Logins',
        countId: 'count-logins',
        countVal: stats.loginCount,
        activeView,
        onSelect: handlers.onSelectView,
      }),
      buildNavItem({
        viewKey: 'cat:passkeys',
        iconName: 'passkey',
        label: 'Passkeys',
        countId: 'count-passkeys',
        countVal: stats.passkeyCount,
        activeView,
        onSelect: handlers.onSelectView,
      }),
      buildNavItem({
        viewKey: 'cat:notes',
        iconName: 'note',
        label: 'Secure Notes',
        countId: 'count-notes',
        countVal: stats.noteCount,
        activeView,
        onSelect: handlers.onSelectView,
      }),
    ],
  });

  const folderEntries = Array.from(stats.folders.entries()).toSorted((a, b) => a[0].localeCompare(b[0]));
  const collectionEntries = Array.from(stats.collections.entries()).toSorted((a, b) => a[0].localeCompare(b[0]));

  const tagChildren = [];
  if (folderEntries.length === 0 && collectionEntries.length === 0) {
    tagChildren.push(el('span', { className: 'nav-empty-hint' }, 'No folders or collections'));
  } else {
    for (const [name, count] of folderEntries) {
      tagChildren.push(buildNavItem({
        viewKey: `folder:${name}`,
        iconName: 'folder',
        label: name,
        countVal: count,
        activeView,
        onSelect: handlers.onSelectView,
      }));
    }
    for (const [name, count] of collectionEntries) {
      tagChildren.push(buildNavItem({
        viewKey: `col:${name}`,
        iconName: 'tag',
        label: name,
        countVal: count,
        activeView,
        onSelect: handlers.onSelectView,
      }));
    }
  }

  const foldersSec = buildCollapsibleSection({
    id: 'folders',
    title: 'Folders & Collections',
    isCollapsed: collapsed.folders,
    onToggle: handlers.onToggleSection,
    children: tagChildren,
  });

  const scrollRegion = el(
    'div',
    { className: 'sidebar-scroll' },
    el(
      'nav',
      { className: 'sidebar-nav', ariaLabel: 'Primary vault categories' },
      primaryGroup,
      categoriesSec,
      foldersSec,
    ),
  );

  const st = currentStatus || {};
  const utilityDock = el(
    'div',
    { className: 'sidebar-utility-dock' },
    el(
      'div',
      { className: 'utility-list' },
      el(
        'button',
        { type: 'button', id: 'nav-gen-btn', className: 'utility-item', onClick: handlers.onOpenGenerator },
        icon('dice', 'ico ico-sm nav-ico'),
        el('span', { className: 'nav-label' }, 'Generator'),
        el('kbd', { className: 'utility-kbd' }, 'p'),
      ),
      el(
        'button',
        { type: 'button', id: 'nav-transfer-btn', className: 'utility-item', onClick: handlers.onOpenTransfer },
        icon('transfer', 'ico ico-sm nav-ico'),
        el('span', { className: 'nav-label' }, 'Import & Export'),
      ),
      el(
        'button',
        { type: 'button', id: 'nav-emergency-btn', className: 'utility-item', onClick: handlers.onOpenEmergency },
        icon('lifebuoy', 'ico ico-sm nav-ico'),
        el('span', { className: 'nav-label' }, 'Emergency Kit'),
      ),
      el(
        'button',
        { type: 'button', id: 'nav-settings-btn', className: 'utility-item', onClick: handlers.onOpenSettings },
        icon('settings', 'ico ico-sm nav-ico'),
        el('span', { className: 'nav-label' }, 'Settings'),
      ),
    ),
    el(
      'div',
      { className: 'sidebar-dock-meta' },
      el(
        'div',
        { className: 'agent-summary' },
        el('span', {
          id: 'agent-dot',
          className: 'agent-dot',
          dataset: { state: st.unlocked ? 'unlocked' : 'locked' },
        }),
        el(
          'span',
          { id: 'agent-pill', className: 'agent-text' },
          st.agentRunning
            ? `Agent ON · ${Math.round((st.agentIdleTimeoutSec || 900) / 60)}m`
            : (st.unlocked ? 'Unlocked' : 'Agent OFF'),
        ),
      ),
      el(
        'button',
        {
          type: 'button',
          id: 'open-help-btn',
          className: 'btn-sidebar-icon',
          ariaLabel: 'Keyboard shortcuts',
          title: 'Shortcuts (?)',
          onClick: handlers.onOpenHelp,
        },
        '?',
      ),
    ),
  );

  clear(container);
  mount(container, header, scrollRegion, utilityDock);
  return { folders: stats.folders, collections: stats.collections };
}
