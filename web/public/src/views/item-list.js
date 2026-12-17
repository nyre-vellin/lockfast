import { el, svgEl, clear, mount } from '../dom.js';
import { getSquircleAvatarData, extractHost, inlineSvgIcon } from '../icons.js';

function buildMiniStarIcon() {
  return svgEl(
    'svg',
    {
      className: 'ico entry-badge-ico entry-badge-star',
      viewBox: '0 0 24 24',
      fill: 'currentColor',
      'aria-hidden': 'true',
    },
    svgEl('path', {
      d: 'm12 3.2 2.7 5.5 6 .9-4.3 4.2 1 6-5.4-2.8-5.4 2.8 1-6-4.3-4.2 6-.9L12 3.2Z',
    }),
  );
}

function buildMiniClearIcon() {
  return svgEl(
    'svg',
    {
      className: 'ico ico-xs',
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '2.2',
      'stroke-linecap': 'round',
      'aria-hidden': 'true',
    },
    svgEl('path', { d: 'M6 6l12 12M18 6 6 18' }),
  );
}

function buildSquircleAvatar(entry, aInfo) {
  const isLogin = Boolean(entry.username || entry.url);
  const isPasskeyOnly = !isLogin && Boolean(aInfo?.hasPasskey);
  const isNote = !isLogin && !isPasskeyOnly;

  if (isPasskeyOnly) {
    return el(
      'div',
      {
        className: 'item-avatar item-avatar-glyph',
        dataset: { kind: 'passkey' },
        ariaHidden: 'true',
      },
      inlineSvgIcon('passkey', 'ico ico-sm'),
    );
  }

  if (isNote) {
    return el(
      'div',
      {
        className: 'item-avatar item-avatar-glyph',
        dataset: { kind: 'note' },
        ariaHidden: 'true',
      },
      inlineSvgIcon('note', 'ico ico-sm'),
    );
  }

  const av = getSquircleAvatarData(entry.title, entry.url);
  return el(
    'div',
    {
      className: 'item-avatar',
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

export function initListHeader({ container, sortBy, onSortChange, onClearFilter }) {
  if (!container) return null;

  const countNum = el('span', { id: 'entries-count' }, '0');
  const countUnit = el('span', { id: 'entries-count-unit' }, ' items');
  const activeViewTitle = el('span', { id: 'active-view-title', className: 'visually-hidden' }, 'All Items');
  const filterChipText = el('span', { id: 'list-filter-label', className: 'list-filter-label' }, '');

  const filterChip = el(
    'button',
    {
      type: 'button',
      id: 'list-filter-chip',
      className: 'list-filter-chip',
      hidden: true,
      ariaLabel: 'Clear active filter',
      onClick: onClearFilter,
    },
    filterChipText,
    buildMiniClearIcon(),
  );

  const sortSelect = el(
    'select',
    {
      id: 'sort-select',
      name: 'sortBy',
      className: 'sort-select',
      value: sortBy || 'title',
      onChange: (e) => onSortChange(e.target.value),
    },
    el('option', { value: 'title', selected: sortBy === 'title' }, 'Title'),
    el('option', { value: 'updated', selected: sortBy === 'updated' }, 'Modified'),
    el('option', { value: 'created', selected: sortBy === 'created' }, 'Created'),
  );

  const header = el(
    'div',
    { className: 'list-header' },
    el(
      'div',
      { className: 'list-header-left' },
      el('span', { className: 'list-count-text' }, countNum, countUnit),
      activeViewTitle,
      filterChip,
    ),
    el(
      'div',
      { className: 'list-header-right' },
      el('label', { htmlFor: 'sort-select', className: 'visually-hidden' }, 'Sort items'),
      sortSelect,
    ),
  );

  clear(container);
  mount(container, header);

  return { countNum, countUnit, activeViewTitle, filterChip, filterChipText, sortSelect };
}

export function updateListHeader(refs, { count, activeView, activeViewLabel, searchQuery, sortBy }) {
  if (!refs) return;
  refs.countNum.textContent = String(count);
  refs.countUnit.textContent = count === 1 ? ' item' : ' items';
  refs.activeViewTitle.textContent = activeViewLabel || 'All Items';
  if (sortBy && refs.sortSelect.value !== sortBy) {
    refs.sortSelect.value = sortBy;
  }

  const trimmed = (searchQuery || '').trim();
  const hasFilter = activeView !== 'all' || trimmed.length > 0;
  refs.filterChip.hidden = !hasFilter;
  if (hasFilter) {
    const label = trimmed
      ? `“${trimmed}”`
      : activeViewLabel.replace(/^(Folder|Collection):\s*/, '');
    refs.filterChipText.textContent = label;
    refs.filterChip.setAttribute('aria-label', `Clear filter ${label}`);
  }
}

export function renderItemList({
  container,
  filteredEntries,
  allEntriesCount,
  selectedId,
  auditCache,
  favoriteIds,
  activeView,
  activeViewLabel,
  searchQuery,
  handlers,
}) {
  if (!container) return;
  clear(container);

  if (allEntriesCount === 0) {
    mount(
      container,
      el(
        'div',
        { className: 'list-empty-state' },
        el('div', { className: 'list-empty-emblem', ariaHidden: 'true' }, inlineSvgIcon('vault', 'ico list-empty-ico')),
        el('p', { className: 'list-empty-title' }, 'Your vault is empty'),
        el('p', { className: 'list-empty-copy' }, 'Create a login, passkey, or secure note to get started.'),
        el(
          'button',
          {
            type: 'button',
            id: 'list-empty-add-btn',
            className: 'btn btn-primary btn-sm',
            onClick: handlers.onNewItem,
          },
          inlineSvgIcon('plus', 'ico ico-xs'),
          el('span', null, 'New Item'),
        ),
      ),
    );
    return;
  }

  if (filteredEntries.length === 0) {
    const trimmed = (searchQuery || '').trim();
    const emptyCopy = trimmed
      ? `No items match “${trimmed}”.`
      : `No items in ${activeViewLabel || 'this filter'}.`;
    mount(
      container,
      el(
        'div',
        { className: 'list-empty-state' },
        el('div', { className: 'list-empty-emblem', ariaHidden: 'true' }, inlineSvgIcon('search', 'ico list-empty-ico')),
        el('p', { className: 'list-empty-title' }, 'No matching items'),
        el('p', { className: 'list-empty-copy' }, emptyCopy),
        el(
          'button',
          {
            type: 'button',
            id: 'list-empty-clear-btn',
            className: 'btn btn-secondary btn-sm',
            onClick: handlers.onClearFilter,
          },
          'Clear filter',
        ),
      ),
    );
    return;
  }

  const favSet = new Set(favoriteIds || []);

  const rows = filteredEntries.map((entry) => {
    const isSelected = entry.id === selectedId;
    const aInfo = auditCache?.itemsMap.get(entry.id);
    const isLogin = Boolean(entry.username || entry.url);
    const isPasskeyOnly = !isLogin && Boolean(aInfo?.hasPasskey);
    const isNote = !isLogin && !isPasskeyOnly;
    const isFavorite = favSet.has(entry.id) || (entry.collection || '').toLowerCase() === 'favorites';

    const avatar = buildSquircleAvatar(entry, aInfo);
    const subtitle =
      entry.username ||
      extractHost(entry.url) ||
      entry.folder ||
      (isPasskeyOnly ? 'Passkey' : isNote ? 'Secure Note' : 'Login');

    const badgeIcons = [];
    if (isFavorite) badgeIcons.push(buildMiniStarIcon());
    if (aInfo?.hasPasskey) badgeIcons.push(inlineSvgIcon('passkey', 'ico entry-badge-ico'));
    if (aInfo?.hasTotp) badgeIcons.push(inlineSvgIcon('clock', 'ico entry-badge-ico'));

    const badgesNode = badgeIcons.length > 0
      ? el('span', { className: 'entry-row-badges', ariaHidden: 'true' }, ...badgeIcons)
      : null;

    const btn = el(
      'button',
      {
        type: 'button',
        className: 'entry-item-btn',
        role: 'option',
        ariaSelected: isSelected ? 'true' : 'false',
        onClick: () => handlers.onSelect(entry.id),
      },
      avatar,
      el(
        'span',
        { className: 'entry-text-col' },
        el('span', { className: 'entry-title' }, entry.title || `#${entry.id}`),
        el('span', { className: 'entry-subtitle' }, subtitle),
      ),
      badgesNode,
    );

    const quickCopy = isLogin || aInfo?.hasPassword
      ? el(
          'button',
          {
            type: 'button',
            className: 'entry-quick-copy',
            ariaLabel: `Copy password for ${entry.title || `#${entry.id}`}`,
            title: 'Copy password',
            onClick: (ev) => {
              ev.stopPropagation();
              handlers.onQuickCopy(entry.id);
            },
          },
          inlineSvgIcon('copy', 'ico ico-xs'),
        )
      : null;

    return el(
      'div',
      {
        className: 'entry-row',
        role: 'none',
        dataset: {
          id: String(entry.id),
          selected: isSelected ? 'true' : 'false',
          hasBadges: badgeIcons.length > 0 ? 'true' : 'false',
        },
      },
      btn,
      quickCopy,
    );
  });

  mount(container, rows);
}

export function syncSelectedRow(container, selectedId) {
  if (!container) return;
  for (const row of container.querySelectorAll('.entry-row')) {
    const isSel = Number(row.dataset.id) === selectedId;
    row.dataset.selected = isSel ? 'true' : 'false';
    const btn = row.querySelector('.entry-item-btn');
    if (btn) btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
    if (isSel) {
      row.scrollIntoView({ block: 'nearest' });
    }
  }
}
