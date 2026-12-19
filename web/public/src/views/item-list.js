import { clear, el, mount } from '../dom.js';
import { getCategoryMeta, inferEntryType } from '../categories.js';
import { createSquircleAvatar } from '../format.js';
import { icon, inlineSvgIcon } from '../icons.js';

let chunkRenderId = 0;

function entrySubtitle(entry, categoryMeta) {
  if (entry.username && entry.url) return `${entry.username} · ${entry.url.replace(/^https?:\/\/(www\.)?/, '').split('/')[0]}`;
  if (entry.username) return entry.username;
  if (entry.url) return entry.url.replace(/^https?:\/\/(www\.)?/, '').split('/')[0];
  if (entry.folder) return entry.folder;
  return categoryMeta.label;
}

function buildEntryRow(entry, { selectedKey, selectedIds, auditInfo, activeNav, showVaultBadge, handlers }) {
  const k = handlers.keyFor(entry);
  const isSelected = selectedKey != null && selectedKey === k;
  const isChecked = selectedIds.has(k);
  const type = inferEntryType(entry);
  const catMeta = getCategoryMeta(type);
  const hasTotp = Boolean(auditInfo?.hasTotp ?? entry.hasTotp);
  const hasPasskey = Boolean(auditInfo?.hasPasskey ?? entry.hasPasskey);
  const isWeakOrReused =
    activeNav !== 'trash' &&
    activeNav !== 'archive' &&
    auditInfo &&
    ((auditInfo.hasPassword && auditInfo.strengthScore < 60) || auditInfo.reused);

  const badges = [];
  if (entry.favorite) {
    badges.push(el('span', { className: 'row-fav-star', title: 'Favorite' }, inlineSvgIcon('star-filled', 'ico ico-xs')));
  }
  if (isWeakOrReused) {
    badges.push(
      el('span', {
        className: 'row-health-dot',
        title: auditInfo.reused ? 'Reused password' : 'Weak password',
      })
    );
  }
  if (hasPasskey) {
    badges.push(el('span', { className: 'row-mini-badge', title: 'Passkey stored' }, icon('passkey', 'ico ico-xs')));
  }
  if (hasTotp) {
    badges.push(el('span', { className: 'row-mini-badge is-totp', title: '2FA configured' }, icon('clock', 'ico ico-xs')));
  }

  const row = el(
    'div',
    {
      className: `entry-row${isSelected ? ' active' : ''}${isChecked ? ' is-checked' : ''}`,
      role: 'option',
      tabindex: isSelected ? '0' : '-1',
      dataset: { key: k, id: String(entry.id), vaultUuid: entry.vaultUuid || '' },
      'aria-selected': isSelected ? 'true' : 'false',
      onClick: (e) => {
        if (e.shiftKey || e.ctrlKey || e.metaKey) {
          e.preventDefault();
          handlers.onToggleCheck?.(k, entry, e);
          return;
        }
        handlers.onSelect(entry);
      },
      onContextmenu: (e) => {
        e.preventDefault();
        handlers.onContextMenu?.(entry, { point: { x: e.clientX, y: e.clientY } });
      },
    },
    el(
      'button',
      {
        type: 'button',
        className: `row-select-check${isChecked ? ' checked' : ''}`,
        tabindex: -1,
        'aria-hidden': 'true',
        title: 'Select item',
        onClick: (e) => {
          e.stopPropagation();
          handlers.onToggleCheck?.(k, entry, e);
        },
      },
      isChecked ? icon('check', 'ico ico-xs') : null
    ),
    createSquircleAvatar({ entry, auditInfo }),
    el(
      'div',
      { className: 'entry-row-body' },
      el(
        'div',
        { className: 'entry-row-top' },
        el('span', { className: 'entry-row-title', textContent: entry.title || 'Untitled Item' }),
        type !== 'login' ? el('span', { className: 'row-cat-pill', textContent: catMeta.label }) : null,
        showVaultBadge && entry.vaultName ? el('span', { className: 'row-vault-pill', textContent: entry.vaultName }) : null
      ),
      el('div', { className: 'entry-row-sub', textContent: entrySubtitle(entry, catMeta) })
    ),
    badges.length > 0 ? el('div', { className: 'entry-row-badges' }, ...badges) : null,
    el(
      'button',
      {
        type: 'button',
        className: 'row-quick-copy-btn',
        tabindex: -1,
        'aria-hidden': 'true',
        title: 'Copy primary credential',
        onClick: (e) => {
          e.stopPropagation();
          handlers.onQuickCopy(entry);
        },
      },
      icon('copy', 'ico ico-xs')
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'row-more-btn',
        tabindex: -1,
        'aria-hidden': 'true',
        title: 'Item actions',
        onClick: (e) => {
          e.stopPropagation();
          handlers.onContextMenu?.(entry, { anchorEl: e.currentTarget });
        },
      },
      inlineSvgIcon('dots', 'ico ico-xs')
    )
  );
  return row;
}

export function initListHeader({
  container,
  sortBy,
  sortDir = 'asc',
  onSortChange,
  onSortDirChange,
  onClearFilter,
  onEmptyTrash,
}) {
  const countNum = el('strong', { id: 'item-count-badge', textContent: '0' });
  const countUnit = el('span', { id: 'item-count-unit', textContent: 'items' });
  const activeViewTitle = el('span', { id: 'list-view-name', className: 'muted', textContent: 'All Items' });
  const filterChipText = el('span', { id: 'list-filter-label', textContent: 'Filtered' });
  const filterChip = el(
    'button',
    {
      type: 'button',
      id: 'clear-list-filter-btn',
      className: 'filter-chip',
      hidden: true,
      title: 'Reset view & search',
      onClick: onClearFilter,
    },
    filterChipText,
    icon('x', 'ico ico-xs')
  );

  const emptyTrashBtn = el(
    'button',
    {
      type: 'button',
      id: 'empty-trash-btn',
      className: 'btn btn-danger btn-xs',
      hidden: true,
      onClick: () => onEmptyTrash?.(),
    },
    'Empty Trash'
  );

  const sortSelect = el(
    'select',
    {
      id: 'sort-select',
      className: 'sort-select',
      'aria-label': 'Sort items by',
      onChange: (e) => onSortChange(e.target.value),
    },
    el('option', { value: 'title', textContent: 'Name' }),
    el('option', { value: 'username', textContent: 'Username' }),
    el('option', { value: 'modified', textContent: 'Modified' }),
    el('option', { value: 'strength', textContent: 'Strength' })
  );
  sortSelect.value = sortBy || 'title';

  const sortDirBtn = el(
    'button',
    {
      type: 'button',
      id: 'sort-dir-btn',
      className: 'btn-icon btn-xs sort-dir-btn',
      title: sortDir === 'desc' ? 'Descending order' : 'Ascending order',
      'aria-label': sortDir === 'desc' ? 'Sort descending' : 'Sort ascending',
      textContent: sortDir === 'desc' ? '↓' : '↑',
      onClick: () => onSortDirChange?.(),
    }
  );

  clear(container);
  mount(
    container,
    el(
      'div',
      { className: 'list-header' },
      el('div', { className: 'list-count-row' }, countNum, ' ', countUnit, ' · ', activeViewTitle, filterChip),
      el('div', { className: 'list-controls-row' }, emptyTrashBtn, sortSelect, sortDirBtn)
    )
  );

  return { countNum, countUnit, activeViewTitle, filterChip, filterChipText, sortSelect, sortDirBtn, emptyTrashBtn };
}

export function updateListHeader(refs, { count, activeView, activeViewLabel, searchQuery, sortBy, sortDir }) {
  refs.countNum.textContent = String(count);
  refs.countUnit.textContent = count === 1 ? 'item' : 'items';
  refs.activeViewTitle.textContent = activeViewLabel;
  refs.sortSelect.value = sortBy || 'title';
  if (refs.sortDirBtn) {
    const desc = sortDir === 'desc';
    refs.sortDirBtn.textContent = desc ? '↓' : '↑';
    refs.sortDirBtn.title = desc ? 'Sort descending (toggle)' : 'Sort ascending (toggle)';
    refs.sortDirBtn.setAttribute('aria-label', desc ? 'Descending sort' : 'Ascending sort');
  }
  if (refs.emptyTrashBtn) {
    refs.emptyTrashBtn.hidden = !(activeView === 'trash' && count > 0);
  }
  const hasFilter = activeView !== 'all' || Boolean(searchQuery);
  refs.filterChip.hidden = !hasFilter;
  if (hasFilter) {
    refs.filterChipText.textContent = searchQuery ? `Search: "${searchQuery}"` : activeViewLabel;
  }
}

export function renderBulkActionBar({
  container,
  selectedIds,
  filteredEntries,
  activeNav,
  keyFor,
  onSelectAll,
  onClearSelection,
  onBulkAction,
}) {
  if (!container) return;
  const handlersKey = keyFor || ((e) => (e.vaultUuid ? `${e.vaultUuid}:${e.id}` : String(e.id)));
  const count = selectedIds.size;
  if (count === 0) {
    container.hidden = true;
    clear(container);
    return;
  }
  container.hidden = false;
  const allSelected = filteredEntries.length > 0 && filteredEntries.every((e) => selectedIds.has(handlersKey(e)));

  const actions = [];
  if (activeNav === 'trash') {
    actions.push(
      el('button', { type: 'button', className: 'btn btn-secondary btn-xs', onClick: () => onBulkAction('restore') }, 'Restore'),
      el('button', { type: 'button', className: 'btn btn-danger btn-xs', onClick: () => onBulkAction('delete') }, 'Delete')
    );
  } else {
    actions.push(
      el('button', { type: 'button', className: 'btn btn-ghost btn-xs', onClick: () => onBulkAction('favorite') }, 'Favorite'),
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-ghost btn-xs',
          onClick: () => onBulkAction(activeNav === 'archive' ? 'unarchive' : 'archive'),
        },
        activeNav === 'archive' ? 'Unarchive' : 'Archive'
      ),
      el('button', { type: 'button', className: 'btn btn-secondary btn-xs', onClick: () => onBulkAction('transfer') }, 'Copy / Move…'),
      el('button', { type: 'button', className: 'btn btn-danger btn-xs', onClick: () => onBulkAction('trash') }, 'Trash')
    );
  }

  mount(
    container,
    el(
      'div',
      { className: 'bulk-bar' },
      el('span', { className: 'bulk-count', textContent: `${count} selected` }),
      el(
        'button',
        {
          type: 'button',
          className: 'btn-text-xs',
          onClick: () => (allSelected ? onClearSelection() : onSelectAll()),
          textContent: allSelected ? 'Deselect' : 'Select All',
        }
      ),
      el('div', { className: 'bulk-actions' }, ...actions),
      el(
        'button',
        {
          type: 'button',
          className: 'btn-icon btn-xs',
          'aria-label': 'Clear selection',
          onClick: onClearSelection,
        },
        icon('x', 'ico ico-xs')
      )
    )
  );
}

export function renderItemList({
  container,
  entries,
  totalVaultCount,
  selectedId,
  selectedKey = null,
  selectedIds = new Set(),
  activeNav,
  searchQuery,
  auditCache,
  showVaultBadge = false,
  handlers,
}) {
  const keyFor = handlers.keyFor || ((e) => (e.vaultUuid ? `${e.vaultUuid}:${e.id}` : String(e.id)));
  const useSelectedKey = selectedKey ?? (selectedId != null ? String(selectedId) : null);
  const myRender = ++chunkRenderId;
  clear(container);

  if (entries.length === 0) {
    if (totalVaultCount === 0 && activeNav === 'all' && !searchQuery) {
      mount(
        container,
        el(
          'div',
          { className: 'empty-list-card' },
          icon('vault', 'ico'),
          el('h3', { textContent: 'Your vault is empty' }),
          el('p', { className: 'muted', textContent: 'Add your first item, login, card, or import an existing 1Password / Bitwarden backup.' }),
          el(
            'div',
            { className: 'empty-list-actions' },
            el('button', { type: 'button', className: 'btn btn-primary btn-sm', onClick: handlers.onNewItem }, 'New Item'),
            el('button', { type: 'button', className: 'btn btn-secondary btn-sm', onClick: handlers.onOpenImport }, 'Import')
          )
        )
      );
    } else {
      const emptyLabel =
        activeNav === 'trash'
          ? 'Trash is empty'
          : activeNav === 'archive'
            ? 'No archived items'
            : 'No matching items';
      mount(
        container,
        el(
          'div',
          { className: 'empty-list-card' },
          icon(activeNav === 'trash' ? 'trash' : activeNav === 'archive' ? 'archive' : 'search', 'ico'),
          el('h3', { textContent: emptyLabel }),
          el('p', {
            className: 'muted',
            textContent: searchQuery ? `Nothing matched "${searchQuery}".` : 'Items you add or filter here will appear in this list.',
          }),
          activeNav !== 'all' || searchQuery
            ? el('button', { type: 'button', className: 'btn btn-secondary btn-sm', onClick: handlers.onClearFilter }, 'Show All Items')
            : null
        )
      );
    }
    return;
  }

  const rowOpts = (entry) => ({
    selectedKey: useSelectedKey,
    selectedIds,
    auditInfo: auditCache?.get(keyFor(entry)) || auditCache?.get(entry.id) || null,
    activeNav,
    showVaultBadge,
    handlers: { ...handlers, keyFor },
  });

  const FIRST_BATCH = 80;
  const CHUNK_SIZE = 120;
  const firstFrag = document.createDocumentFragment();
  const initialEnd = Math.min(entries.length, FIRST_BATCH);
  for (let i = 0; i < initialEnd; i++) {
    firstFrag.appendChild(buildEntryRow(entries[i], rowOpts(entries[i])));
  }
  container.appendChild(firstFrag);

  if (entries.length > FIRST_BATCH) {
    let offset = FIRST_BATCH;
    const pump = () => {
      if (myRender !== chunkRenderId) return;
      const frag = document.createDocumentFragment();
      const end = Math.min(entries.length, offset + CHUNK_SIZE);
      for (let i = offset; i < end; i++) {
        frag.appendChild(buildEntryRow(entries[i], rowOpts(entries[i])));
      }
      container.appendChild(frag);
      offset = end;
      if (offset < entries.length) {
        requestAnimationFrame(pump);
      }
    };
    requestAnimationFrame(pump);
  }
}

export function syncSelectedRow(container, selectedKeyOrId) {
  if (!container) return;
  const prev = container.querySelector('.entry-row.active');
  if (prev) {
    prev.classList.remove('active');
    prev.setAttribute('aria-selected', 'false');
    prev.setAttribute('tabindex', '-1');
  }
  if (selectedKeyOrId != null) {
    const sk = String(selectedKeyOrId);
    const next =
      container.querySelector(`.entry-row[data-key="${CSS.escape(sk)}"]`) ||
      container.querySelector(`.entry-row[data-id="${CSS.escape(sk)}"]`);
    if (next) {
      next.classList.add('active');
      next.setAttribute('aria-selected', 'true');
      next.setAttribute('tabindex', '0');
    }
  }
}
