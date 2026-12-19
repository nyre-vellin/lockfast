import { clear, el, mount, svgEl } from '../dom.js';
import { createSquircleAvatar, formatRelativeDate } from '../format.js';
import { icon } from '../icons.js';
import { entryKey } from '../state.js';

function scoreTierColor(score) {
  if (score >= 85) return 'good';
  if (score >= 60) return 'fair';
  return 'bad';
}

function buildScoreGauge(score) {
  const s = Math.max(0, Math.min(100, Number(score || 0)));
  const r = 46;
  const circ = 2 * Math.PI * r;
  const dash = circ * (1 - s / 100);
  const tier = scoreTierColor(s);

  const svg = svgEl(
    'svg',
    { class: 'wt-gauge-svg', width: '112', height: '112', viewBox: '0 0 112 112', 'aria-hidden': 'true' },
    svgEl('circle', { class: 'wt-gauge-track', cx: '56', cy: '56', r: String(r), fill: 'none', 'stroke-width': '9' }),
    svgEl('circle', {
      class: `wt-gauge-fill tier-${tier}`,
      cx: '56',
      cy: '56',
      r: String(r),
      fill: 'none',
      'stroke-width': '9',
      'stroke-linecap': 'round',
      'stroke-dasharray': circ.toFixed(2),
      'stroke-dashoffset': dash.toFixed(2),
      transform: 'rotate(-90 56 56)',
    })
  );

  return el(
    'div',
    { className: 'wt-gauge' },
    svg,
    el(
      'div',
      { className: 'wt-gauge-center' },
      el('strong', { textContent: String(s) }),
      el('span', { textContent: 'Score' })
    )
  );
}

function buildStatCard({ key, label, count, hint, activeFilter, tone, onSelect }) {
  return el(
    'button',
    {
      type: 'button',
      className: `wt-metric-card tone-${tone}${activeFilter === key ? ' active' : ''}`,
      'aria-pressed': activeFilter === key ? 'true' : 'false',
      onClick: () => onSelect(activeFilter === key ? 'all' : key),
    },
    el('span', { className: 'wt-metric-count', textContent: String(count) }),
    el('strong', { className: 'wt-metric-label', textContent: label }),
    el('span', { className: 'wt-metric-hint', textContent: hint })
  );
}

function buildFindingRow(entry, item, reasonLabel, badges, { showQuickFix, onInspectItem, onQuickReplace }) {
  return el(
    'div',
    { className: 'wt-finding-row' },
    el(
      'button',
      {
        type: 'button',
        className: 'wt-finding-main',
        onClick: () => onInspectItem(entry),
      },
      createSquircleAvatar({ entry, auditInfo: item }),
      el(
        'div',
        { className: 'wt-finding-body' },
        el('strong', { textContent: entry.title || 'Untitled' }),
        el('span', { className: 'muted', textContent: entry.username || entry.url || reasonLabel })
      ),
      el('div', { className: 'wt-finding-tags' }, ...badges)
    ),
    showQuickFix && onQuickReplace
      ? el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-xs wt-fix-btn',
            title: 'Generate unique strong password and update item',
            onClick: (e) => onQuickReplace(entry, e.currentTarget),
          },
          'Generate & Replace'
        )
      : null
  );
}

function buildFindingContent({
  auditCache,
  allEntries,
  wtFilter,
  onInspectItem,
  onQuickReplacePassword,
}) {
  const entryMap = new Map(allEntries.map((e) => [entryKey(e), e]));
  const items = auditCache?.items || [];

  const nodes = [];
  const showReusedGroups = wtFilter === 'all' || wtFilter === 'reused';

  if (showReusedGroups) {
    const groups = new Map();
    for (const item of items) {
      if (item.archived || !item.reused || !item.reuseTag) continue;
      const entry = entryMap.get(entryKey(item)) || allEntries.find((e) => e.id === item.id);
      if (!entry) continue;
      if (!groups.has(item.reuseTag)) groups.set(item.reuseTag, []);
      groups.get(item.reuseTag).push({ entry, item });
    }
    if (groups.size > 0) {
      let groupIdx = 1;
      for (const [, members] of groups) {
        if (members.length < 2) continue;
        nodes.push(
          el(
            'div',
            { className: 'wt-reuse-group' },
            el(
              'div',
              { className: 'wt-reuse-head' },
              el('span', { className: 'badge badge-bad', textContent: `Reused Cluster #${groupIdx++}` }),
              el('span', {
                className: 'muted',
                textContent: `${members.length} items share the exact same password`,
              })
            ),
            el(
              'div',
              { className: 'wt-reuse-list' },
              ...members.map(({ entry, item }) =>
                buildFindingRow(
                  entry,
                  item,
                  'Shared password',
                  [
                    item.strengthScore < 60
                      ? el('span', { className: 'badge badge-bad', textContent: `${item.strengthScore}%` })
                      : null,
                  ],
                  {
                    showQuickFix: true,
                    onInspectItem,
                    onQuickReplace: onQuickReplacePassword,
                  }
                )
              )
            )
          )
        );
      }
    }
  }

  for (const item of items) {
    if (item.archived) continue;
    const entry = entryMap.get(entryKey(item)) || allEntries.find((e) => e.id === item.id);
    if (!entry) continue;

    const isWeak = item.hasPassword && item.strengthScore < 60;
    const isReused = Boolean(item.reused);
    const isStale = Boolean(item.isStale);
    const isHttp = Boolean(item.insecureHttp);
    const isNo2fa = Boolean(item.missingTwoFactor);

    if (wtFilter === 'reused') continue; // handled in grouped view above
    if (wtFilter === 'weak' && !isWeak) continue;
    if (wtFilter === 'stale' && !isStale) continue;
    if (wtFilter === 'http' && !isHttp) continue;
    if (wtFilter === 'mfa' && !isNo2fa) continue;
    if (wtFilter === 'all' && !(isWeak || isStale || isHttp || isNo2fa)) continue;

    const badges = [];
    if (isWeak) badges.push(el('span', { className: 'badge badge-bad', textContent: `Weak ${item.strengthScore}%` }));
    if (isStale) badges.push(el('span', { className: 'badge badge-warn', textContent: `${item.ageDays}d old` }));
    if (isHttp) badges.push(el('span', { className: 'badge badge-warn', textContent: 'HTTP' }));
    if (isNo2fa) badges.push(el('span', { className: 'badge badge-muted', textContent: 'No saved OTP or passkey' }));

    nodes.push(
      buildFindingRow(entry, item, formatRelativeDate(entry.updatedAt || entry.createdAt), badges, {
        showQuickFix: isWeak || isStale,
        onInspectItem,
        onQuickReplace: onQuickReplacePassword,
      })
    );
  }

  return nodes;
}

export function renderWatchtowerView({
  container,
  auditCache,
  allEntries,
  wtFilter,
  handlers,
}) {
  const sum = auditCache?.summary || {};
  const filterTabs = [
    ['all', 'All Recommendations'],
    ['weak', `Weak (${sum.weakCount || 0})`],
    ['reused', `Reused (${sum.reusedGroupCount || 0} groups)`],
    ['stale', `Aged > 1 Yr (${sum.staleCount || 0})`],
    ['http', `HTTP (${sum.insecureUrlCount || 0})`],
    ['mfa', `No saved OTP or passkey (${sum.missing2faCount || 0})`],
  ];

  const tabBar = el(
    'div',
    { className: 'wt-filter-pills', role: 'tablist', 'aria-label': 'Watchtower finding filter' },
    ...filterTabs.map(([k, lbl]) =>
      el('button', {
        type: 'button',
        role: 'tab',
        className: `wt-pill${wtFilter === k ? ' active' : ''}`,
        'aria-selected': wtFilter === k ? 'true' : 'false',
        dataset: { wtFilter: k },
        textContent: lbl,
        onClick: () => handlers.onFilterChange(k),
      })
    )
  );

  const findings = buildFindingContent({
    auditCache,
    allEntries,
    wtFilter,
    onInspectItem: handlers.onInspectItem,
    onQuickReplacePassword: handlers.onQuickReplacePassword,
  });

  const findingsWrap = el(
    'div',
    { id: 'wt-findings-list', className: 'wt-findings-list' },
    findings.length > 0
      ? findings
      : el(
          'div',
          { className: 'empty-list-card dash-empty' },
          icon('shield', 'ico'),
          el('h3', { textContent: 'No issues in this Watchtower category' }),
          el('p', {
            className: 'muted',
            textContent: 'All checked items in your vault meet offline strength and hygiene rules.',
          })
        )
  );

  clear(container);
  mount(
    container,
    el(
      'header',
      { className: 'dash-header' },
      el(
        'div',
        null,
        el('h1', { id: 'wt-heading', className: 'dash-title', textContent: 'Watchtower Security Audit' }),
        el('p', {
          className: 'muted',
          textContent: '100% offline evaluation in locked C11 memory — zero external breach-API leaks.',
        })
      ),
      el(
        'button',
        { type: 'button', className: 'btn btn-secondary btn-sm', onClick: () => handlers.onRefresh?.() },
        'Re-scan Vault'
      )
    ),
    el(
      'div',
      { className: 'wt-hero-card' },
      buildScoreGauge(sum.healthScore),
      el(
        'div',
        { className: 'wt-metrics-grid' },
        buildStatCard({
          key: 'weak',
          label: 'Weak Passwords',
          count: sum.weakCount || 0,
          hint: 'Under 60% entropy score',
          activeFilter: wtFilter,
          tone: (sum.weakCount || 0) > 0 ? 'bad' : 'good',
          onSelect: handlers.onFilterChange,
        }),
        buildStatCard({
          key: 'reused',
          label: 'Reused Passwords',
          count: sum.reusedEntryCount || 0,
          hint: `${sum.reusedGroupCount || 0} shared cluster(s)`,
          activeFilter: wtFilter,
          tone: (sum.reusedEntryCount || 0) > 0 ? 'bad' : 'good',
          onSelect: handlers.onFilterChange,
        }),
        buildStatCard({
          key: 'stale',
          label: 'Items unchanged over a year',
          count: sum.staleCount || 0,
          hint: 'Over 365 days old',
          activeFilter: wtFilter,
          tone: (sum.staleCount || 0) > 0 ? 'warn' : 'good',
          onSelect: handlers.onFilterChange,
        }),
        buildStatCard({
          key: 'http',
          label: 'Unsecured HTTP',
          count: sum.insecureUrlCount || 0,
          hint: 'Non-HTTPS login URL',
          activeFilter: wtFilter,
          tone: (sum.insecureUrlCount || 0) > 0 ? 'warn' : 'good',
          onSelect: handlers.onFilterChange,
        }),
        buildStatCard({
          key: 'mfa',
          label: 'No saved OTP or passkey',
          count: sum.missing2faCount || 0,
          hint: 'No TOTP or Passkey',
          activeFilter: wtFilter,
          tone: (sum.missing2faCount || 0) > 0 ? 'muted' : 'good',
          onSelect: handlers.onFilterChange,
        })
      )
    ),
    tabBar,
    findingsWrap
  );

  return { findingsContainer: findingsWrap };
}

export function updateWatchtowerFindings({
  listContainer,
  auditCache,
  allEntries,
  wtFilter,
  onInspectItem,
  onQuickReplacePassword,
}) {
  if (!listContainer) return;
  const findings = buildFindingContent({
    auditCache,
    allEntries,
    wtFilter,
    onInspectItem,
    onQuickReplacePassword,
  });
  clear(listContainer);
  if (findings.length > 0) {
    mount(listContainer, ...findings);
  } else {
    mount(
      listContainer,
      el(
        'div',
        { className: 'empty-list-card dash-empty' },
        icon('shield', 'ico'),
        el('h3', { textContent: 'No issues in this Watchtower category' }),
        el('p', { className: 'muted', textContent: 'All items in this category are clean.' })
      )
    );
  }
}
