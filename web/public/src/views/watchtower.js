import { el, clear, mount } from '../dom.js';
import { inlineSvgIcon, extractHost } from '../icons.js';
import { createSquircleAvatar } from '../format.js';

function getHealthHeadline(score, total) {
  if (total === 0) return 'Empty Vault';
  if (score >= 85) return 'Strong';
  if (score >= 60) return 'Good';
  return 'Needs Attention';
}

function getScoreUrgency(score) {
  if (score < 60) return 'danger';
  if (score < 85) return 'warning';
  return 'strong';
}

function buildSeverityCard({
  key,
  title,
  countId,
  count,
  subtitle,
  severity,
  wide = false,
  onDrillDown,
}) {
  const isClear = count === 0;
  const cls = ['wt-severity-card', wide ? 'wt-card-wide' : ''].filter(Boolean).join(' ');
  const footerText = isClear
    ? (key === 'passkey' ? 'None stored' : 'All clear')
    : (key === 'passkey' ? 'Browse passkeys' : 'Fix in item list');

  return el(
    'button',
    {
      type: 'button',
      className: cls,
      disabled: isClear,
      dataset: {
        wtFilter: key,
        severity: isClear ? 'clear' : severity,
        clear: isClear ? 'true' : 'false',
      },
      onClick: () => {
        if (!isClear) onDrillDown(key);
      },
    },
    el(
      'div',
      { className: 'wt-sev-top' },
      el('span', { className: 'wt-sev-label' }, title),
      el(
        'span',
        { className: 'wt-sev-status' },
        footerText,
        !isClear ? inlineSvgIcon('arrow-right', 'ico ico-xs') : null,
      ),
    ),
    el(
      'div',
      { className: 'wt-sev-bottom' },
      el('strong', { id: countId, className: 'wt-sev-count' }, String(count)),
      el('span', { className: 'wt-sev-sub' }, subtitle),
    ),
  );
}

function buildFindingRows({ auditCache, allEntries, wtFilter, onInspectItem }) {
  const entryMap = new Map((allEntries || []).map((e) => [e.id, e]));
  const findings = [];

  for (const it of auditCache.itemsList || []) {
    const meta = entryMap.get(it.id);
    if (!meta) continue;
    const isWeak = it.hasPassword && it.strengthScore < 60;
    const isReused = Boolean(it.reused);
    const isNo2fa = Boolean(it.missingTwoFactor);
    const isHttp = Boolean(it.insecureHttp);

    if (wtFilter === 'reused' && !isReused) continue;
    if (wtFilter === 'weak' && !isWeak) continue;
    if (wtFilter === 'no2fa' && !isNo2fa) continue;
    if (wtFilter === 'http' && !isHttp) continue;
    if (wtFilter === 'issues' && !isWeak && !isReused && !isNo2fa && !isHttp) continue;

    findings.push({ meta, audit: it, isWeak, isReused, isNo2fa, isHttp });
  }

  if (findings.length === 0) {
    return [el('p', { className: 'wt-all-clear-note' }, 'All clear — no issues in this category.')];
  }

  return findings.map((f) => {
    const av = createSquircleAvatar({ entry: f.meta, auditInfo: f.audit });
    const tags = el(
      'div',
      { className: 'wt-finding-tags' },
      f.isReused
        ? el('span', { className: 'issue-chip', dataset: { kind: 'danger' } }, `Reused (${f.audit.reuseTag.slice(0, 6)})`)
        : null,
      f.isWeak
        ? el('span', { className: 'issue-chip', dataset: { kind: 'danger' } }, `Weak (${f.audit.entropyBits} bits)`)
        : null,
      f.isHttp
        ? el('span', { className: 'issue-chip', dataset: { kind: 'warn' } }, 'HTTP URL')
        : null,
      f.isNo2fa
        ? el('span', { className: 'issue-chip', dataset: { kind: 'info' } }, 'Missing 2FA')
        : null,
    );

    return el(
      'div',
      { className: 'wt-finding-row' },
      el(
        'div',
        { className: 'wt-finding-left' },
        av,
        el(
          'div',
          { className: 'wt-finding-info' },
          el('strong', { className: 'wt-finding-title' }, f.meta.title || `#${f.meta.id}`),
          el('div', { className: 'muted wt-finding-sub' }, f.meta.username || extractHost(f.meta.url) || `#${f.meta.id}`),
          tags,
        ),
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: () => onInspectItem(f.meta.id),
        },
        'Inspect & Fix',
      ),
    );
  });
}

export function renderWatchtowerView({
  container,
  auditCache,
  allEntries,
  wtFilter,
  handlers,
}) {
  if (!container) return;

  const s = auditCache?.summary || {
    total: allEntries?.length || 0,
    healthScore: 100,
    reusedEntryCount: 0,
    reusedGroupCount: 0,
    weakCount: 0,
    insecureUrlCount: 0,
    missing2faCount: 0,
    totpCount: 0,
    passkeyCount: 0,
  };

  const scoreVal = Math.max(0, Math.min(100, Number(s.healthScore ?? 100)));
  const scoreUrgency = getScoreUrgency(scoreVal);
  const headline = getHealthHeadline(scoreVal, s.total);
  const msNum = Number(auditCache?.elapsedUs || 0) / 1000;
  const msText = msNum < 1 ? `${msNum.toFixed(2)} ms` : `${msNum.toFixed(1)} ms`;

  const header = el(
    'header',
    { className: 'dashboard-header' },
    el(
      'div',
      null,
      el('h1', { id: 'wt-heading' }, 'Watchtower'),
      el('p', { id: 'wt-subtitle', className: 'muted' }, 'In-memory security audit using ephemeral-keyed BLAKE2b.'),
    ),
    el(
      'div',
      { className: 'wt-header-actions' },
      el('span', { id: 'wt-latency-pill', className: 'speed-badge' }, msText),
      el(
        'button',
        {
          type: 'button',
          id: 'wt-refresh-btn',
          className: 'btn btn-secondary btn-sm',
          onClick: handlers.onRescan,
        },
        inlineSvgIcon('refresh', 'ico ico-xs'),
        el('span', null, 'Rescan'),
      ),
    ),
  );

  const scoreRing = el('progress', {
    id: 'wt-score-ring',
    className: 'progress-ring',
    max: '100',
    value: String(scoreVal),
    ariaLabel: 'Vault security score',
    dataset: { tier: scoreUrgency, urgent: scoreVal < 60 ? 'true' : 'false' },
    style: { '--value': String(scoreVal) },
  });

  const banner = el(
    'div',
    { className: 'wt-score-card' },
    el(
      'div',
      { className: 'progress-ring-wrap progress-ring-lg' },
      scoreRing,
      el(
        'div',
        { className: 'progress-ring-center', ariaHidden: 'true' },
        el('strong', { id: 'wt-score-num' }, String(scoreVal)),
        el('span', null, 'Score'),
      ),
    ),
    el(
      'div',
      { className: 'wt-score-meta' },
      el('h2', { id: 'wt-score-verdict' }, headline),
      el(
        'p',
        { id: 'wt-benchmark', className: 'muted' },
        `${s.total} item${s.total === 1 ? '' : 's'} scanned · ${s.totpCount} with 2FA · ${s.passkeyCount} passkey${s.passkeyCount === 1 ? '' : 's'}`,
      ),
    ),
  );

  const severityGrid = el(
    'div',
    { className: 'wt-severity-grid' },
    buildSeverityCard({
      key: 'reused',
      title: 'Reused Passwords',
      countId: 'wt-reused-count',
      count: s.reusedEntryCount,
      subtitle: `${s.reusedGroupCount} duplicate group${s.reusedGroupCount === 1 ? '' : 's'}`,
      severity: 'danger',
      onDrillDown: handlers.onDrillDown,
    }),
    buildSeverityCard({
      key: 'weak',
      title: 'Weak Passwords',
      countId: 'wt-weak-count',
      count: s.weakCount,
      subtitle: 'Strength score < 60',
      severity: 'warning',
      onDrillDown: handlers.onDrillDown,
    }),
    buildSeverityCard({
      key: 'http',
      title: 'Unsecured HTTP',
      countId: 'wt-http-count',
      count: s.insecureUrlCount,
      subtitle: 'Non-HTTPS websites',
      severity: 'warning',
      onDrillDown: handlers.onDrillDown,
    }),
    buildSeverityCard({
      key: 'no2fa',
      title: 'Missing Two-Factor Auth',
      countId: 'wt-no2fa-count',
      count: s.missing2faCount,
      subtitle: 'Logins without TOTP or Passkey',
      severity: 'accent',
      onDrillDown: handlers.onDrillDown,
    }),
    buildSeverityCard({
      key: 'passkey',
      title: 'Passkey Inventory',
      countId: 'wt-passkey-count',
      count: s.passkeyCount,
      subtitle: 'FIDO2 / WebAuthn credentials ready',
      severity: 'success',
      wide: true,
      onDrillDown: handlers.onDrillDown,
    }),
  );

  const tabs = [
    ['issues', 'All Findings'],
    ['reused', 'Reused'],
    ['weak', 'Weak'],
    ['no2fa', 'Missing 2FA'],
    ['http', 'HTTP'],
  ].map(([k, lbl]) =>
    el(
      'button',
      {
        type: 'button',
        role: 'tab',
        ariaSelected: wtFilter === k ? 'true' : 'false',
        dataset: { wtTab: k },
        onClick: () => handlers.onFilterTab(k),
      },
      lbl,
    ),
  );

  const findingsList = el(
    'div',
    { id: 'wt-findings-list', className: 'wt-findings-list' },
    ...(auditCache
      ? buildFindingRows({ auditCache, allEntries, wtFilter, onInspectItem: handlers.onInspectItem })
      : [el('p', { className: 'muted' }, 'Running Watchtower scan…')]),
  );

  const findingsSection = el(
    'div',
    { className: 'wt-findings-section' },
    el(
      'div',
      { className: 'wt-findings-bar' },
      el('h3', { className: 'wt-findings-heading' }, 'Affected Items'),
      el('div', { className: 'wt-filter-tabs', role: 'tablist', ariaLabel: 'Watchtower findings filter' }, ...tabs),
    ),
    findingsList,
  );

  clear(container);
  mount(container, header, banner, severityGrid, findingsSection);
}

export function updateWatchtowerFindings({ listContainer, auditCache, allEntries, wtFilter, onInspectItem }) {
  if (!listContainer || !auditCache) return;
  clear(listContainer);
  mount(
    listContainer,
    ...buildFindingRows({ auditCache, allEntries, wtFilter, onInspectItem }),
  );
}
