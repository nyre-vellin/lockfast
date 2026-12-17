import { el, svgEl } from './dom.js';
import { getSquircleAvatarData, inlineSvgIcon } from './icons.js';

export function classifyEntry(entry, auditInfo = null) {
  const hasLoginIds = Boolean(entry?.username || entry?.url);
  if (!hasLoginIds && (auditInfo?.hasPasskey || entry?.hasPasskey)) return 'passkey';
  if (!hasLoginIds) return 'note';
  return 'login';
}

export function createSquircleAvatar({ entry, auditInfo = null, sizeClass = '', id = null }) {
  const kind = classifyEntry(entry, auditInfo);
  const cls = sizeClass ? `item-avatar ${sizeClass}` : 'item-avatar';
  if (kind === 'passkey' || kind === 'note') {
    return el(
      'div',
      {
        id,
        className: `${cls} item-avatar-glyph`,
        dataset: { kind },
        ariaHidden: 'true',
      },
      inlineSvgIcon(kind, sizeClass ? 'ico' : 'ico ico-sm'),
    );
  }
  const av = getSquircleAvatarData(entry?.title, entry?.url);
  return el(
    'div',
    {
      id,
      className: cls,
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

export function totpUrgencyLevel(rem) {
  if (rem < 5) return 'danger';
  if (rem < 10) return 'warning';
  return 'normal';
}

export function createTotpSvgRing({
  size = 24,
  radius = 10,
  strokeWidth = 2.4,
  rem = 30,
  max = 30,
  svgId = null,
  arcId = null,
}) {
  const circ = 2 * Math.PI * radius;
  const safeMax = Math.max(1, Number(max) || 30);
  const safeVal = Math.max(0, Math.min(safeMax, Number(rem || 0)));
  const offset = (circ * (1 - safeVal / safeMax)).toFixed(2);
  const arc = svgEl('circle', {
    id: arcId,
    className: 'totp-svg-arc',
    cx: '12',
    cy: '12',
    r: String(radius),
    fill: 'none',
    'stroke-width': String(strokeWidth),
    'stroke-linecap': 'round',
    'stroke-dasharray': circ.toFixed(2),
    'stroke-dashoffset': offset,
  });
  const svg = svgEl(
    'svg',
    {
      id: svgId,
      className: 'totp-svg-ring',
      viewBox: '0 0 24 24',
      width: String(size),
      height: String(size),
      'aria-hidden': 'true',
    },
    svgEl('circle', {
      className: 'totp-svg-track',
      cx: '12',
      cy: '12',
      r: String(radius),
      fill: 'none',
      'stroke-width': String(strokeWidth),
    }),
    arc,
  );
  return { svg, arc, circ };
}

export function renderColoredPassword(container, pw) {
  const spans = Array.from(pw || '', (ch) => {
    let cls = 'pw-ch-sym';
    if (ch >= '0' && ch <= '9') cls = 'pw-ch-dig';
    else if (/[\p{L}\s]/u.test(ch)) cls = 'pw-ch-let';
    return el('span', { className: cls }, ch);
  });
  container.replaceChildren(...spans);
}

export function estimatePasswordStrength(pw) {
  if (!pw) return { score: 0, tier: 'empty', bits: 0, pct: 0, color: 'var(--border)' };
  let hasLower = false;
  let hasUpper = false;
  let hasDig = false;
  let hasSym = false;
  for (const ch of pw) {
    if (ch >= 'a' && ch <= 'z') hasLower = true;
    else if (ch >= 'A' && ch <= 'Z') hasUpper = true;
    else if (ch >= '0' && ch <= '9') hasDig = true;
    else hasSym = true;
  }
  const pool = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDig ? 10 : 0) + (hasSym ? 32 : 0) || 2;
  const bits = Math.round(pw.length * Math.log2(pool));
  let score = Math.min(100, Math.round((bits / 110) * 100));
  if (pw.length < 8) score = Math.min(score, 30);
  else if (pw.length < 12) score = Math.min(score, 58);

  const tier = score >= 80 ? 'strong' : score >= 60 ? 'good' : score >= 38 ? 'fair' : 'weak';
  const color =
    tier === 'strong'
      ? 'var(--ok)'
      : tier === 'good'
        ? 'var(--accent)'
        : tier === 'fair'
          ? 'var(--warning)'
          : 'var(--danger)';
  return { score, tier, bits, pct: Math.max(8, score), color };
}

export function formatTotpCode(code) {
  if (!code) return '--- ---';
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}
