import { el, svgEl } from './dom.js';
import { getCategoryMeta, inferEntryType } from './categories.js';
import { getSquircleAvatarData, icon, inlineSvgIcon } from './icons.js';

export function classifyChar(ch) {
  if (/[0-9]/.test(ch)) return 'num';
  if (/[a-zA-Z]/.test(ch)) return 'alpha';
  return 'sym';
}

export function classifyEntry(entry, auditInfo = null) {
  const type = inferEntryType(entry);
  const meta = getCategoryMeta(type);
  const hasTotp = Boolean(auditInfo?.hasTotp || entry?.hasTotp);
  const hasPasskey = Boolean(auditInfo?.hasPasskey || entry?.hasPasskey);
  const hasPassword = Boolean(auditInfo?.hasPassword || entry?.hasPassword);
  return {
    type,
    label: meta.label,
    plural: meta.plural,
    icon: meta.icon,
    hasTotp,
    hasPasskey,
    hasPassword,
    isNote: type === 'note',
  };
}

export function createSquircleAvatar({ entry, auditInfo = null, sizeClass = '', id = null }) {
  const cls = classifyEntry(entry, auditInfo);
  const av = getSquircleAvatarData(entry?.title, entry?.url, cls.type);

  const box = el('div', {
    className: ['squircle-avatar', sizeClass, av.brandClass].filter(Boolean).join(' '),
    id,
    'aria-hidden': 'true',
  });
  box.style.background = `linear-gradient(135deg, ${av.from}, ${av.to})`;
  box.dataset.hasCustomBg = '1';

  if (av.brandIcon) {
    box.appendChild(inlineSvgIcon(av.brandIcon, 'ico avatar-glyph'));
  } else if (cls.type !== 'login' || (!entry?.url && !entry?.title)) {
    box.appendChild(icon(cls.icon, 'ico avatar-glyph'));
  } else {
    box.textContent = av.initials;
  }
  return box;
}

export function totpUrgencyLevel(rem, period = 30) {
  const criticalThreshold = Math.max(4, Math.round(period * 0.17));
  const warnThreshold = Math.max(8, Math.round(period * 0.34));
  if (rem <= criticalThreshold) return 'critical';
  if (rem <= warnThreshold) return 'warn';
  return 'ok';
}

export function createTotpSvgRing({
  remaining,
  period = 30,
  size = 28,
  strokeWidth = 2.6,
  urgency = 'ok',
}) {
  const p = Math.max(15, Number(period || 30));
  const rem = Math.max(0, Math.min(p, Number(remaining || 0)));
  const r = (size - strokeWidth) / 2;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ * (1 - rem / p);
  const center = size / 2;

  const track = svgEl('circle', {
    class: 'totp-ring-track',
    cx: String(center),
    cy: String(center),
    r: String(r),
    fill: 'none',
    'stroke-width': String(strokeWidth),
  });

  const prog = svgEl('circle', {
    class: `totp-ring-progress urgency-${urgency}`,
    cx: String(center),
    cy: String(center),
    r: String(r),
    fill: 'none',
    'stroke-width': String(strokeWidth),
    'stroke-linecap': 'round',
    'stroke-dasharray': circ.toFixed(2),
    'stroke-dashoffset': dashOffset.toFixed(2),
    transform: `rotate(-90 ${center} ${center})`,
  });

  return svgEl(
    'svg',
    {
      class: 'totp-ring-svg',
      width: String(size),
      height: String(size),
      viewBox: `0 0 ${size} ${size}`,
      'aria-hidden': 'true',
    },
    track,
    prog
  );
}

export function renderColoredPassword(container, pw) {
  const str = String(pw || '');
  const frag = document.createDocumentFragment();
  for (const ch of str) {
    const kind = classifyChar(ch);
    const cls = kind === 'num' ? 'pw-ch-num' : kind === 'sym' ? 'pw-ch-sym' : 'pw-ch-alpha';
    frag.appendChild(el('span', { className: cls, textContent: ch }));
  }
  container.replaceChildren(frag);
}

export function estimatePasswordStrength(pw) {
  const s = String(pw || '');
  if (!s) return { score: 0, tier: 'empty', label: 'Empty', entropyBits: 0 };

  let hasL = false;
  let hasU = false;
  let hasD = false;
  let hasS = false;
  const unique = new Set();
  for (const ch of s) {
    unique.add(ch);
    if (/[a-z]/.test(ch)) hasL = true;
    else if (/[A-Z]/.test(ch)) hasU = true;
    else if (/[0-9]/.test(ch)) hasD = true;
    else hasS = true;
  }

  const pool = (hasL ? 26 : 0) + (hasU ? 26 : 0) + (hasD ? 10 : 0) + (hasS ? 32 : 0);
  const entropyBits = pool > 0 ? Math.round(s.length * Math.log2(pool)) : 0;
  let score = Math.min(100, Math.round((entropyBits / 92) * 100));
  if (s.length < 8) score = Math.min(score, 32);
  else if (s.length < 11) score = Math.min(score, 58);
  if (unique.size <= Math.max(2, Math.floor(s.length / 4))) {
    score = Math.max(10, score - 22);
  }

  let tier = 'weak';
  let label = 'Weak';
  if (score >= 88) {
    tier = 'excellent';
    label = 'Excellent';
  } else if (score >= 70) {
    tier = 'strong';
    label = 'Strong';
  } else if (score >= 48) {
    tier = 'fair';
    label = 'Fair';
  }
  return { score, tier, label, entropyBits };
}

export function formatTotpCode(code) {
  const c = String(code || '').replace(/\s+/g, '');
  if (c.length === 8) return `${c.slice(0, 4)} ${c.slice(4)}`;
  if (c.length === 6) return `${c.slice(0, 3)} ${c.slice(3)}`;
  return c || '--- ---';
}

export function computeTotpRemaining(period = 30, nowMs = Date.now()) {
  const p = Math.max(15, Number(period || 30));
  const sec = Math.floor(nowMs / 1000);
  return p - (sec % p);
}

export function formatRelativeDate(val) {
  if (!val) return '';
  let tsMs = 0;
  if (typeof val === 'number') {
    tsMs = val > 1e12 ? val : val * 1000;
  } else {
    const num = Number(val);
    if (Number.isFinite(num) && num > 0) tsMs = num > 1e12 ? num : num * 1000;
    else {
      const parsed = Date.parse(String(val).replace(' ', 'T') + (String(val).includes('Z') ? '' : 'Z'));
      if (Number.isFinite(parsed)) tsMs = parsed;
    }
  }
  if (!tsMs) return String(val);

  const diffSec = Math.round((Date.now() - tsMs) / 1000);
  if (diffSec < 60 && diffSec >= 0) return 'Just now';
  if (diffSec < 3600 && diffSec >= 0) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400 && diffSec >= 0) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 86400 * 14 && diffSec >= 0) return `${Math.floor(diffSec / 86400)}d ago`;

  try {
    return new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    }).format(new Date(tsMs));
  } catch {
    return new Date(tsMs).toISOString().slice(0, 10);
  }
}

export function normalizeUrlInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return trimmed;
  if (trimmed.includes('.') && !trimmed.includes(' ')) {
    return `https://${trimmed}`;
  }
  return trimmed;
}

function appendInlineMarkdown(parent, text) {
  const src = String(text || '');
  const tokenRe = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|\[[^\]\n]+\]\([^)\s]+\))/g;
  let lastIdx = 0;
  for (const m of src.matchAll(tokenRe)) {
    const idx = m.index ?? 0;
    if (idx > lastIdx) {
      parent.appendChild(document.createTextNode(src.slice(lastIdx, idx)));
    }
    const tok = m[0];
    if (tok.startsWith('`') && tok.endsWith('`')) {
      parent.appendChild(el('code', { textContent: tok.slice(1, -1) }));
    } else if (tok.startsWith('**') && tok.endsWith('**')) {
      parent.appendChild(el('strong', { textContent: tok.slice(2, -2) }));
    } else if (tok.startsWith('*') && tok.endsWith('*')) {
      parent.appendChild(el('em', { textContent: tok.slice(1, -1) }));
    } else if (tok.startsWith('[')) {
      const mid = tok.indexOf('](');
      const label = mid > 1 ? tok.slice(1, mid) : tok;
      const hrefRaw = mid > 1 ? tok.slice(mid + 2, -1) : '';
      let parsed = null;
      try {
        const u = new URL(hrefRaw);
        if (u.protocol === 'https:' || u.protocol === 'http:') parsed = u;
      } catch {}
      if (parsed) {
        parent.appendChild(
          el('a', {
            href: parsed.href,
            target: '_blank',
            rel: 'noopener noreferrer',
            textContent: label,
          })
        );
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
    }
    lastIdx = idx + tok.length;
  }
  if (lastIdx < src.length) {
    parent.appendChild(document.createTextNode(src.slice(lastIdx)));
  }
}

/**
 * Offline, zero-innerHTML CSP-safe Markdown DOM renderer for encrypted notes.
 */
export function renderSafeMarkdown(container, rawText) {
  if (!container) return;
  const text = String(rawText || '').replace(/\r\n?/g, '\n');
  if (!text.trim()) {
    container.replaceChildren(el('p', { className: 'muted', textContent: '(empty)' }));
    return;
  }

  const frag = document.createDocumentFragment();
  const lines = text.split('\n');
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }

    if (line.trimStart().startsWith('```')) {
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      frag.appendChild(el('pre', null, el('code', { textContent: codeLines.join('\n') })));
      continue;
    }

    if (/^\s*(?:---|\*\*\*|___)\s*$/.test(line)) {
      frag.appendChild(el('hr'));
      i++;
      continue;
    }

    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const tag = `h${Math.min(4, hMatch[1].length)}`;
      const h = el(tag);
      appendInlineMarkdown(h, hMatch[2].trim());
      frag.appendChild(h);
      i++;
      continue;
    }

    if (line.trimStart().startsWith('>')) {
      const bqLines = [];
      while (i < lines.length && lines[i].trimStart().startsWith('>')) {
        bqLines.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      const bq = el('blockquote');
      appendInlineMarkdown(bq, bqLines.join(' '));
      frag.appendChild(bq);
      continue;
    }

    if (/^\s*[-*+]\s+/.test(line)) {
      const ul = el('ul');
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        const li = el('li');
        appendInlineMarkdown(li, lines[i].replace(/^\s*[-*+]\s+/, ''));
        ul.appendChild(li);
        i++;
      }
      frag.appendChild(ul);
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const ol = el('ol');
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const li = el('li');
        appendInlineMarkdown(li, lines[i].replace(/^\s*\d+\.\s+/, ''));
        ol.appendChild(li);
        i++;
      }
      frag.appendChild(ol);
      continue;
    }

    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].trimStart().startsWith('```') &&
      !/^\s*(?:---|\*\*\*|___)\s*$/.test(lines[i]) &&
      !/^#{1,4}\s+/.test(lines[i]) &&
      !lines[i].trimStart().startsWith('>') &&
      !/^\s*[-*+]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    const p = el('p');
    paraLines.forEach((pl, idx) => {
      if (idx > 0) p.appendChild(el('br'));
      appendInlineMarkdown(p, pl);
    });
    frag.appendChild(p);
  }

  container.replaceChildren(frag);
}
