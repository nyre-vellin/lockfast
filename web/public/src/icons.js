import { svgEl } from './dom.js';

export const AVATAR_PALETTE = [
  ['#0572EC', '#0284C7', '#E0F2FE', '#075985'],
  ['#0F766E', '#0D9488', '#CCFBF1', '#115E59'],
  ['#4F46E5', '#6366F1', '#E0E7FF', '#3730A3'],
  ['#7C3AED', '#9333EA', '#F3E8FF', '#6B21A8'],
  ['#BE185D', '#DB2777', '#FCE7F3', '#9D174D'],
  ['#B45309', '#D97706', '#FEF3C7', '#92400E'],
  ['#0369A1', '#0891B2', '#CFFAFE', '#155E75'],
  ['#15803D', '#059669', '#DCFCE7', '#166534'],
  ['#B91C1C', '#DC2626', '#FEE2E2', '#991B1B'],
  ['#334155', '#475569', '#E2E8F0', '#1E293B'],
  ['#1D4ED8', '#2563EB', '#DBEAFE', '#1E40AF'],
  ['#6D28D9', '#7C3AED', '#EDE9FE', '#5B21B6'],
];

const INLINE_ICON_SHAPES = {
  lock: () => [
    svgEl('rect', { x: 4, y: 11, width: 16, height: 10, rx: 2.5 }),
    svgEl('path', { d: 'M8 11V7a4 4 0 0 1 8 0v4' }),
    svgEl('circle', { cx: 12, cy: 16, r: 1.2, fill: 'currentColor' }),
  ],
  unlock: () => [
    svgEl('rect', { x: 4, y: 11, width: 16, height: 10, rx: 2.5 }),
    svgEl('path', { d: 'M8 11V7a4 4 0 0 1 7.6-1.7' }),
  ],
  search: () => [
    svgEl('circle', { cx: 11, cy: 11, r: 7 }),
    svgEl('path', { d: 'm20 20-3.5-3.5' }),
  ],
  clock: () => [
    svgEl('circle', { cx: 12, cy: 12, r: 9 }),
    svgEl('path', { d: 'M12 7v5l3 2' }),
  ],
  passkey: () => [
    svgEl('circle', { cx: 9.5, cy: 7.5, r: 3.5 }),
    svgEl('path', { d: 'M3 20c0-3.3 2.9-6 6.5-6 1.2 0 2.3.3 3.2.8' }),
    svgEl('circle', { cx: 17, cy: 17, r: 2.2 }),
    svgEl('path', { d: 'M18.8 15.2 22 12m-1.5 1.5 1.5 1.5' }),
  ],
  folder: () => [
    svgEl('path', { d: 'M3 6.5A2.5 2.5 0 0 1 5.5 4H9l2 2.5h7.5A2.5 2.5 0 0 1 21 9v8.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5V6.5Z' }),
  ],
  tag: () => [
    svgEl('path', { d: 'M4 12V5a1 1 0 0 1 1-1h7l8 8-7 7-9-7Z' }),
    svgEl('circle', { cx: 8.5, cy: 8.5, r: 1.2, fill: 'currentColor' }),
  ],
  copy: () => [
    svgEl('rect', { x: 9, y: 9, width: 11, height: 11, rx: 2 }),
    svgEl('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }),
  ],
  check: () => [
    svgEl('path', { d: 'm5 12.5 4.5 4.5 9.5-10' }),
  ],
  shield: () => [
    svgEl('path', { d: 'M12 3l7 3v5c0 5-3.2 8.8-7 10-3.8-1.2-7-5-7-10V6l7-3Z' }),
    svgEl('path', { d: 'm9.5 12 1.8 1.8 3.5-3.8' }),
  ],
  key: () => [
    svgEl('circle', { cx: 8, cy: 15, r: 4 }),
    svgEl('path', { d: 'M11 12l8-8m-3 3l2.5 2.5M14 9l2 2' }),
  ],
  star: () => [
    svgEl('path', { d: 'm12 3.5 2.6 5.3 5.9.9-4.3 4.2 1 5.9L12 17l-5.2 2.8 1-5.9-4.3-4.2 5.9-.9L12 3.5Z' }),
  ],
  note: () => [
    svgEl('path', { d: 'M6 3h9l4 4v14H6V3Z' }),
    svgEl('path', { d: 'M15 3v4h4M9 12h6M9 16h4' }),
  ],
  plus: () => [
    svgEl('path', { d: 'M12 5v14M5 12h14' }),
  ],
  vault: () => [
    svgEl('rect', { x: 3, y: 4, width: 18, height: 16, rx: 3 }),
    svgEl('circle', { cx: 12, cy: 12, r: 3.5 }),
    svgEl('path', { d: 'M12 8.5V7m0 10v-1.5M8.5 12H7m10 0h-1.5' }),
  ],
  'chevron-down': () => [
    svgEl('path', { d: 'm6 9 6 6 6-6' }),
  ],
  'chevron-left': () => [
    svgEl('path', { d: 'm15 18-6-6 6-6' }),
  ],
  more: () => [
    svgEl('circle', { cx: 6, cy: 12, r: 1.5, fill: 'currentColor' }),
    svgEl('circle', { cx: 12, cy: 12, r: 1.5, fill: 'currentColor' }),
    svgEl('circle', { cx: 18, cy: 12, r: 1.5, fill: 'currentColor' }),
  ],
  edit: () => [
    svgEl('path', { d: 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5Z' }),
  ],
  trash: () => [
    svgEl('path', { d: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5' }),
  ],
  eye: () => [
    svgEl('path', { d: 'M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12Z' }),
    svgEl('circle', { cx: 12, cy: 12, r: 2.8 }),
  ],
  'eye-off': () => [
    svgEl('path', { d: 'M3 3l18 18M10.6 10.6a2.5 2.5 0 0 0 3.4 3.4M6.5 6.8C4 8.5 2 12 2 12s3.8 6.5 10 6.5c2.2 0 4.2-.7 5.8-1.7M9.9 5.3A10.7 10.7 0 0 1 12 5.5c6.2 0 10 6.5 10 6.5a15.3 15.3 0 0 1-2.8 3.6' }),
  ],
  expand: () => [
    svgEl('path', { d: 'M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7' }),
  ],
  external: () => [
    svgEl('path', { d: 'M14 4h6v6M10 14 20 4M18 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h6' }),
  ],
  dice: () => [
    svgEl('rect', { x: 4, y: 4, width: 16, height: 16, rx: 3.5 }),
    svgEl('circle', { cx: 9, cy: 9, r: 1, fill: 'currentColor' }),
    svgEl('circle', { cx: 15, cy: 9, r: 1, fill: 'currentColor' }),
    svgEl('circle', { cx: 12, cy: 12, r: 1, fill: 'currentColor' }),
    svgEl('circle', { cx: 9, cy: 15, r: 1, fill: 'currentColor' }),
    svgEl('circle', { cx: 15, cy: 15, r: 1, fill: 'currentColor' }),
  ],
  'arrow-right': () => [
    svgEl('path', { d: 'M5 12h14m-6-6 6 6-6 6' }),
  ],
  refresh: () => [
    svgEl('path', { d: 'M21 12a9 9 0 0 0-15.5-6.3L3 8m0-5v5h5M3 12a9 9 0 0 0 15.5 6.3L21 16m0 5v-5h-5' }),
  ],
  'alert-triangle': () => [
    svgEl('path', { d: 'M10.3 3.9 2.4 17.5a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z' }),
    svgEl('path', { d: 'M12 9v4m0 4h.01' }),
  ],
  globe: () => [
    svgEl('circle', { cx: 12, cy: 12, r: 9 }),
    svgEl('path', { d: 'M3.6 9h16.8M3.6 15h16.8M12 3a14.5 14.5 0 0 1 0 18M12 3a14.5 14.5 0 0 0 0 18' }),
  ],
  lifebuoy: () => [
    svgEl('circle', { cx: 12, cy: 12, r: 9 }),
    svgEl('circle', { cx: 12, cy: 12, r: 3.5 }),
    svgEl('path', { d: 'm6.5 6.5 3 3M14.5 14.5l3 3M17.5 6.5l-3 3M9.5 14.5l-3 3' }),
  ],
};

export function hashString(str) {
  const input = String(str ?? '');
  let hash = 2166136261;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

export function safeHttpUrl(raw) {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed;
    }
  } catch {}
  return null;
}

export function extractHost(url) {
  const parsed = safeHttpUrl(url);
  return parsed ? parsed.hostname.replace(/^www\./, '') : '';
}

export function isInsecureHttp(parsedUrl) {
  if (!parsedUrl || parsedUrl.protocol !== 'http:') return false;
  const h = parsedUrl.hostname;
  return h !== 'localhost' && h !== '127.0.0.1' && h !== '::1' && h !== '[::1]';
}

export function getSquircleAvatarData(title, url) {
  const host = extractHost(url);
  const seedStr = (host || title || 'L').toLowerCase();
  const h = hashString(seedStr);
  const palette = AVATAR_PALETTE[h % AVATAR_PALETTE.length];
  const clean = (title || host || '?').trim();
  const parts = clean.split(/[\s._/-]+/).filter(Boolean);
  let initials = clean.slice(0, 2).toUpperCase();
  if (parts.length >= 2) {
    initials = (parts[0][0] + parts[1][0]).toUpperCase();
  } else if (parts.length === 1 && parts[0].length >= 2) {
    initials = parts[0].slice(0, 2).toUpperCase();
  }
  return {
    initials: initials || 'L',
    c1: palette[0],
    c2: palette[1],
    pastelBg: palette[2],
    pastelFg: palette[3],
  };
}

export function applyAvatar(node, title, url) {
  const av = getSquircleAvatarData(title, url);
  node.textContent = av.initials;
  node.style.setProperty('--av-c1', av.c1);
  node.style.setProperty('--av-c2', av.c2);
  node.style.setProperty('--av-pastel-bg', av.pastelBg);
  node.style.setProperty('--av-pastel-fg', av.pastelFg);
  return av;
}

export function icon(name, className = 'ico') {
  const id = name.startsWith('ico-') ? name : `ico-${name}`;
  return svgEl(
    'svg',
    { className, 'aria-hidden': 'true' },
    svgEl('use', { href: `#${id}` }),
  );
}

export function inlineSvgIcon(name, className = 'ico') {
  const factory = INLINE_ICON_SHAPES[name];
  if (!factory) return icon(name, className);
  return svgEl(
    'svg',
    {
      className,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '1.8',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
    },
    factory(),
  );
}
