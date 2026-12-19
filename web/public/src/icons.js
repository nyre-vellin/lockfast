import { svgEl } from './dom.js';

export const AVATAR_PALETTE = [
  ['#2563eb', '#1d4ed8'],
  ['#0ea5e9', '#0369a1'],
  ['#7c3aed', '#5b21b6'],
  ['#db2777', '#9d174d'],
  ['#ea580c', '#c2410c'],
  ['#059669', '#047857'],
  ['#0891b2', '#155e75'],
  ['#4f46e5', '#3730a3'],
  ['#d97706', '#b45309'],
  ['#e11d48', '#be123c'],
  ['#0284c7', '#075985'],
  ['#16a34a', '#15803d'],
];

const CATEGORY_COLORS = {
  note: ['#f59e0b', '#d97706'],
  card: ['#2563eb', '#1e40af'],
  identity: ['#7c3aed', '#5b21b6'],
  passkey: ['#0891b2', '#0e7490'],
  ssh: ['#334155', '#0f172a'],
  api: ['#059669', '#047857'],
  license: ['#db2777', '#9d174d'],
  wifi: ['#0284c7', '#0369a1'],
  bank: ['#0d9488', '#115e59'],
  password: ['#4f46e5', '#3730a3'],
  document: ['#d97706', '#b45309'],
  crypto_wallet: ['#ea580c', '#c2410c'],
  database: ['#0f766e', '#115e59'],
  driver_license: ['#2563eb', '#1d4ed8'],
  email_account: ['#0ea5e9', '#0369a1'],
  medical_record: ['#e11d48', '#be123c'],
  membership: ['#9333ea', '#7e22ce'],
  outdoor_license: ['#16a34a', '#15803d'],
  passport: ['#1d4ed8', '#1e3a8a'],
  reward_program: ['#eab308', '#ca8a04'],
  server: ['#475569', '#1e293b'],
  ssn: ['#dc2626', '#991b1b'],
};

const BRAND_RULES = [
  { match: /(^|\.)github\./i, from: '#24292e', to: '#0d1117', icon: 'brand-github' },
  { match: /(^|\.)gitlab\./i, from: '#fc6d26', to: '#e24329', icon: 'brand-gitlab' },
  { match: /(^|\.)google\./i, from: '#4285f4', to: '#1a73e8', icon: 'brand-google' },
  { match: /(^|\.)cloudflare\./i, from: '#f48120', to: '#d95b00', icon: 'brand-cloud' },
  { match: /(^|\.)aws\.amazon\./i, from: '#f59e0b', to: '#c2410c', icon: 'brand-cloud' },
  { match: /(^|\.)proton\./i, from: '#6d4aff', to: '#4c2cc7', icon: 'brand-proton' },
  { match: /(^|\.)tailscale\./i, from: '#2b2d3c', to: '#111827', icon: 'brand-nodes' },
  { match: /(^|\.)apple\./i, from: '#374151', to: '#111827', icon: 'brand-apple' },
  { match: /(^|\.)microsoft\.|live\.com$/i, from: '#0078d4', to: '#005a9e', icon: 'brand-grid' },
  { match: /(^|\.)stripe\./i, from: '#635bff', to: '#4338ca', icon: 'brand-card' },
  { match: /(^|\.)discord\./i, from: '#5865f2', to: '#404eed', icon: 'brand-chat' },
  { match: /(^|\.)openai\.|chatgpt\./i, from: '#10a37f', to: '#047857', icon: 'brand-spark' },
  { match: /(^|\.)anthropic\.|claude\.ai$/i, from: '#d97757', to: '#b45309', icon: 'brand-spark' },
  { match: /(^|\.)fastmail\./i, from: '#2f65d9', to: '#1d4ed8', icon: 'brand-mail' },
  { match: /(^|\.)docker\./i, from: '#0db7ed', to: '#0284c7', icon: 'brand-box' },
];

const INLINE_ICONS = {
  star: [
    ['polygon', { points: '12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2' }],
  ],
  'star-filled': [
    ['polygon', { points: '12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2', fill: 'currentColor' }],
  ],
  key: [
    ['circle', { cx: '7.5', cy: '15.5', r: '4.5' }],
    ['path', { d: 'm21 2-9.6 9.6M15.5 7.5l3 3M18 5l2.5 2.5' }],
  ],
  passkey: [
    ['circle', { cx: '9', cy: '7', r: '4' }],
    ['path', { d: 'M3 21v-2a4 4 0 0 1 4-4h2' }],
    ['circle', { cx: '17', cy: '15', r: '2.5' }],
    ['path', { d: 'M17 17.5V22h2m-2-2h1.5' }],
  ],
  note: [
    ['path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' }],
    ['polyline', { points: '14 2 14 8 20 8' }],
    ['line', { x1: '8', y1: '13', x2: '16', y2: '13' }],
    ['line', { x1: '8', y1: '17', x2: '13', y2: '17' }],
  ],
  file: [
    ['path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' }],
    ['polyline', { points: '14 2 14 8 20 8' }],
  ],
  database: [
    ['ellipse', { cx: '12', cy: '5', rx: '8', ry: '3' }],
    ['path', { d: 'M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5' }],
    ['path', { d: 'M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3' }],
  ],
  mail: [
    ['rect', { x: '3', y: '5', width: '18', height: '14', rx: '2' }],
    ['polyline', { points: '3 7 12 13 21 7' }],
  ],
  globe: [
    ['circle', { cx: '12', cy: '12', r: '9' }],
    ['line', { x1: '3', y1: '12', x2: '21', y2: '12' }],
    ['path', { d: 'M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z' }],
  ],
  card: [
    ['rect', { x: '2', y: '5', width: '20', height: '14', rx: '2.5' }],
    ['line', { x1: '2', y1: '10', x2: '22', y2: '10' }],
    ['line', { x1: '6', y1: '15', x2: '10', y2: '15' }],
  ],
  user: [
    ['circle', { cx: '12', cy: '8', r: '4' }],
    ['path', { d: 'M5 20a7 7 0 0 1 14 0' }],
  ],
  terminal: [
    ['polyline', { points: '4 17 10 11 4 5' }],
    ['line', { x1: '12', y1: '19', x2: '20', y2: '19' }],
  ],
  code: [
    ['polyline', { points: '16 18 22 12 16 6' }],
    ['polyline', { points: '8 6 2 12 8 18' }],
  ],
  award: [
    ['circle', { cx: '12', cy: '8', r: '5' }],
    ['path', { d: 'M8.5 12.5 7 22l5-3 5 3-1.5-9.5' }],
  ],
  wifi: [
    ['path', { d: 'M5 12.55a11 11 0 0 1 14 0' }],
    ['path', { d: 'M8.53 16.11a6 6 0 0 1 6.95 0' }],
    ['circle', { cx: '12', cy: '20', r: '1', fill: 'currentColor' }],
  ],
  bank: [
    ['polygon', { points: '12 3 3 8 21 8 12 3' }],
    ['line', { x1: '5', y1: '10', x2: '5', y2: '18' }],
    ['line', { x1: '10', y1: '10', x2: '10', y2: '18' }],
    ['line', { x1: '14', y1: '10', x2: '14', y2: '18' }],
    ['line', { x1: '19', y1: '10', x2: '19', y2: '18' }],
    ['line', { x1: '3', y1: '20', x2: '21', y2: '20' }],
  ],
  vault: [
    ['rect', { x: '3', y: '3', width: '18', height: '18', rx: '3' }],
    ['circle', { cx: '12', cy: '12', r: '3.5' }],
  ],
  shield: [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
  ],
  clock: [
    ['circle', { cx: '12', cy: '12', r: '9' }],
    ['polyline', { points: '12 7 12 12 15.5 14' }],
  ],
  archive: [
    ['rect', { x: '3', y: '4', width: '18', height: '4', rx: '1' }],
    ['path', { d: 'M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8' }],
    ['line', { x1: '10', y1: '12', x2: '14', y2: '12' }],
  ],
  restore: [
    ['polyline', { points: '1 4 1 10 7 10' }],
    ['path', { d: 'M3.51 15a9 9 0 1 0 2.13-9.36L1 10' }],
  ],
  duplicate: [
    ['rect', { x: '9', y: '9', width: '11', height: '11', rx: '2' }],
    ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }],
  ],
  qr: [
    ['rect', { x: '3', y: '3', width: '7', height: '7', rx: '1' }],
    ['rect', { x: '14', y: '3', width: '7', height: '7', rx: '1' }],
    ['rect', { x: '3', y: '14', width: '7', height: '7', rx: '1' }],
    ['path', { d: 'M14 14h3v3h-3zM18 18h3v3h-3zM14 20h2M20 14v2' }],
  ],
  folder: [
    ['path', { d: 'M3 7v11a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-7l-2-2H5a2 2 0 0 0-2 2z' }],
  ],
  tag: [
    ['path', { d: 'M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z' }],
    ['circle', { cx: '7', cy: '7', r: '1.2', fill: 'currentColor' }],
  ],
  bolt: [
    ['polygon', { points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' }],
  ],
  dots: [
    ['circle', { cx: '12', cy: '5', r: '1.4', fill: 'currentColor' }],
    ['circle', { cx: '12', cy: '12', r: '1.4', fill: 'currentColor' }],
    ['circle', { cx: '12', cy: '19', r: '1.4', fill: 'currentColor' }],
  ],
  'chevron-down': [
    ['polyline', { points: '6 9 12 15 18 9' }],
  ],
  'chevron-right': [
    ['polyline', { points: '9 6 15 12 9 18' }],
  ],
  'brand-github': [
    ['path', { d: 'M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21' }],
  ],
  'brand-gitlab': [
    ['polygon', { points: '12 20 3 13 6 4 9 11 15 11 18 4 21 13 12 20' }],
  ],
  'brand-google': [
    ['path', { d: 'M20.5 12.2c0-.7-.1-1.4-.2-2H12v3.8h4.8c-.2 1.1-.8 2-1.7 2.6v2.2h2.8c1.6-1.5 2.6-3.7 2.6-6.6z' }],
    ['path', { d: 'M12 21c2.4 0 4.5-.8 6-2.2l-2.8-2.2c-.8.5-1.8.9-3.2.9-2.4 0-4.5-1.6-5.2-3.9H3.9v2.3A9 9 0 0 0 12 21z' }],
    ['path', { d: 'M6.8 13.6a5.4 5.4 0 0 1 0-3.2V8.1H3.9a9 9 0 0 0 0 7.8l2.9-2.3z' }],
    ['path', { d: 'M12 6.5c1.3 0 2.5.5 3.4 1.3l2.6-2.6A9 9 0 0 0 3.9 8.1l2.9 2.3C7.5 8.1 9.6 6.5 12 6.5z' }],
  ],
  'brand-cloud': [
    ['path', { d: 'M6.5 19h11a4.5 4.5 0 0 0 .9-8.9A5.5 5.5 0 0 0 7.8 9.2 3.8 3.8 0 0 0 6.5 19z' }],
  ],
  'brand-proton': [
    ['path', { d: 'M6 20V5h6.5a4.5 4.5 0 0 1 0 9H6' }],
  ],
  'brand-nodes': [
    ['circle', { cx: '6', cy: '7', r: '1.6', fill: 'currentColor' }],
    ['circle', { cx: '12', cy: '7', r: '1.6', fill: 'currentColor' }],
    ['circle', { cx: '18', cy: '7', r: '1.6', fill: 'currentColor' }],
    ['circle', { cx: '9', cy: '13', r: '1.6', fill: 'currentColor' }],
    ['circle', { cx: '15', cy: '13', r: '1.6', fill: 'currentColor' }],
    ['circle', { cx: '12', cy: '18', r: '1.6', fill: 'currentColor' }],
  ],
  'brand-apple': [
    ['path', { d: 'M16.5 12.5c0-2.1 1.7-3.1 1.8-3.2a3.9 3.9 0 0 0-3.1-1.6c-1.3-.1-2.5.8-3.2.8-.7 0-1.7-.8-2.8-.8A4.1 4.1 0 0 0 5.7 10c-1.5 2.6-.4 6.5 1.1 8.6.7 1 1.6 2.2 2.7 2.1 1.1 0 1.5-.7 2.8-.7 1.3 0 1.7.7 2.8.7 1.2 0 1.9-1 2.6-2.1.8-1.2 1.2-2.4 1.2-2.5-.1-.1-2.4-.9-2.4-3.6z' }],
    ['path', { d: 'M14 5.5A3.5 3.5 0 0 0 14.8 3a3.6 3.6 0 0 0-2.4 1.2 3.3 3.3 0 0 0-.8 2.4 2.9 2.9 0 0 0 2.4-1.1z' }],
  ],
  'brand-grid': [
    ['rect', { x: '4', y: '4', width: '7', height: '7' }],
    ['rect', { x: '13', y: '4', width: '7', height: '7' }],
    ['rect', { x: '4', y: '13', width: '7', height: '7' }],
    ['rect', { x: '13', y: '13', width: '7', height: '7' }],
  ],
  'brand-card': [
    ['rect', { x: '3', y: '5', width: '18', height: '14', rx: '2.5' }],
    ['line', { x1: '3', y1: '10', x2: '21', y2: '10' }],
  ],
  'brand-chat': [
    ['path', { d: 'M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z' }],
  ],
  'brand-spark': [
    ['path', { d: 'M12 3l1.9 5.9L20 11l-6.1 2.1L12 19l-1.9-5.9L4 11l6.1-2.1z' }],
  ],
  'brand-mail': [
    ['rect', { x: '3', y: '5', width: '18', height: '14', rx: '2' }],
    ['polyline', { points: '3 7 12 13 21 7' }],
  ],
  'brand-box': [
    ['path', { d: 'M12 3 4 7.5v9L12 21l8-4.5v-9L12 3z' }],
    ['polyline', { points: '4 7.5 12 12 20 7.5' }],
    ['line', { x1: '12', y1: '12', x2: '12', y2: '21' }],
  ],
};

export function hashString(str) {
  let h = 2166136261;
  const s = String(str || '');
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function safeHttpUrl(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const u = new URL(/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`);
    if (u.protocol === 'http:' || u.protocol === 'https:') return u;
  } catch {
    return null;
  }
  return null;
}

export function extractHost(url) {
  const parsed = safeHttpUrl(url);
  if (parsed) return parsed.hostname.replace(/^www\./, '');
  return String(url || '').replace(/^[a-zA-Z]+:\/\//, '').split('/')[0];
}

export function isInsecureHttp(parsedUrl) {
  if (!parsedUrl) return false;
  const h = parsedUrl.hostname.toLowerCase();
  return parsedUrl.protocol === 'http:' && h !== 'localhost' && h !== '127.0.0.1' && h !== '::1';
}

export function getSquircleAvatarData(title, url, itemType = 'login') {
  const host = extractHost(url || '');
  if (itemType === 'login' && host) {
    const rule = BRAND_RULES.find((r) => r.match.test(host));
    if (rule) {
      return {
        initials: '',
        from: rule.from,
        to: rule.to,
        brandIcon: rule.icon,
        brandClass: 'is-brand',
      };
    }
  }
  if (itemType && itemType !== 'login' && CATEGORY_COLORS[itemType]) {
    const [from, to] = CATEGORY_COLORS[itemType];
    return { initials: '', from, to, brandIcon: null, brandClass: '' };
  }
  const cleanTitle = (title || host || '?').trim();
  const words = cleanTitle.split(/[\s._-]+/).filter(Boolean);
  let initials = '?';
  if (words.length >= 2) {
    initials = (words[0][0] + words[1][0]).toUpperCase();
  } else if (words.length === 1) {
    initials = words[0].slice(0, 2).toUpperCase();
  }
  const idx = hashString((host || cleanTitle).toLowerCase()) % AVATAR_PALETTE.length;
  const [from, to] = AVATAR_PALETTE[idx];
  return { initials, from, to, brandIcon: null, brandClass: '' };
}

export function applyAvatar(node, title, url, itemType = 'login') {
  if (!node) return;
  const data = getSquircleAvatarData(title, url, itemType);
  node.style.background = `linear-gradient(135deg, ${data.from}, ${data.to})`;
  if (data.brandIcon) {
    node.replaceChildren(inlineSvgIcon(data.brandIcon, 'ico avatar-glyph'));
  } else {
    node.textContent = data.initials;
  }
}

export function icon(name, className = 'ico') {
  if (INLINE_ICONS[name]) {
    return inlineSvgIcon(name, className);
  }
  return svgEl(
    'svg',
    { class: className, 'aria-hidden': 'true' },
    svgEl('use', { href: `#ico-${name}` })
  );
}

export function inlineSvgIcon(name, className = 'ico') {
  const shapes = INLINE_ICONS[name];
  if (!shapes) {
    return svgEl(
      'svg',
      { class: className, 'aria-hidden': 'true' },
      svgEl('use', { href: `#ico-${name}` })
    );
  }
  return svgEl(
    'svg',
    {
      class: className,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '1.85',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
    },
    ...shapes.map(([tag, attrs]) => svgEl(tag, attrs))
  );
}
