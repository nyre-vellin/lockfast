const SVG_NS = 'http://www.w3.org/2000/svg';

const ALLOWED_SVG_TAGS = new Set([
  'svg', 'g', 'path', 'circle', 'rect', 'line', 'polyline', 'polygon', 'use',
]);

const ALLOWED_SVG_ATTRS = new Set([
  'class', 'viewbox', 'fill', 'stroke', 'stroke-width', 'stroke-linecap',
  'stroke-linejoin', 'stroke-dasharray', 'stroke-dashoffset', 'd',
  'cx', 'cy', 'r', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'rx', 'ry',
  'width', 'height', 'points', 'transform', 'opacity', 'href',
  'aria-hidden', 'aria-label', 'role', 'shaperendering', 'shape-rendering',
  'focusable',
]);

export function byId(id) {
  return document.getElementById(id);
}

export function clear(node) {
  if (!node) return node;
  node.replaceChildren();
  return node;
}

export function mount(parent, ...children) {
  if (!parent) return parent;
  const nodes = [];
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false) continue;
    nodes.push(ch instanceof Node ? ch : document.createTextNode(String(ch)));
  }
  parent.replaceChildren(...nodes);
  return parent;
}

export function el(tag, props = null, ...children) {
  const node = document.createElement(tag);
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (val == null || val === false) continue;
      if (key === 'className' || key === 'class') {
        node.className = String(val);
      } else if (key === 'textContent') {
        node.textContent = String(val);
      } else if (key === 'dataset' && typeof val === 'object') {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv != null) node.dataset[dk] = String(dv);
        }
      } else if (key === 'style' && typeof val === 'object') {
        Object.assign(node.style, val);
      } else if (key.startsWith('on') && typeof val === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (val === true) {
        node.setAttribute(key, '');
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false) continue;
    node.appendChild(ch instanceof Node ? ch : document.createTextNode(String(ch)));
  }
  return node;
}

export function svgEl(tag, props = null, ...children) {
  const cleanTag = String(tag).toLowerCase();
  if (!ALLOWED_SVG_TAGS.has(cleanTag)) {
    throw new Error(`Disallowed SVG tag: ${tag}`);
  }
  const node = document.createElementNS(SVG_NS, cleanTag);
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (val == null || val === false) continue;
      const lower = key.toLowerCase();
      if (!ALLOWED_SVG_ATTRS.has(lower)) continue;
      const attrName = lower === 'shaperendering' ? 'shape-rendering' : key;
      node.setAttribute(attrName, String(val));
    }
  }
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false) continue;
    if (ch instanceof SVGElement) node.appendChild(ch);
  }
  return node;
}

let cachedAnchorSupport = null;
export function supportsAnchorPositioning() {
  if (cachedAnchorSupport == null) {
    try {
      cachedAnchorSupport = Boolean(
        globalThis.CSS && typeof CSS.supports === 'function' && CSS.supports('position-area: block-end')
      );
    } catch {
      cachedAnchorSupport = false;
    }
  }
  return cachedAnchorSupport;
}

/**
 * Positions a Top-Layer [popover] relative to its anchor when CSS anchor positioning
 * is unavailable or for programmatic context menus at coordinates / anchor elements.
 */
export function positionAnchoredPopover(anchorEl, popoverEl, opts = {}) {
  if (!popoverEl) return;
  const align = opts.align || 'end';
  const offset = Number(opts.offset ?? 6);
  const point = opts.point || null;

  if (!point && supportsAnchorPositioning() && opts.useCssAnchor) {
    popoverEl.style.left = '';
    popoverEl.style.top = '';
    popoverEl.style.right = '';
    popoverEl.style.bottom = '';
    return;
  }

  requestAnimationFrame(() => {
    const pw = popoverEl.offsetWidth || 220;
    const ph = popoverEl.offsetHeight || 200;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = 12;
    let top = 12;

    if (point) {
      left = Math.min(point.x, vw - pw - 10);
      top = point.y + ph + 10 > vh ? Math.max(10, point.y - ph) : point.y;
    } else if (anchorEl) {
      const r = anchorEl.getBoundingClientRect();
      left = align === 'start' ? r.left : r.right - pw;
      left = Math.max(10, Math.min(left, vw - pw - 10));
      const belowTop = r.bottom + offset;
      const aboveTop = r.top - ph - offset;
      top = (belowTop + ph <= vh - 10 || aboveTop < 10) ? Math.min(belowTop, vh - ph - 10) : aboveTop;
    }

    popoverEl.style.margin = '0';
    popoverEl.style.inset = 'auto';
    popoverEl.style.position = 'fixed';
    popoverEl.style.left = `${Math.round(Math.max(8, left))}px`;
    popoverEl.style.top = `${Math.round(Math.max(8, top))}px`;
  });
}

let announceClearTimer = null;
export function ariaNotify(message, priority = 'polite') {
  const targetId = priority === 'assertive' ? 'sr-live-assertive' : 'sr-live';
  const node = byId(targetId) || byId('sr-live');
  if (!node || !message) return;
  if (announceClearTimer) clearTimeout(announceClearTimer);
  node.textContent = '';
  requestAnimationFrame(() => {
    node.textContent = String(message);
  });
  announceClearTimer = setTimeout(() => {
    node.textContent = '';
    announceClearTimer = null;
  }, 4000);
}
