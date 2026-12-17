const SVG_NS = 'http://www.w3.org/2000/svg';

const BOOLEAN_PROPS = new Set([
  'disabled',
  'checked',
  'hidden',
  'required',
  'readOnly',
  'selected',
  'open',
  'multiple',
]);

function normalizeAriaAttr(key) {
  if (key.startsWith('aria-')) return key;
  const rest = key.slice(4);
  const kebab = rest[0].toLowerCase() + rest.slice(1).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
  return `aria-${kebab}`;
}

function appendChildSafe(frag, child) {
  if (child == null || child === false || child === true) return;
  if (Array.isArray(child)) {
    for (const nested of child) {
      appendChildSafe(frag, nested);
    }
    return;
  }
  if (child instanceof Node) {
    frag.appendChild(child);
    return;
  }
  frag.appendChild(document.createTextNode(String(child)));
}

function applyProps(node, props, isSvg) {
  if (!props) return;
  for (const [key, val] of Object.entries(props)) {
    if (val === undefined) continue;

    if (key === 'className') {
      const cls = val ? String(val) : '';
      if (isSvg) node.setAttribute('class', cls);
      else node.className = cls;
      continue;
    }

    if (key === 'dataset' && val && typeof val === 'object') {
      for (const [dk, dv] of Object.entries(val)) {
        if (dv !== undefined && dv !== null) {
          node.dataset[dk] = String(dv);
        }
      }
      continue;
    }

    if (key === 'style' && val && typeof val === 'object') {
      for (const [sk, sv] of Object.entries(val)) {
        if (sv !== undefined && sv !== null) {
          node.style.setProperty(sk, String(sv));
        }
      }
      continue;
    }

    if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
      continue;
    }

    if (!isSvg && BOOLEAN_PROPS.has(key)) {
      node[key] = Boolean(val);
      continue;
    }

    if (!isSvg && (key === 'value' || key === 'colSpan' || key === 'rowSpan')) {
      node[key] = val ?? '';
      continue;
    }

    if (key === 'htmlFor') {
      if (val !== null) node.setAttribute('for', String(val));
      continue;
    }

    if (key.startsWith('aria') && key.length > 4) {
      if (val !== null) node.setAttribute(normalizeAriaAttr(key), String(val));
      continue;
    }

    if (val === null || val === false) {
      node.removeAttribute(key);
    } else if (val === true) {
      node.setAttribute(key, '');
    } else {
      node.setAttribute(key, String(val));
    }
  }
}

export function byId(id) {
  return document.getElementById(id);
}

export function clear(node) {
  if (node) node.replaceChildren();
}

export function mount(parent, ...children) {
  if (!parent) return parent;
  const frag = document.createDocumentFragment();
  for (const child of children) {
    appendChildSafe(frag, child);
  }
  parent.appendChild(frag);
  return parent;
}

export function el(tag, props = null, ...children) {
  const node = document.createElement(tag);
  applyProps(node, props, false);
  if (children.length > 0) {
    mount(node, ...children);
  }
  return node;
}

export function svgEl(tag, props = null, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  applyProps(node, props, true);
  if (children.length > 0) {
    mount(node, ...children);
  }
  return node;
}
