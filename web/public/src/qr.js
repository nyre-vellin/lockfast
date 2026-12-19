/**
 * Zero-dependency offline ISO/IEC 18004 QR code generator (Byte mode, ECC Level M, Versions 1..10).
 * Produces an accessible SVG matrix with no external network requests or innerHTML.
 */

import { svgEl } from './dom.js';

// [version, totalDataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters]
const QR_M_SPECS = [
  [1, 16, 10, 1, 16, 0, 0, []],
  [2, 28, 16, 1, 28, 0, 0, [6, 18]],
  [3, 44, 26, 1, 44, 0, 0, [6, 22]],
  [4, 64, 18, 2, 32, 0, 0, [6, 26]],
  [5, 86, 24, 2, 43, 0, 0, [6, 30]],
  [6, 108, 16, 4, 27, 0, 0, [6, 34]],
  [7, 124, 18, 4, 31, 0, 0, [6, 22, 38]],
  [8, 154, 22, 2, 38, 2, 39, [6, 24, 42]],
  [9, 182, 22, 3, 36, 2, 37, [6, 26, 46]],
  [10, 216, 26, 4, 43, 1, 44, [6, 28, 50]],
];

const REMAINDER_BITS = [0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_EXP[i + 255] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecLen) {
  let poly = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const work = new Uint8Array(data.length + ecLen);
  work.set(data, 0);
  for (let i = 0; i < data.length; i++) {
    const coef = work[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j++) {
        work[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return work.slice(data.length);
}

function buildBitStream(bytes, spec) {
  const [, totalData] = spec;
  const ver = spec[0];
  const charCountBits = ver <= 9 ? 8 : 16;
  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, charCountBits);
  for (const b of bytes) pushBits(b, 8);
  const capBits = totalData * 8;
  const term = Math.min(4, capBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);
  const out = new Uint8Array(totalData);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i + b];
    out[byteIdx++] = v;
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (byteIdx < totalData) {
    out[byteIdx++] = padBytes[padIdx];
    padIdx ^= 1;
  }
  return out;
}

function interleaveCodewords(dataBytes, spec) {
  const [ver, , ecLen, g1B, g1D, g2B, g2D] = spec;
  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  for (let i = 0; i < g1B; i++) {
    const blk = dataBytes.slice(off, off + g1D);
    off += g1D;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecLen));
  }
  for (let i = 0; i < g2B; i++) {
    const blk = dataBytes.slice(off, off + g2D);
    off += g2D;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecLen));
  }
  const outBits = [];
  const maxD = Math.max(g1D, g2D);
  const pushByte = (byte) => {
    for (let b = 7; b >= 0; b--) outBits.push((byte >>> b) & 1);
  };
  for (let i = 0; i < maxD; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) pushByte(blk[i]);
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (const blk of ecBlocks) pushByte(blk[i]);
  }
  const rem = REMAINDER_BITS[ver] || 0;
  for (let i = 0; i < rem; i++) outBits.push(0);
  return outBits;
}

function computeFormatBits(mask) {
  // ECC-M format indicator = 00
  const data = mask & 7;
  let rem = data << 10;
  const gen = 0b10100110111;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= gen << (i - 10);
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function computeVersionBits(ver) {
  if (ver < 7) return 0;
  let rem = ver << 12;
  const gen = 0b1111100100101;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) rem ^= gen << (i - 12);
  }
  return (ver << 12) | rem;
}

function createMatrix(ver, alignCenters) {
  const size = ver * 4 + 17;
  const mod = Array.from({ length: size }, () => new Int8Array(size)); // 0 empty, 1 dark, -1 light
  const fixed = Array.from({ length: size }, () => new Uint8Array(size));
  const setFixed = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    mod[r][c] = dark ? 1 : -1;
    fixed[r][c] = 1;
  };
  const placeFinder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = r0 + r;
        const cc = c0 + c;
        if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
        const onOuter = r === -1 || r === 7 || c === -1 || c === 7;
        const dark = !onOuter && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setFixed(rr, cc, dark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  for (const r of alignCenters) {
    for (const c of alignCenters) {
      if ((r < 9 && c < 9) || (r < 9 && c >= size - 8) || (r >= size - 8 && c < 9)) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFixed(r + dr, c + dc, dark);
        }
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    if (!fixed[6][i]) setFixed(6, i, i % 2 === 0);
    if (!fixed[i][6]) setFixed(i, 6, i % 2 === 0);
  }
  setFixed(size - 8, 8, true);

  // Reserve format & version areas
  for (let i = 0; i < 9; i++) {
    if (!fixed[8][i]) setFixed(8, i, false);
    if (!fixed[i][8]) setFixed(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    if (!fixed[8][size - 1 - i]) setFixed(8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i++) {
    if (!fixed[size - 1 - i][8]) setFixed(size - 1 - i, 8, false);
  }
  if (ver >= 7) {
    const vbits = computeVersionBits(ver);
    for (let i = 0; i < 18; i++) {
      const dark = Boolean((vbits >>> i) & 1);
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFixed(r, c, dark);
      setFixed(c, r, dark);
    }
  }
  return { size, mod, fixed, setFixed };
}

const MASK_FNS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

function applyDataAndMask(size, baseMod, fixed, bits, maskIdx) {
  const mat = baseMod.map((row) => new Int8Array(row));
  const maskFn = MASK_FNS[maskIdx];
  let idx = 0;
  let dir = -1;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < size; step++) {
      const r = dir === -1 ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (fixed[r][c]) continue;
        const bit = idx < bits.length ? bits[idx++] : 0;
        const masked = bit ^ (maskFn(r, c) ? 1 : 0);
        mat[r][c] = masked ? 1 : -1;
      }
    }
    dir = -dir;
  }

  const fmt = computeFormatBits(maskIdx);
  for (let i = 0; i <= 5; i++) {
    const bit = ((fmt >>> (14 - i)) & 1) ? 1 : -1;
    mat[8][i] = bit;
    mat[size - 1 - i][8] = bit;
  }
  mat[8][7] = ((fmt >>> 8) & 1) ? 1 : -1;
  mat[8][8] = ((fmt >>> 7) & 1) ? 1 : -1;
  mat[7][8] = ((fmt >>> 6) & 1) ? 1 : -1;
  for (let i = 0; i <= 5; i++) mat[5 - i][8] = ((fmt >>> (5 - i)) & 1) ? 1 : -1;
  for (let i = 0; i <= 7; i++) mat[8][size - 8 + i] = ((fmt >>> (7 - i)) & 1) ? 1 : -1;
  mat[size - 7][8] = ((fmt >>> 8) & 1) ? 1 : -1;
  return mat;
}

function penaltyScore(mat, size) {
  let score = 0;
  for (let r = 0; r < size; r++) {
    let runLen = 1;
    let runCol = 1;
    for (let i = 1; i < size; i++) {
      if (mat[r][i] === mat[r][i - 1]) runLen++;
      else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
      if (mat[i][r] === mat[i - 1][r]) runCol++;
      else {
        if (runCol >= 5) score += 3 + (runCol - 5);
        runCol = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
    if (runCol >= 5) score += 3 + (runCol - 5);
  }
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = mat[r][c];
      if (mat[r][c + 1] === v && mat[r + 1][c] === v && mat[r + 1][c + 1] === v) score += 3;
    }
  }
  let darkCount = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (mat[r][c] === 1) darkCount++;
    }
  }
  const pct = (darkCount * 100) / (size * size);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ''));
  const spec = QR_M_SPECS.find(([, totalData, , , , , ,], idx) => {
    const ver = idx + 1;
    const hdrBits = 4 + (ver <= 9 ? 8 : 16);
    const maxBytes = Math.floor((totalData * 8 - hdrBits) / 8);
    return bytes.length <= maxBytes;
  });
  if (!spec) return null;

  const [ver, , , , , , , align] = spec;
  const codewords = buildBitStream(bytes, spec);
  const bits = interleaveCodewords(codewords, spec);
  const { size, mod, fixed } = createMatrix(ver, align);

  let bestMat = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const cand = applyDataAndMask(size, mod, fixed, bits, mask);
    const sc = penaltyScore(cand, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMat = cand;
    }
  }
  return { size, matrix: bestMat };
}

export function createQrSvg(text, { pixelSize = 180, label = '2FA Setup QR Code' } = {}) {
  const qr = encodeQrMatrix(text);
  if (!qr) return null;
  const quiet = 3;
  const dim = qr.size + quiet * 2;
  const paths = [];
  for (let r = 0; r < qr.size; r++) {
    let runStart = -1;
    for (let c = 0; c <= qr.size; c++) {
      const dark = c < qr.size && qr.matrix[r][c] === 1;
      if (dark && runStart === -1) {
        runStart = c;
      } else if (!dark && runStart !== -1) {
        paths.push(`M${runStart + quiet},${r + quiet}h${c - runStart}v1h-${c - runStart}z`);
        runStart = -1;
      }
    }
  }
  const svg = svgEl('svg', {
    class: 'qr-svg',
    width: String(pixelSize),
    height: String(pixelSize),
    viewBox: `0 0 ${dim} ${dim}`,
    role: 'img',
    'aria-label': label,
    shapeRendering: 'crispEdges',
  });
  svg.append(
    svgEl('rect', { width: String(dim), height: String(dim), fill: '#ffffff' }),
    svgEl('path', { d: paths.join(''), fill: '#0b101b' })
  );
  return svg;
}
