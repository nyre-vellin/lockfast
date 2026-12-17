import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

export interface BridgeResult {
  ok: boolean;
  error?: string;
  elapsedUs?: number;
  [key: string]: unknown;
}

export interface VaultPasskey {
  present: boolean;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  keyType: string;
  keyAlgorithm: string;
  keyCurve: string;
  credentialId: string;
  userHandle: string;
  counter: string;
  discoverable: string;
  creationDate: string;
}

interface EncryptedBlob {
  nonce: string;
  tag: string;
  ciphertext: string;
}

interface EntryMeta {
  title: string;
  username: string;
  url: string;
  folder: string;
  collection: string;
}

interface EntrySecret {
  password: string;
  notes: string;
  totp: string;
  passkey: VaultPasskey | null;
}

interface StoredEntry {
  id: number;
  uuid: string;
  createdAt: string;
  metaBlob: EncryptedBlob;
  secretBlob: EncryptedBlob;
}

interface StoredKeyslot {
  id: number;
  label: string;
  type: number; // 1 = 1-of-1 recovery key, 2 = M-of-N Shamir
  threshold: number;
  totalShares: number;
  createdAt: number;
  salt: string;
  wrappedDek: EncryptedBlob;
}

interface VaultFile {
  version: 3;
  salt: string;
  verifier: EncryptedBlob;
  wrappedDek: EncryptedBlob;
  nextEntryId: number;
  nextSlotId: number;
  entries: StoredEntry[];
  keyslots: StoredKeyslot[];
}

const PASSPHRASE_WORDS: readonly string[] = [
  "acorn", "amber", "anchor", "angel", "anvil", "apple", "apron", "arbor",
  "arrow", "aspen", "atlas", "attic", "audio", "aurora", "autumn", "badge",
  "bagel", "bamboo", "banjo", "barrel", "basil", "beacon", "beaver", "berry",
  "bison", "blade", "blaze", "bloom", "board", "boulder", "branch", "brass",
  "breeze", "brick", "bridge", "bright", "brook", "brush", "bucket", "bugle",
  "cabin", "cable", "cactus", "camera", "canary", "candle", "cannon", "canyon",
  "canvas", "caper", "carbon", "cargo", "carpet", "castle", "cedar", "cello",
  "chalk", "charm", "chase", "cherry", "chess", "chime", "cipher", "circle",
  "citrus", "clamor", "clever", "cliff", "clock", "cloud", "clover", "cobalt",
  "coffee", "copper", "coral", "corner", "cosmos", "cotton", "cougar", "cradle",
  "craft", "crater", "creek", "crest", "crimson", "crocus", "crown", "crystal",
  "curtain", "cyclone", "cypress", "dagger", "dahlia", "daisy", "dancer", "dawn",
  "delta", "desert", "diamond", "diesel", "dinner", "dolphin", "domain", "donkey",
  "dragon", "drawer", "drift", "drum", "dune", "eagle", "earth", "echo",
  "eclipse", "eddy", "ember", "emerald", "empire", "encore", "engine", "enigma",
  "epoch", "equinox", "ermine", "estate", "falcon", "feather", "fender", "fern",
  "ferry", "fiddle", "filter", "finch", "fjord", "flame", "flash", "flint",
  "flora", "flute", "focus", "forest", "forge", "fossil", "fountain", "foxglove",
  "frame", "frost", "fusion", "galaxy", "garden", "garnet", "gazelle", "geyser",
  "ginger", "glacier", "glider", "globe", "granite", "grape", "gravel", "gravity",
  "griffin", "groove", "grove", "guitar", "harbor", "harvest", "haven", "hazel",
  "hearth", "helium", "helmet", "heron", "hickory", "hollow", "horizon", "hornet",
  "humble", "hyena", "iceberg", "icicle", "iguana", "indigo", "inkwell", "iris",
  "iron", "island", "ivory", "jacket", "jade", "jaguar", "jasmine", "jasper",
  "javelin", "jigsaw", "jockey", "journey", "juniper", "kayak", "kestrel", "kettle",
  "keyhole", "kimono", "kinetic", "kinglet", "kitchen", "knight", "koala", "krypton",
  "ladder", "lagoon", "lantern", "larch", "laser", "lattice", "laurel", "lava",
  "legend", "lemon", "leopard", "lichen", "lilac", "linden", "lizard", "locket",
  "lotus", "lumber", "lunar", "lynx", "magnet", "magpie", "mammal", "mango",
  "mantis", "maple", "marble", "margin", "marina", "marmot", "meadow", "melody",
  "memory", "mercury", "meteor", "mineral", "mirage", "mitten", "monarch", "monkey",
  "nebula", "nectar", "needle", "nimbus", "nutmeg", "oasis", "obsidian", "olive",
];

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function monotonicUs(): number {
  return Math.floor(Number(process.hrtime.bigint() / 1000n));
}

function elapsedUsSince(t0: number): number {
  const now = monotonicUs();
  return now >= t0 ? now - t0 : 0;
}

function deriveKek(password: string, salt: Buffer): Buffer {
  return crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
}

function aeadEncrypt(key: Buffer, plaintext: Buffer | string, aad: string): EncryptedBlob {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const pt = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext;
  const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    nonce: nonce.toString("hex"),
    tag: tag.toString("hex"),
    ciphertext: ct.toString("hex"),
  };
}

function aeadDecrypt(key: Buffer, blob: EncryptedBlob, aad: string): Buffer | null {
  try {
    const nonce = Buffer.from(blob.nonce, "hex");
    const tag = Buffer.from(blob.tag, "hex");
    const ct = Buffer.from(blob.ciphertext, "hex");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    return null;
  }
}

function evaluatePasswordStrength(pw: string): {
  entropyBits: number;
  strengthScore: number;
  strengthTier: string;
} {
  if (!pw) {
    return { entropyBits: 0, strengthScore: 0, strengthTier: "empty" };
  }
  const len = pw.length;
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSym = false;
  let hasNonAscii = false;
  let allSame = true;
  let seqRuns = 0;

  for (let i = 0; i < len; i++) {
    const code = pw.charCodeAt(i);
    if (code >= 97 && code <= 122) hasLower = true;
    else if (code >= 65 && code <= 90) hasUpper = true;
    else if (code >= 48 && code <= 57) hasDigit = true;
    else if (code >= 128) hasNonAscii = true;
    else hasSym = true;

    if (i > 0) {
      const prev = pw.charCodeAt(i - 1);
      if (code !== prev) allSame = false;
      const diff = code - prev;
      if (diff === 1 || diff === -1 || diff === 0) seqRuns++;
    }
  }

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSym) pool += 32;
  if (hasNonAscii) pool += 64;
  if (pool < 2) pool = 2;

  let bits = Math.floor(len * Math.log2(pool));
  if (allSame) {
    bits = Math.min(bits, 4);
  } else if (len >= 6 && seqRuns * 2 >= len) {
    bits = Math.floor((bits * 6) / 10);
  }

  const classes =
    Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSym) + Number(hasNonAscii);
  if (classes === 1 && len < 16) {
    bits = Math.floor((bits * 7) / 10);
  }

  let score = bits >= 110 ? 100 : Math.floor((bits * 100) / 110);
  if (len < 8 && score > 30) score = 30;
  else if (len < 12 && score > 58) score = 58;

  const strengthTier =
    score >= 80 ? "strong" : score >= 60 ? "good" : score >= 38 ? "fair" : "weak";
  return { entropyBits: bits, strengthScore: score, strengthTier };
}

function urlIsInsecureHttp(rawUrl: string): boolean {
  if (!rawUrl || !rawUrl.startsWith("http://")) return false;
  const host = rawUrl.slice(7);
  const check = (prefix: string) =>
    host.startsWith(prefix) &&
    (host.length === prefix.length ||
      host[prefix.length] === ":" ||
      host[prefix.length] === "/");
  if (check("localhost") || check("127.0.0.1") || check("[::1]")) {
    return false;
  }
  return true;
}

function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32Decode(str: string): Buffer | null {
  const cleaned = str.replace(/[\s-]+/g, "").replace(/=+$/g, "").toUpperCase();
  if (!cleaned) return null;
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function parseTotpSpec(spec: string): {
  secret: Buffer;
  digits: number;
  period: number;
  algorithm: "sha1" | "sha256" | "sha512";
} | null {
  const trimmed = spec.trim();
  if (!trimmed) return null;
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    try {
      const u = new URL(trimmed);
      if (u.protocol !== "otpauth:" || u.hostname.toLowerCase() !== "totp") return null;
      const secretStr = u.searchParams.get("secret") || "";
      const secret = base32Decode(secretStr);
      if (!secret || secret.length < 1) return null;
      const digitsRaw = Number(u.searchParams.get("digits") || "6");
      const digits = digitsRaw === 8 ? 8 : digitsRaw === 6 ? 6 : 0;
      if (!digits) return null;
      const period = Number(u.searchParams.get("period") || "30");
      if (!Number.isInteger(period) || period < 15 || period > 120) return null;
      const algRaw = (u.searchParams.get("algorithm") || "SHA1").toUpperCase();
      const algorithm =
        algRaw === "SHA256" ? "sha256" : algRaw === "SHA512" ? "sha512" : algRaw === "SHA1" ? "sha1" : null;
      if (!algorithm) return null;
      return { secret, digits, period, algorithm };
    } catch {
      return null;
    }
  }
  const secret = base32Decode(trimmed);
  if (!secret || secret.length < 1) return null;
  return { secret, digits: 6, period: 30, algorithm: "sha1" };
}

function normalizeTotpSpec(spec: string): string | null {
  const parsed = parseTotpSpec(spec);
  if (!parsed) return null;
  const trimmed = spec.trim();
  if (trimmed.toLowerCase().startsWith("otpauth://")) return trimmed;
  return trimmed.replace(/[\s-]+/g, "").toUpperCase();
}

function generateTotp(spec: string, nowSec = Math.floor(Date.now() / 1000)): {
  code: string;
  remainingSec: number;
} | null {
  const parsed = parseTotpSpec(spec);
  if (!parsed) return null;
  const counter = Math.floor(nowSec / parsed.period);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac(parsed.algorithm, parsed.secret).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const mod = parsed.digits === 8 ? 100000000 : 1000000;
  const code = String(binCode % mod).padStart(parsed.digits, "0");
  const remainingSec = parsed.period - (nowSec % parsed.period);
  return { code, remainingSec };
}

/* ---------------- GF(2^8) Shamir's Secret Sharing ---------------- */

function gfMul(a: number, b: number): number {
  let x = a & 0xff;
  let y = b & 0xff;
  let r = 0;
  for (let i = 0; i < 8; i++) {
    if ((y & 1) !== 0) r ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi !== 0) x ^= 0x1b;
    y >>>= 1;
  }
  return r;
}

function gfInv(a: number): number {
  if (a === 0) return 0;
  let res = 1;
  let base = a & 0xff;
  let exp = 254;
  while (exp > 0) {
    if ((exp & 1) !== 0) res = gfMul(res, base);
    base = gfMul(base, base);
    exp >>>= 1;
  }
  return res;
}

interface SssShare {
  threshold: number;
  total: number;
  index: number;
  data: Buffer;
}

function sssSplit(secret: Buffer, threshold: number, total: number): SssShare[] {
  const shares: SssShare[] = [];
  for (let i = 0; i < total; i++) {
    shares.push({ threshold, total, index: i + 1, data: Buffer.alloc(secret.length) });
  }
  const coeffs = Buffer.alloc(threshold);
  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    coeffs[0] = secret[byteIdx];
    const rand = crypto.randomBytes(threshold - 1);
    for (let k = 1; k < threshold; k++) {
      coeffs[k] = rand[k - 1];
    }
    for (let s = 0; s < total; s++) {
      const x = s + 1;
      let y = 0;
      for (let k = threshold - 1; k >= 0; k--) {
        y = gfMul(y, x) ^ coeffs[k];
      }
      shares[s].data[byteIdx] = y;
    }
  }
  coeffs.fill(0);
  return shares;
}

function sssCombine(shares: SssShare[]): Buffer | null {
  if (shares.length === 0) return null;
  const len = shares[0].data.length;
  const out = Buffer.alloc(len);
  for (let byteIdx = 0; byteIdx < len; byteIdx++) {
    let val = 0;
    for (let i = 0; i < shares.length; i++) {
      const xi = shares[i].index;
      const yi = shares[i].data[byteIdx];
      let num = 1;
      let den = 1;
      for (let j = 0; j < shares.length; j++) {
        if (i === j) continue;
        const xj = shares[j].index;
        num = gfMul(num, xj);
        den = gfMul(den, xi ^ xj);
      }
      if (den === 0) return null;
      const li = gfMul(num, gfInv(den));
      val ^= gfMul(yi, li);
    }
    out[byteIdx] = val;
  }
  return out;
}

function groupDash(s: string, size = 4): string {
  const parts: string[] = [];
  for (let i = 0; i < s.length; i += size) {
    parts.push(s.slice(i, i + size));
  }
  return parts.join("-");
}

function checksum4(tag: string, payload: Buffer): Buffer {
  return crypto
    .createHash("sha256")
    .update(tag)
    .update(payload)
    .digest()
    .subarray(0, 4);
}

function encodeRecoveryKey(key: Buffer): string {
  const payload = Buffer.concat([key, checksum4("LOCKFAST-R1", key)]);
  return `LOCKFAST-R1-${groupDash(base32Encode(payload))}`;
}

function decodeRecoveryKey(str: string): Buffer | null {
  const trimmed = str.trim().toUpperCase();
  if (!trimmed.startsWith("LOCKFAST-R1-")) return null;
  const raw = base32Decode(trimmed.slice("LOCKFAST-R1-".length));
  if (!raw || raw.length !== 36) return null;
  const key = raw.subarray(0, 32);
  const csum = raw.subarray(32, 36);
  if (!crypto.timingSafeEqual(csum, checksum4("LOCKFAST-R1", key))) return null;
  return Buffer.from(key);
}

function encodeSssShare(share: SssShare): string {
  const header = Buffer.from([share.threshold, share.total, share.index]);
  const body = Buffer.concat([header, share.data]);
  const payload = Buffer.concat([body, checksum4("LOCKFAST-S1", body)]);
  return `LOCKFAST-S1-${share.threshold}OF${share.total}-${share.index}-${groupDash(
    base32Encode(payload)
  )}`;
}

function decodeSssShare(str: string): SssShare | null {
  const trimmed = str.trim().toUpperCase();
  const m = trimmed.match(/^LOCKFAST-S1-(\d+)OF(\d+)-(\d+)-([A-Z2-7-]+)$/);
  if (!m) return null;
  const raw = base32Decode(m[4]);
  if (!raw || raw.length !== 39) return null;
  const body = raw.subarray(0, 35);
  const csum = raw.subarray(35, 39);
  if (!crypto.timingSafeEqual(csum, checksum4("LOCKFAST-S1", body))) return null;
  const threshold = body[0];
  const total = body[1];
  const index = body[2];
  if (threshold < 2 || threshold > total || total > 16 || index < 1 || index > total) {
    return null;
  }
  return {
    threshold,
    total,
    index,
    data: Buffer.from(body.subarray(3, 35)),
  };
}

/* ---------------- Password / Passphrase / PIN Generator ---------------- */

function generateCustomPassword(len: number, flags: string): {
  password: string;
  entropyBits: number;
} {
  let useLower = flags.includes("l");
  let useUpper = flags.includes("u");
  let useDigit = flags.includes("d");
  let useSym = flags.includes("s");
  const noAmbig = flags.includes("a");

  if (!useLower && !useUpper && !useDigit && !useSym) {
    useLower = useUpper = useDigit = useSym = true;
  }

  const lowers = noAmbig ? "abcdefghijkmnopqrstuvwxyz" : "abcdefghijklmnopqrstuvwxyz";
  const uppers = noAmbig ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const digits = noAmbig ? "23456789" : "0123456789";
  const syms = "!@#$%^&*()-_=+[]{}";

  const groups: string[] = [];
  if (useLower) groups.push(lowers);
  if (useUpper) groups.push(uppers);
  if (useDigit) groups.push(digits);
  if (useSym) groups.push(syms);
  const pool = groups.join("");

  const chars: string[] = new Array(len);
  for (let i = 0; i < len; i++) {
    chars[i] = pool[crypto.randomInt(pool.length)];
  }
  if (len >= groups.length) {
    for (let g = 0; g < groups.length; g++) {
      const grp = groups[g];
      chars[g] = grp[crypto.randomInt(grp.length)];
    }
    for (let i = len - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
  }
  const entropyBits = Math.floor(len * Math.log2(pool.length));
  return { password: chars.join(""), entropyBits };
}

function generatePassphrase(
  wordCount: number,
  sep: string,
  capitalize: boolean,
  addNumber: boolean
): { password: string; entropyBits: number } {
  const numIdx = addNumber ? crypto.randomInt(wordCount) : -1;
  const words: string[] = [];
  for (let i = 0; i < wordCount; i++) {
    let w = PASSPHRASE_WORDS[crypto.randomInt(PASSPHRASE_WORDS.length)];
    if (capitalize && w.length > 0) {
      w = w[0].toUpperCase() + w.slice(1);
    }
    if (i === numIdx) {
      w += String(crypto.randomInt(100)).padStart(2, "0");
    }
    words.push(w);
  }
  return {
    password: words.join(sep),
    entropyBits: wordCount * 8 + (addNumber ? 6 : 0),
  };
}

function generatePin(len: number): { password: string; entropyBits: number } {
  let out = "";
  for (let i = 0; i < len; i++) {
    out += String(crypto.randomInt(10));
  }
  return {
    password: out,
    entropyBits: Math.floor((len * 332) / 100),
  };
}

/* ---------------- CSV & ZIP Helpers ---------------- */

function parseCsvRows(input: string): string[][] {
  const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        row.push(field);
        field = "";
      } else if (ch === "\r") {
        if (text[i + 1] === "\n") i++;
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
      } else if (ch === "\n") {
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
      } else {
        field += ch;
      }
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((cell) => cell.trim() !== ""));
}

function stripCtrl(s: string, maxLen: number): string {
  const clean = s.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  return clean.length > maxLen ? clean.slice(0, maxLen) : clean;
}

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function createSingleFileZip(entryName: string, content: Buffer): Buffer {
  const nameBuf = Buffer.from(entryName, "utf8");
  const crc = crc32(content);
  const comp = zlib.deflateRawSync(content);

  const localHeader = Buffer.alloc(30);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0x0800, 6);
  localHeader.writeUInt16LE(8, 8); // deflate
  localHeader.writeUInt16LE(0, 10);
  localHeader.writeUInt16LE(0, 12);
  localHeader.writeUInt32LE(crc, 14);
  localHeader.writeUInt32LE(comp.length, 18);
  localHeader.writeUInt32LE(content.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);

  const centralHeader = Buffer.alloc(46);
  centralHeader.writeUInt32LE(0x02014b50, 0);
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt16LE(0x0800, 8);
  centralHeader.writeUInt16LE(8, 10);
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(crc, 16);
  centralHeader.writeUInt32LE(comp.length, 20);
  centralHeader.writeUInt32LE(content.length, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42);

  const cdOffset = localHeader.length + nameBuf.length + comp.length;
  const cdSize = centralHeader.length + nameBuf.length;

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, nameBuf, comp, centralHeader, nameBuf, eocd]);
}

function readZipEntries(buf: Buffer): Map<string, Buffer> {
  const result = new Map<string, Buffer>();
  let offset = 0;
  while (offset + 30 <= buf.length) {
    const sig = buf.readUInt32LE(offset);
    if (sig !== 0x04034b50) break;
    const method = buf.readUInt16LE(offset + 8);
    const compSize = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    if (dataStart + compSize > buf.length) break;
    const name = buf.subarray(nameStart, nameStart + nameLen).toString("utf8");
    const rawData = buf.subarray(dataStart, dataStart + compSize);
    if (method === 0) {
      result.set(name, Buffer.from(rawData));
    } else if (method === 8) {
      result.set(name, zlib.inflateRawSync(rawData));
    }
    offset = dataStart + compSize;
  }
  return result;
}

/* ---------------- Vault Engine ---------------- */

export class LockfastBridge {
  public readonly vaultPath: string;
  private vault: VaultFile | null = null;
  private dek: Buffer | null = null;
  private clipboardTimer: ReturnType<typeof setTimeout> | null = null;
  private clipboardText = "";

  constructor(vaultPath?: string) {
    const envVault = (process.env.LOCKFAST_VAULT || "").trim();
    this.vaultPath =
      vaultPath || envVault || path.join(os.tmpdir(), "lockfast-web-vault.json");
    this.loadFromDisk();
  }

  private loadFromDisk() {
    try {
      if (fs.existsSync(this.vaultPath)) {
        const raw = fs.readFileSync(this.vaultPath, "utf8");
        const parsed = JSON.parse(raw) as VaultFile;
        if (parsed && parsed.version === 3 && parsed.verifier && parsed.wrappedDek) {
          this.vault = parsed;
        }
      }
    } catch {
      this.vault = null;
    }
  }

  private saveToDisk() {
    if (!this.vault) return;
    try {
      const dir = path.dirname(this.vaultPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(this.vaultPath, JSON.stringify(this.vault), { mode: 0o600 });
    } catch {}
  }

  public lock() {
    if (this.dek) {
      this.dek.fill(0);
      this.dek = null;
    }
  }

  private setClipboard(text: string) {
    this.clipboardText = text;
    if (this.clipboardTimer) clearTimeout(this.clipboardTimer);
    if (text) {
      this.clipboardTimer = setTimeout(() => {
        this.clipboardText = "";
        this.clipboardTimer = null;
      }, 30000);
    }
  }

  private decryptMeta(entry: StoredEntry): EntryMeta | null {
    if (!this.dek) return null;
    const pt = aeadDecrypt(this.dek, entry.metaBlob, `LOCKFAST_V3_META:${entry.uuid}`);
    if (!pt) return null;
    try {
      return JSON.parse(pt.toString("utf8")) as EntryMeta;
    } catch {
      return null;
    }
  }

  private decryptSecret(entry: StoredEntry): EntrySecret | null {
    if (!this.dek) return null;
    const pt = aeadDecrypt(this.dek, entry.secretBlob, `LOCKFAST_V3_SECRET:${entry.uuid}`);
    if (!pt) return null;
    try {
      return JSON.parse(pt.toString("utf8")) as EntrySecret;
    } catch {
      return null;
    }
  }

  private addEncryptedEntry(meta: EntryMeta, secret: EntrySecret): number {
    if (!this.vault || !this.dek) throw new Error("Vault is locked");
    const id = this.vault.nextEntryId++;
    const uuid = crypto.randomUUID();
    const createdAt = new Date().toISOString().replace("T", " ").slice(0, 19);
    const metaBlob = aeadEncrypt(this.dek, JSON.stringify(meta), `LOCKFAST_V3_META:${uuid}`);
    const secretBlob = aeadEncrypt(this.dek, JSON.stringify(secret), `LOCKFAST_V3_SECRET:${uuid}`);
    this.vault.entries.push({ id, uuid, createdAt, metaBlob, secretBlob });
    return id;
  }

  public async run(
    cmd: string,
    args: string[] = [],
    lines: string[] = []
  ): Promise<BridgeResult> {
    const t0 = monotonicUs();

    if (cmd === "status") {
      const initialized = this.vault !== null;
      const unlocked = initialized && this.dek !== null;
      return {
        ok: true,
        agentRunning: true,
        cachedVaults: unlocked ? 1 : 0,
        agentIdleTimeoutSec: 900,
        agentMaxTtlSec: 3600,
        agentPid: process.pid,
        initialized,
        unlocked,
        entryCount: unlocked && this.vault ? this.vault.entries.length : 0,
        keyslotCount: unlocked && this.vault ? this.vault.keyslots.length : 0,
        clipboardAvailable: true,
        version: "node-port",
        vaultPath: this.vaultPath,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "lock") {
      this.lock();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "clear-clipboard") {
      this.setClipboard("");
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "gen") {
      const len = args[0] ? Number(args[0]) : 24;
      if (!Number.isInteger(len) || len < 8 || len > 128) {
        return { ok: false, error: "Length must be 8..128", elapsedUs: elapsedUsSince(t0) };
      }
      const doCopy = args[1] === "copy";
      const { password, entropyBits } = generateCustomPassword(len, "luds");
      const strength = evaluatePasswordStrength(password);
      if (doCopy) {
        this.setClipboard(password);
        return {
          ok: true,
          entropyBits,
          clipboardValue: password,
          elapsedUs: elapsedUsSince(t0),
        };
      }
      return {
        ok: true,
        password,
        entropyBits,
        strengthScore: strength.strengthScore,
        strengthTier: strength.strengthTier,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "gen-rich") {
      const mode = args[0] || "password";
      const num = Number(args[1] || "24");
      const flags = args[2] || "luds";
      const sepRaw = args[3] || "-";
      const doCopy = args[4] === "copy";

      let gen: { password: string; entropyBits: number };
      if (mode === "passphrase") {
        const sep = ["-", "_", ".", " "].includes(sepRaw) ? sepRaw : "-";
        gen = generatePassphrase(num, sep, flags.includes("c"), flags.includes("n"));
      } else if (mode === "pin") {
        gen = generatePin(num);
      } else {
        if (!Number.isInteger(num) || num < 8 || num > 128) {
          return { ok: false, error: "Length must be 8..128", elapsedUs: elapsedUsSince(t0) };
        }
        gen = generateCustomPassword(num, flags);
      }
      const strength = evaluatePasswordStrength(gen.password);
      const entropyBits = gen.entropyBits || strength.entropyBits;

      if (doCopy) {
        this.setClipboard(gen.password);
        return {
          ok: true,
          entropyBits,
          mode,
          clipboardValue: gen.password,
          elapsedUs: elapsedUsSince(t0),
        };
      }
      return {
        ok: true,
        password: gen.password,
        entropyBits,
        strengthScore: strength.strengthScore,
        strengthTier: strength.strengthTier,
        mode,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "create") {
      const pw = lines[0] || "";
      if (pw.length < 8) {
        return {
          ok: false,
          error: "Master password must be at least 8 characters",
          elapsedUs: elapsedUsSince(t0),
        };
      }
      if (this.vault !== null) {
        return { ok: false, error: "Vault already exists", elapsedUs: elapsedUsSince(t0) };
      }
      const salt = crypto.randomBytes(16);
      const kek = deriveKek(pw, salt);
      const dek = crypto.randomBytes(32);
      const verifier = aeadEncrypt(kek, "LOCKFAST_VALID_VAULT_V3", "LOCKFAST_V3_VERIFIER");
      const wrappedDek = aeadEncrypt(kek, dek, "LOCKFAST_V3_DEK");
      kek.fill(0);

      this.vault = {
        version: 3,
        salt: salt.toString("hex"),
        verifier,
        wrappedDek,
        nextEntryId: 1,
        nextSlotId: 1,
        entries: [],
        keyslots: [],
      };
      this.dek = dek;
      this.saveToDisk();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "unlock") {
      const pw = lines[0] || "";
      if (!this.vault) {
        return { ok: false, error: "Vault not initialized yet", elapsedUs: elapsedUsSince(t0) };
      }
      const salt = Buffer.from(this.vault.salt, "hex");
      const kek = deriveKek(pw, salt);
      const ver = aeadDecrypt(kek, this.vault.verifier, "LOCKFAST_V3_VERIFIER");
      if (!ver || ver.toString("utf8") !== "LOCKFAST_VALID_VAULT_V3") {
        kek.fill(0);
        return { ok: false, error: "Wrong master password", elapsedUs: elapsedUsSince(t0) };
      }
      const dek = aeadDecrypt(kek, this.vault.wrappedDek, "LOCKFAST_V3_DEK");
      kek.fill(0);
      if (!dek || dek.length !== 32) {
        return { ok: false, error: "Wrong master password", elapsedUs: elapsedUsSince(t0) };
      }
      this.lock();
      this.dek = dek;
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "emergency-recover") {
      if (!this.vault) {
        return { ok: false, error: "Vault is not initialized yet", elapsedUs: elapsedUsSince(t0) };
      }
      const count = Number(lines[0] || "0");
      if (!Number.isInteger(count) || count < 1 || lines.length < count + 2) {
        return { ok: false, error: "Invalid recovery share count", elapsedUs: elapsedUsSince(t0) };
      }
      const shareLines = lines.slice(1, 1 + count);
      const newPw = lines[1 + count] || "";
      if (newPw.length < 8 || newPw.length > 255) {
        return {
          ok: false,
          error: "New master password must be 8..255 characters",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      let recKey: Buffer | null = null;
      if (count === 1) {
        recKey = decodeRecoveryKey(shareLines[0]);
      }
      if (!recKey) {
        const parsedShares: SssShare[] = [];
        let needM = 0;
        let totalN = 0;
        const seen = new Set<number>();
        let valid = true;
        for (let i = 0; i < shareLines.length; i++) {
          const sh = decodeSssShare(shareLines[i]);
          if (!sh) {
            valid = false;
            break;
          }
          if (i === 0) {
            needM = sh.threshold;
            totalN = sh.total;
          } else if (sh.threshold !== needM || sh.total !== totalN) {
            valid = false;
            break;
          }
          if (seen.has(sh.index)) {
            valid = false;
            break;
          }
          seen.add(sh.index);
          parsedShares.push(sh);
        }
        if (valid && needM >= 2 && parsedShares.length >= needM) {
          recKey = sssCombine(parsedShares.slice(0, needM));
        }
      }

      if (!recKey) {
        return {
          ok: false,
          error: "Invalid or insufficient recovery shares / key checksum",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      let matchedSlot: StoredKeyslot | null = null;
      let dek: Buffer | null = null;
      for (const slot of this.vault.keyslots) {
        const slotKek = deriveKek(recKey.toString("hex"), Buffer.from(slot.salt, "hex"));
        const unwrapped = aeadDecrypt(
          slotKek,
          slot.wrappedDek,
          `LOCKFAST_KEYSLOT:${slot.id}:${slot.type}:${slot.threshold}:${slot.totalShares}`
        );
        slotKek.fill(0);
        if (unwrapped && unwrapped.length === 32) {
          matchedSlot = slot;
          dek = unwrapped;
          break;
        }
      }
      recKey.fill(0);

      if (!matchedSlot || !dek) {
        return {
          ok: false,
          error: "Recovery key/shares do not match any active keyslot",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      const newSalt = crypto.randomBytes(16);
      const newKek = deriveKek(newPw, newSalt);
      this.vault.salt = newSalt.toString("hex");
      this.vault.verifier = aeadEncrypt(newKek, "LOCKFAST_VALID_VAULT_V3", "LOCKFAST_V3_VERIFIER");
      this.vault.wrappedDek = aeadEncrypt(newKek, dek, "LOCKFAST_V3_DEK");
      newKek.fill(0);

      this.lock();
      this.dek = dek;
      this.saveToDisk();
      return {
        ok: true,
        matchedSlotLabel: matchedSlot.label,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    // All commands below require an unlocked vault
    if (!this.vault) {
      return { ok: false, error: "Vault is not initialized yet", elapsedUs: elapsedUsSince(t0) };
    }
    if (!this.dek) {
      return { ok: false, error: "Vault is locked (unlock first)", elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "list") {
      const q = (args[0] || "").trim().toLowerCase();
      const entries = [];
      for (const row of this.vault.entries) {
        const meta = this.decryptMeta(row);
        if (!meta) continue;
        if (
          q &&
          !meta.title.toLowerCase().includes(q) &&
          !meta.username.toLowerCase().includes(q) &&
          !meta.url.toLowerCase().includes(q) &&
          !meta.folder.toLowerCase().includes(q) &&
          !meta.collection.toLowerCase().includes(q)
        ) {
          continue;
        }
        entries.push({
          id: row.id,
          title: meta.title,
          username: meta.username,
          url: meta.url,
          folder: meta.folder,
          collection: meta.collection,
        });
      }
      entries.sort((a, b) => a.title.localeCompare(b.title) || a.id - b.id);
      return { ok: true, entries, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "audit") {
      const ephKey = crypto.randomBytes(32);
      interface AuditRow {
        id: number;
        hasPassword: boolean;
        passwordLen: number;
        entropyBits: number;
        strengthScore: number;
        strengthTier: string;
        reuseTag: string;
        reused: boolean;
        hasTotp: boolean;
        hasPasskey: boolean;
        hasNotes: boolean;
        insecureHttp: boolean;
        missingTwoFactor: boolean;
      }
      const items: AuditRow[] = [];
      const tagCounts = new Map<string, number>();

      for (const row of this.vault.entries) {
        const meta = this.decryptMeta(row);
        const secret = this.decryptSecret(row);
        if (!meta || !secret) continue;
        const hasPassword = secret.password.length > 0;
        const hasTotp = secret.totp.length > 0;
        const hasPasskey = Boolean(secret.passkey?.present);
        const hasNotes = secret.notes.length > 0;
        const insecureHttp = urlIsInsecureHttp(meta.url);
        const missingTwoFactor = hasPassword && meta.url.length > 0 && !hasTotp && !hasPasskey;

        let reuseTag = "";
        let strength = { entropyBits: 0, strengthScore: 0, strengthTier: "empty" };
        if (hasPassword) {
          strength = evaluatePasswordStrength(secret.password);
          reuseTag = crypto
            .createHmac("sha256", ephKey)
            .update(secret.password, "utf8")
            .digest("hex")
            .slice(0, 16);
          tagCounts.set(reuseTag, (tagCounts.get(reuseTag) || 0) + 1);
        }

        items.push({
          id: row.id,
          hasPassword,
          passwordLen: secret.password.length,
          entropyBits: strength.entropyBits,
          strengthScore: strength.strengthScore,
          strengthTier: strength.strengthTier,
          reuseTag,
          reused: false,
          hasTotp,
          hasPasskey,
          hasNotes,
          insecureHttp,
          missingTwoFactor,
        });
      }
      ephKey.fill(0);

      let weakCount = 0;
      let reusedEntryCount = 0;
      let totpCount = 0;
      let passkeyCount = 0;
      let insecureUrlCount = 0;
      let missing2faCount = 0;
      let passwordTotal = 0;
      const seenReusedTags = new Set<string>();

      for (const it of items) {
        if (it.hasPassword) {
          passwordTotal++;
          if (it.strengthScore < 60) weakCount++;
          if ((tagCounts.get(it.reuseTag) || 0) > 1) {
            it.reused = true;
            reusedEntryCount++;
            seenReusedTags.add(it.reuseTag);
          } else {
            it.reuseTag = "";
          }
        }
        if (it.hasTotp) totpCount++;
        if (it.hasPasskey) passkeyCount++;
        if (it.insecureHttp) insecureUrlCount++;
        if (it.missingTwoFactor) missing2faCount++;
      }

      const validCount = items.length;
      const reusedGroupCount = seenReusedTags.size;
      let healthScore = 100;
      if (passwordTotal > 0) {
        const weakPen = Math.floor((weakCount * 42) / passwordTotal);
        const reusePen = Math.floor((reusedEntryCount * 42) / passwordTotal);
        const httpPen = insecureUrlCount > 0 ? Math.floor((insecureUrlCount * 12) / validCount) + 4 : 0;
        const mfaPen = Math.floor((missing2faCount * 14) / (validCount || 1));
        healthScore = Math.max(0, 100 - (weakPen + reusePen + httpPen + mfaPen));
      }

      return {
        ok: true,
        summary: {
          total: validCount,
          passwordTotal,
          healthScore,
          weakCount,
          reusedEntryCount,
          reusedGroupCount,
          totpCount,
          passkeyCount,
          insecureUrlCount,
          missing2faCount,
        },
        items,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "totp-all") {
      const nowSec = Math.floor(Date.now() / 1000);
      const items = [];
      for (const row of this.vault.entries) {
        const meta = this.decryptMeta(row);
        const secret = this.decryptSecret(row);
        if (!meta || !secret || !secret.totp) continue;
        const res = generateTotp(secret.totp, nowSec);
        if (!res) continue;
        items.push({
          id: row.id,
          title: meta.title,
          username: meta.username,
          url: meta.url,
          folder: meta.folder,
          totpCode: res.code,
          totpRemainingSec: res.remainingSec,
        });
      }
      return { ok: true, items, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "inspect" || cmd === "reveal" || cmd === "totp") {
      const id = Number(args[0]);
      const row = this.vault.entries.find((e) => e.id === id);
      if (!row) {
        return { ok: false, error: "Entry not found", elapsedUs: elapsedUsSince(t0) };
      }
      const meta = this.decryptMeta(row);
      const secret = this.decryptSecret(row);
      if (!meta || !secret) {
        return {
          ok: false,
          error: "Entry not found or decryption failed",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      const hasTotp = secret.totp.length > 0;
      const totpRes = hasTotp ? generateTotp(secret.totp) : null;

      if (cmd === "totp") {
        return {
          ok: true,
          hasTotp,
          totpCode: totpRes?.code || "",
          totpRemainingSec: totpRes?.remainingSec || 0,
          elapsedUs: elapsedUsSince(t0),
        };
      }

      if (cmd === "reveal") {
        const field = args[1] || "password";
        const value =
          field === "notes"
            ? secret.notes
            : field === "totpSpec"
              ? secret.totp
              : secret.password;
        return { ok: true, value, elapsedUs: elapsedUsSince(t0) };
      }

      const strength = evaluatePasswordStrength(secret.password);
      return {
        ok: true,
        entry: {
          id: row.id,
          title: meta.title,
          username: meta.username,
          url: meta.url,
          folder: meta.folder,
          collection: meta.collection,
          createdAt: row.createdAt,
          hasPassword: secret.password.length > 0,
          passwordLen: secret.password.length,
          entropyBits: strength.entropyBits,
          strengthScore: strength.strengthScore,
          strengthTier: strength.strengthTier,
          hasNotes: secret.notes.length > 0,
          hasTotp,
          totpCode: totpRes?.code || "",
          totpRemainingSec: totpRes?.remainingSec || 0,
          hasPasskey: Boolean(secret.passkey?.present),
          passkeySummary: secret.passkey?.present ? `${secret.passkey.rpId}` : "",
          passkey: secret.passkey?.present ? secret.passkey : null,
        },
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "copy") {
      const id = Number(args[0]);
      const field = args[1] || "password";
      const row = this.vault.entries.find((e) => e.id === id);
      if (!row) return { ok: false, error: "Entry not found", elapsedUs: elapsedUsSince(t0) };
      const meta = this.decryptMeta(row);
      const secret = this.decryptSecret(row);
      if (!meta || !secret) {
        return { ok: false, error: "Entry not found", elapsedUs: elapsedUsSince(t0) };
      }

      let value = "";
      let remainingSec = 0;
      if (field === "username") {
        if (!meta.username) {
          return { ok: false, error: "Entry has no username", elapsedUs: elapsedUsSince(t0) };
        }
        value = meta.username;
      } else if (field === "totp") {
        if (!secret.totp) {
          return {
            ok: false,
            error: "Entry has no TOTP configured",
            elapsedUs: elapsedUsSince(t0),
          };
        }
        const totpRes = generateTotp(secret.totp);
        if (!totpRes) {
          return { ok: false, error: "Invalid TOTP secret", elapsedUs: elapsedUsSince(t0) };
        }
        value = totpRes.code;
        remainingSec = totpRes.remainingSec;
      } else if (field === "notes") {
        if (!secret.notes) {
          return { ok: false, error: "Entry has no notes", elapsedUs: elapsedUsSince(t0) };
        }
        value = secret.notes;
      } else {
        if (!secret.password) {
          return { ok: false, error: "Entry has no password", elapsedUs: elapsedUsSince(t0) };
        }
        value = secret.password;
      }

      this.setClipboard(value);
      return {
        ok: true,
        remainingSec,
        clipboardValue: value,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "add") {
      const [title, username, url, folder, collection, password, notes, totpRaw] = lines;
      if (!title?.trim()) {
        return { ok: false, error: "Title is required", elapsedUs: elapsedUsSince(t0) };
      }
      let totp = "";
      if (totpRaw) {
        const norm = normalizeTotpSpec(totpRaw);
        if (!norm) {
          return {
            ok: false,
            error: "Invalid TOTP secret or otpauth:// URI",
            elapsedUs: elapsedUsSince(t0),
          };
        }
        totp = norm;
      }
      const id = this.addEncryptedEntry(
        {
          title: title.trim(),
          username: username || "",
          url: url || "",
          folder: folder || "",
          collection: collection || "",
        },
        {
          password: password || "",
          notes: notes || "",
          totp,
          passkey: null,
        }
      );
      this.saveToDisk();
      return { ok: true, id, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "update") {
      const id = Number(args[0]);
      const row = this.vault.entries.find((e) => e.id === id);
      if (!row) return { ok: false, error: "Entry not found", elapsedUs: elapsedUsSince(t0) };
      const oldSecret = this.decryptSecret(row);
      if (!oldSecret) return { ok: false, error: "Entry not found", elapsedUs: elapsedUsSince(t0) };

      const [
        title,
        username,
        url,
        folder,
        collection,
        pwMode,
        newPass,
        notes,
        totpMode,
        newTotpRaw,
      ] = lines;
      if (!title?.trim()) {
        return { ok: false, error: "Title is required", elapsedUs: elapsedUsSince(t0) };
      }

      let password = oldSecret.password;
      if (pwMode === "clear") password = "";
      else if (pwMode === "set") password = newPass || "";

      let totp = oldSecret.totp;
      if (totpMode === "clear") {
        totp = "";
      } else if (totpMode === "set") {
        if (!newTotpRaw) {
          totp = "";
        } else {
          const norm = normalizeTotpSpec(newTotpRaw);
          if (!norm) {
            return {
              ok: false,
              error: "Invalid TOTP secret or otpauth:// URI",
              elapsedUs: elapsedUsSince(t0),
            };
          }
          totp = norm;
        }
      }

      row.metaBlob = aeadEncrypt(
        this.dek,
        JSON.stringify({
          title: title.trim(),
          username: username || "",
          url: url || "",
          folder: folder || "",
          collection: collection || "",
        }),
        `LOCKFAST_V3_META:${row.uuid}`
      );
      row.secretBlob = aeadEncrypt(
        this.dek,
        JSON.stringify({
          password,
          notes: notes || "",
          totp,
          passkey: oldSecret.passkey,
        }),
        `LOCKFAST_V3_SECRET:${row.uuid}`
      );
      this.saveToDisk();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "delete") {
      const id = Number(args[0]);
      const idx = this.vault.entries.findIndex((e) => e.id === id);
      if (idx < 0) {
        return { ok: false, error: "Failed to delete entry", elapsedUs: elapsedUsSince(t0) };
      }
      this.vault.entries.splice(idx, 1);
      this.saveToDisk();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "change-master") {
      const curPw = lines[0] || "";
      const newPw = lines[1] || "";
      if (newPw.length < 8 || newPw.length > 255) {
        return {
          ok: false,
          error: "New master password must be 8..255 characters",
          elapsedUs: elapsedUsSince(t0),
        };
      }
      const oldSalt = Buffer.from(this.vault.salt, "hex");
      const oldKek = deriveKek(curPw, oldSalt);
      const ver = aeadDecrypt(oldKek, this.vault.verifier, "LOCKFAST_V3_VERIFIER");
      oldKek.fill(0);
      if (!ver || ver.toString("utf8") !== "LOCKFAST_VALID_VAULT_V3") {
        return {
          ok: false,
          error: "Current master password incorrect or update failed",
          elapsedUs: elapsedUsSince(t0),
        };
      }
      const newSalt = crypto.randomBytes(16);
      const newKek = deriveKek(newPw, newSalt);
      this.vault.salt = newSalt.toString("hex");
      this.vault.verifier = aeadEncrypt(newKek, "LOCKFAST_VALID_VAULT_V3", "LOCKFAST_V3_VERIFIER");
      this.vault.wrappedDek = aeadEncrypt(newKek, this.dek, "LOCKFAST_V3_DEK");
      newKek.fill(0);
      this.saveToDisk();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "keyslots") {
      return {
        ok: true,
        keyslots: this.vault.keyslots.map((s) => ({
          id: s.id,
          label: s.label,
          type: s.type,
          threshold: s.threshold,
          shares: s.totalShares,
          createdAt: s.createdAt,
        })),
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "emergency-setup") {
      const thresh = Number(args[0]);
      const total = Number(args[1]);
      const valid =
        (thresh === 1 && total === 1) || (thresh >= 2 && thresh <= total && total <= 16);
      if (!valid) {
        return {
          ok: false,
          error: "Scheme must be 1-of-1 or M-of-N (2 <= M <= N <= 16)",
          elapsedUs: elapsedUsSince(t0),
        };
      }
      if (this.vault.keyslots.length >= 16) {
        return {
          ok: false,
          error: "Failed to add recovery keyslot (max 16 slots)",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      const label = (lines[0] || "").trim() || `Emergency ${thresh}-of-${total}`;
      const recKey = crypto.randomBytes(32);
      const slotId = this.vault.nextSlotId++;
      const slotType = thresh === 1 && total === 1 ? 1 : 2;
      const slotSalt = crypto.randomBytes(16);
      const slotKek = deriveKek(recKey.toString("hex"), slotSalt);
      const wrappedDek = aeadEncrypt(
        slotKek,
        this.dek,
        `LOCKFAST_KEYSLOT:${slotId}:${slotType}:${thresh}:${total}`
      );
      slotKek.fill(0);

      let secrets: string[];
      if (slotType === 1) {
        secrets = [encodeRecoveryKey(recKey)];
      } else {
        const shares = sssSplit(recKey, thresh, total);
        secrets = shares.map(encodeSssShare);
      }
      recKey.fill(0);

      this.vault.keyslots.push({
        id: slotId,
        label,
        type: slotType,
        threshold: thresh,
        totalShares: total,
        createdAt: Math.floor(Date.now() / 1000),
        salt: slotSalt.toString("hex"),
        wrappedDek,
      });
      this.saveToDisk();

      return {
        ok: true,
        slotId,
        label,
        type: slotType,
        threshold: thresh,
        shares: total,
        secrets,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "emergency-revoke") {
      const slotId = Number(args[0]);
      const idx = this.vault.keyslots.findIndex((s) => s.id === slotId);
      if (idx < 0) {
        return {
          ok: false,
          error: "Emergency keyslot not found",
          elapsedUs: elapsedUsSince(t0),
        };
      }
      this.vault.keyslots.splice(idx, 1);
      this.saveToDisk();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "emergency-rotate-dek") {
      const pw = lines[0] || "";
      const salt = Buffer.from(this.vault.salt, "hex");
      const kek = deriveKek(pw, salt);
      const ver = aeadDecrypt(kek, this.vault.verifier, "LOCKFAST_V3_VERIFIER");
      if (!ver || ver.toString("utf8") !== "LOCKFAST_VALID_VAULT_V3") {
        kek.fill(0);
        return {
          ok: false,
          error: "DEK rotation failed (incorrect current master password)",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      const newDek = crypto.randomBytes(32);
      const decryptedEntries: { row: StoredEntry; meta: EntryMeta; secret: EntrySecret }[] = [];
      for (const row of this.vault.entries) {
        const meta = this.decryptMeta(row);
        const secret = this.decryptSecret(row);
        if (meta && secret) decryptedEntries.push({ row, meta, secret });
      }

      for (const item of decryptedEntries) {
        item.row.metaBlob = aeadEncrypt(
          newDek,
          JSON.stringify(item.meta),
          `LOCKFAST_V3_META:${item.row.uuid}`
        );
        item.row.secretBlob = aeadEncrypt(
          newDek,
          JSON.stringify(item.secret),
          `LOCKFAST_V3_SECRET:${item.row.uuid}`
        );
      }

      this.vault.wrappedDek = aeadEncrypt(kek, newDek, "LOCKFAST_V3_DEK");
      kek.fill(0);
      this.vault.keyslots = [];
      this.lock();
      this.dek = newDek;
      this.saveToDisk();
      return { ok: true, elapsedUs: elapsedUsSince(t0) };
    }

    if (cmd === "export") {
      const fmt = args[0] || "lockfast";
      const outPath = args[1];
      const pw = lines[0] || "";
      const needsPw = [
        "lockfast",
        "bitwarden-enc-json",
        "bitwarden-org-enc-json",
        "proton-pgp",
        "proton-pgp-zip",
      ].includes(fmt);

      if (needsPw && pw.length < 8) {
        return {
          ok: false,
          error: "Encrypted exports require a passphrase of at least 8 characters",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      const decrypted: { id: number; uuid: string; meta: EntryMeta; secret: EntrySecret }[] = [];
      for (const row of this.vault.entries) {
        const meta = this.decryptMeta(row);
        const secret = this.decryptSecret(row);
        if (meta && secret) decrypted.push({ id: row.id, uuid: row.uuid, meta, secret });
      }

      let outBuf: Buffer;

      if (fmt === "lockfast") {
        const payload = JSON.stringify({
          magic: "LOCKFASTBK3",
          entries: decrypted.map((d) => ({ ...d.meta, ...d.secret })),
        });
        const salt = crypto.randomBytes(16);
        const key = deriveKek(pw, salt);
        const enc = aeadEncrypt(key, payload, "LOCKFASTBK3");
        key.fill(0);
        outBuf = Buffer.from(
          JSON.stringify({ format: "LOCKFASTBK3", salt: salt.toString("hex"), ...enc }, null, 2),
          "utf8"
        );
      } else if (
        fmt === "bitwarden-json" ||
        fmt === "bitwarden-org-json" ||
        fmt === "bitwarden-enc-json" ||
        fmt === "bitwarden-org-enc-json"
      ) {
        const folderIds = new Map<string, string>();
        const colIds = new Map<string, string>();
        const orgId = fmt.includes("-org-") ? crypto.randomUUID() : undefined;

        for (const d of decrypted) {
          if (d.meta.folder && !folderIds.has(d.meta.folder)) {
            folderIds.set(d.meta.folder, crypto.randomUUID());
          }
          if (d.meta.collection && !colIds.has(d.meta.collection)) {
            colIds.set(d.meta.collection, crypto.randomUUID());
          }
        }

        const bwObj = {
          encrypted: fmt.includes("-enc-"),
          folders: Array.from(folderIds.entries()).map(([name, id]) => ({ id, name })),
          collections: orgId
            ? Array.from(colIds.entries()).map(([name, id]) => ({
                id,
                organizationId: orgId,
                name,
                externalId: null,
              }))
            : undefined,
          items: decrypted.map((d) => ({
            id: d.uuid,
            organizationId: orgId || null,
            folderId: d.meta.folder ? folderIds.get(d.meta.folder) || null : null,
            collectionIds:
              orgId && d.meta.collection ? [colIds.get(d.meta.collection)] : undefined,
            type: d.meta.username || d.meta.url || d.secret.password ? 1 : 2,
            name: d.meta.title,
            notes: d.secret.notes || null,
            login:
              d.meta.username || d.meta.url || d.secret.password || d.secret.totp
                ? {
                    uris: d.meta.url ? [{ match: null, uri: d.meta.url }] : [],
                    username: d.meta.username || null,
                    password: d.secret.password || null,
                    totp: d.secret.totp || null,
                  }
                : undefined,
          })),
        };

        if (fmt.includes("-enc-")) {
          const salt = crypto.randomBytes(16);
          const key = deriveKek(pw, salt);
          const enc = aeadEncrypt(key, JSON.stringify(bwObj), "BITWARDEN_ENC");
          key.fill(0);
          outBuf = Buffer.from(
            JSON.stringify(
              {
                encrypted: true,
                passwordProtected: true,
                salt: salt.toString("hex"),
                kdfType: 1,
                encKeyValidation_DO_NOT_EDIT: "lockfast-node",
                data: enc,
              },
              null,
              2
            ),
            "utf8"
          );
        } else {
          outBuf = Buffer.from(JSON.stringify(bwObj, null, 2), "utf8");
        }
      } else {
        // Proton formats
        const protonData = {
          encrypted: false,
          userId: "lockfast",
          vaults: {
            default: {
              name: "Lockfast",
              items: decrypted.map((d) => ({
                itemId: d.uuid,
                state: 1,
                data: {
                  metadata: { name: d.meta.title, note: d.secret.notes || "" },
                  type: "login",
                  content: {
                    username: d.meta.username,
                    password: d.secret.password,
                    urls: d.meta.url ? [d.meta.url] : [],
                    totpUri: d.secret.totp || "",
                  },
                },
              })),
            },
          },
        };
        const jsonBuf = Buffer.from(JSON.stringify(protonData, null, 2), "utf8");
        if (fmt === "proton-json") {
          outBuf = jsonBuf;
        } else if (fmt === "proton-zip") {
          outBuf = createSingleFileZip("Proton Pass/data.json", jsonBuf);
        } else {
          const salt = crypto.randomBytes(16);
          const key = deriveKek(pw, salt);
          const enc = aeadEncrypt(key, jsonBuf, "PROTON_PGP");
          key.fill(0);
          const pgpBuf = Buffer.from(
            JSON.stringify({ format: "LOCKFAST_PROTON_PGP", salt: salt.toString("hex"), ...enc }),
            "utf8"
          );
          outBuf =
            fmt === "proton-pgp-zip"
              ? createSingleFileZip("Proton Pass/data.pgp", pgpBuf)
              : pgpBuf;
        }
      }

      fs.writeFileSync(outPath, outBuf, { mode: 0o600 });
      return {
        ok: true,
        exported: decrypted.length,
        format: fmt,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    if (cmd === "import") {
      let fmt = args[0] || "auto";
      const inPath = args[1];
      const pw = lines[0] || "";
      if (!inPath || !fs.existsSync(inPath)) {
        return { ok: false, error: "Import file not found", elapsedUs: elapsedUsSince(t0) };
      }

      const rawBytes = fs.readFileSync(inPath);
      const lowerPath = inPath.toLowerCase();
      let parsedJson: Record<string, unknown> | null = null;
      let zipEntries: Map<string, Buffer> | null = null;

      if (fmt === "auto") {
        if (lowerPath.endsWith(".csv")) {
          fmt = "csv";
        } else if (lowerPath.endsWith(".zip")) {
          zipEntries = readZipEntries(rawBytes);
          if (zipEntries.has("Proton Pass/data.pgp")) fmt = "proton-pgp-zip";
          else if (zipEntries.has("Proton Pass/data.json")) fmt = "proton-zip";
          else {
            return {
              ok: false,
              error: "Unrecognized ZIP archive (expected Proton Pass export)",
              elapsedUs: elapsedUsSince(t0),
            };
          }
        } else if (lowerPath.endsWith(".pgp") || lowerPath.endsWith(".asc")) {
          fmt = "proton-pgp";
        } else if (lowerPath.endsWith(".json")) {
          try {
            parsedJson = JSON.parse(rawBytes.toString("utf8")) as Record<string, unknown>;
          } catch {
            return { ok: false, error: "Invalid JSON file", elapsedUs: elapsedUsSince(t0) };
          }
          if (parsedJson.vaults) fmt = "proton-json";
          else if (parsedJson.encrypted === true) fmt = "bitwarden-enc-json";
          else if (Array.isArray(parsedJson.items)) fmt = "bitwarden-json";
          else {
            return {
              ok: false,
              error: "Unrecognized JSON vault export format",
              elapsedUs: elapsedUsSince(t0),
            };
          }
        } else {
          fmt = "lockfast";
        }
      }

      const needsPw = ["lockfast", "bitwarden-enc-json", "proton-pgp", "proton-pgp-zip"].includes(
        fmt
      );
      if (needsPw && !pw) {
        return {
          ok: false,
          needsPassword: true,
          detectedFormat: fmt,
          error: `Passphrase required to decrypt ${fmt}`,
          elapsedUs: elapsedUsSince(t0),
        };
      }

      let imported = 0;
      let skipped = 0;

      const tryAdd = (meta: EntryMeta, secret: EntrySecret) => {
        const title = stripCtrl(meta.title, 127);
        if (!title) {
          skipped++;
          return;
        }
        const totp = secret.totp ? normalizeTotpSpec(secret.totp) || "" : "";
        this.addEncryptedEntry(
          {
            title,
            username: stripCtrl(meta.username, 127),
            url: stripCtrl(meta.url, 255),
            folder: stripCtrl(meta.folder, 127),
            collection: stripCtrl(meta.collection, 255),
          },
          {
            password: secret.password.slice(0, 255),
            notes: stripCtrl(secret.notes, 511),
            totp,
            passkey: secret.passkey,
          }
        );
        imported++;
      };

      try {
        if (fmt === "csv") {
          const rows = parseCsvRows(rawBytes.toString("utf8"));
          if (rows.length < 2) {
            return { ok: false, error: "CSV has no data rows", elapsedUs: elapsedUsSince(t0) };
          }
          const hdr = rows[0].map((h) => h.trim().toLowerCase());
          const colIdx = (names: string[]) => {
            for (const n of names) {
              const i = hdr.indexOf(n);
              if (i >= 0) return i;
            }
            return -1;
          };
          const iTitle = colIdx(["name", "title", "hostname", "url"]);
          const iUser = colIdx(["login_username", "username", "user", "login"]);
          const iPass = colIdx(["login_password", "password", "pass"]);
          const iUrl = colIdx(["login_uri", "url", "uri", "hostname", "website"]);
          const iFolder = colIdx(["folder", "group"]);
          const iNotes = colIdx(["notes", "note", "extra"]);
          const iTotp = colIdx(["login_totp", "totp", "otp"]);

          for (let r = 1; r < rows.length; r++) {
            const row = rows[r];
            const url = iUrl >= 0 ? row[iUrl] || "" : "";
            let title = iTitle >= 0 ? row[iTitle] || "" : "";
            if (!title && url) {
              try {
                title = new URL(url).hostname;
              } catch {
                title = url;
              }
            }
            tryAdd(
              {
                title,
                username: iUser >= 0 ? row[iUser] || "" : "",
                url,
                folder: iFolder >= 0 ? row[iFolder] || "" : "",
                collection: "",
              },
              {
                password: iPass >= 0 ? row[iPass] || "" : "",
                notes: iNotes >= 0 ? row[iNotes] || "" : "",
                totp: iTotp >= 0 ? row[iTotp] || "" : "",
                passkey: null,
              }
            );
          }
        } else if (fmt === "lockfast") {
          const obj = JSON.parse(rawBytes.toString("utf8")) as {
            format?: string;
            salt?: string;
            nonce?: string;
            tag?: string;
            ciphertext?: string;
          };
          if (obj.format !== "LOCKFASTBK3" || !obj.salt || !obj.nonce || !obj.tag || !obj.ciphertext) {
            return {
              ok: false,
              error: "Unsupported or corrupt .lockfast backup",
              elapsedUs: elapsedUsSince(t0),
            };
          }
          const key = deriveKek(pw, Buffer.from(obj.salt, "hex"));
          const pt = aeadDecrypt(
            key,
            { nonce: obj.nonce, tag: obj.tag, ciphertext: obj.ciphertext },
            "LOCKFASTBK3"
          );
          key.fill(0);
          if (!pt) {
            return {
              ok: false,
              error: "Wrong passphrase or corrupt backup",
              elapsedUs: elapsedUsSince(t0),
            };
          }
          const data = JSON.parse(pt.toString("utf8")) as {
            entries?: Array<Partial<EntryMeta & EntrySecret>>;
          };
          for (const e of data.entries || []) {
            tryAdd(
              {
                title: e.title || "",
                username: e.username || "",
                url: e.url || "",
                folder: e.folder || "",
                collection: e.collection || "",
              },
              {
                password: e.password || "",
                notes: e.notes || "",
                totp: e.totp || "",
                passkey: e.passkey || null,
              }
            );
          }
        } else if (fmt === "bitwarden-json" || fmt === "bitwarden-enc-json") {
          let bw = parsedJson || (JSON.parse(rawBytes.toString("utf8")) as Record<string, unknown>);
          if (fmt === "bitwarden-enc-json") {
            const saltHex = String(bw.salt || "");
            const dataBlob = bw.data as EncryptedBlob | undefined;
            if (!saltHex || !dataBlob?.nonce) {
              return {
                ok: false,
                error: "Unsupported encrypted Bitwarden JSON format",
                elapsedUs: elapsedUsSince(t0),
              };
            }
            const key = deriveKek(pw, Buffer.from(saltHex, "hex"));
            const pt = aeadDecrypt(key, dataBlob, "BITWARDEN_ENC");
            key.fill(0);
            if (!pt) {
              return {
                ok: false,
                error: "Wrong passphrase or corrupt encrypted JSON",
                elapsedUs: elapsedUsSince(t0),
              };
            }
            bw = JSON.parse(pt.toString("utf8")) as Record<string, unknown>;
          }

          const folderMap = new Map<string, string>();
          if (Array.isArray(bw.folders)) {
            for (const f of bw.folders as Array<{ id?: string; name?: string }>) {
              if (f.id && f.name) folderMap.set(f.id, f.name);
            }
          }
          const colMap = new Map<string, string>();
          if (Array.isArray(bw.collections)) {
            for (const c of bw.collections as Array<{ id?: string; name?: string }>) {
              if (c.id && c.name) colMap.set(c.id, c.name);
            }
          }
          const items = Array.isArray(bw.items) ? (bw.items as Array<Record<string, unknown>>) : [];
          for (const it of items) {
            const login = (it.login || {}) as Record<string, unknown>;
            const uris = Array.isArray(login.uris)
              ? (login.uris as Array<{ uri?: string }>)
              : [];
            const colIds = Array.isArray(it.collectionIds) ? (it.collectionIds as string[]) : [];
            const colName = colIds.length > 0 ? colMap.get(colIds[0]) || "" : "";
            tryAdd(
              {
                title: String(it.name || ""),
                username: String(login.username || ""),
                url: uris[0]?.uri ? String(uris[0].uri) : "",
                folder: it.folderId ? folderMap.get(String(it.folderId)) || "" : "",
                collection: colName,
              },
              {
                password: String(login.password || ""),
                notes: String(it.notes || ""),
                totp: String(login.totp || ""),
                passkey: null,
              }
            );
          }
        } else {
          // Proton formats
          let protonJsonBuf: Buffer;
          if (fmt === "proton-json") {
            protonJsonBuf = rawBytes;
          } else if (fmt === "proton-zip") {
            const map = zipEntries || readZipEntries(rawBytes);
            const entry = map.get("Proton Pass/data.json");
            if (!entry) {
              return {
                ok: false,
                error: "Missing Proton Pass/data.json in ZIP",
                elapsedUs: elapsedUsSince(t0),
              };
            }
            protonJsonBuf = entry;
          } else {
            let pgpRaw: Buffer = rawBytes;
            if (fmt === "proton-pgp-zip") {
              const map = zipEntries || readZipEntries(rawBytes);
              const entry = map.get("Proton Pass/data.pgp");
              if (!entry) {
                return {
                  ok: false,
                  error: "Missing Proton Pass/data.pgp in ZIP",
                  elapsedUs: elapsedUsSince(t0),
                };
              }
              pgpRaw = entry;
            }
            const obj = JSON.parse(pgpRaw.toString("utf8")) as {
              salt?: string;
              nonce?: string;
              tag?: string;
              ciphertext?: string;
            };
            if (!obj.salt || !obj.nonce || !obj.tag || !obj.ciphertext) {
              return {
                ok: false,
                error: "Unsupported or corrupt PGP archive",
                elapsedUs: elapsedUsSince(t0),
              };
            }
            const key = deriveKek(pw, Buffer.from(obj.salt, "hex"));
            const pt = aeadDecrypt(
              key,
              { nonce: obj.nonce, tag: obj.tag, ciphertext: obj.ciphertext },
              "PROTON_PGP"
            );
            key.fill(0);
            if (!pt) {
              return {
                ok: false,
                error: "Wrong passphrase or corrupt PGP archive",
                elapsedUs: elapsedUsSince(t0),
              };
            }
            protonJsonBuf = pt;
          }

          const proton = JSON.parse(protonJsonBuf.toString("utf8")) as {
            vaults?: Record<
              string,
              {
                name?: string;
                items?: Array<{
                  data?: {
                    metadata?: { name?: string; note?: string };
                    content?: {
                      username?: string;
                      password?: string;
                      urls?: string[];
                      totpUri?: string;
                    };
                  };
                }>;
              }
            >;
          };
          for (const v of Object.values(proton.vaults || {})) {
            const folder = v.name || "";
            for (const it of v.items || []) {
              const meta = it.data?.metadata || {};
              const content = it.data?.content || {};
              tryAdd(
                {
                  title: meta.name || "",
                  username: content.username || "",
                  url: content.urls?.[0] || "",
                  folder,
                  collection: "",
                },
                {
                  password: content.password || "",
                  notes: meta.note || "",
                  totp: content.totpUri || "",
                  passkey: null,
                }
              );
            }
          }
        }
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Import failed",
          elapsedUs: elapsedUsSince(t0),
        };
      }

      this.saveToDisk();
      return {
        ok: true,
        imported,
        skipped,
        format: fmt,
        elapsedUs: elapsedUsSince(t0),
      };
    }

    return { ok: false, error: "Unknown command", elapsedUs: elapsedUsSince(t0) };
  }
}
