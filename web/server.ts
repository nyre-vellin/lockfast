#!/usr/bin/env bun
import type { ServerWebSocket } from "bun";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  CANONICAL_LIMITS,
  CANONICAL_SCHEMA,
  normalizeFieldType,
  normalizeItemType,
} from "./shared/types";

const BRIDGE_BIN = path.resolve(import.meta.dirname, "lockfast-web-bridge");
const PUBLIC_DIR = path.resolve(import.meta.dirname, "public");

const FIELD_LIMITS = {
  ...CANONICAL_LIMITS,
  extJson: CANONICAL_LIMITS.extSec,
  label: 63,
  share: 127,
} as const;

const IMPORT_FORMATS = new Set([
  "auto",
  "lockfast",
  "1pux",
  "1p-csv",
  "csv",
  "bitwarden-json",
  "bitwarden-enc-json",
  "proton-json",
  "proton-zip",
  "proton-pgp",
  "proton-pgp-zip",
]);

const EXPORT_FORMATS: Record<string, { ext: string; mime: string }> = {
  lockfast: { ext: "lockfast", mime: "application/octet-stream" },
  "1pux": { ext: "1pux", mime: "application/zip" },
  "1p-csv": { ext: "csv", mime: "text/csv; charset=utf-8" },
  "bitwarden-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "bitwarden-org-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "bitwarden-enc-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "bitwarden-org-enc-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "proton-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "proton-zip": { ext: "zip", mime: "application/zip" },
  "proton-pgp": { ext: "pgp", mime: "application/pgp-encrypted" },
  "proton-pgp-zip": { ext: "zip", mime: "application/zip" },
};

const ENCRYPTED_EXPORT_FORMATS = new Set([
  "lockfast",
  "bitwarden-enc-json",
  "bitwarden-org-enc-json",
  "proton-pgp",
  "proton-pgp-zip",
]);

function parseArgs(argv: string[]) {
  let port = 8094;
  let proxyPort = 8093;
  let idleExitSec = 10;
  let httpIdleSec = 30;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = argv[i + 1];
    if (a === "--port") {
      port = Number(next);
      i++;
    } else if (a === "--proxy-port") {
      proxyPort = Number(next);
      i++;
    } else if (a === "--idle-exit") {
      idleExitSec = Number(next);
      i++;
    } else if (a === "--http-idle") {
      httpIdleSec = Number(next);
      i++;
    }
  }
  return { port, proxyPort, idleExitSec, httpIdleSec };
}

const cfg = parseArgs(process.argv.slice(2));
const webToken = (process.env.LOCKFAST_WEB_TOKEN || "").trim();
if (webToken.length < 32) {
  console.error("LOCKFAST_WEB_TOKEN (>= 32 chars) must be set.");
  process.exit(1);
}

function envNonNegSec(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw == null || raw.trim() === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 && n <= 86400 ? Math.floor(n) : fallback;
}

const SESSION_IDLE_MS = Math.max(1, envNonNegSec("LOCKFAST_WEB_SESSION_IDLE_SEC", 12 * 3600)) * 1000;
const SESSION_HARD_MS = Math.max(1, envNonNegSec("LOCKFAST_WEB_SESSION_HARD_SEC", 24 * 3600)) * 1000;
const ENV_IDLE_LOCK_SEC =
  process.env.LOCKFAST_WEB_IDLE_LOCK_SEC != null && process.env.LOCKFAST_WEB_IDLE_LOCK_SEC.trim() !== ""
    ? envNonNegSec("LOCKFAST_WEB_IDLE_LOCK_SEC", 900)
    : null;
const MAX_WEB_SESSIONS = 32;
const MAX_SMALL_JSON = 16 * 1024;
const MAX_AUTH_JSON = 64 * 1024;
const MAX_ENTRY_JSON = 2 * 1024 * 1024;

type WebSessionRecord = { issuedAt: number; lastSeenAt: number };
type WsClientData = { authKind: "cookie" | "token"; sid: string | null };
const webSessions = new Map<string, WebSessionRecord>();
const activeSockets = new Set<ServerWebSocket<WsClientData>>();

function closeSocketsForSession(sid: string, reason: string) {
  for (const ws of activeSockets) {
    if (ws.data?.authKind === "cookie" && ws.data.sid === sid) {
      try {
        ws.close(4401, reason);
      } catch {}
    }
  }
}

function issueWebSession(): string {
  const now = Date.now();
  sweepExpiredSessions(now);
  while (webSessions.size >= MAX_WEB_SESSIONS) {
    const oldest = webSessions.keys().next().value;
    if (!oldest) break;
    webSessions.delete(oldest);
    closeSocketsForSession(oldest, "Session evicted");
  }
  const sid = crypto.randomBytes(32).toString("hex");
  webSessions.set(sid, { issuedAt: now, lastSeenAt: now });
  return sid;
}

function isCookieValid(sid: string, touch: boolean, now = Date.now()): boolean {
  const rec = webSessions.get(sid);
  if (!rec) return false;
  if (now - rec.issuedAt > SESSION_HARD_MS || now - rec.lastSeenAt > SESSION_IDLE_MS) {
    webSessions.delete(sid);
    closeSocketsForSession(sid, "Session expired");
    return false;
  }
  if (touch) rec.lastSeenAt = now;
  return true;
}

function sweepExpiredSessions(now = Date.now()) {
  for (const [sid, rec] of webSessions.entries()) {
    if (now - rec.issuedAt > SESSION_HARD_MS || now - rec.lastSeenAt > SESSION_IDLE_MS) {
      webSessions.delete(sid);
      closeSocketsForSession(sid, "Session expired");
    }
  }
}

const allowedHosts = new Set([
  `127.0.0.1:${cfg.port}`,
  `localhost:${cfg.port}`,
  `127.0.0.1:${cfg.proxyPort}`,
  `localhost:${cfg.proxyPort}`,
]);
const allowedOrigins = new Set([
  `http://127.0.0.1:${cfg.port}`,
  `http://localhost:${cfg.port}`,
  `http://127.0.0.1:${cfg.proxyPort}`,
  `http://localhost:${cfg.proxyPort}`,
]);

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  `connect-src 'self' ws://127.0.0.1:${cfg.proxyPort} ws://127.0.0.1:${cfg.port} ws://localhost:${cfg.proxyPort} ws://localhost:${cfg.port}`,
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join("; ");

const BASE_HEADERS: Record<string, string> = {
  "Content-Security-Policy": CSP,
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
  "Cache-Control": "no-store",
  Connection: "close",
};

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function getCookie(req: Request, name: string): string {
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0 && part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return "";
}

type AuthCheckResult =
  | { ok: true; authKind: "cookie" | "token"; sid: string | null }
  | { ok: false };

function authenticateRequest(req: Request, touchSession = true): AuthCheckResult {
  const hdr = req.headers.get("x-lockfast-token") || "";
  if (hdr && timingSafeEqualStr(hdr, webToken)) {
    return { ok: true, authKind: "token", sid: null };
  }
  const cookie = getCookie(req, "lockfast_sid");
  if (cookie && isCookieValid(cookie, touchSession)) {
    return { ok: true, authKind: "cookie", sid: cookie };
  }
  return { ok: false };
}

function validateApiOrigin(req: Request): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.get("origin");
  if (origin && !allowedOrigins.has(origin)) return false;
  if (req.headers.get("x-requested-with") !== "lockfast-web") return false;
  return true;
}

function validateSameOriginBeacon(req: Request): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.get("origin");
  if (origin) return allowedOrigins.has(origin);
  return site === "same-origin" || req.headers.get("x-requested-with") === "lockfast-web";
}

async function readBoundedJson(
  req: Request,
  maxBytes: number
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; status: number; error: string }> {
  const lenHdr = req.headers.get("content-length");
  if (lenHdr !== null) {
    const cl = Number(lenHdr);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} byte limit` };
    }
  }
  if (!req.body) return { ok: true, data: {} };
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} byte limit` };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "Failed reading request body" };
  }
  if (total === 0) return { ok: true, data: {} };
  const text = Buffer.concat(chunks, total).toString("utf8").trim();
  if (!text) return { ok: true, data: {} };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "Malformed JSON request body" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "JSON object required" };
  }
  return { ok: true, data: parsed as Record<string, unknown> };
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...BASE_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function validateField(
  raw: unknown,
  label: string,
  maxBytes: number,
  required = false
): { ok: true; value: string } | { ok: false; error: string } {
  const value = raw == null ? "" : String(raw);
  if (required && !value.trim()) {
    return { ok: false, error: `${label} is required` };
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    return {
      ok: false,
      error: `${label} cannot contain newlines, tabs, or control characters`,
    };
  }
  if (Buffer.byteLength(value, "utf8") > maxBytes) {
    return {
      ok: false,
      error: `${label} exceeds ${maxBytes} bytes`,
    };
  }
  return { ok: true, value };
}

function validateMultilineField(
  raw: unknown,
  label: string,
  maxBytes: number
): { ok: true; value: string; singleLine: string } | { ok: false; error: string } {
  const normalized = (raw == null ? "" : String(raw)).replace(/\r\n?/g, "\n");
  if (/[\u0000-\u0008\u000b-\u001f\u007f]/.test(normalized)) {
    return { ok: false, error: `${label} contains invalid control characters` };
  }
  if (Buffer.byteLength(normalized, "utf8") > maxBytes) {
    return { ok: false, error: `${label} exceeds ${maxBytes} bytes` };
  }
  const single = normalized.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim();
  const encoder = new TextEncoder();
  const bytes = encoder.encode(single);
  let singleLine = single;
  if (bytes.length > FIELD_LIMITS.notes) {
    let end = FIELD_LIMITS.notes;
    while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
    singleLine = new TextDecoder().decode(bytes.subarray(0, end)).trimEnd();
  }
  return { ok: true, value: normalized, singleLine };
}

function buildEntryExtPayloads(
  body: Record<string, unknown>,
  isUpdate: boolean,
  notesLong: string
): { ok: true; metaArg: string; secArg: string } | { ok: false; error: string } {
  const meta: Record<string, unknown> = {};
  for (const key of ["favorite", "archived"]) {
    if (body[key] !== undefined) {
      if (typeof body[key] !== "boolean") return { ok: false, error: key + " must be a boolean" };
      meta[key] = body[key];
    }
  }
  if (body.itemType !== undefined) {
    const normType = normalizeItemType(body.itemType);
    if (!normType) {
      return { ok: false, error: "Unsupported item category" };
    }
    meta.itemType = normType;
  }
  for (const [key, count, bytes] of [
    ["tags", FIELD_LIMITS.tags, FIELD_LIMITS.tagLength],
    ["extraUrls", FIELD_LIMITS.extraUrls, FIELD_LIMITS.url],
  ] as const) {
    if (body[key] === undefined) continue;
    const values = body[key];
    if (!Array.isArray(values) || values.length > count)
      return { ok: false, error: key + " exceeds the supported count or is not an array" };
    const clean: string[] = [];
    for (const value of values) {
      if (typeof value !== "string") return { ok: false, error: key + " values must be text" };
      const checked = validateField(value, key, bytes);
      if (!checked.ok) return checked;
      const trimmed = checked.value.trim();
      if (trimmed && !clean.includes(trimmed)) clean.push(trimmed);
    }
    meta[key] = clean;
  }
  const secret: Record<string, unknown> = {};
  if (body.notes !== undefined) secret.longNotes = notesLong;
  if (body.sections !== undefined) {
    if (!Array.isArray(body.sections) || body.sections.length > FIELD_LIMITS.sections)
      return { ok: false, error: `Sections must be an array of at most ${FIELD_LIMITS.sections} entries` };
    const sections = [];
    for (const section of body.sections) {
      if (
        !section ||
        typeof section !== "object" ||
        !Array.isArray(section.fields) ||
        section.fields.length > FIELD_LIMITS.fieldsPerSection
      ) {
        return { ok: false, error: `Each section requires at most ${FIELD_LIMITS.fieldsPerSection} fields` };
      }
      const title = validateField(section.title ?? "Details", "Section title", FIELD_LIMITS.sectionTitle);
      if (!title.ok) return title;
      const fields = [];
      for (const field of section.fields) {
        if (!field || typeof field !== "object" || typeof field.value !== "string")
          return { ok: false, error: "Each field requires a text value" };
        const label = validateField(field.label ?? "Field", "Field label", FIELD_LIMITS.fieldLabel);
        if (!label.ok) return label;
        const type = normalizeFieldType(field.type);
        if (!type) return { ok: false, error: "Unsupported custom field type" };
        const value = validateMultilineField(field.value, "Field value", FIELD_LIMITS.fieldValue);
        if (!value.ok) return value;
        const outFld: { id?: string; label: string; type: string; value: string } = {
          label: label.value || "Field",
          type,
          value: value.value,
        };
        if (typeof field.id === "string" && /^[0-9a-fA-F-]{1,64}$/.test(field.id)) {
          outFld.id = field.id;
        }
        fields.push(outFld);
      }
      sections.push({ title: title.value || "Details", fields });
    }
    secret.sections = sections;
  }
  const metaArg = !isUpdate || Object.keys(meta).length ? JSON.stringify(meta) : "keep";
  const secArg = !isUpdate || Object.keys(secret).length ? JSON.stringify(secret) : "keep";
  if (
    Buffer.byteLength(metaArg, "utf8") > FIELD_LIMITS.extMeta ||
    Buffer.byteLength(secArg, "utf8") > FIELD_LIMITS.extSec
  ) {
    return { ok: false, error: "Custom fields or metadata exceed the size limit" };
  }
  return { ok: true, metaArg, secArg };
}

interface BridgeResult {
  ok: boolean;
  error?: string;
  [key: string]: unknown;
}

interface PersistentWorker {
  proc: ReturnType<typeof Bun.spawn>;
  reader: ReadableStreamDefaultReader<Uint8Array>;
  decoder: TextDecoder;
  buffer: string;
  dead: boolean;
}

let worker: PersistentWorker | null = null;
let vaultGeneration = crypto.randomUUID();
let lastRegistryRevision: string | null = null;
let pendingCommands = 0;
class VaultContextChanged extends Error {}
const contextTransitions = new Set([
  "lock",
  "vaults-switch",
  "vaults-create",
  "create",
  "unlock",
  "vaults-unlock",
  "vaults-lock",
  "vaults-remove",
  "scope-select",
  "registry-reset",
  "collections-delete",
  "namespaces-delete",
  "emergency-recover",
  "emergency-rotate-dek",
  "change-master",
]);
let bridgeQueue: Promise<unknown> = Promise.resolve();

function spawnWorker(): PersistentWorker {
  const proc = Bun.spawn([BRIDGE_BIN, "--serve"], {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "inherit",
    env: process.env,
  });
  const w: PersistentWorker = {
    proc,
    reader: proc.stdout.getReader(),
    decoder: new TextDecoder(),
    buffer: "",
    dead: false,
  };
  void proc.exited.then(() => {
    w.dead = true;
    if (worker === w) {
      vaultGeneration = crypto.randomUUID();
      worker = null;
    }
  });
  return w;
}

async function readWorkerLine(
  w: PersistentWorker,
  timeoutMs = 60000,
  maxBytes = 4 * 1024 * 1024
): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const nlIdx = w.buffer.indexOf("\n");
    if (nlIdx >= 0) {
      const line = w.buffer.slice(0, nlIdx).trim();
      w.buffer = w.buffer.slice(nlIdx + 1);
      return line;
    }
    if (w.dead) {
      throw new Error("C11 bridge worker exited unexpectedly");
    }
    const remMs = deadline - Date.now();
    if (remMs <= 0) {
      throw new Error("C11 bridge worker timed out");
    }
    const chunkPromise = w.reader.read();
    let timerId: ReturnType<typeof setTimeout> | null = null;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timerId = setTimeout(() => reject(new Error("C11 bridge worker timed out")), remMs);
    });
    try {
      const { value, done } = await Promise.race([chunkPromise, timeoutPromise]);
      if (done) {
        w.dead = true;
        const tail = w.buffer.trim();
        w.buffer = "";
        if (tail) return tail;
        throw new Error("C11 bridge worker closed stdout");
      }
      if (value) {
        w.buffer += w.decoder.decode(value, { stream: true });
        if (w.buffer.length > maxBytes) throw new Error("Bridge response exceeds size limit");
      }
    } finally {
      if (timerId) clearTimeout(timerId);
    }
  }
}

function killWorker() {
  if (!worker) return;
  const w = worker;
  worker = null;
  vaultGeneration = crypto.randomUUID();
  w.dead = true;
  try {
    w.proc.stdin.end();
  } catch {}
  try {
    w.proc.kill();
  } catch {}
}

let lastUserActivityAt = Date.now();
let configuredIdleLockSec = ENV_IDLE_LOCK_SEC ?? 900;
let lockFenceEpoch = 0;

const EXEMPT_LOCK_FENCE_CMDS = new Set([
  "lock",
  "status",
  "unlock",
  "create",
  "vaults-list",
  "vaults-create",
  "vaults-unlock",
  "vaults-switch",
  "vaults-lock",
  "vaults-rename",
  "vaults-remove",
  "scope-select",
  "namespaces-list",
  "collections-list",
  "journal-list",
  "registry-reset",
  "emergency-recover",
]);

function syncIdleConfigFromBridgeResult(res: BridgeResult) {
  if (ENV_IDLE_LOCK_SEC !== null) return;
  const prefs = res?.prefs as Record<string, unknown> | undefined;
  if (prefs && typeof prefs.lockTimeoutSec === "number" && Number.isFinite(prefs.lockTimeoutSec)) {
    const clamped = Math.max(0, Math.min(86400, Math.floor(prefs.lockTimeoutSec)));
    configuredIdleLockSec = clamped;
  }
}

async function enforceServerIdleLock(): Promise<boolean> {
  if (!lastKnownUnlocked || configuredIdleLockSec <= 0) return false;
  if (Date.now() - lastUserActivityAt < configuredIdleLockSec * 1000) return false;
  lockFenceEpoch++;
  lastKnownUnlocked = false;
  vaultGeneration = crypto.randomUUID();
  await runBridge("lock", [], [], 2500).catch(() => {});
  broadcastWs({
    type: "status",
    reason: "idle-timeout",
    unlocked: false,
    activeVault: lastKnownVault,
  });
  return true;
}

function runBridge(
  cmd: string,
  args: string[] = [],
  lines: string[] = [],
  timeoutMs = 60000,
  expectedContext?: string,
  rawTrailingLine?: string
): Promise<BridgeResult> {
  for (const s of [cmd, ...args, ...lines]) {
    if (/[\u0000\r\n]/.test(s) || (s === cmd && /\t/.test(s))) {
      return Promise.resolve({ ok: false, error: "Invalid control character in bridge request" });
    }
  }
  if (rawTrailingLine !== undefined) {
    if (cmd !== "import-buf" || /[\u0000\r\n]/.test(rawTrailingLine)) {
      return Promise.resolve({ ok: false, error: "Invalid streaming payload frame" });
    }
  }

  if (pendingCommands >= 64) return Promise.resolve({ ok: false, error: "Vault worker busy" });
  const submittedFence = lockFenceEpoch;
  pendingCommands++;
  const task = bridgeQueue.then(async (): Promise<BridgeResult> => {
    if (submittedFence !== lockFenceEpoch && !EXEMPT_LOCK_FENCE_CMDS.has(cmd)) {
      return { ok: false, error: "Vault is locked (operation cancelled)" };
    }
    if (expectedContext !== undefined && expectedContext !== vaultGeneration)
      throw new VaultContextChanged();
    if (!worker || worker.dead) {
      worker = spawnWorker();
    }
    const w = worker;
    const frameParts = [`${cmd}\t${args.length}\t${lines.length}`, ...args, ...lines];
    const payload = `${frameParts.join("\n")}\n`;
    const maxOutputBytes = cmd === "export-buf" ? 52 * 1024 * 1024 : 4 * 1024 * 1024;
    try {
      w.proc.stdin.write(payload);
      if (rawTrailingLine !== undefined) {
        w.proc.stdin.write(rawTrailingLine);
        w.proc.stdin.write("\n");
      }
      await w.proc.stdin.flush();
      const rawLine = await readWorkerLine(w, timeoutMs, maxOutputBytes);
      const result = JSON.parse(rawLine) as BridgeResult;
      if (result.contextChanged) {
        killWorker();
        throw new VaultContextChanged();
      }
      if (cmd === "status" && typeof result.registryRevision === "string") {
        if (lastRegistryRevision !== null && lastRegistryRevision !== result.registryRevision)
          vaultGeneration = crypto.randomUUID();
        lastRegistryRevision = result.registryRevision;
      }
      // Even a failed switch may already have closed the previous SQLite session.
      if (contextTransitions.has(cmd)) vaultGeneration = crypto.randomUUID();
      if (cmd === "status") {
        result.context = vaultGeneration;
        syncIdleConfigFromBridgeResult(result);
      }
      return result;
    } catch (err) {
      if (err instanceof VaultContextChanged) throw err;
      killWorker();
      if (lastKnownUnlocked) {
        lastKnownUnlocked = false;
        broadcastWs({ type: "status", reason: "worker-reset", unlocked: false, activeVault: lastKnownVault });
      }
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Bridge request failed",
      };
    }
  });
  bridgeQueue = task.catch(() => {}).finally(() => { pendingCommands--; });
  return task;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function extractVaultArgs(raw: unknown): { ok: true; args: string[]; vaultUuid?: string } | { ok: false; error: string } {
  if (raw == null || raw === "") return { ok: true, args: [] };
  const s = String(raw).trim().toLowerCase();
  if (!UUID_RE.test(s)) return { ok: false, error: "Invalid vaultUuid" };
  return { ok: true, args: [`--vault=${s}`], vaultUuid: s };
}

function bridgeErrorStatus(errMsg: string | undefined): number {
  const msg = (errMsg || "").toLowerCase();
  if (msg.includes("item changed")) return 409;
  if (msg.includes("locked") || msg.includes("not initialized") || msg.includes("must be unlocked")) return 423;
  if (msg.includes("not found") || msg.includes("not enrolled")) return 404;
  if (msg.includes("wrong master password") || msg.includes("incorrect")) return 401;
  if (msg.includes("corrupt") || msg.includes("unsafe")) return 422;
  return 400;
}

let activeTabs = 0;
let everHadTab = false;
let autoLockOnExit = true;
let shutdownTimer: ReturnType<typeof setTimeout> | null = null;
let statusPollTimer: ReturnType<typeof setInterval> | null = null;
let serverRef: ReturnType<typeof Bun.serve> | null = null;
let shuttingDown = false;
let lastKnownUnlocked: boolean | null = null;
let lastKnownVault: string | null = null;

function broadcastWs(payload: Record<string, unknown>) {
  try {
    serverRef?.publish("vault-sync", JSON.stringify(payload));
  } catch {}
}

function updateKnownStateFromStatus(res: BridgeResult, reason?: string) {
  if (!res || !res.ok) return;
  const u = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
  const v = typeof res.activeVault === "string" ? res.activeVault : null;
  const changed = (lastKnownUnlocked !== null && u !== lastKnownUnlocked) ||
                  (lastKnownVault !== null && v !== null && v !== lastKnownVault);
  lastKnownUnlocked = u;
  if (v) lastKnownVault = v;
  if (changed) {
    broadcastWs({
      type: "status",
      reason: reason || "state-changed",
      unlocked: u,
      initialized: Boolean(res.initialized),
      activeVault: v,
    });
  }
}

async function pollStatusOnce() {
  if (shuttingDown) return;
  sweepExpiredSessions();
  await enforceServerIdleLock();
  if (activeTabs <= 0 || shuttingDown) return;
  const res = await runBridge("status", [], [], 4000);
  if (res.ok) {
    updateKnownStateFromStatus(res, "agent-sync");
  }
}

function ensureStatusWatcher() {
  if (activeTabs > 0 && !statusPollTimer) {
    statusPollTimer = setInterval(() => {
      void pollStatusOnce();
    }, 4000);
  } else if (activeTabs <= 0 && statusPollTimer) {
    clearInterval(statusPollTimer);
    statusPollTimer = null;
  }
}

async function shutdownNow(reason: string) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (statusPollTimer) {
    clearInterval(statusPollTimer);
    statusPollTimer = null;
  }
  console.log(`[lockfast-web] shutting down (${reason})`);
  if (autoLockOnExit) {
    try {
      await Promise.race([
        runBridge("lock", [], [], 2500),
        new Promise<void>((r) => setTimeout(r, 2500)),
      ]);
    } catch {}
  }
  try {
    if (worker && !worker.dead) {
      await runBridge("quit", [], [], 1500);
    }
  } catch {}
  killWorker();
  try {
    serverRef?.stop(true);
  } catch {}
  process.exit(0);
}

function scheduleIdleExit(seconds: number, reason: string) {
  if (shutdownTimer) clearTimeout(shutdownTimer);
  if (seconds <= 0) return;
  shutdownTimer = setTimeout(() => {
    if (activeTabs <= 0) {
      void shutdownNow(reason);
    }
  }, seconds * 1000);
}

function cancelIdleExit() {
  if (shutdownTimer) {
    clearTimeout(shutdownTimer);
    shutdownTimer = null;
  }
}

scheduleIdleExit(cfg.httpIdleSec, `no active browser tab within ${cfg.httpIdleSec}s`);

const STATIC_FILES: Record<string, { file: string; type: string }> = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", type: "text/css; charset=utf-8" },
  "/theme-init.js": { file: "theme-init.js", type: "application/javascript; charset=utf-8" },
  "/app.js": { file: "app.js", type: "application/javascript; charset=utf-8" },
  "/icon.svg": { file: "icon.svg", type: "image/svg+xml" },
};

serverRef = Bun.serve({
  hostname: "127.0.0.1",
  port: cfg.port,
  maxRequestBodySize: 33 * 1024 * 1024,
  error(error) {
    if (error instanceof VaultContextChanged)
      return jsonResponse({ error: "Vault context changed. Reload to continue.", contextChanged: true }, 409);
    return jsonResponse({ error: "Request failed" }, 500);
  },
  async fetch(req, server) {
    const host = req.headers.get("host") || "";
    if (!allowedHosts.has(host)) {
      return new Response("Forbidden host", { status: 403, headers: BASE_HEADERS });
    }

    const url = new URL(req.url);

    if (url.pathname === "/__webapp_ws") {
      const origin = req.headers.get("origin") || "";
      if (!allowedOrigins.has(origin)) {
        return new Response("Forbidden origin", { status: 403, headers: BASE_HEADERS });
      }
      const auth = authenticateRequest(req, true);
      if (!auth.ok) return jsonResponse({ error: "Authentication required" }, 401);
      if (server.upgrade(req, { data: { authKind: auth.authKind, sid: auth.sid } })) return undefined;
      return new Response("Upgrade failed", { status: 400, headers: BASE_HEADERS });
    }

    if (url.pathname === "/__webapp_ping" && req.method === "POST") {
      if (!validateSameOriginBeacon(req)) {
        return jsonResponse({ error: "Forbidden" }, 403);
      }
      if (!authenticateRequest(req, false).ok) {
        return jsonResponse({ error: "Authentication required" }, 401);
      }
      if (activeTabs <= 0) {
        scheduleIdleExit(cfg.idleExitSec, `ping idle (${cfg.idleExitSec}s)`);
      }
      return new Response("", { status: 204, headers: BASE_HEADERS });
    }

    if (url.pathname === "/__webapp_bye" && req.method === "POST") {
      if (!validateSameOriginBeacon(req)) {
        return jsonResponse({ error: "Forbidden" }, 403);
      }
      if (!authenticateRequest(req, false).ok) {
        return jsonResponse({ error: "Authentication required" }, 401);
      }
      if (activeTabs <= 0) {
        scheduleIdleExit(cfg.idleExitSec, `tab closed (${cfg.idleExitSec}s grace)`);
      }
      return new Response("", { status: 204, headers: BASE_HEADERS });
    }

    if (!everHadTab && url.pathname === "/") {
      scheduleIdleExit(cfg.httpIdleSec, `HTTP idle (${cfg.httpIdleSec}s)`);
    }

    const staticDef = STATIC_FILES[url.pathname];
    if (staticDef && (req.method === "GET" || req.method === "HEAD")) {
      const fullPath = path.join(PUBLIC_DIR, staticDef.file);
      const fileRef = Bun.file(fullPath);
      const headers = {
        ...BASE_HEADERS,
        "Content-Type": staticDef.type,
        "Content-Length": String(fileRef.size),
      };
      if (req.method === "HEAD") {
        return new Response(null, { status: 200, headers });
      }
      return new Response(fileRef, { headers });
    }

    if (url.pathname.startsWith("/api/")) {
      if (!validateApiOrigin(req)) {
        return jsonResponse(
          { error: "Cross-origin or missing custom header rejected" },
          403
        );
      }

      if (url.pathname === "/api/auth" && req.method === "POST") {
        const hdr = req.headers.get("x-lockfast-token") || "";
        if (!hdr || !timingSafeEqualStr(hdr, webToken)) {
          return jsonResponse({ error: "Invalid local access token" }, 401);
        }
        const sid = issueWebSession();
        const maxAgeSec = Math.floor(SESSION_HARD_MS / 1000);
        return jsonResponse(
          { ok: true },
          200,
          {
            "Set-Cookie": `lockfast_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}`,
          }
        );
      }

      if (url.pathname === "/api/auth/logout" && req.method === "POST") {
        const authCheck = authenticateRequest(req, false);
        if (!authCheck.ok) {
          return jsonResponse({ error: "Authentication required" }, 401);
        }
        const cookieSid = getCookie(req, "lockfast_sid");
        if (cookieSid) {
          webSessions.delete(cookieSid);
          closeSocketsForSession(cookieSid, "Session signed out");
        }
        return jsonResponse(
          { ok: true },
          200,
          {
            "Set-Cookie": "lockfast_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
          }
        );
      }

      const passiveGet =
        req.method === "GET" &&
        (url.pathname === "/api/status" ||
          url.pathname === "/api/audit" ||
          url.pathname === "/api/totp-all" ||
          url.searchParams.get("passive") === "1");

      const auth = authenticateRequest(req, !passiveGet);
      if (!auth.ok) {
        return jsonResponse({ error: "Authentication required" }, 401);
      }

      const expectedContext = req.headers.get("x-lockfast-context") || "";
      const discovery =
        (url.pathname === "/api/status" ||
          url.pathname === "/api/vaults" ||
          url.pathname === "/api/schema" ||
          url.pathname === "/api/namespaces" ||
          url.pathname === "/api/collections" ||
          url.pathname === "/api/journal") &&
        req.method === "GET";
      if (!discovery && expectedContext !== vaultGeneration) throw new VaultContextChanged();

      if (
        url.pathname !== "/api/unlock" &&
        url.pathname !== "/api/create" &&
        url.pathname !== "/api/lock" &&
        url.pathname !== "/api/status" &&
        url.pathname !== "/api/schema" &&
        url.pathname !== "/api/vaults" &&
        url.pathname !== "/api/vaults/switch" &&
        url.pathname !== "/api/vaults/unlock" &&
        url.pathname !== "/api/vaults/lock" &&
        url.pathname !== "/api/scope" &&
        url.pathname !== "/api/namespaces" &&
        url.pathname !== "/api/collections" &&
        url.pathname !== "/api/journal" &&
        url.pathname !== "/api/registry/reset" &&
        url.pathname !== "/api/emergency/recover" &&
        url.pathname !== "/api/settings" &&
        url.pathname !== "/api/generate" &&
        url.pathname !== "/api/clipboard/clear"
      ) {
        if (await enforceServerIdleLock()) {
          return jsonResponse({ error: "Vault is locked due to inactivity timeout" }, 423);
        }
      }

      if (
        !passiveGet &&
        url.pathname !== "/api/lock" &&
        url.pathname !== "/api/vaults/lock" &&
        url.pathname !== "/api/settings" &&
        url.pathname !== "/api/schema" &&
        url.pathname !== "/api/generate" &&
        url.pathname !== "/api/clipboard/clear" &&
        !(url.pathname === "/api/vaults" && req.method === "GET") &&
        !(url.pathname === "/api/namespaces" && req.method === "GET") &&
        !(url.pathname === "/api/collections" && req.method === "GET") &&
        !(url.pathname === "/api/journal" && req.method === "GET")
      ) {
        lastUserActivityAt = Date.now();
      }

      const callBridge = (cmd: string, args: string[] = [], lines: string[] = [], timeoutMs = 60000) =>
        runBridge(cmd, args, lines, timeoutMs, discovery ? undefined : expectedContext);

      if (url.pathname === "/api/schema" && req.method === "GET") {
        const res = await callBridge("schema");
        return jsonResponse({
          ok: true,
          schema: res.ok && res.schema ? res.schema : CANONICAL_SCHEMA,
          elapsedUs: res.elapsedUs || 0,
        });
      }

      if (url.pathname === "/api/migrate" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { password?: unknown; vaultUuid?: unknown };
        const pw = validateField(body.password, "Master password", FIELD_LIMITS.password, true);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("migrate-v4", vArg.args, [pw.value], 120000);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Vault migration failed" }, bridgeErrorStatus(res.error));
        }
        return jsonResponse({
          ok: true,
          extSchemaVersion: res.extSchemaVersion || 4,
          backfilled: Number(res.backfilled || 0),
          backupPath: res.backupPath || "",
          elapsedUs: res.elapsedUs || 0,
        });
      }

      if (url.pathname === "/api/status" && req.method === "GET") {
        await enforceServerIdleLock();
        const res = await callBridge("status");
        if (!res.ok) return jsonResponse({ error: res.error || "Status failed" }, 500);
        lastKnownUnlocked = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
        if (typeof res.activeVault === "string") lastKnownVault = res.activeVault;
        return jsonResponse({ ...res, autoLockOnExit });
      }

      if (url.pathname === "/api/settings" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { autoLockOnExit?: boolean };
        if (typeof body.autoLockOnExit === "boolean") {
          autoLockOnExit = body.autoLockOnExit;
        }
        return jsonResponse({ autoLockOnExit });
      }

      if (url.pathname === "/api/registry/reset" && req.method === "POST") {
        const res = await callBridge("registry-reset");
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Failed resetting registry" }, bridgeErrorStatus(res.error));
        }
        lastKnownUnlocked = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
        if (typeof res.activeVault === "string") lastKnownVault = res.activeVault;
        broadcastWs({ type: "status", reason: "registry-reset", unlocked: lastKnownUnlocked, activeVault: lastKnownVault });
        return jsonResponse({ ...res, context: vaultGeneration, autoLockOnExit });
      }

      if (url.pathname === "/api/namespaces" && req.method === "GET") {
        const res = await callBridge("namespaces-list");
        if (!res.ok) return jsonResponse({ error: res.error || "Failed listing namespaces" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      if (url.pathname === "/api/namespaces" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { name?: unknown; kind?: unknown };
        const name = validateField(body.name, "Namespace name", 95, true);
        if (!name.ok) return jsonResponse({ error: name.error }, 400);
        const kind = String(body.kind || "local").trim();
        if (!["local", "work", "enterprise"].includes(kind)) {
          return jsonResponse({ error: "Invalid namespace kind" }, 400);
        }
        const res = await callBridge("namespaces-create", [name.value.trim(), kind]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed creating namespace" }, bridgeErrorStatus(res.error));
        return jsonResponse(res, 201);
      }

      const nsMatch = url.pathname.match(/^\/api\/namespaces\/([0-9a-fA-F-]{8,64})$/);
      if (nsMatch) {
        if (req.method === "PUT") {
          const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
          if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
          const body = parsed.data as { name?: unknown; kind?: unknown };
          const name = validateField(body.name, "Namespace name", 95, true);
          if (!name.ok) return jsonResponse({ error: name.error }, 400);
          const args = [nsMatch[1], name.value.trim()];
          if (body.kind !== undefined) {
            const k = String(body.kind).trim();
            if (!["local", "work", "enterprise"].includes(k)) {
              return jsonResponse({ error: "Invalid namespace kind" }, 400);
            }
            args.push(k);
          }
          const res = await callBridge("namespaces-rename", args);
          if (!res.ok) return jsonResponse({ error: res.error || "Failed renaming namespace" }, bridgeErrorStatus(res.error));
          return jsonResponse(res);
        }
        if (req.method === "DELETE") {
          const reassignTo = url.searchParams.get("reassignTo") || "";
          const args = reassignTo ? [nsMatch[1], reassignTo] : [nsMatch[1]];
          const res = await callBridge("namespaces-delete", args);
          if (!res.ok) return jsonResponse({ error: res.error || "Failed deleting namespace" }, bridgeErrorStatus(res.error));
          return jsonResponse({ ...res, context: vaultGeneration });
        }
      }

      if (url.pathname === "/api/collections" && req.method === "GET") {
        const res = await callBridge("collections-list");
        if (!res.ok) return jsonResponse({ error: res.error || "Failed listing collections" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      if (url.pathname === "/api/collections" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { id?: unknown; name?: unknown; icon?: unknown; vaultUuids?: unknown };
        const name = validateField(body.name, "Collection name", 95, true);
        if (!name.ok) return jsonResponse({ error: name.error }, 400);
        const cid = body.id ? validateField(body.id, "Collection ID", 64, false) : { ok: true as const, value: "" };
        if (!cid.ok) return jsonResponse({ error: cid.error }, 400);
        const icon = body.icon ? validateField(body.icon, "Icon", 31, false) : { ok: true as const, value: "" };
        if (!icon.ok) return jsonResponse({ error: icon.error }, 400);
        const vaultUuids = Array.isArray(body.vaultUuids)
          ? body.vaultUuids.map((v) => String(v || "").trim().toLowerCase()).filter((v) => UUID_RE.test(v))
          : [];
        if (vaultUuids.length === 0 || vaultUuids.length > 64) {
          return jsonResponse({ error: "Select 1..64 enrolled vaults for a collection" }, 400);
        }
        const payload = JSON.stringify({
          id: cid.value.trim(),
          name: name.value.trim(),
          icon: icon.value.trim(),
          vaultUuids,
        });
        const res = await callBridge("collections-save", [], [payload]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed saving collection" }, bridgeErrorStatus(res.error));
        return jsonResponse(res, cid.value.trim() ? 200 : 201);
      }

      const collMatch = url.pathname.match(/^\/api\/collections\/([0-9a-fA-F-]{8,64})$/);
      if (collMatch && req.method === "DELETE") {
        const res = await callBridge("collections-delete", [collMatch[1]]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed deleting collection" }, bridgeErrorStatus(res.error));
        return jsonResponse({ ...res, context: vaultGeneration });
      }

      if (url.pathname === "/api/scope" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { type?: unknown; targetId?: unknown; activeVaultUuid?: unknown };
        const stype = String(body.type || "").trim();
        if (!["vault", "collection", "all"].includes(stype)) {
          return jsonResponse({ error: "Scope type must be vault, collection, or all" }, 400);
        }
        const targetId = String(body.targetId || "").trim();
        const activeVaultUuid = String(body.activeVaultUuid || "").trim();
        if (targetId && !UUID_RE.test(targetId)) return jsonResponse({ error: "Invalid targetId" }, 400);
        if (activeVaultUuid && !UUID_RE.test(activeVaultUuid)) return jsonResponse({ error: "Invalid activeVaultUuid" }, 400);
        const res = await callBridge("scope-select", [stype, targetId, activeVaultUuid]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed setting scope" }, bridgeErrorStatus(res.error));
        lastKnownUnlocked = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
        if (typeof res.activeVault === "string") lastKnownVault = res.activeVault;
        syncIdleConfigFromBridgeResult(res);
        broadcastWs({ type: "status", reason: "scope-changed", unlocked: lastKnownUnlocked, activeVault: lastKnownVault });
        return jsonResponse({ ...res, context: vaultGeneration, autoLockOnExit });
      }

      if (url.pathname === "/api/vaults" && req.method === "GET") {
        const res = await callBridge("vaults-list");
        if (!res.ok) {
          const st = res.registryStatus === "corrupt" || res.registryStatus === "unsafe" ? 422 : 500;
          return jsonResponse({ error: res.error || "Failed to list vaults", ...res }, st);
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/vaults" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          name?: unknown;
          password?: unknown;
          namespaceId?: unknown;
          icon?: unknown;
          color?: unknown;
        };
        const name = validateField(body.name, "Vault name", 95, true);
        const pw = validateField(body.password, "Master password", FIELD_LIMITS.password, true);
        if (!name.ok) return jsonResponse({ error: name.error }, 400);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const nsId = String(body.namespaceId || "").trim();
        if (nsId && !UUID_RE.test(nsId)) return jsonResponse({ error: "Invalid namespaceId" }, 400);
        const icon = validateField(body.icon, "Icon", 31, false);
        const color = validateField(body.color, "Color", 31, false);
        if (!icon.ok) return jsonResponse({ error: icon.error }, 400);
        if (!color.ok) return jsonResponse({ error: color.error }, 400);
        const args = nsId ? [name.value.trim(), nsId] : [name.value.trim()];
        const res = await callBridge("vaults-create", args, [pw.value, icon.value.trim(), color.value.trim()]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Failed to create vault" }, bridgeErrorStatus(res.error));
        }
        lastKnownUnlocked = true;
        lastUserActivityAt = Date.now();
        if (typeof res.filename === "string") lastKnownVault = res.filename;
        broadcastWs({ type: "status", reason: "vault-switched", unlocked: true, activeVault: res.filename });
        return jsonResponse({ ...res, context: vaultGeneration }, 201);
      }

      if (url.pathname === "/api/vaults/enroll" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { path?: unknown; namespaceId?: unknown };
        const vpath = validateField(body.path, "Vault file path", 1023, true);
        if (!vpath.ok) return jsonResponse({ error: vpath.error }, 400);
        const nsId = String(body.namespaceId || "").trim();
        if (nsId && !UUID_RE.test(nsId)) return jsonResponse({ error: "Invalid namespaceId" }, 400);
        const args = nsId ? [vpath.value.trim(), nsId] : [vpath.value.trim()];
        const res = await callBridge("vaults-enroll", args);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed enrolling vault" }, bridgeErrorStatus(res.error));
        return jsonResponse(res, 201);
      }

      if (url.pathname === "/api/vaults/switch" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { filename?: unknown; vaultUuid?: unknown };
        let target = "";
        if (body.vaultUuid != null && String(body.vaultUuid).trim() !== "") {
          const u = String(body.vaultUuid).trim().toLowerCase();
          if (!UUID_RE.test(u)) return jsonResponse({ error: "Invalid vaultUuid" }, 400);
          target = u;
        } else {
          const fname = validateField(body.filename, "Vault filename", 64, true);
          if (!fname.ok) return jsonResponse({ error: fname.error }, 400);
          target = fname.value.trim();
        }
        const res = await callBridge("vaults-switch", [target]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Failed to switch vault" }, bridgeErrorStatus(res.error));
        }
        lastKnownUnlocked = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
        if (res.unlocked) lastUserActivityAt = Date.now();
        syncIdleConfigFromBridgeResult(res);
        if (typeof res.activeVault === "string") lastKnownVault = res.activeVault;
        broadcastWs({
          type: "status",
          reason: "vault-switched",
          unlocked: lastKnownUnlocked,
          activeVault: res.activeVault,
        });
        return jsonResponse({ ...res, context: vaultGeneration, autoLockOnExit });
      }

      if (url.pathname === "/api/vaults/unlock" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { vaultUuid?: unknown; password?: unknown };
        const pw = validateField(body.password, "Master password", FIELD_LIMITS.password, true);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const vArg = extractVaultArgs(body.vaultUuid);
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = vArg.vaultUuid
          ? await callBridge("vaults-unlock", [vArg.vaultUuid], [pw.value])
          : await callBridge("unlock", [], [pw.value]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Unlock failed" }, bridgeErrorStatus(res.error));
        }
        lastKnownUnlocked = true;
        lastUserActivityAt = Date.now();
        broadcastWs({ type: "status", reason: "vault-unlocked", unlocked: true, activeVault: lastKnownVault });
        return jsonResponse({ ...res, context: vaultGeneration });
      }

      if (url.pathname === "/api/vaults/lock" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { vaultUuid?: unknown };
        const vArg = extractVaultArgs(body.vaultUuid);
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("vaults-lock", vArg.vaultUuid ? [vArg.vaultUuid] : []);
        if (!res.ok) return jsonResponse({ error: res.error || "Lock failed" }, bridgeErrorStatus(res.error));
        lastKnownUnlocked = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
        broadcastWs({ type: "status", reason: "vault-locked", unlocked: lastKnownUnlocked, activeVault: res.activeVault });
        return jsonResponse({ ...res, context: vaultGeneration, autoLockOnExit });
      }

      if (url.pathname === "/api/vaults/rename" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { vaultUuid?: unknown; displayName?: unknown; icon?: unknown; color?: unknown };
        const vArg = extractVaultArgs(body.vaultUuid);
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const dname = validateField(body.displayName, "Vault display name", 95, true);
        if (!dname.ok) return jsonResponse({ error: dname.error }, 400);
        const icon = validateField(body.icon, "Icon", 31, false);
        const color = validateField(body.color, "Color", 31, false);
        if (!icon.ok) return jsonResponse({ error: icon.error }, 400);
        if (!color.ok) return jsonResponse({ error: color.error }, 400);
        const res = await callBridge("vaults-rename", vArg.args, [dname.value.trim(), icon.value.trim(), color.value.trim()]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed renaming vault" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      if (url.pathname === "/api/vaults/assign-namespace" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { vaultUuid?: unknown; namespaceId?: unknown };
        const vUuid = String(body.vaultUuid || "").trim().toLowerCase();
        const nsId = String(body.namespaceId || "").trim().toLowerCase();
        if (!UUID_RE.test(vUuid) || !UUID_RE.test(nsId)) {
          return jsonResponse({ error: "Valid vaultUuid and namespaceId required" }, 400);
        }
        const res = await callBridge("vaults-assign-namespace", [vUuid, nsId]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed assigning namespace" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      const vaultDeleteMatch = url.pathname.match(/^\/api\/vaults\/([0-9a-fA-F-]{36})$/);
      if (vaultDeleteMatch && req.method === "DELETE") {
        let deleteFile = url.searchParams.get("deleteFile") === "1";
        if (!deleteFile && req.headers.get("content-type")?.includes("application/json")) {
          const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
          if (parsed.ok && parsed.data.deleteFile === true) deleteFile = true;
        }
        const args = deleteFile ? [vaultDeleteMatch[1].toLowerCase(), "delete-file"] : [vaultDeleteMatch[1].toLowerCase()];
        const res = await callBridge("vaults-remove", args);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed removing vault" }, bridgeErrorStatus(res.error));
        lastKnownUnlocked = Boolean(res.unlocked) || Number(res.slotsUsed || 0) > 0;
        if (typeof res.activeVault === "string") lastKnownVault = res.activeVault;
        broadcastWs({ type: "status", reason: "vault-removed", unlocked: lastKnownUnlocked, activeVault: lastKnownVault });
        return jsonResponse({ ...res, context: vaultGeneration, autoLockOnExit });
      }

      if (url.pathname === "/api/journal" && req.method === "GET") {
        const res = await callBridge("journal-list");
        if (!res.ok) return jsonResponse({ error: res.error || "Failed reading transfer journal" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      const journalResumeMatch = url.pathname.match(/^\/api\/journal\/([0-9a-fA-F-]{36})\/resume$/);
      if (journalResumeMatch && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const rawStep = parsed.data.faultStopStep;
        let stepArg = "0";
        if (rawStep !== undefined && Number(rawStep) > 0) {
          if (process.env.LOCKFAST_ALLOW_FAULT_INJECTION !== "1") {
            return jsonResponse({ error: "Fault injection disabled" }, 403);
          }
          const n = Math.max(0, Math.min(3, Math.floor(Number(rawStep))));
          stepArg = String(n);
        }
        const res = await callBridge("journal-resume", [journalResumeMatch[1].toLowerCase(), stepArg]);
        if (!res.ok) {
          const code = res.interruptedByFault ? 500 : bridgeErrorStatus(res.error);
          return jsonResponse(res, code);
        }
        return jsonResponse(res);
      }

      const journalDelMatch = url.pathname.match(/^\/api\/journal\/([0-9a-fA-F-]{36})$/);
      if (journalDelMatch && req.method === "DELETE") {
        const res = await callBridge("journal-discard", [journalDelMatch[1].toLowerCase()]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed discarding journal" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      if (url.pathname === "/api/prefs" && req.method === "GET") {
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("prefs-get", vArg.args);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed reading preferences" }, bridgeErrorStatus(res.error));
        return jsonResponse(res);
      }

      if (url.pathname === "/api/prefs" && req.method === "POST") {
        const parsed = await readBoundedJson(req, 32768);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as Record<string, unknown>;
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const cleanPrefs: Record<string, unknown> = { ...body };
        delete cleanPrefs.vaultUuid;
        const json = JSON.stringify(cleanPrefs);
        if (Buffer.byteLength(json, "utf8") > 32768) {
          return jsonResponse({ error: "Preferences payload too large" }, 413);
        }
        const res = await callBridge("prefs-set", vArg.args, [json]);
        if (!res.ok) return jsonResponse({ error: res.error || "Failed saving preferences" }, bridgeErrorStatus(res.error));
        if (ENV_IDLE_LOCK_SEC === null && typeof cleanPrefs.lockTimeoutSec === "number" && Number.isFinite(cleanPrefs.lockTimeoutSec)) {
          configuredIdleLockSec = Math.max(0, Math.min(86400, Math.floor(cleanPrefs.lockTimeoutSec)));
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (
        (url.pathname === "/api/unlock" || url.pathname === "/api/create") &&
        req.method === "POST"
      ) {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { password?: unknown; vaultUuid?: unknown };
        const pw = validateField(body.password, "Master password", FIELD_LIMITS.password, true);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const vArg = extractVaultArgs(body.vaultUuid);
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const cmd = url.pathname === "/api/create" ? "create" : "unlock";
        const authRes = await callBridge(cmd, vArg.args, [pw.value]);
        if (!authRes.ok) {
          return jsonResponse(
            { error: authRes.error || "Operation failed" },
            cmd === "unlock" ? 401 : 400
          );
        }
        lastKnownUnlocked = true;
        lastUserActivityAt = Date.now();
        return jsonResponse({ ok: true, vaultUuid: authRes.vaultUuid || undefined, elapsedUs: authRes.elapsedUs || 0 });
      }

      if (url.pathname === "/api/lock" && req.method === "POST") {
        lockFenceEpoch++;
        const res = await callBridge("lock");
        if (!res.ok) return jsonResponse({ error: "Agent lock could not be confirmed" }, 503);
        lastKnownUnlocked = false;
        broadcastWs({ type: "status", reason: "locked", unlocked: false, activeVault: lastKnownVault });
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/clipboard/clear" && req.method === "POST") {
        const res = await callBridge("clear-clipboard");
        return jsonResponse({ ok: Boolean(res.ok), elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/entries" && req.method === "GET") {
        const q = url.searchParams.get("q") || "";
        const qCheck = validateField(q, "Search query", 255, false);
        if (!qCheck.ok) return jsonResponse({ error: qCheck.error }, 400);
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const trimQ = qCheck.value.trim();
        const passive = url.searchParams.get("passive") === "1";
        const args = [...vArg.args];
        if (passive) args.push(trimQ, "passive");
        else if (trimQ) args.push(trimQ);
        const res = await callBridge("list", args);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to list entries", scope: res.scope, scopeSummary: res.scopeSummary },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({
          entries: res.entries || [],
          scope: res.scope,
          scopeSummary: res.scopeSummary,
          elapsedUs: res.elapsedUs || 0,
        });
      }

      if (url.pathname === "/api/entries" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_ENTRY_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data;
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const title = validateField(body.title, "Title", FIELD_LIMITS.title, true);
        const username = validateField(body.username, "Username", FIELD_LIMITS.username);
        const entryUrl = validateField(body.url, "URL", FIELD_LIMITS.url);
        const folder = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
        const collection = validateField(body.collection, "Collection", FIELD_LIMITS.collection);
        const password = validateField(body.password, "Password", FIELD_LIMITS.password);
        const notesRaw = validateMultilineField(body.notes, "Notes", FIELD_LIMITS.longNotes);
        const totp = validateField(body.totp, "TOTP", FIELD_LIMITS.totp);

        for (const check of [title, username, entryUrl, folder, collection, password, notesRaw, totp]) {
          if (!check.ok) return jsonResponse({ error: check.error }, 400);
        }
        if (!notesRaw.ok) return jsonResponse({ error: notesRaw.error }, 400);

        const ext = buildEntryExtPayloads(body, false, notesRaw.value);
        if (!ext.ok) return jsonResponse({ error: ext.error }, 400);

        const res = await callBridge("add", vArg.args, [
          title.value,
          username.value,
          entryUrl.value,
          folder.value,
          collection.value,
          password.value,
          notesRaw.singleLine,
          totp.value,
          ext.metaArg,
          ext.secArg,
        ]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to save entry" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse(
          {
            id: res.id,
            vaultUuid: res.vaultUuid || vArg.vaultUuid || undefined,
            revision: res.revision || undefined,
            elapsedUs: res.elapsedUs || 0,
          },
          201
        );
      }

      if (url.pathname === "/api/entries/transfer" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          kind?: unknown;
          srcVaultUuid?: unknown;
          dstVaultUuid?: unknown;
          itemIds?: unknown;
          faultStopStep?: unknown;
        };
        const kind = String(body.kind || "").trim();
        if (kind !== "copy" && kind !== "move") {
          return jsonResponse({ error: "Transfer kind must be 'copy' or 'move'" }, 400);
        }
        const srcU = String(body.srcVaultUuid || "").trim().toLowerCase();
        const dstU = String(body.dstVaultUuid || "").trim().toLowerCase();
        if (!UUID_RE.test(srcU) || !UUID_RE.test(dstU) || srcU === dstU) {
          return jsonResponse({ error: "Valid distinct srcVaultUuid and dstVaultUuid required" }, 400);
        }
        const itemIds = Array.isArray(body.itemIds)
          ? body.itemIds.map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0)
          : [];
        if (itemIds.length === 0 || itemIds.length > 256) {
          return jsonResponse({ error: "Provide 1..256 valid item IDs" }, 400);
        }
        let stepArg = "0";
        if (body.faultStopStep !== undefined && Number(body.faultStopStep) > 0) {
          if (process.env.LOCKFAST_ALLOW_FAULT_INJECTION !== "1") {
            return jsonResponse({ error: "Fault injection disabled" }, 403);
          }
          stepArg = String(Math.max(0, Math.min(3, Math.floor(Number(body.faultStopStep)))));
        }
        const res = await callBridge("items-transfer", [kind, srcU, dstU, stepArg], [itemIds.join(",")], 120000);
        if (!res.ok) {
          return jsonResponse(res, res.interruptedByFault ? 500 : bridgeErrorStatus(res.error));
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/entries/bulk" && req.method === "POST") {
        const parsed = await readBoundedJson(req, 65536);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          action?: unknown;
          ids?: unknown;
          targets?: unknown;
          vaultUuid?: unknown;
          folder?: unknown;
        };
        const action = String(body.action || "").trim();
        if (!["trash", "restore", "delete", "archive", "unarchive", "favorite", "unfavorite", "move"].includes(action)) {
          return jsonResponse({ error: "Unsupported bulk action" }, 400);
        }
        const folderCheck = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
        if (!folderCheck.ok) return jsonResponse({ error: folderCheck.error }, 400);

        if (Array.isArray(body.targets)) {
          const cleanTargets: Array<{ vaultUuid: string; id: number }> = [];
          for (const rawT of body.targets) {
            if (!rawT || typeof rawT !== "object") {
              return jsonResponse({ error: "Invalid bulk target" }, 400);
            }
            const t = rawT as { vaultUuid?: unknown; id?: unknown };
            const vu = String(t.vaultUuid || "").trim().toLowerCase();
            const eid = Number(t.id);
            if (!UUID_RE.test(vu) || !Number.isInteger(eid) || eid <= 0) {
              return jsonResponse({ error: "Each bulk target requires valid vaultUuid and positive integer id" }, 400);
            }
            cleanTargets.push({ vaultUuid: vu, id: eid });
          }
          if (cleanTargets.length === 0 || cleanTargets.length > 256) {
            return jsonResponse({ error: "Provide 1..256 bulk targets" }, 400);
          }
          const lines = [JSON.stringify(cleanTargets)];
          if (action === "move") lines.push(folderCheck.value);
          const res = await callBridge("bulk-multi", [action], lines);
          if (!res.ok) {
            return jsonResponse({ error: res.error || "Bulk action failed" }, bridgeErrorStatus(res.error));
          }
          return jsonResponse({ ok: true, affected: Number(res.affected || 0), elapsedUs: res.elapsedUs || 0 });
        }

        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const ids = Array.isArray(body.ids)
          ? body.ids.map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0)
          : [];
        if (ids.length === 0 || ids.length > 500) {
          return jsonResponse({ error: "Provide 1..500 valid entry IDs" }, 400);
        }

        const lines = [ids.join(",")];
        if (action === "move") lines.push(folderCheck.value);
        const res = await callBridge("bulk", [...vArg.args, action], lines);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Bulk action failed" }, bridgeErrorStatus(res.error));
        }
        return jsonResponse({ ok: true, affected: Number(res.affected || 0), elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/trash/empty" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const vArg = extractVaultArgs(parsed.data.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("empty-trash", vArg.args);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Failed to empty trash" }, bridgeErrorStatus(res.error));
        }
        return jsonResponse({ ok: true, deleted: Number(res.deleted || 0), elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/totp/preview" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { totp?: unknown };
        const totp = validateField(body.totp, "TOTP secret", FIELD_LIMITS.totp, true);
        if (!totp.ok) return jsonResponse({ error: totp.error }, 400);
        const res = await callBridge("totp-preview", [], [totp.value]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Invalid TOTP secret" }, bridgeErrorStatus(res.error));
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/audit" && req.method === "GET") {
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("audit", vArg.args);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Watchtower audit failed" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/totp-all" && req.method === "GET") {
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("totp-all", vArg.args);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to load TOTP codes" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/generate" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          mode?: string;
          length?: number;
          words?: number;
          separator?: string;
          upper?: boolean;
          lower?: boolean;
          digits?: boolean;
          symbols?: boolean;
          noAmbiguous?: boolean;
          capitalize?: boolean;
          includeNumber?: boolean;
          copy?: boolean;
        };
        const mode =
          body.mode === "passphrase" || body.mode === "pin" ? body.mode : "password";
        const copy = body.copy === true;

        let num = 24;
        let flags = "";
        let sep = "-";
        if (mode === "passphrase") {
          num = Number(body.words ?? 5);
          if (!Number.isInteger(num) || num < 3 || num > 10) {
            return jsonResponse({ error: "Word count must be between 3 and 10" }, 400);
          }
          if (body.capitalize !== false) flags += "c";
          if (body.includeNumber) flags += "n";
          if (!flags) flags = "-";
          const rawSep = String(body.separator ?? "-");
          sep = ["-", "_", ".", " "].includes(rawSep) ? rawSep : "-";
        } else if (mode === "pin") {
          num = Number(body.length ?? 6);
          if (!Number.isInteger(num) || num < 4 || num > 16) {
            return jsonResponse({ error: "PIN length must be between 4 and 16" }, 400);
          }
          flags = "d";
        } else {
          num = Number(body.length ?? 24);
          if (!Number.isInteger(num) || num < 8 || num > 128) {
            return jsonResponse({ error: "Length must be between 8 and 128" }, 400);
          }
          if (body.lower !== false) flags += "l";
          if (body.upper !== false) flags += "u";
          if (body.digits !== false) flags += "d";
          if (body.symbols !== false) flags += "s";
          if (body.noAmbiguous) flags += "a";
          if (!flags || flags === "a") flags = "luds";
        }

        const args = [mode, String(num), flags, sep];
        if (copy) args.push("copy");
        const res = await callBridge("gen-rich", args);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Password generation failed" }, 500);
        }
        return jsonResponse({
          ok: true,
          mode,
          password: copy ? undefined : res.password,
          entropyBits: res.entropyBits,
          strengthScore: res.strengthScore,
          strengthTier: res.strengthTier,
          elapsedUs: res.elapsedUs || 0,
          message: copy
            ? `Copied generated ${mode} to clipboard (30s auto-clear).`
            : `Generated ${mode}.`,
        });
      }

      if (url.pathname === "/api/change-master" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          currentPassword?: unknown;
          newPassword?: unknown;
          vaultUuid?: unknown;
        };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const curPw = validateField(
          body.currentPassword,
          "Current password",
          FIELD_LIMITS.password,
          true
        );
        const newPw = validateField(
          body.newPassword,
          "New password",
          FIELD_LIMITS.password,
          true
        );
        if (!curPw.ok) return jsonResponse({ error: curPw.error }, 400);
        if (!newPw.ok) return jsonResponse({ error: newPw.error }, 400);
        if (newPw.value.length < 8) {
          return jsonResponse(
            { error: "New master password must be at least 8 characters" },
            400
          );
        }
        const res = await callBridge("change-master", vArg.args, [curPw.value, newPw.value]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to change master password" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/keyslots" && req.method === "GET") {
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("keyslots", vArg.args);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to read keyslots" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ keyslots: res.keyslots || [], elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/keyslots" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          threshold?: unknown;
          shares?: unknown;
          label?: unknown;
          vaultUuid?: unknown;
        };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const threshold = Number(body.threshold ?? 2);
        const shares = Number(body.shares ?? 3);
        const label = validateField(body.label, "Label", FIELD_LIMITS.label, false);
        if (!label.ok) return jsonResponse({ error: label.error }, 400);
        const valid =
          Number.isInteger(threshold) &&
          Number.isInteger(shares) &&
          ((threshold === 1 && shares === 1) ||
            (threshold >= 2 && threshold <= shares && shares <= 16));
        if (!valid) {
          return jsonResponse(
            { error: "Scheme must be 1-of-1 or M-of-N (2 <= M <= N <= 16)" },
            400
          );
        }
        const res = await callBridge(
          "emergency-setup",
          [...vArg.args, String(threshold), String(shares)],
          [label.value.trim()]
        );
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to create recovery keyslot" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse(res, 201);
      }

      const keyslotMatch = url.pathname.match(/^\/api\/keyslots\/(\d+)$/);
      if (keyslotMatch && req.method === "DELETE") {
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("emergency-revoke", [...vArg.args, keyslotMatch[1]]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to revoke keyslot" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/emergency/rotate-dek" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { password?: unknown; vaultUuid?: unknown };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const pw = validateField(body.password, "Current master password", FIELD_LIMITS.password, true);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const res = await callBridge("emergency-rotate-dek", vArg.args, [pw.value]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to rotate vault DEK" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/emergency/recover" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          shares?: unknown;
          newPassword?: unknown;
          vaultUuid?: unknown;
        };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const rawShares = Array.isArray(body.shares) ? body.shares : [];
        if (rawShares.length < 1 || rawShares.length > 16) {
          return jsonResponse({ error: "Provide 1 recovery key or 2..16 Shamir shares" }, 400);
        }
        const cleanShares: string[] = [];
        for (const s of rawShares) {
          const check = validateField(s, "Recovery share", FIELD_LIMITS.share, true);
          if (!check.ok) return jsonResponse({ error: check.error }, 400);
          cleanShares.push(check.value.trim());
        }
        const newPw = validateField(
          body.newPassword,
          "New master password",
          FIELD_LIMITS.password,
          true
        );
        if (!newPw.ok) return jsonResponse({ error: newPw.error }, 400);
        if (newPw.value.length < 8) {
          return jsonResponse({ error: "New master password must be at least 8 characters" }, 400);
        }
        const res = await callBridge("emergency-recover", vArg.args, [
          String(cleanShares.length),
          ...cleanShares,
          newPw.value,
        ]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Emergency recovery failed" }, 400);
        }
        lastKnownUnlocked = true;
        lastUserActivityAt = Date.now();
        return jsonResponse(res);
      }

      if (url.pathname === "/api/import" && req.method === "POST") {
        const form = await req.formData().catch(() => null);
        if (!form) return jsonResponse({ error: "Expected multipart form data" }, 400);
        const vArg = extractVaultArgs(form.get("vaultUuid") ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const file = form.get("file");
        if (!(file instanceof File)) {
          return jsonResponse({ error: "Missing file upload" }, 400);
        }
        if (file.size <= 0 || file.size > 32 * 1024 * 1024) {
          return jsonResponse({ error: "Import file must be between 1 byte and 32 MiB" }, 400);
        }
        const formatRaw = String(form.get("format") || "auto").trim();
        if (!IMPORT_FORMATS.has(formatRaw)) {
          return jsonResponse({ error: "Unsupported import format" }, 400);
        }
        const pwRaw = form.get("password");
        const pwCheck =
          pwRaw != null && String(pwRaw) !== ""
            ? validateField(pwRaw, "Import passphrase", FIELD_LIMITS.password, false)
            : { ok: true as const, value: "" };
        if (!pwCheck.ok) return jsonResponse({ error: pwCheck.error }, 400);

        if (file.size <= 0) {
          return jsonResponse({ error: "Import file is empty" }, 400);
        }
        if (file.size > 32 * 1024 * 1024) {
          return jsonResponse({ error: "Import file exceeds 32 MiB limit" }, 413);
        }
        const safeName =
          path.basename(file.name || "import.bin").replace(/[^a-zA-Z0-9._-]/g, "_") ||
          "import.bin";
        let buf: Buffer | null = null;
        try {
          buf = Buffer.from(await file.arrayBuffer());
          const b64 = buf.toString("base64");
          buf.fill(0);
          buf = null;
          const res = await runBridge(
            "import-buf",
            [...vArg.args, formatRaw, safeName, String(b64.length)],
            pwCheck.value ? [pwCheck.value] : [],
            120000,
            expectedContext,
            b64
          );
          if (!res.ok) {
            if (res.needsPassword) {
              return jsonResponse(res, 400);
            }
            return jsonResponse(
              { error: res.error || "Import failed" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse(res);
        } finally {
          if (buf) buf.fill(0);
        }
      }

      if (url.pathname === "/api/export" && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_AUTH_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as {
          format?: unknown;
          password?: unknown;
          confirmPlaintextExport?: unknown;
          vaultUuid?: unknown;
        };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const format = String(body.format || "lockfast").trim();
        const fmtDef = EXPORT_FORMATS[format];
        if (!fmtDef) {
          return jsonResponse({ error: "Unsupported export format" }, 400);
        }
        if (!ENCRYPTED_EXPORT_FORMATS.has(format) && body.confirmPlaintextExport !== true) {
          return jsonResponse(
            {
              error:
                "Plaintext export exposes unencrypted secrets and requires explicit consent (confirmPlaintextExport: true).",
            },
            400
          );
        }
        const pwCheck =
          body.password != null && String(body.password) !== ""
            ? validateField(body.password, "Export passphrase", FIELD_LIMITS.password, false)
            : { ok: true as const, value: "" };
        if (!pwCheck.ok) return jsonResponse({ error: pwCheck.error }, 400);

        const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const filename = `lockfast-export-${format}-${stamp}.${fmtDef.ext}`;

        const res = await callBridge(
          "export-buf",
          [...vArg.args, format],
          pwCheck.value ? [pwCheck.value] : [],
          120000
        );
        if (!res.ok || typeof res.dataB64 !== "string") {
          return jsonResponse(
            { error: res.error || "Export failed" },
            bridgeErrorStatus(res.error)
          );
        }
        const bytes = Buffer.from(res.dataB64, "base64");
        return new Response(bytes, {
          status: 200,
          headers: {
            ...BASE_HEADERS,
            "Content-Type": fmtDef.mime,
            "Content-Disposition": `attachment; filename="${filename}"`,
            "X-Lockfast-Exported": String(res.exported || 0),
            "X-Lockfast-Elapsed-Us": String(res.elapsedUs || 0),
          },
        });
      }

      const idMatch = url.pathname.match(/^\/api\/entries\/(\d+)$/);
      if (idMatch) {
        const entryId = idMatch[1];
        if (req.method === "GET") {
          const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
          if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
          const res = await callBridge("inspect", [...vArg.args, entryId]);
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Entry not found" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse({ entry: res.entry, elapsedUs: res.elapsedUs || 0 });
        }

        if (req.method === "PUT") {
          const parsed = await readBoundedJson(req, MAX_ENTRY_JSON);
          if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
          const body = parsed.data;
          const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
          if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
          const title = validateField(body.title, "Title", FIELD_LIMITS.title, true);
          const username = validateField(body.username, "Username", FIELD_LIMITS.username);
          const entryUrl = validateField(body.url, "URL", FIELD_LIMITS.url);
          const folder = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
          const collection = validateField(body.collection, "Collection", FIELD_LIMITS.collection);
          const passModeRaw = String(body.passwordMode || "keep");
          const passMode = ["keep", "set", "clear"].includes(passModeRaw) ? passModeRaw : "keep";
          const newPass = validateField(body.password, "Password", FIELD_LIMITS.password);
          const keepNotes = body.notes === undefined;
          const notesRaw = keepNotes
            ? { ok: true as const, value: "", singleLine: "" }
            : validateMultilineField(body.notes, "Notes", FIELD_LIMITS.longNotes);
          const totpModeRaw = String(body.totpMode || "keep");
          const totpMode = ["keep", "set", "clear"].includes(totpModeRaw) ? totpModeRaw : "keep";
          const newTotp = validateField(body.totp, "TOTP", FIELD_LIMITS.totp);

          for (const check of [
            title,
            username,
            entryUrl,
            folder,
            collection,
            newPass,
            notesRaw,
            newTotp,
          ]) {
            if (!check.ok) return jsonResponse({ error: check.error }, 400);
          }
          if (!notesRaw.ok) return jsonResponse({ error: notesRaw.error }, 400);

          const ext = buildEntryExtPayloads(body, true, notesRaw.value);
          if (!ext.ok) return jsonResponse({ error: ext.error }, 400);

          const bridgeLines = [
            title.value,
            username.value,
            entryUrl.value,
            folder.value,
            collection.value,
            passMode,
            passMode === "set" ? newPass.value : "",
            notesRaw.singleLine,
            totpMode,
            totpMode === "set" ? newTotp.value : "",
            ext.metaArg,
            ext.secArg,
          ];
          if (keepNotes) bridgeLines.push("keep-notes");

          const revision = body.revision;
          if (typeof revision !== "string" || !/^(?:[0-9A-F]{48}){1,2}$/.test(revision))
            return jsonResponse({ error: "An inspected item revision is required" }, 428);
          const res = await callBridge("update", [...vArg.args, entryId, revision], bridgeLines);
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Failed to update entry" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse({
            ok: true,
            vaultUuid: res.vaultUuid || vArg.vaultUuid || undefined,
            revision: res.revision || undefined,
            elapsedUs: res.elapsedUs || 0,
          });
        }

        if (req.method === "DELETE") {
          const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
          if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
          const res = await callBridge("delete", [...vArg.args, entryId]);
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Failed to delete entry" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse({ ok: true, revision: res.revision || undefined, elapsedUs: res.elapsedUs || 0 });
        }
      }

      const dupMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/duplicate$/);
      if (dupMatch && req.method === "POST") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        const bodyVault = parsed.ok ? parsed.data.vaultUuid : undefined;
        const vArg = extractVaultArgs(bodyVault ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const res = await callBridge("duplicate", [...vArg.args, dupMatch[1]]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Failed to duplicate entry" }, bridgeErrorStatus(res.error));
        }
        return jsonResponse(
          { ok: true, id: res.id, vaultUuid: res.vaultUuid || vArg.vaultUuid || undefined, elapsedUs: res.elapsedUs || 0 },
          201
        );
      }

      const metaMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/meta$/);
      if (metaMatch && req.method === "PATCH") {
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data;
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const favMode = body.favorite === true ? "true" : body.favorite === false ? "false" : "keep";
        const archMode = body.archived === true ? "true" : body.archived === false ? "false" : "keep";
        const trashMode = body.trashed === true ? "trash" : body.trashed === false ? "restore" : "keep";
        const folderMode = body.folder !== undefined ? "set" : "keep";
        const folderVal = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
        if (!folderVal.ok) return jsonResponse({ error: folderVal.error }, 400);
        const collMode = body.collection !== undefined ? "set" : "keep";
        const collVal = validateField(body.collection, "Collection", FIELD_LIMITS.collection);
        if (!collVal.ok) return jsonResponse({ error: collVal.error }, 400);

        let tagsMode = "keep";
        let tagsJson = "[]";
        if (Array.isArray(body.tags)) {
          tagsMode = "set";
          const clean = body.tags
            .slice(0, FIELD_LIMITS.tags)
            .map((t) => String(t || "").trim())
            .filter((t) => t && !/[\u0000-\u001f\u007f]/.test(t) && Buffer.byteLength(t, "utf8") <= FIELD_LIMITS.tagLength);
          tagsJson = JSON.stringify([...new Set(clean)]);
        }

        const normMetaType = body.itemType !== undefined ? normalizeItemType(body.itemType) : null;
        if (body.itemType !== undefined && !normMetaType) {
          return jsonResponse({ error: "Unsupported item category" }, 400);
        }
        const typeMode = normMetaType ? "set" : "keep";
        const typeVal = normMetaType || "login";

        const res = await callBridge("set-meta", [...vArg.args, metaMatch[1]], [
          favMode,
          archMode,
          trashMode,
          folderMode,
          folderMode === "set" ? folderVal.value : "",
          collMode,
          collMode === "set" ? collVal.value : "",
          tagsMode,
          tagsJson,
          typeMode,
          typeVal,
        ]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Failed to update entry state" }, bridgeErrorStatus(res.error));
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      const revealMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/reveal$/);
      if (revealMatch && req.method === "POST") {
        const entryId = revealMatch[1];
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { field?: string; vaultUuid?: unknown };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const rawField = String(body.field || "password");
        const allowed =
          ["password", "notes", "totpSpec", "totpUri", "all-edit"].includes(rawField) ||
          /^sec:(?:\d+:\d+|[0-9a-fA-F-]{8,64})$/.test(rawField) ||
          /^hist:\d+$/.test(rawField);
        const field = allowed ? rawField : "password";
        const res = await callBridge("reveal", [...vArg.args, entryId, field]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to reveal secret" },
            bridgeErrorStatus(res.error)
          );
        }
        if (field === "all-edit") {
          return jsonResponse(res);
        }
        return jsonResponse({ value: res.value ?? "", elapsedUs: res.elapsedUs || 0 });
      }

      const totpMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/totp$/);
      if (totpMatch && req.method === "GET") {
        const entryId = totpMatch[1];
        const vArg = extractVaultArgs(url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const args = url.searchParams.get("passive") === "1" ? [...vArg.args, entryId, "passive"] : [...vArg.args, entryId];
        const res = await callBridge("totp", args);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to generate TOTP" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({
          hasTotp: Boolean(res.hasTotp),
          totpCode: res.totpCode || "",
          totpRemainingSec: Number(res.totpRemainingSec || 0),
          totpPeriodSec: Number(res.totpPeriodSec || 30),
          totpDigits: Number(res.totpDigits || 6),
          elapsedUs: res.elapsedUs || 0,
        });
      }

      const copyMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/copy$/);
      if (copyMatch && req.method === "POST") {
        const entryId = copyMatch[1];
        const parsed = await readBoundedJson(req, MAX_SMALL_JSON);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.data as { field?: string; vaultUuid?: unknown };
        const vArg = extractVaultArgs(body.vaultUuid ?? url.searchParams.get("vaultUuid"));
        if (!vArg.ok) return jsonResponse({ error: vArg.error }, 400);
        const rawField = String(body.field || "password");
        const allowed =
          ["password", "username", "totp", "notes"].includes(rawField) ||
          /^sec:(?:\d+:\d+|[0-9a-fA-F-]{8,64})$/.test(rawField) ||
          /^hist:\d+$/.test(rawField);
        const field = allowed ? rawField : "password";
        const res = await callBridge("copy", [...vArg.args, entryId, field]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to copy" },
            bridgeErrorStatus(res.error)
          );
        }
        const label =
          field === "totp"
            ? "TOTP"
            : field === "username"
              ? "username"
              : field === "notes"
                ? "notes"
                : field.startsWith("sec:")
                  ? "field value"
                  : field.startsWith("hist:")
                    ? "historical password"
                    : "password";
        return jsonResponse({
          ok: true,
          remainingSec: Number(res.remainingSec || 0),
          elapsedUs: res.elapsedUs || 0,
          message: `Copied ${label} for entry #${entryId} to clipboard (30s auto-clear).`,
        });
      }

      return jsonResponse({ error: "Unknown API endpoint" }, 404);
    }

    return new Response("Not Found", { status: 404, headers: BASE_HEADERS });
  },
  websocket: {
    open(ws: ServerWebSocket<WsClientData>) {
      activeSockets.add(ws);
      ws.subscribe("vault-sync");
      activeTabs += 1;
      everHadTab = true;
      cancelIdleExit();
      ensureStatusWatcher();
    },
    message(ws: ServerWebSocket<WsClientData>, message: string | Buffer) {
      const byteLen = typeof message === "string" ? Buffer.byteLength(message, "utf8") : message.byteLength;
      if (byteLen > 1024) {
        ws.close(1009, "Message too large");
        return;
      }
      if (ws.data?.authKind === "cookie" && (!ws.data.sid || !isCookieValid(ws.data.sid, false))) {
        ws.close(4401, "Session expired");
      }
    },
    close(ws: ServerWebSocket<WsClientData>) {
      activeSockets.delete(ws);
      ws.unsubscribe("vault-sync");
      activeTabs = Math.max(0, activeTabs - 1);
      ensureStatusWatcher();
      if (activeTabs === 0) {
        scheduleIdleExit(cfg.idleExitSec, `all tabs closed (${cfg.idleExitSec}s grace)`);
      }
    },
  },
});

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    void shutdownNow(sig);
  });
}

console.log(`[lockfast-web] listening on http://127.0.0.1:${cfg.port}`);
