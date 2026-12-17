import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import express, { type Request, type Response, type NextFunction } from "express";
import multer from "multer";
import { WebSocketServer } from "ws";
import { LockfastBridge, type BridgeResult } from "./bridge.js";

const PUBLIC_DIR = path.resolve(import.meta.dirname, "public");

const FIELD_LIMITS = {
  title: 127,
  username: 127,
  url: 255,
  folder: 127,
  collection: 255,
  password: 255,
  notes: 511,
  totp: 255,
  label: 63,
  share: 127,
} as const;

const IMPORT_FORMATS = new Set([
  "auto",
  "lockfast",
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
  "bitwarden-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "bitwarden-org-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "bitwarden-enc-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "bitwarden-org-enc-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "proton-json": { ext: "json", mime: "application/json; charset=utf-8" },
  "proton-zip": { ext: "zip", mime: "application/zip" },
  "proton-pgp": { ext: "pgp", mime: "application/pgp-encrypted" },
  "proton-pgp-zip": { ext: "zip", mime: "application/zip" },
};

const port = Number(process.env.PORT) || 3000;
const webToken = (process.env.LOCKFAST_WEB_TOKEN || "").trim();
const enforceToken = webToken.length >= 32;
const expectedCookieValue = enforceToken
  ? crypto.createHmac("sha256", webToken).update("lockfast-web-session-v1").digest("hex")
  : "";

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self' ws: wss:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");

const BASE_HEADERS: Record<string, string> = {
  "Content-Security-Policy": CSP,
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
  "Cache-Control": "no-store",
};

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function getCookie(req: Request, name: string): string {
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0 && part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return "";
}

function isAuthenticated(req: Request): boolean {
  if (!enforceToken) return true;
  const hdr = String(req.headers["x-lockfast-token"] || "");
  if (hdr && timingSafeEqualStr(hdr, webToken)) return true;
  const cookie = getCookie(req, "lockfast_sid");
  return Boolean(cookie && timingSafeEqualStr(cookie, expectedCookieValue));
}

function validateApiOrigin(req: Request): boolean {
  const origin = req.headers.origin;
  if (origin) {
    try {
      const parsed = new URL(origin);
      const reqHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
      if (reqHost && parsed.host !== reqHost) {
        return false;
      }
    } catch {
      return false;
    }
  }
  if (req.headers["x-requested-with"] !== "lockfast-web") return false;
  return true;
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
  if (/[\u0000-\u001f]/.test(value)) {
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

function bridgeErrorStatus(errMsg: string | undefined): number {
  const msg = (errMsg || "").toLowerCase();
  if (msg.includes("locked") || msg.includes("not initialized")) return 423;
  if (msg.includes("not found")) return 404;
  if (msg.includes("wrong master password") || msg.includes("incorrect")) return 401;
  return 400;
}

function wipeAndDeleteTempDir(dirPath: string, filePath?: string) {
  try {
    if (filePath && fs.existsSync(filePath)) {
      try {
        const st = fs.statSync(filePath);
        if (st.size > 0 && st.size <= 32 * 1024 * 1024) {
          const fd = fs.openSync(filePath, "r+");
          try {
            const zeros = Buffer.alloc(Math.min(st.size, 65536));
            let offset = 0;
            while (offset < st.size) {
              const chunk = Math.min(zeros.length, st.size - offset);
              fs.writeSync(fd, zeros, 0, chunk, offset);
              offset += chunk;
            }
          } finally {
            fs.closeSync(fd);
          }
        }
      } catch {}
      fs.unlinkSync(filePath);
    }
  } catch {}
  try {
    fs.rmSync(dirPath, { recursive: true, force: true });
  } catch {}
}

const bridge = new LockfastBridge();
let bridgeQueue: Promise<unknown> = Promise.resolve();
let autoLockOnExit = true;

function runBridge(
  cmd: string,
  args: string[] = [],
  lines: string[] = []
): Promise<BridgeResult> {
  for (const s of [cmd, ...args, ...lines]) {
    if (/[\u0000\r\n]/.test(s) || (s === cmd && /\t/.test(s))) {
      return Promise.resolve({ ok: false, error: "Invalid control character in bridge request" });
    }
  }
  const task = bridgeQueue.then(() => bridge.run(cmd, args, lines));
  bridgeQueue = task.catch(() => {});
  return task;
}

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));

app.use((_req: Request, res: Response, next: NextFunction) => {
  for (const [k, v] of Object.entries(BASE_HEADERS)) {
    res.setHeader(k, v);
  }
  next();
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 32 * 1024 * 1024 },
});

app.post("/__webapp_ping", (_req, res) => {
  res.status(204).end();
});

app.post("/__webapp_bye", (req, res) => {
  if (!validateApiOrigin(req)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }
  res.status(204).end();
});

const STATIC_FILES: Record<string, { file: string; type: string }> = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", type: "text/css; charset=utf-8" },
  "/theme-init.js": { file: "theme-init.js", type: "application/javascript; charset=utf-8" },
  "/app.js": { file: "app.js", type: "application/javascript; charset=utf-8" },
  "/icon.svg": { file: "icon.svg", type: "image/svg+xml" },
};

app.get(Object.keys(STATIC_FILES), (req, res) => {
  const staticDef = STATIC_FILES[req.path];
  if (!staticDef) {
    res.status(404).send("Not Found");
    return;
  }
  const fullPath = path.join(PUBLIC_DIR, staticDef.file);
  res.setHeader("Content-Type", staticDef.type);
  res.sendFile(fullPath);
});

app.use("/api", (req, res, next) => {
  if (!validateApiOrigin(req)) {
    res.status(403).json({ error: "Cross-origin or missing custom header rejected" });
    return;
  }
  if (req.path === "/auth" && req.method === "POST") {
    next();
    return;
  }
  if (!isAuthenticated(req)) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }
  next();
});

app.post("/api/auth", (req, res) => {
  if (!enforceToken) {
    res.json({ ok: true });
    return;
  }
  const hdr = String(req.headers["x-lockfast-token"] || "");
  if (!hdr || !timingSafeEqualStr(hdr, webToken)) {
    res.status(401).json({ error: "Invalid local access token" });
    return;
  }
  res.setHeader(
    "Set-Cookie",
    `lockfast_sid=${expectedCookieValue}; HttpOnly; SameSite=Strict; Path=/`
  );
  res.json({ ok: true });
});

app.get("/api/status", async (_req, res) => {
  const result = await runBridge("status");
  if (!result.ok) {
    res.status(500).json({ error: result.error || "Status failed" });
    return;
  }
  res.json({ ...result, autoLockOnExit });
});

app.post("/api/settings", (req, res) => {
  const body = (req.body || {}) as { autoLockOnExit?: boolean };
  if (typeof body.autoLockOnExit === "boolean") {
    autoLockOnExit = body.autoLockOnExit;
  }
  res.json({ autoLockOnExit });
});

app.post(["/api/unlock", "/api/create"], async (req, res) => {
  const body = (req.body || {}) as { password?: unknown };
  const pw = validateField(body.password, "Master password", FIELD_LIMITS.password, true);
  if (!pw.ok) {
    res.status(400).json({ error: pw.error });
    return;
  }
  const cmd = req.path === "/api/create" ? "create" : "unlock";
  const authRes = await runBridge(cmd, [], [pw.value]);
  if (!authRes.ok) {
    res
      .status(cmd === "unlock" ? 401 : 400)
      .json({ error: authRes.error || "Operation failed" });
    return;
  }
  const listRes = await runBridge("list");
  res.json({
    entries: listRes.ok ? listRes.entries || [] : [],
    elapsedUs: Number(authRes.elapsedUs || 0) + Number(listRes.elapsedUs || 0),
  });
});

app.post("/api/lock", async (_req, res) => {
  const result = await runBridge("lock");
  res.json({ ok: true, elapsedUs: result.elapsedUs || 0 });
});

app.post("/api/clipboard/clear", async (_req, res) => {
  const result = await runBridge("clear-clipboard");
  res.json({ ok: Boolean(result.ok), elapsedUs: result.elapsedUs || 0 });
});

app.get("/api/entries", async (req, res) => {
  const q = String(req.query.q || "");
  const qCheck = validateField(q, "Search query", 255, false);
  if (!qCheck.ok) {
    res.status(400).json({ error: qCheck.error });
    return;
  }
  const args = qCheck.value.trim() ? [qCheck.value.trim()] : [];
  const result = await runBridge("list", args);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to list entries" });
    return;
  }
  res.json({ entries: result.entries || [], elapsedUs: result.elapsedUs || 0 });
});

app.post("/api/entries", async (req, res) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const title = validateField(body.title, "Title", FIELD_LIMITS.title, true);
  const username = validateField(body.username, "Username", FIELD_LIMITS.username);
  const entryUrl = validateField(body.url, "URL", FIELD_LIMITS.url);
  const folder = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
  const collection = validateField(body.collection, "Collection", FIELD_LIMITS.collection);
  const password = validateField(body.password, "Password", FIELD_LIMITS.password);
  const notes = validateField(body.notes, "Notes", FIELD_LIMITS.notes);
  const totp = validateField(body.totp, "TOTP", FIELD_LIMITS.totp);

  for (const check of [title, username, entryUrl, folder, collection, password, notes, totp]) {
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
  }

  const result = await runBridge("add", [], [
    (title as { ok: true; value: string }).value,
    (username as { ok: true; value: string }).value,
    (entryUrl as { ok: true; value: string }).value,
    (folder as { ok: true; value: string }).value,
    (collection as { ok: true; value: string }).value,
    (password as { ok: true; value: string }).value,
    (notes as { ok: true; value: string }).value,
    (totp as { ok: true; value: string }).value,
  ]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to save entry" });
    return;
  }
  res.status(201).json({ id: result.id, elapsedUs: result.elapsedUs || 0 });
});

app.get("/api/audit", async (_req, res) => {
  const result = await runBridge("audit");
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Watchtower audit failed" });
    return;
  }
  res.json(result);
});

app.get("/api/totp-all", async (_req, res) => {
  const result = await runBridge("totp-all");
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to load TOTP codes" });
    return;
  }
  res.json(result);
});

app.post("/api/generate", async (req, res) => {
  const body = (req.body || {}) as {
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
  const mode = body.mode === "passphrase" || body.mode === "pin" ? body.mode : "password";
  const copy = body.copy === true;

  let num = 24;
  let flags = "";
  let sep = "-";
  if (mode === "passphrase") {
    num = Number(body.words ?? 5);
    if (!Number.isInteger(num) || num < 3 || num > 10) {
      res.status(400).json({ error: "Word count must be between 3 and 10" });
      return;
    }
    if (body.capitalize !== false) flags += "c";
    if (body.includeNumber) flags += "n";
    if (!flags) flags = "-";
    const rawSep = String(body.separator ?? "-");
    sep = ["-", "_", ".", " "].includes(rawSep) ? rawSep : "-";
  } else if (mode === "pin") {
    num = Number(body.length ?? 6);
    if (!Number.isInteger(num) || num < 4 || num > 16) {
      res.status(400).json({ error: "PIN length must be between 4 and 16" });
      return;
    }
    flags = "d";
  } else {
    num = Number(body.length ?? 24);
    if (!Number.isInteger(num) || num < 8 || num > 128) {
      res.status(400).json({ error: "Length must be between 8 and 128" });
      return;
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
  const result = await runBridge("gen-rich", args);
  if (!result.ok) {
    res.status(500).json({ error: result.error || "Password generation failed" });
    return;
  }
  res.json({
    ok: true,
    mode,
    password: copy ? undefined : result.password,
    clipboardValue: copy ? result.clipboardValue : undefined,
    entropyBits: result.entropyBits,
    strengthScore: result.strengthScore,
    strengthTier: result.strengthTier,
    elapsedUs: result.elapsedUs || 0,
    message: copy
      ? `Copied generated ${mode} to clipboard (30s auto-clear).`
      : `Generated ${mode}.`,
  });
});

app.post("/api/change-master", async (req, res) => {
  const body = (req.body || {}) as {
    currentPassword?: unknown;
    newPassword?: unknown;
  };
  const curPw = validateField(body.currentPassword, "Current password", FIELD_LIMITS.password, true);
  const newPw = validateField(body.newPassword, "New password", FIELD_LIMITS.password, true);
  if (!curPw.ok) {
    res.status(400).json({ error: curPw.error });
    return;
  }
  if (!newPw.ok) {
    res.status(400).json({ error: newPw.error });
    return;
  }
  if (newPw.value.length < 8) {
    res.status(400).json({ error: "New master password must be at least 8 characters" });
    return;
  }
  const result = await runBridge("change-master", [], [curPw.value, newPw.value]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to change master password" });
    return;
  }
  res.json({ ok: true, elapsedUs: result.elapsedUs || 0 });
});

app.get("/api/keyslots", async (_req, res) => {
  const result = await runBridge("keyslots");
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to read keyslots" });
    return;
  }
  res.json({ keyslots: result.keyslots || [], elapsedUs: result.elapsedUs || 0 });
});

app.post("/api/keyslots", async (req, res) => {
  const body = (req.body || {}) as {
    threshold?: unknown;
    shares?: unknown;
    label?: unknown;
  };
  const threshold = Number(body.threshold ?? 2);
  const shares = Number(body.shares ?? 3);
  const label = validateField(body.label, "Label", FIELD_LIMITS.label, false);
  if (!label.ok) {
    res.status(400).json({ error: label.error });
    return;
  }
  const valid =
    Number.isInteger(threshold) &&
    Number.isInteger(shares) &&
    ((threshold === 1 && shares === 1) ||
      (threshold >= 2 && threshold <= shares && shares <= 16));
  if (!valid) {
    res.status(400).json({ error: "Scheme must be 1-of-1 or M-of-N (2 <= M <= N <= 16)" });
    return;
  }
  const result = await runBridge(
    "emergency-setup",
    [String(threshold), String(shares)],
    [label.value.trim()]
  );
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to create recovery keyslot" });
    return;
  }
  res.status(201).json(result);
});

app.delete("/api/keyslots/:id", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid keyslot ID" });
    return;
  }
  const result = await runBridge("emergency-revoke", [req.params.id]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to revoke keyslot" });
    return;
  }
  res.json({ ok: true, elapsedUs: result.elapsedUs || 0 });
});

app.post("/api/emergency/rotate-dek", async (req, res) => {
  const body = (req.body || {}) as { password?: unknown };
  const pw = validateField(body.password, "Current master password", FIELD_LIMITS.password, true);
  if (!pw.ok) {
    res.status(400).json({ error: pw.error });
    return;
  }
  const result = await runBridge("emergency-rotate-dek", [], [pw.value]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to rotate vault DEK" });
    return;
  }
  res.json({ ok: true, elapsedUs: result.elapsedUs || 0 });
});

app.post("/api/emergency/recover", async (req, res) => {
  const body = (req.body || {}) as {
    shares?: unknown;
    newPassword?: unknown;
  };
  const rawShares = Array.isArray(body.shares) ? body.shares : [];
  if (rawShares.length < 1 || rawShares.length > 16) {
    res.status(400).json({ error: "Provide 1 recovery key or 2..16 Shamir shares" });
    return;
  }
  const cleanShares: string[] = [];
  for (const s of rawShares) {
    const check = validateField(s, "Recovery share", FIELD_LIMITS.share, true);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    cleanShares.push(check.value.trim());
  }
  const newPw = validateField(body.newPassword, "New master password", FIELD_LIMITS.password, true);
  if (!newPw.ok) {
    res.status(400).json({ error: newPw.error });
    return;
  }
  if (newPw.value.length < 8) {
    res.status(400).json({ error: "New master password must be at least 8 characters" });
    return;
  }
  const result = await runBridge("emergency-recover", [], [
    String(cleanShares.length),
    ...cleanShares,
    newPw.value,
  ]);
  if (!result.ok) {
    res.status(400).json({ error: result.error || "Emergency recovery failed" });
    return;
  }
  res.json(result);
});

app.post("/api/import", upload.single("file"), async (req, res) => {
  const file = req.file;
  if (!file || file.size <= 0) {
    res.status(400).json({ error: "Missing or empty file upload" });
    return;
  }
  const body = (req.body || {}) as { format?: string; password?: string };
  const formatRaw = String(body.format || "auto").trim();
  if (!IMPORT_FORMATS.has(formatRaw)) {
    res.status(400).json({ error: "Unsupported import format" });
    return;
  }
  const pwRaw = body.password;
  const pwCheck =
    pwRaw != null && String(pwRaw) !== ""
      ? validateField(pwRaw, "Import passphrase", FIELD_LIMITS.password, false)
      : { ok: true as const, value: "" };
  if (!pwCheck.ok) {
    res.status(400).json({ error: pwCheck.error });
    return;
  }

  const safeName =
    path.basename(file.originalname || "import.bin").replace(/[^a-zA-Z0-9._-]/g, "_") ||
    "import.bin";
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lf-web-imp-"));
  fs.chmodSync(tmpDir, 0o700);
  const tmpFile = path.join(tmpDir, safeName);
  try {
    fs.writeFileSync(tmpFile, file.buffer, { mode: 0o600 });
    const result = await runBridge(
      "import",
      [formatRaw, tmpFile],
      pwCheck.value ? [pwCheck.value] : []
    );
    if (!result.ok) {
      if (result.needsPassword) {
        res.status(400).json(result);
        return;
      }
      res
        .status(bridgeErrorStatus(result.error))
        .json({ error: result.error || "Import failed" });
      return;
    }
    res.json(result);
  } finally {
    wipeAndDeleteTempDir(tmpDir, tmpFile);
  }
});

app.post("/api/export", async (req, res) => {
  const body = (req.body || {}) as { format?: unknown; password?: unknown };
  const format = String(body.format || "lockfast").trim();
  const fmtDef = EXPORT_FORMATS[format];
  if (!fmtDef) {
    res.status(400).json({ error: "Unsupported export format" });
    return;
  }
  const pwCheck =
    body.password != null && String(body.password) !== ""
      ? validateField(body.password, "Export passphrase", FIELD_LIMITS.password, false)
      : { ok: true as const, value: "" };
  if (!pwCheck.ok) {
    res.status(400).json({ error: pwCheck.error });
    return;
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const filename = `lockfast-export-${format}-${stamp}.${fmtDef.ext}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lf-web-exp-"));
  fs.chmodSync(tmpDir, 0o700);
  const tmpFile = path.join(tmpDir, filename);

  try {
    const result = await runBridge(
      "export",
      [format, tmpFile],
      pwCheck.value ? [pwCheck.value] : []
    );
    if (!result.ok) {
      res
        .status(bridgeErrorStatus(result.error))
        .json({ error: result.error || "Export failed" });
      return;
    }
    const bytes = fs.readFileSync(tmpFile);
    res.status(200);
    res.setHeader("Content-Type", fmtDef.mime);
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("X-Lockfast-Exported", String(result.exported || 0));
    res.setHeader("X-Lockfast-Elapsed-Us", String(result.elapsedUs || 0));
    res.send(bytes);
  } finally {
    wipeAndDeleteTempDir(tmpDir, tmpFile);
  }
});

app.get("/api/entries/:id", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid entry ID" });
    return;
  }
  const result = await runBridge("inspect", [req.params.id]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Entry not found" });
    return;
  }
  res.json({ entry: result.entry, elapsedUs: result.elapsedUs || 0 });
});

app.put("/api/entries/:id", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid entry ID" });
    return;
  }
  const body = (req.body || {}) as Record<string, unknown>;
  const title = validateField(body.title, "Title", FIELD_LIMITS.title, true);
  const username = validateField(body.username, "Username", FIELD_LIMITS.username);
  const entryUrl = validateField(body.url, "URL", FIELD_LIMITS.url);
  const folder = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
  const collection = validateField(body.collection, "Collection", FIELD_LIMITS.collection);
  const passModeRaw = String(body.passwordMode || "keep");
  const passMode = ["keep", "set", "clear"].includes(passModeRaw) ? passModeRaw : "keep";
  const newPass = validateField(body.password, "Password", FIELD_LIMITS.password);
  const notes = validateField(body.notes, "Notes", FIELD_LIMITS.notes);
  const totpModeRaw = String(body.totpMode || "keep");
  const totpMode = ["keep", "set", "clear"].includes(totpModeRaw) ? totpModeRaw : "keep";
  const newTotp = validateField(body.totp, "TOTP", FIELD_LIMITS.totp);

  for (const check of [title, username, entryUrl, folder, collection, newPass, notes, newTotp]) {
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
  }

  const result = await runBridge("update", [req.params.id], [
    (title as { ok: true; value: string }).value,
    (username as { ok: true; value: string }).value,
    (entryUrl as { ok: true; value: string }).value,
    (folder as { ok: true; value: string }).value,
    (collection as { ok: true; value: string }).value,
    passMode,
    passMode === "set" ? (newPass as { ok: true; value: string }).value : "",
    (notes as { ok: true; value: string }).value,
    totpMode,
    totpMode === "set" ? (newTotp as { ok: true; value: string }).value : "",
  ]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to update entry" });
    return;
  }
  res.json({ ok: true, elapsedUs: result.elapsedUs || 0 });
});

app.delete("/api/entries/:id", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid entry ID" });
    return;
  }
  const result = await runBridge("delete", [req.params.id]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to delete entry" });
    return;
  }
  res.json({ ok: true, elapsedUs: result.elapsedUs || 0 });
});

app.post("/api/entries/:id/reveal", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid entry ID" });
    return;
  }
  const body = (req.body || {}) as { field?: string };
  const field = ["password", "notes", "totpSpec"].includes(String(body.field))
    ? String(body.field)
    : "password";
  const result = await runBridge("reveal", [req.params.id, field]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to reveal secret" });
    return;
  }
  res.json({ value: result.value ?? "", elapsedUs: result.elapsedUs || 0 });
});

app.get("/api/entries/:id/totp", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid entry ID" });
    return;
  }
  const result = await runBridge("totp", [req.params.id]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to generate TOTP" });
    return;
  }
  res.json({
    hasTotp: Boolean(result.hasTotp),
    totpCode: result.totpCode || "",
    totpRemainingSec: Number(result.totpRemainingSec || 0),
    elapsedUs: result.elapsedUs || 0,
  });
});

app.post("/api/entries/:id/copy", async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    res.status(400).json({ error: "Invalid entry ID" });
    return;
  }
  const body = (req.body || {}) as { field?: string };
  const field = ["password", "username", "totp", "notes"].includes(String(body.field))
    ? String(body.field)
    : "password";
  const result = await runBridge("copy", [req.params.id, field]);
  if (!result.ok) {
    res
      .status(bridgeErrorStatus(result.error))
      .json({ error: result.error || "Failed to copy" });
    return;
  }
  const label =
    field === "totp"
      ? "TOTP"
      : field === "username"
        ? "username"
        : field === "notes"
          ? "notes"
          : "password";
  res.json({
    ok: true,
    remainingSec: Number(result.remainingSec || 0),
    clipboardValue: result.clipboardValue,
    elapsedUs: result.elapsedUs || 0,
    message: `Copied ${label} for entry #${req.params.id} to clipboard (30s auto-clear).`,
  });
});

app.use("/api", (_req, res) => {
  res.status(404).json({ error: "Unknown API endpoint" });
});

app.use((_req, res) => {
  res.status(404).send("Not Found");
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/__webapp_ws" });

wss.on("connection", (ws) => {
  ws.on("error", () => {});
});

server.listen(port, "0.0.0.0", () => {
  console.log(`[lockfast-web] listening on http://0.0.0.0:${port}`);
});
