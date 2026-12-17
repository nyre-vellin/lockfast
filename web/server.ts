#!/usr/bin/env bun
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BRIDGE_BIN = path.resolve(import.meta.dirname, "lockfast-web-bridge");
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

const expectedCookieValue = crypto
  .createHmac("sha256", webToken)
  .update("lockfast-web-session-v1")
  .digest("hex");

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

function isAuthenticated(req: Request): boolean {
  const hdr = req.headers.get("x-lockfast-token") || "";
  if (hdr && timingSafeEqualStr(hdr, webToken)) return true;
  const cookie = getCookie(req, "lockfast_sid");
  return Boolean(cookie && timingSafeEqualStr(cookie, expectedCookieValue));
}

function validateApiOrigin(req: Request): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.get("origin");
  if (origin && !allowedOrigins.has(origin)) return false;
  if (req.headers.get("x-requested-with") !== "lockfast-web") return false;
  return true;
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
let bridgeQueue: Promise<unknown> = Promise.resolve();

function spawnWorker(): PersistentWorker {
  const proc = Bun.spawn([BRIDGE_BIN, "--serve"], {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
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
      worker = null;
    }
  });
  return w;
}

async function readWorkerLine(w: PersistentWorker, timeoutMs = 60000): Promise<string> {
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
    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("C11 bridge worker timed out")), remMs)
    );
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
    }
  }
}

function killWorker() {
  if (!worker) return;
  const w = worker;
  worker = null;
  w.dead = true;
  try {
    w.proc.stdin.end();
  } catch {}
  try {
    w.proc.kill();
  } catch {}
}

function runBridge(
  cmd: string,
  args: string[] = [],
  lines: string[] = [],
  timeoutMs = 60000
): Promise<BridgeResult> {
  for (const s of [cmd, ...args, ...lines]) {
    if (/[\u0000\r\n]/.test(s) || (s === cmd && /\t/.test(s))) {
      return Promise.resolve({ ok: false, error: "Invalid control character in bridge request" });
    }
  }

  const task = bridgeQueue.then(async (): Promise<BridgeResult> => {
    if (!worker || worker.dead) {
      worker = spawnWorker();
    }
    const w = worker;
    const frameParts = [`${cmd}\t${args.length}\t${lines.length}`, ...args, ...lines];
    const payload = `${frameParts.join("\n")}\n`;
    try {
      w.proc.stdin.write(payload);
      await w.proc.stdin.flush();
      const rawLine = await readWorkerLine(w, timeoutMs);
      return JSON.parse(rawLine) as BridgeResult;
    } catch (err) {
      killWorker();
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Bridge request failed",
      };
    }
  });
  bridgeQueue = task.catch(() => {});
  return task;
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

let activeTabs = 0;
let everHadTab = false;
let autoLockOnExit = true;
let shutdownTimer: ReturnType<typeof setTimeout> | null = null;
let serverRef: ReturnType<typeof Bun.serve> | null = null;
let shuttingDown = false;

async function shutdownNow(reason: string) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[lockfast-web] shutting down (${reason})`);
  if (autoLockOnExit) {
    try {
      await runBridge("lock");
    } catch {}
  }
  try {
    if (worker && !worker.dead) {
      await runBridge("quit", [], [], 2000);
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
      if (server.upgrade(req)) return undefined;
      return new Response("Upgrade failed", { status: 400, headers: BASE_HEADERS });
    }

    if (url.pathname === "/__webapp_ping" && req.method === "POST") {
      if (activeTabs <= 0) {
        scheduleIdleExit(cfg.idleExitSec, `ping idle (${cfg.idleExitSec}s)`);
      }
      return new Response("", { status: 204, headers: BASE_HEADERS });
    }

    if (url.pathname === "/__webapp_bye" && req.method === "POST") {
      if (!validateApiOrigin(req)) {
        return jsonResponse({ error: "Forbidden" }, 403);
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
    if (staticDef && req.method === "GET") {
      const fullPath = path.join(PUBLIC_DIR, staticDef.file);
      return new Response(Bun.file(fullPath), {
        headers: {
          ...BASE_HEADERS,
          "Content-Type": staticDef.type,
        },
      });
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
        return jsonResponse(
          { ok: true },
          200,
          {
            "Set-Cookie": `lockfast_sid=${expectedCookieValue}; HttpOnly; SameSite=Strict; Path=/`,
          }
        );
      }

      if (!isAuthenticated(req)) {
        return jsonResponse({ error: "Authentication required" }, 401);
      }

      if (url.pathname === "/api/status" && req.method === "GET") {
        const res = await runBridge("status");
        if (!res.ok) return jsonResponse({ error: res.error || "Status failed" }, 500);
        return jsonResponse({ ...res, autoLockOnExit });
      }

      if (url.pathname === "/api/settings" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { autoLockOnExit?: boolean };
        if (typeof body.autoLockOnExit === "boolean") {
          autoLockOnExit = body.autoLockOnExit;
        }
        return jsonResponse({ autoLockOnExit });
      }

      if (
        (url.pathname === "/api/unlock" || url.pathname === "/api/create") &&
        req.method === "POST"
      ) {
        const body = (await req.json().catch(() => ({}))) as { password?: unknown };
        const pw = validateField(body.password, "Master password", FIELD_LIMITS.password, true);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const cmd = url.pathname === "/api/create" ? "create" : "unlock";
        const authRes = await runBridge(cmd, [], [pw.value]);
        if (!authRes.ok) {
          return jsonResponse(
            { error: authRes.error || "Operation failed" },
            cmd === "unlock" ? 401 : 400
          );
        }
        const listRes = await runBridge("list");
        return jsonResponse({
          entries: listRes.ok ? listRes.entries || [] : [],
          elapsedUs: Number(authRes.elapsedUs || 0) + Number(listRes.elapsedUs || 0),
        });
      }

      if (url.pathname === "/api/lock" && req.method === "POST") {
        const res = await runBridge("lock");
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/clipboard/clear" && req.method === "POST") {
        const res = await runBridge("clear-clipboard");
        return jsonResponse({ ok: Boolean(res.ok), elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/entries" && req.method === "GET") {
        const q = url.searchParams.get("q") || "";
        const qCheck = validateField(q, "Search query", 255, false);
        if (!qCheck.ok) return jsonResponse({ error: qCheck.error }, 400);
        const args = qCheck.value.trim() ? [qCheck.value.trim()] : [];
        const res = await runBridge("list", args);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to list entries" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ entries: res.entries || [], elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/entries" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
        const title = validateField(body.title, "Title", FIELD_LIMITS.title, true);
        const username = validateField(body.username, "Username", FIELD_LIMITS.username);
        const entryUrl = validateField(body.url, "URL", FIELD_LIMITS.url);
        const folder = validateField(body.folder, "Folder", FIELD_LIMITS.folder);
        const collection = validateField(body.collection, "Collection", FIELD_LIMITS.collection);
        const password = validateField(body.password, "Password", FIELD_LIMITS.password);
        const notes = validateField(body.notes, "Notes", FIELD_LIMITS.notes);
        const totp = validateField(body.totp, "TOTP", FIELD_LIMITS.totp);

        for (const check of [title, username, entryUrl, folder, collection, password, notes, totp]) {
          if (!check.ok) return jsonResponse({ error: check.error }, 400);
        }

        const res = await runBridge("add", [], [
          title.value,
          username.value,
          entryUrl.value,
          folder.value,
          collection.value,
          password.value,
          notes.value,
          totp.value,
        ]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to save entry" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ id: res.id, elapsedUs: res.elapsedUs || 0 }, 201);
      }

      if (url.pathname === "/api/audit" && req.method === "GET") {
        const res = await runBridge("audit");
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Watchtower audit failed" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/totp-all" && req.method === "GET") {
        const res = await runBridge("totp-all");
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to load TOTP codes" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/generate" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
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
        const res = await runBridge("gen-rich", args);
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
        const body = (await req.json().catch(() => ({}))) as {
          currentPassword?: unknown;
          newPassword?: unknown;
        };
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
        const res = await runBridge("change-master", [], [curPw.value, newPw.value]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to change master password" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/keyslots" && req.method === "GET") {
        const res = await runBridge("keyslots");
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to read keyslots" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ keyslots: res.keyslots || [], elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/keyslots" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          threshold?: unknown;
          shares?: unknown;
          label?: unknown;
        };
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
        const res = await runBridge(
          "emergency-setup",
          [String(threshold), String(shares)],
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
        const res = await runBridge("emergency-revoke", [keyslotMatch[1]]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to revoke keyslot" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/emergency/rotate-dek" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { password?: unknown };
        const pw = validateField(body.password, "Current master password", FIELD_LIMITS.password, true);
        if (!pw.ok) return jsonResponse({ error: pw.error }, 400);
        const res = await runBridge("emergency-rotate-dek", [], [pw.value]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to rotate vault DEK" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
      }

      if (url.pathname === "/api/emergency/recover" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          shares?: unknown;
          newPassword?: unknown;
        };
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
        const res = await runBridge("emergency-recover", [], [
          String(cleanShares.length),
          ...cleanShares,
          newPw.value,
        ]);
        if (!res.ok) {
          return jsonResponse({ error: res.error || "Emergency recovery failed" }, 400);
        }
        return jsonResponse(res);
      }

      if (url.pathname === "/api/import" && req.method === "POST") {
        const form = await req.formData().catch(() => null);
        if (!form) return jsonResponse({ error: "Expected multipart form data" }, 400);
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

        const safeName =
          path.basename(file.name || "import.bin").replace(/[^a-zA-Z0-9._-]/g, "_") ||
          "import.bin";
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lf-web-imp-"));
        fs.chmodSync(tmpDir, 0o700);
        const tmpFile = path.join(tmpDir, safeName);
        try {
          const buf = Buffer.from(await file.arrayBuffer());
          fs.writeFileSync(tmpFile, buf, { mode: 0o600 });
          const res = await runBridge(
            "import",
            [formatRaw, tmpFile],
            pwCheck.value ? [pwCheck.value] : []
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
          wipeAndDeleteTempDir(tmpDir, tmpFile);
        }
      }

      if (url.pathname === "/api/export" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          format?: unknown;
          password?: unknown;
        };
        const format = String(body.format || "lockfast").trim();
        const fmtDef = EXPORT_FORMATS[format];
        if (!fmtDef) {
          return jsonResponse({ error: "Unsupported export format" }, 400);
        }
        const pwCheck =
          body.password != null && String(body.password) !== ""
            ? validateField(body.password, "Export passphrase", FIELD_LIMITS.password, false)
            : { ok: true as const, value: "" };
        if (!pwCheck.ok) return jsonResponse({ error: pwCheck.error }, 400);

        const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const filename = `lockfast-export-${format}-${stamp}.${fmtDef.ext}`;
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lf-web-exp-"));
        fs.chmodSync(tmpDir, 0o700);
        const tmpFile = path.join(tmpDir, filename);

        try {
          const res = await runBridge(
            "export",
            [format, tmpFile],
            pwCheck.value ? [pwCheck.value] : []
          );
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Export failed" },
              bridgeErrorStatus(res.error)
            );
          }
          const bytes = fs.readFileSync(tmpFile);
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
        } finally {
          wipeAndDeleteTempDir(tmpDir, tmpFile);
        }
      }

      const idMatch = url.pathname.match(/^\/api\/entries\/(\d+)$/);
      if (idMatch) {
        const entryId = idMatch[1];
        if (req.method === "GET") {
          const res = await runBridge("inspect", [entryId]);
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Entry not found" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse({ entry: res.entry, elapsedUs: res.elapsedUs || 0 });
        }

        if (req.method === "PUT") {
          const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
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

          for (const check of [
            title,
            username,
            entryUrl,
            folder,
            collection,
            newPass,
            notes,
            newTotp,
          ]) {
            if (!check.ok) return jsonResponse({ error: check.error }, 400);
          }

          const res = await runBridge("update", [entryId], [
            title.value,
            username.value,
            entryUrl.value,
            folder.value,
            collection.value,
            passMode,
            passMode === "set" ? newPass.value : "",
            notes.value,
            totpMode,
            totpMode === "set" ? newTotp.value : "",
          ]);
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Failed to update entry" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
        }

        if (req.method === "DELETE") {
          const res = await runBridge("delete", [entryId]);
          if (!res.ok) {
            return jsonResponse(
              { error: res.error || "Failed to delete entry" },
              bridgeErrorStatus(res.error)
            );
          }
          return jsonResponse({ ok: true, elapsedUs: res.elapsedUs || 0 });
        }
      }

      const revealMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/reveal$/);
      if (revealMatch && req.method === "POST") {
        const entryId = revealMatch[1];
        const body = (await req.json().catch(() => ({}))) as { field?: string };
        const field = ["password", "notes", "totpSpec"].includes(String(body.field))
          ? String(body.field)
          : "password";
        const res = await runBridge("reveal", [entryId, field]);
        if (!res.ok) {
          return jsonResponse(
            { error: res.error || "Failed to reveal secret" },
            bridgeErrorStatus(res.error)
          );
        }
        return jsonResponse({ value: res.value ?? "", elapsedUs: res.elapsedUs || 0 });
      }

      const totpMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/totp$/);
      if (totpMatch && req.method === "GET") {
        const entryId = totpMatch[1];
        const res = await runBridge("totp", [entryId]);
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
          elapsedUs: res.elapsedUs || 0,
        });
      }

      const copyMatch = url.pathname.match(/^\/api\/entries\/(\d+)\/copy$/);
      if (copyMatch && req.method === "POST") {
        const entryId = copyMatch[1];
        const body = (await req.json().catch(() => ({}))) as { field?: string };
        const field = ["password", "username", "totp", "notes"].includes(String(body.field))
          ? String(body.field)
          : "password";
        const res = await runBridge("copy", [entryId, field]);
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
    open() {
      activeTabs += 1;
      everHadTab = true;
      cancelIdleExit();
    },
    message() {},
    close() {
      activeTabs = Math.max(0, activeTabs - 1);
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
