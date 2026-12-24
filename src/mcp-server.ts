// MCP adapter — typed, permissioned inspect-act-verify surface.
//
// Credential rule (premium #1): the passphrase and the vault bearer token
// never travel as ordinary MCP tool arguments or results, so they never
// enter the model/tool transcript. `unlock({handle})` obtains the
// passphrase out-of-band, in priority order:
//   1. MCP URL-mode elicitation (when the client declares it): the user
//      enters the passphrase on a one-time loopback broker page served by
//      this process. Form-mode elicitation is never used for passphrases.
//   2. Local unlock broker socket: the tool returns an
//      `awaiting_local_unlock` instruction; the user runs
//      `withme mcp-unlock --socket <path> --handle <handle>` in their own
//      terminal and types the passphrase there (hidden prompt). It reaches
//      this process over a 0600 Unix socket / named pipe only.
// The resulting vault token is held server-side, bound to this MCP
// connection (per handle), and is never returned to the client. Tools
// select a session by `handle` (or implicitly when exactly one identity
// is unlocked). `lock` discards the server-side session.
//
// Legacy compatibility: `passphrase` / `token` tool arguments still work
// ONLY when the operator explicitly opts in
// (WITHME_MCP_ALLOW_LEGACY_CREDENTIALS=1 or --allow-legacy-credentials).
// That path exposes credentials to the transcript — see docs/MCP.md.
// Unlock attempts are rate-limited with exponential lockout either way.
//
// Recognition is NOT exposed as a tool. Nothing here unlocks without
// handle + passphrase; biometric approval remains an additional factor
// in the hey-it's-me flow and can never substitute for the passphrase.
//
// Usage: node dist/src/mcp-server.js --path <vault.db>
//    or: node dist/src/cli.js mcp --path <vault.db>
import { createInterface } from "node:readline";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createNetServer, type Server as NetServer, type Socket } from "node:net";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryPackage } from "./api";
import type { MemoryType } from "./types";

const HANDLE = { type: "string", description: "Unlocked identity handle (session is bound to this MCP connection; no token needed)." };
const LEGACY_TOKEN = { type: "string", description: "DEPRECATED legacy bearer token. Rejected unless the operator enabled legacy credential arguments." };

export const MCP_TOOLS = [
  {
    name: "list_identities",
    description: "List the identities (handle + display name) in this withME vault. No values are returned.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "unlock",
    description: "Unlock an identity by handle. The passphrase is collected out-of-band (MCP URL elicitation to a one-time local broker page, or a local terminal broker) and never passes through tool arguments or the transcript. The session stays server-side, bound to this connection; no token is returned. Recognition/biometric alone can never substitute for the passphrase.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        handle: { type: "string" },
        passphrase: { type: "string", description: "DEPRECATED legacy argument. Rejected unless the operator explicitly enabled legacy credential arguments; exposes the passphrase to the transcript." },
      },
      required: ["handle"],
      additionalProperties: false,
    },
  },
  {
    name: "remember",
    description: "Remember a memory for the unlocked identity (session-bound; pass handle if several identities are unlocked).",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        handle: HANDLE, token: LEGACY_TOKEN,
        type: { type: "string", enum: ["fact", "preference", "commitment", "correction"] },
        key: { type: "string" }, value: {}, source: { type: "string" },
      },
      required: ["type", "key", "value", "source"],
      additionalProperties: false,
    },
  },
  {
    name: "recall",
    description: "Recall memories for the unlocked identity (deterministic, explainable scoring).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: { handle: HANDLE, token: LEGACY_TOKEN, text: { type: "string" }, key: { type: "string" }, limit: { type: "number" } },
      additionalProperties: false,
    },
  },
  {
    name: "lock",
    description: "Lock the session-bound identity (or the only unlocked identity), discarding its in-memory keys.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { handle: HANDLE, token: LEGACY_TOKEN }, additionalProperties: false },
  },
  {
    name: "share_memory",
    description: "Share one memory with a named grantee. Requires owner + grantee sessions unlocked on this connection and explicit consent:true. No consent, no share.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: { type: "object", properties: { ownerHandle: HANDLE, granteeHandle: { type: "string" }, ownerToken: LEGACY_TOKEN, granteeToken: LEGACY_TOKEN, type: { type: "string", enum: ["fact", "preference", "commitment", "correction"] }, key: { type: "string" }, consent: { type: "boolean", enum: [true] }, consentDetail: { type: "string" } }, required: ["type", "key", "granteeHandle", "consent"], additionalProperties: false },
  },
  {
    name: "list_shares",
    description: "Inspect consent shares granted by the unlocked owner (inspect step).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { handle: HANDLE, token: LEGACY_TOKEN }, additionalProperties: false },
  },
  {
    name: "list_shared_with_me",
    description: "Inspect consent shares granted to the unlocked grantee.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { handle: HANDLE, token: LEGACY_TOKEN }, additionalProperties: false },
  },
  {
    name: "get_shared_memory",
    description: "Verify/read a shared memory as grantee. Returns null after revocation.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { handle: HANDLE, token: LEGACY_TOKEN, shareId: { type: "string" } }, required: ["shareId"], additionalProperties: false },
  },
  {
    name: "revoke_share",
    description: "Revoke a consent share as owner. Deletes grantee mirror; auditable.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { handle: HANDLE, token: LEGACY_TOKEN, shareId: { type: "string" } }, required: ["shareId"], additionalProperties: false },
  },
  {
    name: "verify_revocation",
    description: "Verify revocation: share record is revoked and grantee can no longer read it.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { ownerHandle: HANDLE, granteeHandle: HANDLE, ownerToken: LEGACY_TOKEN, granteeToken: LEGACY_TOKEN, shareId: { type: "string" } }, required: ["shareId"], additionalProperties: false },
  },
] as const;

/** Per-handle unlock rate limiting with exponential lockout. */
export class UnlockRateLimiter {
  private failures = new Map<string, number[]>();
  private lockoutUntil = new Map<string, number>();
  private lockouts = new Map<string, number>();
  constructor(
    private readonly now: () => number = Date.now,
    private readonly maxFailures = 5,
    private readonly windowMs = 10 * 60_000,
    private readonly baseLockoutMs = 30_000,
    private readonly maxLockoutMs = 15 * 60_000,
  ) {}
  /** Throws with retry delay when the handle is locked out. */
  check(handle: string): void {
    const until = this.lockoutUntil.get(handle) ?? 0;
    const t = this.now();
    if (until > t) {
      throw new Error(`unlock temporarily locked for ${handle} after repeated failures — retry in ${Math.ceil((until - t) / 1000)}s`);
    }
  }
  recordFailure(handle: string): void {
    const t = this.now();
    const recent = (this.failures.get(handle) ?? []).filter((x) => t - x < this.windowMs);
    recent.push(t);
    this.failures.set(handle, recent);
    if (recent.length >= this.maxFailures) {
      const n = (this.lockouts.get(handle) ?? 0) + 1;
      this.lockouts.set(handle, n);
      const delay = Math.min(this.maxLockoutMs, this.baseLockoutMs * 2 ** (n - 1));
      this.lockoutUntil.set(handle, t + delay);
      this.failures.set(handle, []);
    }
  }
  recordSuccess(handle: string): void {
    this.failures.delete(handle);
    this.lockoutUntil.delete(handle);
    this.lockouts.delete(handle);
  }
}

export interface McpServerOptions {
  /** Accept passphrase/token tool arguments (transcript exposure). Default: env WITHME_MCP_ALLOW_LEGACY_CREDENTIALS=1. */
  allowLegacyCredentialArgs?: boolean;
  /** Server-side passphrase source for embeddings/tests; never a tool argument. */
  requestPassphrase?: (handle: string) => Promise<string | null>;
  /** Send a JSON-RPC request to the MCP client (elicitation). Wired by runMcpServer. */
  sendClientRequest?: (method: string, params: Record<string, unknown>) => Promise<unknown>;
  /** How long an out-of-band unlock broker stays open. Default 120s. */
  unlockBrokerTimeoutMs?: number;
  now?: () => number;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: unknown;
}

interface Session { token: string; identityId: string; expiresAt: string }

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string));
}

/**
 * One-time loopback unlock broker page for MCP URL-mode elicitation.
 * The passphrase is POSTed by the user's browser straight to this
 * process; it never enters the MCP transcript. Nonce is single-purpose,
 * attempts are capped, the server closes on success/expiry.
 */
export function startHttpUnlockBroker(opts: {
  handle: string;
  timeoutMs: number;
  attempt: (passphrase: string) => { ok: true } | { ok: false; message: string };
}): Promise<{ url: string; done: Promise<boolean>; close: () => void }> {
  const nonce = randomBytes(24).toString("base64url");
  const nonceBuf = Buffer.from(nonce);
  let attempts = 0;
  let settled = false;
  let resolveDone: (v: boolean) => void = () => undefined;
  const done = new Promise<boolean>((r) => { resolveDone = r; });
  const server = createHttpServer((req: IncomingMessage, res: ServerResponse) => {
    const send = (code: number, body: string) => {
      res.writeHead(code, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
        "X-Content-Type-Options": "nosniff",
      });
      res.end(body);
    };
    const page = (msg: string) => `<!doctype html><title>withME unlock</title><body style="font-family:system-ui;max-width:24rem;margin:4rem auto"><h1>Unlock withME</h1><p>${escapeHtml(msg)}</p><form method="post" autocomplete="off"><label>Passphrase for <b>${escapeHtml(opts.handle)}</b><br><input type="password" name="passphrase" autocomplete="current-password" required autofocus style="width:100%"></label><br><br><button type="submit">Unlock</button></form><p><small>Local only. Your passphrase goes to the withME process on this machine — never to the AI or its transcript. Biometric approval, when enrolled, is an additional factor and never replaces this passphrase.</small></p></body>`;
    const host = req.headers.host ?? "";
    if (!/^127\.0\.0\.1:\d+$/.test(host)) return send(403, page("Forbidden host."));
    const path = (req.url ?? "").split("?")[0] ?? "";
    const given = Buffer.from(path.replace(/^\/unlock\//, ""));
    if (!path.startsWith("/unlock/") || given.length !== nonceBuf.length || !timingSafeEqual(given, nonceBuf)) {
      return send(404, page("This unlock link is invalid or expired."));
    }
    if (req.method === "GET") return send(200, page("Enter your passphrase to unlock this MCP session."));
    if (req.method !== "POST") return send(405, page("Method not allowed."));
    let body = "";
    req.on("data", (chunk: Buffer) => { body += chunk.toString("utf8"); if (body.length > 8192) req.destroy(); });
    req.on("end", () => {
      if (settled) return send(410, page("This unlock link has already been used."));
      attempts += 1;
      const passphrase = new URLSearchParams(body).get("passphrase") ?? "";
      const result = passphrase ? opts.attempt(passphrase) : { ok: false as const, message: "Passphrase required." };
      if (result.ok) {
        settled = true;
        send(200, `<!doctype html><title>withME unlocked</title><body style="font-family:system-ui;max-width:24rem;margin:4rem auto"><h1>Unlocked</h1><p>Session bound to your MCP connection. You can close this tab.</p></body>`);
        resolveDone(true);
        setTimeout(close, 50).unref?.();
      } else if (attempts >= 5) {
        settled = true;
        send(429, page("Too many attempts. This unlock link is closed; ask the assistant to unlock again."));
        resolveDone(false);
        setTimeout(close, 50).unref?.();
      } else {
        send(401, page(result.message));
      }
    });
  });
  const timer = setTimeout(() => { if (!settled) { settled = true; resolveDone(false); } close(); }, opts.timeoutMs);
  timer.unref?.();
  function close(): void {
    clearTimeout(timer);
    try { server.close(); } catch { /* already closed */ }
  }
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ url: `http://127.0.0.1:${port}/unlock/${nonce}`, done, close });
    });
  });
}

/**
 * Local socket unlock broker fallback for clients without URL
 * elicitation. The user types the passphrase into `withme mcp-unlock`
 * in their own terminal; it arrives over a private socket only.
 */
export function startSocketUnlockBroker(opts: {
  handle: string;
  timeoutMs: number;
  attempt: (passphrase: string) => { ok: true } | { ok: false; message: string };
}): Promise<{ socketPath: string; command: string; done: Promise<boolean>; close: () => void }> {
  const isWindows = process.platform === "win32";
  const dir = isWindows ? null : mkdtempSync(join(tmpdir(), "withme-unlock-"));
  if (dir) { try { chmodSync(dir, 0o700); } catch { /* best effort */ } }
  const socketPath = isWindows
    ? `\\\\.\\pipe\\withme-unlock-${process.pid}-${randomBytes(8).toString("hex")}`
    : join(dir as string, "unlock.sock");
  let attempts = 0;
  let settled = false;
  let resolveDone: (v: boolean) => void = () => undefined;
  const done = new Promise<boolean>((r) => { resolveDone = r; });
  const server: NetServer = createNetServer((socket: Socket) => {
    let buf = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      buf += chunk;
      if (buf.length > 8192) { socket.destroy(); return; }
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      const line = buf.slice(0, nl);
      buf = "";
      let parsed: { handle?: unknown; passphrase?: unknown } = {};
      try { parsed = JSON.parse(line) as typeof parsed; } catch { /* handled below */ }
      if (settled || parsed.handle !== opts.handle || typeof parsed.passphrase !== "string" || !parsed.passphrase) {
        socket.end(`${JSON.stringify({ ok: false, message: "invalid unlock request" })}\n`);
        return;
      }
      attempts += 1;
      const result = opts.attempt(parsed.passphrase);
      socket.end(`${JSON.stringify(result.ok ? { ok: true } : { ok: false, message: result.message })}\n`);
      if (result.ok) { settled = true; resolveDone(true); setTimeout(close, 50).unref?.(); }
      else if (attempts >= 5) { settled = true; resolveDone(false); setTimeout(close, 50).unref?.(); }
    });
  });
  const timer = setTimeout(() => { if (!settled) { settled = true; resolveDone(false); } close(); }, opts.timeoutMs);
  timer.unref?.();
  function close(): void {
    clearTimeout(timer);
    try { server.close(); } catch { /* already closed */ }
    if (dir) { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } }
  }
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      if (!isWindows) { try { chmodSync(socketPath, 0o600); } catch { /* best effort */ } }
      resolve({
        socketPath,
        command: `withme mcp-unlock --socket ${socketPath} --handle ${opts.handle}`,
        done, close,
      });
    });
  });
}

export function createMcpServer(pkg: MemoryPackage, options: McpServerOptions = {}): {
  handle: (msg: JsonRpcRequest) => Promise<Record<string, unknown> | null>;
  close: () => void;
} {
  const allowLegacy = options.allowLegacyCredentialArgs
    ?? process.env.WITHME_MCP_ALLOW_LEGACY_CREDENTIALS === "1";
  const brokerTimeoutMs = options.unlockBrokerTimeoutMs ?? 120_000;
  const limiter = new UnlockRateLimiter(options.now);
  const sessions = new Map<string, Session>();
  const closers = new Set<() => void>();
  let clientCapabilities: Record<string, unknown> = {};
  const TOOL_NAMES = new Set<string>(MCP_TOOLS.map((t) => t.name));

  function str(args: Record<string, unknown>, k: string): string {
    const v = args[k];
    if (typeof v !== "string" || !v.trim()) throw new Error(`invalid argument: ${k} must be a non-empty string`);
    return v;
  }
  function optStr(args: Record<string, unknown>, k: string): string | undefined {
    const v = args[k];
    if (v === undefined) return undefined;
    if (typeof v !== "string" || !v.trim()) throw new Error(`invalid argument: ${k} must be a non-empty string`);
    return v;
  }
  function noExtra(args: Record<string, unknown>, allowed: string[]): void {
    for (const k of Object.keys(args)) if (!allowed.includes(k)) throw new Error(`invalid argument: unexpected ${k}`);
  }
  function pruneSessions(): void {
    const t = Date.now();
    for (const [handle, s] of sessions) if (Date.parse(s.expiresAt) <= t) sessions.delete(handle);
  }
  /** Resolve a vault token without it ever appearing in tool arguments,
   *  unless the operator explicitly enabled the legacy path. */
  function resolveToken(args: Record<string, unknown>, handleKey = "handle", tokenKey = "token"): string {
    const legacy = optStr(args, tokenKey);
    if (legacy !== undefined) {
      if (!allowLegacy) {
        throw new Error(`${tokenKey} argument rejected: bearer tokens must not travel through MCP tool arguments. Unlock by handle; the session is bound to this connection. (Operators may opt in to the legacy path with WITHME_MCP_ALLOW_LEGACY_CREDENTIALS=1 — transcript exposure, see docs/MCP.md.)`);
      }
      return legacy;
    }
    pruneSessions();
    const handle = optStr(args, handleKey);
    if (handle) {
      const s = sessions.get(handle);
      if (!s) throw new Error(`identity ${handle} is not unlocked on this connection — call unlock with that handle first`);
      return s.token;
    }
    if (sessions.size === 1) return [...sessions.values()][0]!.token;
    if (sessions.size === 0) throw new Error("no identity unlocked on this connection — call unlock with a handle first");
    throw new Error(`several identities are unlocked (${[...sessions.keys()].join(", ")}) — pass ${handleKey}`);
  }

  function attemptUnlock(handle: string, passphrase: string): { ok: true } | { ok: false; message: string } {
    try {
      limiter.check(handle);
    } catch (e) {
      return { ok: false, message: e instanceof Error ? e.message : String(e) };
    }
    try {
      const tok = pkg.unlock({ handle, passphrase });
      limiter.recordSuccess(handle);
      sessions.set(handle, { token: tok.token, identityId: tok.identityId, expiresAt: tok.expiresAt });
      return { ok: true };
    } catch (e) {
      limiter.recordFailure(handle);
      return { ok: false, message: e instanceof Error ? e.message : "unlock failed" };
    }
  }
  function unlockedResult(handle: string): Record<string, unknown> {
    const s = sessions.get(handle);
    return { unlocked: true, handle, identityId: s?.identityId, expiresAt: s?.expiresAt, sessionBound: true };
  }
  function elicitationUrlSupported(): boolean {
    const el = clientCapabilities.elicitation as Record<string, unknown> | undefined;
    return Boolean(el && typeof el === "object" && "url" in el);
  }

  async function unlockTool(args: Record<string, unknown>): Promise<unknown> {
    noExtra(args, ["handle", "passphrase"]);
    const handle = str(args, "handle");
    limiter.check(handle);
    pruneSessions();
    if (sessions.has(handle)) return unlockedResult(handle);
    const legacyPassphrase = optStr(args, "passphrase");
    if (legacyPassphrase !== undefined) {
      if (!allowLegacy) {
        throw new Error("passphrase argument rejected: passphrases must not travel through MCP tool arguments or the transcript. Call unlock with only the handle; the passphrase is collected out-of-band. (Operators may opt in to the legacy path with WITHME_MCP_ALLOW_LEGACY_CREDENTIALS=1 — see docs/MCP.md.)");
      }
      const r = attemptUnlock(handle, legacyPassphrase);
      if (!r.ok) throw new Error(r.message);
      return unlockedResult(handle);
    }
    if (options.requestPassphrase) {
      const passphrase = await options.requestPassphrase(handle);
      if (!passphrase) throw new Error("unlock cancelled — no passphrase provided out-of-band");
      const r = attemptUnlock(handle, passphrase);
      if (!r.ok) throw new Error(r.message);
      return unlockedResult(handle);
    }
    if (options.sendClientRequest && elicitationUrlSupported()) {
      const broker = await startHttpUnlockBroker({
        handle, timeoutMs: brokerTimeoutMs,
        attempt: (passphrase) => attemptUnlock(handle, passphrase),
      });
      closers.add(broker.close);
      try {
        const elicitation = options.sendClientRequest("elicitation/create", {
          mode: "url",
          elicitationId: randomBytes(16).toString("hex"),
          url: broker.url,
          message: `Unlock withME identity "${handle}" on the local page. Your passphrase goes only to the withME process on this machine.`,
        }).then((res) => {
          const action = (res as { action?: string } | null)?.action;
          return action === "decline" || action === "cancel" ? ("declined" as const) : ("accepted" as const);
        }).catch(() => "declined" as const);
        const outcome = await Promise.race([
          broker.done.then((ok) => (ok ? ("unlocked" as const) : ("failed" as const))),
          elicitation.then((a) => (a === "declined" ? ("declined" as const) : new Promise<never>(() => undefined))),
        ]);
        if (outcome === "unlocked") return unlockedResult(handle);
        if (outcome === "declined") throw new Error("unlock declined in the client elicitation prompt");
        throw new Error("unlock did not complete — wrong passphrase, too many attempts, or the local unlock page expired");
      } finally {
        broker.close();
        closers.delete(broker.close);
      }
    }
    // Fallback: local socket broker. Return immediately so the assistant
    // can relay the command; the broker completes in the background and
    // binds the session to this connection.
    const broker = await startSocketUnlockBroker({
      handle, timeoutMs: brokerTimeoutMs,
      attempt: (passphrase) => attemptUnlock(handle, passphrase),
    });
    closers.add(broker.close);
    void broker.done.then(() => { broker.close(); closers.delete(broker.close); });
    return {
      unlocked: false,
      status: "awaiting_local_unlock",
      handle,
      instruction: `Ask the user to run this in their own terminal and type their passphrase at the hidden prompt (it never enters this conversation): ${broker.command}`,
      command: broker.command,
      expiresInSeconds: Math.round(brokerTimeoutMs / 1000),
    };
  }

  async function callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    if (!TOOL_NAMES.has(name)) throw new Error(`unknown tool: ${name}`);
    if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error("invalid arguments: object required");
    switch (name) {
      case "list_identities":
        noExtra(args, []);
        return pkg.listIdentities();
      case "unlock":
        return unlockTool(args);
      case "remember": {
        noExtra(args, ["handle", "token", "type", "key", "value", "source"]);
        return pkg.remember(resolveToken(args), {
          type: str(args, "type") as MemoryType,
          key: str(args, "key"),
          value: args.value as never,
          source: str(args, "source"),
        });
      }
      case "recall": {
        noExtra(args, ["handle", "token", "text", "key", "limit"]);
        return pkg.recall(resolveToken(args), {
          text: optStr(args, "text"),
          key: optStr(args, "key"),
          limit: typeof args.limit === "number" ? args.limit : undefined,
        });
      }
      case "lock": {
        noExtra(args, ["handle", "token"]);
        const token = resolveToken(args);
        pkg.lock(token);
        for (const [handle, s] of sessions) if (s.token === token) sessions.delete(handle);
        return { locked: true };
      }
      case "share_memory": {
        noExtra(args, ["ownerHandle", "granteeHandle", "ownerToken", "granteeToken", "type", "key", "consent", "consentDetail"]);
        if (args.consent !== true) throw new Error("sharing requires explicit consent: pass consent: true");
        const granteeHandle = str(args, "granteeHandle");
        return pkg.shareMemory(
          resolveToken(args, "ownerHandle", "ownerToken"),
          resolveToken({ ...args, granteeHandle }, "granteeHandle", "granteeToken"),
          {
            type: str(args, "type") as MemoryType, key: str(args, "key"),
            granteeHandle, consent: true,
            consentDetail: typeof args.consentDetail === "string" ? args.consentDetail : undefined,
          },
        );
      }
      case "list_shares":
        noExtra(args, ["handle", "token"]); return pkg.listShares(resolveToken(args));
      case "list_shared_with_me":
        noExtra(args, ["handle", "token"]); return pkg.listSharedWithMe(resolveToken(args));
      case "get_shared_memory":
        noExtra(args, ["handle", "token", "shareId"]);
        return pkg.getSharedMemory(resolveToken(args), str(args, "shareId"));
      case "revoke_share":
        noExtra(args, ["handle", "token", "shareId"]);
        return pkg.revokeShare(resolveToken(args), str(args, "shareId"));
      case "verify_revocation": {
        noExtra(args, ["ownerHandle", "granteeHandle", "ownerToken", "granteeToken", "shareId"]);
        const shareId = str(args, "shareId");
        const share = pkg.listShares(resolveToken(args, "ownerHandle", "ownerToken")).find((x) => x.id === shareId) ?? null;
        const readable = pkg.getSharedMemory(resolveToken(args, "granteeHandle", "granteeToken"), shareId);
        return { shareId, revoked: Boolean(share?.revokedAt), revokedAt: share?.revokedAt ?? null,
          granteeCanRead: readable !== null, verified: Boolean(share?.revokedAt) && readable === null };
      }
      default:
        throw new Error(`unknown tool: ${name}`);
    }
  }

  async function handle(msg: JsonRpcRequest): Promise<Record<string, unknown> | null> {
    const id = msg.id ?? null;
    try {
      if (msg.method === "initialize") {
        const params = (msg.params ?? {}) as { protocolVersion?: string; capabilities?: Record<string, unknown> };
        clientCapabilities = params.capabilities ?? {};
        const supported = ["2025-06-18", "2025-03-26", "2024-11-05"];
        return {
          jsonrpc: "2.0", id,
          result: {
            protocolVersion: params.protocolVersion && supported.includes(params.protocolVersion) ? params.protocolVersion : "2024-11-05",
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "withme-mcp", version: "0.3.0" },
          },
        };
      }
      if (msg.method === "notifications/initialized" || msg.method === "notifications/elicitation/complete") return null;
      if (msg.method === "ping") return { jsonrpc: "2.0", id, result: {} };
      if (msg.method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
      if (msg.method === "tools/call") {
        const params = (msg.params ?? {}) as { name?: string; arguments?: Record<string, unknown> };
        const result = await callTool(String(params.name ?? ""), params.arguments ?? {});
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(result) }], isError: false } };
      }
      if (msg.id === undefined || msg.id === null) return null;
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${String(msg.method)}` } };
    } catch (e) {
      if (msg.id === undefined || msg.id === null) return null;
      return {
        jsonrpc: "2.0", id,
        result: { content: [{ type: "text", text: e instanceof Error ? e.message : String(e) }], isError: true },
      };
    }
  }

  function close(): void {
    for (const c of closers) { try { c(); } catch { /* best effort */ } }
    closers.clear();
    for (const s of sessions.values()) { try { pkg.lock(s.token); } catch { /* already locked */ } }
    sessions.clear();
  }

  return { handle, close };
}

export async function runMcpServer(path: string, options: McpServerOptions = {}): Promise<void> {
  const pkg = new MemoryPackage({ path });
  const pending = new Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  let seq = 0;
  const sendClientRequest = (method: string, params: Record<string, unknown>): Promise<unknown> =>
    new Promise((resolve, reject) => {
      const id = `withme-${++seq}`;
      pending.set(id, { resolve, reject });
      process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  const server = createMcpServer(pkg, { ...options, sendClientRequest });
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  // Requests are processed in order; responses to our own elicitation
  // requests bypass the queue so an in-flight unlock can complete.
  let chain: Promise<void> = Promise.resolve();
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg: JsonRpcRequest;
    try { msg = JSON.parse(trimmed) as JsonRpcRequest; } catch { continue; }
    if (msg.method === undefined && typeof msg.id === "string" && pending.has(msg.id)) {
      const p = pending.get(msg.id)!;
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error("client request failed"));
      else p.resolve(msg.result);
      continue;
    }
    chain = chain.then(async () => {
      const response = await server.handle(msg);
      if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
    });
  }
  await chain;
  server.close();
  pkg.close();
}

if (require.main === module) {
  const i = process.argv.indexOf("--path");
  const path = i >= 0 && process.argv[i + 1] ? (process.argv[i + 1] as string) : "./memory.vault.db";
  void runMcpServer(path, {
    allowLegacyCredentialArgs: process.argv.includes("--allow-legacy-credentials") || undefined,
  });
}
