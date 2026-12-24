// Premium #1: passphrase + bearer token stay out of MCP tool arguments.
// Session-bound unlock via out-of-band passphrase collection, legacy
// credential arguments rejected by default, unlock rate limiting,
// URL-elicitation broker page, and local socket broker fallback.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { request } from "node:http";
import { connect } from "node:net";
import { createMcpServer, UnlockRateLimiter } from "../src/mcp-server";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

type Server = ReturnType<typeof createMcpServer>;
async function call(s: Server, name: string, args: Record<string, unknown>): Promise<{ err: boolean; text: string }> {
  const r = await s.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } });
  const result = (r as { result: { isError: boolean; content: Array<{ text: string }> } }).result;
  return { err: result.isError, text: result.content[0]!.text };
}
function httpPost(url: string, body: string): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = request({ host: u.hostname, port: u.port, path: u.pathname, method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" } }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (c: string) => { text += c; });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
    });
    req.on("error", reject);
    req.end(body);
  });
}
const PASS = "correct-horse-battery-staple";

describe("mcp session-bound unlock (no credentials in tool arguments)", () => {
  it("unlock by handle only; token never returned; remember/recall/lock by session", async () => {
    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg, "alice", "Alice");
      const s = createMcpServer(pkg, { requestPassphrase: async () => PASS });
      const unlock = await call(s, "unlock", { handle: "alice" });
      assert.equal(unlock.err, false, unlock.text);
      const parsed = JSON.parse(unlock.text) as Record<string, unknown>;
      assert.equal(parsed.unlocked, true);
      assert.equal(parsed.sessionBound, true);
      assert.equal("token" in parsed, false, "bearer token must never be returned");
      assert.ok(!unlock.text.includes(PASS));
      assert.equal((await call(s, "remember", { type: "fact", key: "education.school", value: "Cascade", source: "user-stated" })).err, false);
      const recall = await call(s, "recall", { key: "education.school" });
      assert.ok(recall.text.includes("Cascade"), recall.text);
      assert.equal((await call(s, "lock", {})).err, false);
      assert.equal((await call(s, "recall", { key: "education.school" })).err, true, "locked session must not recall");
      s.close();
    } finally { pkg.close(); cleanupVault(path); }
  });

  it("legacy passphrase/token arguments rejected by default, work only on explicit opt-in", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      const s = createMcpServer(pkg);
      const badPass = await call(s, "unlock", { handle: "alice", passphrase: PASS });
      assert.equal(badPass.err, true);
      assert.match(badPass.text, /must not travel through MCP tool arguments/);
      const badToken = await call(s, "recall", { token, key: "x" });
      assert.equal(badToken.err, true);
      assert.match(badToken.text, /bearer tokens must not travel/);
      s.close();
      const legacy = createMcpServer(pkg, { allowLegacyCredentialArgs: true });
      const ok = await call(legacy, "unlock", { handle: "alice", passphrase: PASS });
      assert.equal(ok.err, false, ok.text);
      assert.equal("token" in (JSON.parse(ok.text) as object), false, "even legacy unlock returns no token");
      legacy.close();
    } finally { pkg.close(); cleanupVault(path); }
  });

  it("rate limiting: repeated failures lock out even the correct passphrase, then recover", async () => {
    let t = 1_000_000;
    const limiter = new UnlockRateLimiter(() => t, 5, 600_000, 30_000, 900_000);
    for (let i = 0; i < 5; i++) limiter.recordFailure("alice");
    assert.throws(() => limiter.check("alice"), /temporarily locked/);
    t += 31_000;
    limiter.check("alice"); // lockout expired
    limiter.recordSuccess("alice");
    limiter.check("alice");

    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg, "alice", "Alice");
      let now = 2_000_000;
      let passphrase = "wrong-passphrase";
      const s = createMcpServer(pkg, { now: () => now, requestPassphrase: async () => passphrase });
      for (let i = 0; i < 5; i++) assert.equal((await call(s, "unlock", { handle: "alice" })).err, true);
      passphrase = PASS;
      const locked = await call(s, "unlock", { handle: "alice" });
      assert.equal(locked.err, true);
      assert.match(locked.text, /temporarily locked/);
      now += 31_000;
      assert.equal((await call(s, "unlock", { handle: "alice" })).err, false);
      s.close();
    } finally { pkg.close(); cleanupVault(path); }
  });

  it("URL-mode elicitation: passphrase POSTed to one-time loopback broker, never in MCP messages", async () => {
    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg, "alice", "Alice");
      let elicitation: { method: string; params: Record<string, unknown> } | null = null;
      const s = createMcpServer(pkg, {
        sendClientRequest: async (method, params) => { elicitation = { method, params }; return { action: "accept" }; },
      });
      await s.handle({ jsonrpc: "2.0", id: 0, method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: { elicitation: { url: {} } } } });
      const unlockPromise = call(s, "unlock", { handle: "alice" });
      // Wait for the elicitation request, then act as the user's browser.
      for (let i = 0; i < 100 && !elicitation; i++) await new Promise((r) => setTimeout(r, 10));
      assert.ok(elicitation, "server must send elicitation/create");
      const e = elicitation as unknown as { method: string; params: Record<string, unknown> };
      assert.equal(e.method, "elicitation/create");
      assert.equal(e.params.mode, "url");
      assert.ok(!JSON.stringify(e.params).includes(PASS));
      const url = String(e.params.url);
      assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/unlock\//);
      const wrong = await httpPost(url, "passphrase=nope-nope-nope");
      assert.equal(wrong.status, 401);
      const right = await httpPost(url, `passphrase=${encodeURIComponent(PASS)}`);
      assert.equal(right.status, 200);
      const unlock = await unlockPromise;
      assert.equal(unlock.err, false, unlock.text);
      assert.equal("token" in (JSON.parse(unlock.text) as object), false);
      assert.equal((await call(s, "recall", { handle: "alice", key: "education.school" })).err, false);
      s.close();
    } finally { pkg.close(); cleanupVault(path); }
  });

  it("socket broker fallback: awaiting instruction, passphrase over local socket only", async () => {
    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg, "alice", "Alice");
      const s = createMcpServer(pkg, { unlockBrokerTimeoutMs: 10_000 });
      const awaiting = await call(s, "unlock", { handle: "alice" });
      assert.equal(awaiting.err, false, awaiting.text);
      const parsed = JSON.parse(awaiting.text) as { status: string; command: string };
      assert.equal(parsed.status, "awaiting_local_unlock");
      assert.ok(!awaiting.text.includes(PASS));
      const socketPath = /--socket (\S+)/.exec(parsed.command)?.[1];
      assert.ok(socketPath, parsed.command);
      const reply = await new Promise<string>((resolve, reject) => {
        const socket = connect(socketPath as string);
        let buf = "";
        socket.setEncoding("utf8");
        socket.on("connect", () => socket.write(`${JSON.stringify({ handle: "alice", passphrase: PASS })}\n`));
        socket.on("data", (c: string) => { buf += c; });
        socket.on("end", () => resolve(buf));
        socket.on("error", reject);
      });
      assert.equal((JSON.parse(reply) as { ok: boolean }).ok, true);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal((await call(s, "remember", { handle: "alice", type: "fact", key: "profile.note", value: "v", source: "user-stated" })).err, false);
      s.close();
    } finally { pkg.close(); cleanupVault(path); }
  });
});
