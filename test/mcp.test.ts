// MCP adapter prototype smoke test: spawn the real server over stdio,
// speak newline-delimited JSON-RPC, and prove the tool surface works
// end-to-end (initialize, tools/list, unlock, remember, recall, lock).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { join } from "node:path";
import { cleanupVault, makePkg, makeUnlocked, tmpVault } from "./helpers";

interface RpcResponse {
  id?: number;
  result?: { content?: Array<{ text: string }>; tools?: Array<{ name: string; annotations?: Record<string, unknown> }>; serverInfo?: { name: string } };
  error?: { message: string };
}

function rpcClient(child: ChildProcessWithoutNullStreams): {
  send: (msg: Record<string, unknown>) => void;
  next: () => Promise<RpcResponse>;
} {
  let buffer = "";
  const queue: RpcResponse[] = [];
  const waiters: Array<(r: RpcResponse) => void> = [];
  child.stdout.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    let idx;
    while ((idx = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      const parsed = JSON.parse(line) as RpcResponse;
      const w = waiters.shift();
      if (w) w(parsed);
      else queue.push(parsed);
    }
  });
  return {
    send: (msg) => child.stdin.write(`${JSON.stringify(msg)}\n`),
    next: () =>
      new Promise((resolve, reject) => {
        const q = queue.shift();
        if (q) return resolve(q);
        const timer = setTimeout(() => reject(new Error("timed out waiting for MCP response")), 15000);
        waiters.push((r) => {
          clearTimeout(timer);
          resolve(r);
        });
      }),
  };
}

describe("mcp adapter prototype (stdio JSON-RPC)", () => {
  it("initialize, tools/list, unlock, remember, recall, lock over stdio", async () => {
    // Prepare a vault with one identity using the library directly.
    const path = tmpVault();
    const { pkg } = makePkg(path);
    makeUnlocked(pkg, "alice", "Alice Example");
    pkg.close();

    const serverPath = join(__dirname, "..", "src", "mcp-server.js");
    const child = spawn("node", [serverPath, "--path", path], { stdio: ["pipe", "pipe", "pipe"] });
    const client = rpcClient(child);
    try {
      client.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      const init = await client.next();
      assert.equal(init.result?.serverInfo?.name, "withme-mcp");

      client.send({ jsonrpc: "2.0", method: "notifications/initialized" });
      client.send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
      const list = await client.next();
      const names = (list.result?.tools ?? []).map((t) => t.name).sort();
      assert.deepEqual(names, ["get_shared_memory","list_identities","list_shared_with_me","list_shares","lock","recall","remember","revoke_share","share_memory","unlock","verify_revocation"]);
      // Every tool carries explicit MCP annotations (M8ven/OpenAI directory requirement).
      for (const tool of list.result?.tools ?? []) {
        for (const hint of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) {
          assert.equal(typeof tool.annotations?.[hint], "boolean", `${tool.name} missing boolean ${hint}`);
        }
        assert.equal(tool.annotations?.openWorldHint, false, `${tool.name} is local-vault only`);
      }
      const byName = new Map((list.result?.tools ?? []).map((t) => [t.name, t.annotations]));
      assert.equal(byName.get("recall")?.readOnlyHint, true);
      assert.equal(byName.get("remember")?.readOnlyHint, false);
      assert.equal(byName.get("revoke_share")?.destructiveHint, true);

      client.send({
        jsonrpc: "2.0", id: 3, method: "tools/call",
        params: { name: "unlock", arguments: { handle: "alice", passphrase: "correct-horse-battery-staple" } },
      });
      const unlockRes = await client.next();
      const unlockText = unlockRes.result?.content?.[0]?.text ?? "{}";
      const token = (JSON.parse(unlockText) as { token: string }).token;
      assert.ok(token, "unlock returns a token");

      client.send({
        jsonrpc: "2.0", id: 4, method: "tools/call",
        params: { name: "remember", arguments: { token, type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" } },
      });
      await client.next();

      client.send({
        jsonrpc: "2.0", id: 5, method: "tools/call",
        params: { name: "recall", arguments: { token, key: "education.school" } },
      });
      const recallRes = await client.next();
      const recallText = recallRes.result?.content?.[0]?.text ?? "[]";
      assert.ok(recallText.includes("Cascade State University"), `recall must return the remembered value, got ${recallText}`);

      client.send({
        jsonrpc: "2.0", id: 6, method: "tools/call",
        params: { name: "lock", arguments: { token } },
      });
      const lockRes = await client.next();
      assert.ok((lockRes.result?.content?.[0]?.text ?? "").includes("true"));
    } finally {
      child.stdin.end();
      child.kill();
      cleanupVault(path);
    }
  });
});
