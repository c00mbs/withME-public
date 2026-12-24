// CLI for withME: serve, mcp, mcp-unlock, seed, migrate, calibrate.
// Usage:
//   node dist/src/cli.js serve [--path <vault.db>] [--port <n>]
//   node dist/src/cli.js mcp [--path <vault.db>]
//   node dist/src/cli.js mcp-unlock --socket <path> --handle <handle>
//   node dist/src/cli.js seed  [--path <vault.db>] [--passphrase <p>]
import { connect } from "node:net";
import { existsSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { MemoryPackage } from "./api";
import { createHttpAdapter } from "./http";
import { seedDemo } from "../examples/seed-demo";

/** Hidden passphrase prompt: raw-mode TTY read with no echo. Falls back
 *  to a plain stdin line when piped (tests/automation on the same host). */
function promptPassphrase(label: string): Promise<string> {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      let buf = "";
      process.stdin.setEncoding("utf8");
      process.stdin.on("data", (c: string) => { buf += c; });
      process.stdin.on("end", () => resolve(buf.split(/\r?\n/)[0] ?? ""));
      return;
    }
    process.stderr.write(label);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");
    let value = "";
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.off("data", onData);
          process.stderr.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u0003") { process.stdin.setRawMode(false); process.exit(130); }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    process.stdin.on("data", onData);
  });
}

/** Deliver a passphrase to a waiting MCP unlock broker over its local
 *  socket. The passphrase is typed here, in the user's terminal, and
 *  never enters the MCP conversation/transcript. */
async function mcpUnlock(socketPath: string, handle: string): Promise<void> {
  const passphrase = await promptPassphrase(`Passphrase for ${handle}: `);
  if (!passphrase) { console.error("No passphrase entered."); process.exit(1); }
  const reply = await new Promise<string>((resolve, reject) => {
    const socket = connect(socketPath);
    let buf = "";
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(`${JSON.stringify({ handle, passphrase })}\n`));
    socket.on("data", (c: string) => { buf += c; });
    socket.on("end", () => resolve(buf));
    socket.on("error", reject);
  });
  let parsed: { ok?: boolean; message?: string } = {};
  try { parsed = JSON.parse(reply.trim()) as typeof parsed; } catch { /* fall through */ }
  if (parsed.ok) {
    console.log(`Unlocked ${handle}. Session is bound to the MCP connection; no token was exposed.`);
    return;
  }
  console.error(`Unlock failed: ${parsed.message ?? "broker did not accept the passphrase"}`);
  process.exit(1);
}

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? (process.argv[i + 1] as string) : fallback;
}

async function main(): Promise<void> {
  const cmd = (process.argv[1] ?? "").includes("withme-mcp") && !process.argv[2] ? "mcp" : (process.argv[2] ?? "help");

  if (cmd === "doctor") {
    const major = Number(process.versions.node.split(".")[0]);
    const vault = arg("--path", join(homedir(), ".withme", "vault.db"));
    console.log(`withME doctor`);
    console.log(`  node: ${process.versions.node} ${major >= 22 ? "OK" : "FAIL — Node >=22 required"}`);
    console.log(`  vault: ${vault} (${existsSync(vault) ? "exists" : "not created yet — created on first identity"})`);
    console.log(`  mcp: run 'withme setup' for a copy-paste MCP client config`);
    process.exit(major >= 22 ? 0 : 1);
  }
  if (cmd === "setup") {
    const dir = join(homedir(), ".withme");
    mkdirSync(dir, { recursive: true });
    const vault = join(dir, "vault.db");
    console.log(`withME setup — vault directory ready: ${dir}`);
    console.log("Add this to your MCP client config (Claude Desktop/Code, Cursor, VS Code):\n");
    console.log(JSON.stringify({ mcpServers: { withme: { command: "npx", args: ["-y", "@c00mbs/withme", "mcp", "--path", vault] } } }, null, 2));
    console.log("\nThen ask your assistant to list identities and unlock — your passphrase is collected locally, never in the chat transcript.");
    return;
  }
  if (cmd === "serve") {
    const path = arg("--path", "./memory.vault.db");
    const port = Number(arg("--port", "0"));
    const pkg = new MemoryPackage({ path });
    const adapter = createHttpAdapter({ pkg, port });
    const { host, port: actual } = await adapter.listen();
    console.log(`withME v4.6.0 listening on http://${host}:${actual} (vault: ${path})`);
    console.log("Endpoints: GET /health, /v1 identities/unlock/remember/recall, /v5 webauthn + hey-its-me biometric approval");
    const shutdown = async () => {
      await adapter.close();
      pkg.close();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }
  if (cmd === "mcp") {
    // MCP adapter: stdio JSON-RPC, see src/mcp-server.ts. Passphrase and
    // bearer token stay out of tool arguments unless the operator
    // explicitly passes --allow-legacy-credentials (transcript exposure).
    const path = arg("--path", "./memory.vault.db");
    const { runMcpServer } = await import("./mcp-server");
    await runMcpServer(path, {
      allowLegacyCredentialArgs: process.argv.includes("--allow-legacy-credentials") || undefined,
    });
    return;
  }
  if (cmd === "mcp-unlock") {
    const socketPath = arg("--socket", "");
    const handle = arg("--handle", "");
    if (!socketPath || !handle) {
      console.error("Usage: withme mcp-unlock --socket <path> --handle <handle>");
      process.exit(1);
    }
    await mcpUnlock(socketPath, handle);
    return;
  }
  if (cmd === "migrate") {
    const path = arg("--path", "./memory.vault.db");
    const { migrateVault } = await import("./migrate");
    console.log(JSON.stringify(migrateVault(path), null, 2));
    return;
  }
  if (cmd === "calibrate") {
    const personas = Number(arg("--personas", "24"));
    const seed = Number(arg("--seed", "20261116"));
    const { calibrateRecognition } = await import("./calibration");
    const report = calibrateRecognition({ personas, seed });
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  if (cmd === "seed") {
    const path = arg("--path", "./demo.vault.db");
    // Demo-only default passphrase for local testing. Always pass --passphrase for real use.
    const passphrase = arg("--passphrase", "correct-horse-battery-staple-2026");
    const result = seedDemo(path, passphrase);
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log("Usage:\n  withme setup  (create ~/.withme, print MCP client config)\n  withme doctor [--path <vault.db>]\n  withme serve [--path <vault.db>] [--port <n>]\n  withme mcp   [--path <vault.db>]  (MCP adapter over stdio; passphrase collected out-of-band)\n  withme mcp-unlock --socket <path> --handle <handle>  (type passphrase locally for a waiting MCP unlock)\n  withme seed  [--path <vault.db>] [--passphrase <p>]\n  withme migrate [--path <vault.db>]\n  withme calibrate [--personas <n>] [--seed <n>]");
  process.exit(1);
}

void main();