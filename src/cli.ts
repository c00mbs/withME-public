// CLI for memory-package v4: serve, seed, migrate, calibrate.
// Usage:
//   node dist/src/cli.js serve [--path <vault.db>] [--port <n>]
//   node dist/src/cli.js seed  [--path <vault.db>] [--passphrase <p>]
import { MemoryPackage } from "./api";
import { createHttpAdapter } from "./http";
import { seedDemo } from "../examples/seed-demo";

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? (process.argv[i + 1] as string) : fallback;
}

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? "help";
  if (cmd === "serve") {
    const path = arg("--path", "./memory.vault.db");
    const port = Number(arg("--port", "0"));
    const pkg = new MemoryPackage({ path });
    const adapter = createHttpAdapter({ pkg, port });
    const { host, port: actual } = await adapter.listen();
    console.log(`memory-package v4 listening on http://${host}:${actual} (vault: ${path})`);
    console.log("Endpoints: GET /health, POST /v1/identities, POST /v1/unlock, POST /v1/remember, GET /v1/recall");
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
    // MCP adapter prototype (2026-12-05): stdio JSON-RPC, see src/mcp-server.ts.
    const path = arg("--path", "./memory.vault.db");
    const { runMcpServer } = await import("./mcp-server");
    await runMcpServer(path);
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
  console.log("Usage:\n  memory-package serve [--path <vault.db>] [--port <n>]\n  memory-package mcp   [--path <vault.db>]  (prototype MCP adapter over stdio)\n  memory-package seed  [--path <vault.db>] [--passphrase <p>]\n  memory-package migrate [--path <vault.db>]\n  memory-package calibrate [--personas <n>] [--seed <n>]");
  process.exit(1);
}

void main();