// MCP adapter PROTOTYPE (2026-12-05) — not a finished product surface.
//
// A minimal Model Context Protocol server over stdio (newline-delimited
// JSON-RPC 2.0) exposing a withME vault to any MCP-capable assistant:
//   tools: list_identities, unlock, remember, recall, lock
// This is the distribution path the HTTP localhost adapter never gave us:
// a brand-new assistant can offer "unlock your vault?" in its first
// session. Recognition is NOT exposed as a tool and nothing here can
// unlock without handle + passphrase — the "hey it's me" rules are
// unchanged. Tokens are short-lived unlock tokens from the vault itself;
// the server holds no passphrases and logs nothing to stdout except
// protocol messages (diagnostics go to stderr).
//
// Usage: node dist/src/mcp-server.js --path <vault.db>
//    or: node dist/src/cli.js mcp --path <vault.db>
import { createInterface } from "node:readline";
import { MemoryPackage } from "./api";
import type { MemoryType } from "./types";

export const MCP_TOOLS = [
  {
    name: "list_identities",
    description: "List the identities (handle + display name) in this withME vault. No values are returned.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "unlock",
    description: "Unlock an identity with handle + passphrase. Returns a short-lived token for remember/recall/lock. Recognition can never substitute for this.",
    inputSchema: {
      type: "object",
      properties: { handle: { type: "string" }, passphrase: { type: "string" } },
      required: ["handle", "passphrase"],
      additionalProperties: false,
    },
  },
  {
    name: "remember",
    description: "Remember a memory for the unlocked identity.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string" },
        type: { type: "string", enum: ["fact", "preference", "commitment", "correction"] },
        key: { type: "string" },
        value: {},
        source: { type: "string" },
      },
      required: ["token", "type", "key", "value", "source"],
      additionalProperties: false,
    },
  },
  {
    name: "recall",
    description: "Recall memories for the unlocked identity (deterministic, explainable scoring).",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string" },
        text: { type: "string" },
        key: { type: "string" },
        limit: { type: "number" },
      },
      required: ["token"],
      additionalProperties: false,
    },
  },
  {
    name: "lock",
    description: "Lock an unlock token, discarding its in-memory keys.",
    inputSchema: {
      type: "object",
      properties: { token: { type: "string" } },
      required: ["token"],
      additionalProperties: false,
    },
  },
] as const;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
}

export function createMcpServer(pkg: MemoryPackage): {
  handle: (msg: JsonRpcRequest) => Promise<Record<string, unknown> | null>;
} {
  async function callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    switch (name) {
      case "list_identities":
        return pkg.listIdentities();
      case "unlock":
        return pkg.unlock({ handle: String(args.handle ?? ""), passphrase: String(args.passphrase ?? "") });
      case "remember":
        return pkg.remember(String(args.token ?? ""), {
          type: String(args.type) as MemoryType,
          key: String(args.key ?? ""),
          value: args.value as never,
          source: String(args.source ?? "user-stated"),
        });
      case "recall":
        return pkg.recall(String(args.token ?? ""), {
          text: args.text ? String(args.text) : undefined,
          key: args.key ? String(args.key) : undefined,
          limit: typeof args.limit === "number" ? args.limit : undefined,
        });
      case "lock":
        pkg.lock(String(args.token ?? ""));
        return { locked: true };
      default:
        throw new Error(`unknown tool: ${name}`);
    }
  }

  async function handle(msg: JsonRpcRequest): Promise<Record<string, unknown> | null> {
    const id = msg.id ?? null;
    try {
      if (msg.method === "initialize") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "withme-mcp-prototype", version: "0.1.0" },
          },
        };
      }
      if (msg.method === "notifications/initialized") return null;
      if (msg.method === "tools/list") {
        return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
      }
      if (msg.method === "tools/call") {
        const params = (msg.params ?? {}) as { name?: string; arguments?: Record<string, unknown> };
        const result = await callTool(String(params.name ?? ""), params.arguments ?? {});
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(result) }], isError: false },
        };
      }
      if (msg.id === undefined || msg.id === null) return null; // unknown notification
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `method not found: ${String(msg.method)}` },
      };
    } catch (e) {
      if (msg.id === undefined || msg.id === null) return null;
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: e instanceof Error ? e.message : String(e) }],
          isError: true,
        },
      };
    }
  }

  return { handle };
}

export async function runMcpServer(path: string): Promise<void> {
  const pkg = new MemoryPackage({ path });
  const server = createMcpServer(pkg);
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg: JsonRpcRequest;
    try {
      msg = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      continue;
    }
    const response = await server.handle(msg);
    if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
  }
  pkg.close();
}

if (require.main === module) {
  const i = process.argv.indexOf("--path");
  const path = i >= 0 && process.argv[i + 1] ? (process.argv[i + 1] as string) : "./memory.vault.db";
  void runMcpServer(path);
}
