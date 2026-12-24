// MCP adapter — typed, permissioned inspect-act-verify surface.
//
// A minimal Model Context Protocol server over stdio (newline-delimited
// JSON-RPC 2.0) exposing a withME vault to any MCP-capable assistant:
//   tools: list_identities, unlock, remember, recall, lock,
//   share_memory, list_shares, list_shared_with_me, get_shared_memory,
//   revoke_share, verify_revocation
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
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "unlock",
    description: "Unlock an identity with handle + passphrase. Returns a short-lived token for remember/recall/lock. Recognition can never substitute for this.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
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
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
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
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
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
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: { token: { type: "string" } },
      required: ["token"],
      additionalProperties: false,
    },
  },
  {
    name: "share_memory",
    description: "Share one memory with a named grantee. Requires owner + grantee unlock tokens and explicit consent:true. No consent, no share.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: { type:"object", properties:{ ownerToken:{type:"string"}, granteeToken:{type:"string"}, type:{type:"string",enum:["fact","preference","commitment","correction"]}, key:{type:"string"}, granteeHandle:{type:"string"}, consent:{type:"boolean",enum:[true]}, consentDetail:{type:"string"} }, required:["ownerToken","granteeToken","type","key","granteeHandle","consent"], additionalProperties:false },
  },
  {
    name: "list_shares",
    description: "Inspect consent shares granted by the unlocked owner (inspect step).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type:"object", properties:{ token:{type:"string"} }, required:["token"], additionalProperties:false },
  },
  {
    name: "list_shared_with_me",
    description: "Inspect consent shares granted to the unlocked grantee.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type:"object", properties:{ token:{type:"string"} }, required:["token"], additionalProperties:false },
  },
  {
    name: "get_shared_memory",
    description: "Verify/read a shared memory as grantee. Returns null after revocation.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type:"object", properties:{ token:{type:"string"}, shareId:{type:"string"} }, required:["token","shareId"], additionalProperties:false },
  },
  {
    name: "revoke_share",
    description: "Revoke a consent share as owner. Deletes grantee mirror; auditable.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: { type:"object", properties:{ token:{type:"string"}, shareId:{type:"string"} }, required:["token","shareId"], additionalProperties:false },
  },
  {
    name: "verify_revocation",
    description: "Verify revocation: share record is revoked and grantee can no longer read it.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type:"object", properties:{ ownerToken:{type:"string"}, granteeToken:{type:"string"}, shareId:{type:"string"} }, required:["ownerToken","granteeToken","shareId"], additionalProperties:false },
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
  const TOOL_NAMES = new Set(MCP_TOOLS.map((t) => t.name));
  function str(args: Record<string, unknown>, k: string): string {
    const v = args[k];
    if (typeof v !== "string" || !v.trim()) throw new Error(`invalid argument: ${k} must be a non-empty string`);
    return v;
  }
  function noExtra(args: Record<string, unknown>, allowed: string[]): void {
    for (const k of Object.keys(args)) if (!allowed.includes(k)) throw new Error(`invalid argument: unexpected ${k}`);
  }
  async function callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    if (!TOOL_NAMES.has(name as never)) throw new Error(`unknown tool: ${name}`);
    if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error("invalid arguments: object required");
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
      case "share_memory": {
        noExtra(args, ["ownerToken","granteeToken","type","key","granteeHandle","consent","consentDetail"]);
        if (args.consent !== true) throw new Error("sharing requires explicit consent: pass consent: true");
        return pkg.shareMemory(str(args,"ownerToken"), str(args,"granteeToken"), {
          type: str(args,"type") as MemoryType, key: str(args,"key"),
          granteeHandle: str(args,"granteeHandle"), consent: true,
          consentDetail: typeof args.consentDetail === "string" ? args.consentDetail : undefined,
        });
      }
      case "list_shares":
        noExtra(args, ["token"]); return pkg.listShares(str(args,"token"));
      case "list_shared_with_me":
        noExtra(args, ["token"]); return pkg.listSharedWithMe(str(args,"token"));
      case "get_shared_memory":
        noExtra(args, ["token","shareId"]); return pkg.getSharedMemory(str(args,"token"), str(args,"shareId"));
      case "revoke_share":
        noExtra(args, ["token","shareId"]); return pkg.revokeShare(str(args,"token"), str(args,"shareId"));
      case "verify_revocation": {
        noExtra(args, ["ownerToken","granteeToken","shareId"]);
        const shareId = str(args,"shareId");
        const share = pkg.listShares(str(args,"ownerToken")).find((x) => x.id === shareId) ?? null;
        const readable = pkg.getSharedMemory(str(args,"granteeToken"), shareId);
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
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "withme-mcp", version: "0.2.0" },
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
