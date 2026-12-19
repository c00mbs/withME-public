// HTTP adapter tests: full end-to-end over real HTTP on localhost.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemoryPackage } from "../src/api";
import { createHttpAdapter } from "../src/http";
import { cleanupVault, tmpVault } from "./helpers";

async function start(): Promise<{
  base: string;
  pkg: MemoryPackage;
  path: string;
  close: () => Promise<void>;
}> {
  const path = tmpVault();
  const pkg = new MemoryPackage({ path });
  const adapter = createHttpAdapter({ pkg });
  const { host, port } = await adapter.listen();
  return {
    base: `http://${host}:${port}`,
    pkg,
    path,
    close: async () => {
      await adapter.close();
      pkg.close();
      cleanupVault(path);
    },
  };
}

async function post(base: string, p: string, body: unknown, token?: string): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${base}${p}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

async function get(base: string, p: string, token?: string): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${base}${p}`, {
    headers: token ? { authorization: `Bearer ${token}` } : {},
  });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

describe("http adapter", () => {
  it("health, create, unlock, remember, recall over HTTP", async () => {
    const h = await start();
    try {
      const health = await get(h.base, "/health");
      assert.equal(health.status, 200);
      assert.equal(health.json.ok, true);

      const created = await post(h.base, "/v1/identities", {
        displayName: "Alex Mercer",
        handle: "alex",
        passphrase: "correct-horse-battery-staple",
      });
      assert.equal(created.status, 201);

      const unlocked = await post(h.base, "/v1/unlock", {
        handle: "alex",
        passphrase: "correct-horse-battery-staple",
      });
      assert.equal(unlocked.status, 200);
      const token = (unlocked.json.token as Record<string, unknown>).token as string;
      assert.ok(typeof token === "string" && token.length > 20);

      const remembered = await post(
        h.base,
        "/v1/remember",
        { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" },
        token,
      );
      assert.equal(remembered.status, 200);

      const recalled = await get(h.base, "/v1/recall?text=Cascade%20State%20University", token);
      assert.equal(recalled.status, 200);
      const results = recalled.json.results as Array<{ memory: { value: unknown } }>;
      assert.equal(results.length, 1);
      assert.equal(results[0]?.memory.value, "Cascade State University");
    } finally {
      await h.close();
    }
  });

  it("rejects unauthenticated and wrong-token calls with 401, unknown routes with 404", async () => {
    const h = await start();
    try {
      const noAuth = await get(h.base, "/v1/memories");
      assert.equal(noAuth.status, 401);
      const badToken = await get(h.base, "/v1/memories", "not-a-real-token");
      assert.equal(badToken.status, 401);
      const missing = await get(h.base, "/v1/nope", "not-a-real-token");
      assert.equal(missing.status, 404);
    } finally {
      await h.close();
    }
  });

  it("returns structured validation errors (400) for bad input", async () => {
    const h = await start();
    try {
      await post(h.base, "/v1/identities", { displayName: "Alice", handle: "alice", passphrase: "correct-horse-battery-staple" });
      const unlocked = await post(h.base, "/v1/unlock", { handle: "alice", passphrase: "correct-horse-battery-staple" });
      const token = (unlocked.json.token as Record<string, unknown>).token as string;
      const bad = await post(
        h.base,
        "/v1/remember",
        { type: "fact", key: "BAD KEY", value: "x", source: "user-stated" },
        token,
      );
      assert.equal(bad.status, 400);
      assert.equal((bad.json.error as Record<string, unknown>).code, "ValidationError");
    } finally {
      await h.close();
    }
  });
});
