// v3 sync persistence tests: the reference sync server is SQLite-backed, so
// a restart preserves envelopes and device registrations.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemorySyncServer } from "../src/sync";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

function tmpDir(): string {
  return mkdtempSync(join(tmpdir(), "memory-package-sync-test-"));
}

async function startServer(dbPath?: string): Promise<{ server: MemorySyncServer; url: string }> {
  const server = new MemorySyncServer(dbPath ? { dbPath } : undefined);
  const { host, port } = await server.listen(0);
  return { server, url: `http://${host}:${port}` };
}

describe("sync: persistent server storage", () => {
  it("push, restart the server, pull: envelopes and data survive", async () => {
    const dir = tmpDir();
    const dbPath = join(dir, "sync-server.db");
    const { server, url } = await startServer(dbPath);
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      pkg.remember(a.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      const device = pkg.registerDevice(a.token, "laptop");
      const pushed = await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(pushed.memories, 2);
      assert.equal(server.envelopeCount("alice"), 1);

      // Restart the server on the same file: everything must still be there.
      await server.close();
      const restarted = await startServer(dbPath);
      try {
        assert.equal(restarted.server.envelopeCount("alice"), 1, "envelopes survive a server restart");
        const stored = restarted.server.storedEnvelopes("alice");
        assert.equal(stored.length, 1);
        assert.ok(!JSON.stringify(stored).includes("Cascade State University"), "stored envelopes stay opaque after restart");

        const b = makeUnlocked(pkg2, "alice", "Alice");
        const device2 = pkg2.registerDevice(b.token, "phone");
        const pulled = await pkg2.syncPull(restarted.url, b.token, device2.id, { syncSecret: "sync-secret-shared-1" });
        assert.equal(pulled.envelopes, 1);
        assert.equal(pulled.applied, 2);
        assert.equal(pkg2.recall(b.token, { key: "education.school" })[0]?.memory.value, "Cascade State University");
      } finally {
        await restarted.server.close();
      }
    } finally {
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("device revocation survives a server restart", async () => {
    const dir = tmpDir();
    const dbPath = join(dir, "sync-server.db");
    const { server, url } = await startServer(dbPath);
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const device = pkg.registerDevice(a.token, "laptop");
      await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      // Revoke on the server, then restart: the device must stay refused.
      await fetch(`${url}/sync/devices/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId: device.id }),
      });
      await server.close();
      const restarted = await startServer(dbPath);
      try {
        assert.equal(restarted.server.isDeviceAllowed(device.id), false, "revocation survives restart");
        await assert.rejects(
          () => pkg.syncPush(restarted.url, a.token, device.id, { syncSecret: "sync-secret-shared-1" }),
          (e: Error) => e.name === "AuthError",
        );
      } finally {
        await restarted.server.close();
      }
    } finally {
      pkg.close();
      cleanupVault(path);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("an in-memory server (no dbPath) still works exactly as in v2", async () => {
    const { server, url } = await startServer();
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      const device = pkg.registerDevice(a.token, "laptop");
      const pushed = await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(pushed.memories, 1);
      assert.equal(server.envelopeCount("alice"), 1);
    } finally {
      await server.close();
      pkg.close();
      cleanupVault(path);
    }
  });
});
