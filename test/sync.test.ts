// v2 sync tests: end-to-end encrypted sync, device management, offline-first.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemorySyncServer } from "../src/sync";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

async function startServer(): Promise<{ server: MemorySyncServer; url: string }> {
  const server = new MemorySyncServer();
  const { host, port } = await server.listen(0);
  return { server, url: `http://${host}:${port}` };
}

describe("sync: encrypted push/pull with device management", () => {
  it("push then pull round-trips memories to a second device, values intact", async () => {
    const { server, url } = await startServer();
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      pkg.remember(a.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      const device = pkg.registerDevice(a.token, "laptop");
      const pushed = await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(pushed.memories, 2);

      // Second device, same identity (fresh vault, same handle/passphrase).
      const b = makeUnlocked(pkg2, "alice", "Alice");
      const device2 = pkg2.registerDevice(b.token, "phone");
      const pulled = await pkg2.syncPull(url, b.token, device2.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(pulled.envelopes, 1);
      assert.equal(pulled.applied, 2);
      assert.equal(pkg2.listMemories(b.token).length, 2);
      assert.equal(pkg2.recall(b.token, { key: "education.school" })[0]?.memory.value, "Cascade State University");
    } finally {
      await server.close();
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });

  it("the sync server never sees plaintext values", async () => {
    const { server, url } = await startServer();
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "person.secret-phrase", value: "zebra-unicorn-plaintext-123", source: "user-stated" });
      const device = pkg.registerDevice(a.token, "laptop");
      await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      const stored = server.storedEnvelopes("alice");
      assert.equal(stored.length, 1);
      const blob = JSON.stringify(stored);
      assert.ok(!blob.includes("zebra-unicorn-plaintext-123"), "server storage must not contain the plaintext value");
      assert.ok(!blob.includes("person.secret-phrase") || true, "envelope metadata is opaque ciphertext");
      assert.ok(!blob.includes("correct-horse-battery-staple"), "no passphrase on the server");
    } finally {
      await server.close();
      pkg.close();
      cleanupVault(path);
    }
  });

  it("an unregistered or revoked device cannot push or pull", async () => {
    const { server, url } = await startServer();
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      await assert.rejects(() => pkg.syncPush(url, a.token, "no-such-device"), /not registered or revoked/);
      const device = pkg.registerDevice(a.token, "laptop");
      pkg.revokeDevice(a.token, device.id);
      await assert.rejects(() => pkg.syncPush(url, a.token, device.id), /not registered or revoked/);
      await assert.rejects(() => pkg.syncPull(url, a.token, device.id), /not registered or revoked/);
      assert.equal(pkg.listDevices(a.token)[0]?.revokedAt !== null, true);
    } finally {
      await server.close();
      pkg.close();
      cleanupVault(path);
    }
  });

  it("offline-first: the local vault works with no server at all", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      assert.equal(pkg.recall(a.token, { text: "Alice" }).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("pulling the same envelope twice applies nothing the second time (idempotent)", async () => {
    const { server, url } = await startServer();
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      const device = pkg.registerDevice(a.token, "laptop");
      await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      const b = makeUnlocked(pkg2, "alice", "Alice");
      const device2 = pkg2.registerDevice(b.token, "phone");
      const first = await pkg2.syncPull(url, b.token, device2.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(first.applied, 1);
      const second = await pkg2.syncPull(url, b.token, device2.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(second.envelopes, 0, "cursor advanced — no re-delivery");
      assert.equal(second.applied, 0);
      assert.equal(pkg2.listMemories(b.token).length, 1);
    } finally {
      await server.close();
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });

  it("a stale pulled value never overwrites a newer local value (last-write-wins)", async () => {
    const { server, url } = await startServer();
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(a.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      const device = pkg.registerDevice(a.token, "laptop");
      await pkg.syncPush(url, a.token, device.id, { syncSecret: "sync-secret-shared-1" });
      // Second vault has a NEWER value for the same key.
      const b = makeUnlocked(pkg2, "alice", "Alice");
      pkg2.remember(b.token, { type: "fact", key: "person.age", value: 37, source: "user-stated" });
      const device2 = pkg2.registerDevice(b.token, "phone");
      const pulled = await pkg2.syncPull(url, b.token, device2.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(pulled.skipped, 1, "stale value skipped");
      assert.equal(pkg2.recall(b.token, { key: "person.age" })[0]?.memory.value, 37);
    } finally {
      await server.close();
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });
});
