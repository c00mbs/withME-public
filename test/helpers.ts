// Test helpers: one isolated vault file per test, cleaned up afterwards.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryPackage } from "../src/api";

export function tmpVault(): string {
  const dir = mkdtempSync(join(tmpdir(), "memory-package-test-"));
  return join(dir, "test.vault.db");
}

export function cleanupVault(path: string): void {
  const dir = path.slice(0, path.lastIndexOf("/"));
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    /* best effort */
  }
}

export function makePkg(path?: string): { pkg: MemoryPackage; path: string } {
  const p = path ?? tmpVault();
  return { pkg: new MemoryPackage({ path: p }), path: p };
}

export function makeUnlocked(
  pkg: MemoryPackage,
  handle = "alice",
  displayName = "Alice Example",
  passphrase = "correct-horse-battery-staple",
): { token: string; identityId: string } {
  const identity = pkg.createIdentity({ displayName, handle, passphrase });
  const tok = pkg.unlock({ handle, passphrase });
  return { token: tok.token, identityId: identity.id };
}
