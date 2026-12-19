// Cryptography for memory-package v3.
// AES-256-GCM + **Argon2id as the DEFAULT KDF** (hard native dependency in
// v3, `argon2` in `dependencies`). PBKDF2-HMAC-SHA256 (210,000 iterations)
// remains the explicit fallback: if the native module cannot load, the
// caller falls back to PBKDF2 — and the fallback is RECORDED (the stored
// kek_params say pbkdf2, and the vault writes a `kdf-fallback` audit event),
// never a silent downgrade.
//
// Sync/async split: the `argon2` package exposes only an async `hash()`.
// The async API (`deriveKekWithParams`, `createIdentityAsync`,
// `unlockAsync`) is the preferred path. The sync API (`createIdentity`,
// `unlock`) still works with Argon2id identities via a short-lived child
// process bridge (`deriveArgon2Sync`): it spawns `node -e` with the
// passphrase passed on stdin (never argv), hashes, and returns the raw
// 32-byte KEK on stdout. This is documented, ~50–150 ms per derivation,
// and is the only way a synchronous call can use a natively-async KDF.
// If the bridge itself fails, derivation throws StorageError (fail closed)
// — it never silently falls back to PBKDF2 inside a derivation.
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  pbkdf2Sync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { auth, storage, type KekParams, type KdfKind } from "./types";

export const KDF_ITERATIONS = 210_000;
export const SALT_BYTES = 16;
export const DEK_BYTES = 32;
export const IV_BYTES = 12;

/** Default KDF in v3. */
export const DEFAULT_KDF: KdfKind = "argon2id";

/** Argon2id defaults (OWASP-ish, modest for a local vault): 19 MiB, 2 passes, 1 lane. */
export const ARGON2_MEMORY_COST = 19_456;
export const ARGON2_TIME_COST = 2;
export const ARGON2_PARALLELISM = 1;

export interface EncryptedBlob {
  iv: Buffer;
  ciphertext: Buffer;
}

export function randomSalt(): Buffer {
  return randomBytes(SALT_BYTES);
}

export function deriveKek(passphrase: string, salt: Buffer): Buffer {
  if (passphrase.length < 8) {
    throw new Error("passphrase must be at least 8 characters");
  }
  return pbkdf2Sync(passphrase, salt, KDF_ITERATIONS, 32, "sha256");
}

export function defaultKekParams(): KekParams {
  // The default for NEW identities in v3 is Argon2id when the native
  // module is present; PBKDF2 is the recorded fallback when it is not.
  if (argon2Available()) {
    return {
      kdf: "argon2id",
      memoryCost: ARGON2_MEMORY_COST,
      timeCost: ARGON2_TIME_COST,
      parallelism: ARGON2_PARALLELISM,
    };
  }
  return { kdf: "pbkdf2-sha256", iterations: KDF_ITERATIONS };
}

/** PBKDF2 params, explicitly — used when a caller asks for PBKDF2, or when
 *  the fallback path must record what was actually used. */
export function pbkdf2KekParams(): KekParams {
  return { kdf: "pbkdf2-sha256", iterations: KDF_ITERATIONS };
}

export function parseKekParams(raw: string): KekParams {
  try {
    const p = JSON.parse(raw) as KekParams;
    if (p.kdf === "argon2id") {
      return {
        kdf: "argon2id",
        memoryCost: typeof p.memoryCost === "number" ? p.memoryCost : ARGON2_MEMORY_COST,
        timeCost: typeof p.timeCost === "number" ? p.timeCost : ARGON2_TIME_COST,
        parallelism: typeof p.parallelism === "number" ? p.parallelism : ARGON2_PARALLELISM,
      };
    }
    return { kdf: "pbkdf2-sha256", iterations: typeof p.iterations === "number" ? p.iterations : KDF_ITERATIONS };
  } catch {
    // Corrupt stored params: fail safe to the legacy PBKDF2 shape, never
    // invent an Argon2id identity that was never created that way.
    return pbkdf2KekParams();
  }
}

// --- Optional Argon2id ------------------------------------------------------
// Loaded lazily, once, via createRequire so a missing package is a normal
// runtime condition, not an import-time crash. No `import "argon2"` anywhere.

type Argon2Module = {
  argon2id: number;
  hash: (password: string | Buffer, options: Record<string, unknown>) => Promise<Buffer | string>;
};

let argon2Cache: Argon2Module | null | undefined;
export function loadArgon2(): Argon2Module | null {
  if (argon2Cache !== undefined) return argon2Cache;
  try {
    const req = createRequire(__filename);
    const mod = req("argon2") as Argon2Module;
    if (typeof mod.hash !== "function") throw new Error("argon2 module has no hash()");
    argon2Cache = mod;
  } catch {
    argon2Cache = null;
  }
  return argon2Cache;
}

export function argon2Available(): boolean {
  return loadArgon2() !== null;
}

export function availableKdfs(): KdfKind[] {
  return argon2Available() ? ["pbkdf2-sha256", "argon2id"] : ["pbkdf2-sha256"];
}

// --- Synchronous Argon2id bridge -------------------------------------------
// The argon2 package has no sync hash API, so the sync call paths derive
// Argon2id KEKs in a short-lived child process. The child script is fixed
// (no caller-controlled code), the passphrase and salt travel on stdin as
// JSON (never argv / environment, so they never appear in a process list),
// and the raw KEK comes back base64 on stdout. Any failure of the bridge
// throws StorageError — fail closed, never a silent PBKDF2 downgrade.
const ARGON2_SYNC_SCRIPT = `
const fs = require("node:fs");
const argon2 = require(process.env.MEMORY_PACKAGE_ARGON2_PATH);
let input = "";
process.stdin.on("data", (c) => { input += c; });
process.stdin.on("end", async () => {
  try {
    const { passphrase, saltB64, memoryCost, timeCost, parallelism } = JSON.parse(input);
    const raw = await argon2.hash(passphrase, {
      salt: Buffer.from(saltB64, "base64"),
      type: argon2.argon2id,
      memoryCost, timeCost, parallelism,
      hashLength: 32, raw: true,
    });
    process.stdout.write(Buffer.isBuffer(raw) ? raw.toString("base64") : Buffer.from(String(raw), "utf8").toString("base64"));
  } catch (e) {
    process.stderr.write(String((e && e.message) || e));
    process.exit(1);
  }
});
`;

export function argon2ModulePath(): string | null {
  if (!argon2Available()) return null;
  try {
    return createRequire(__filename).resolve("argon2");
  } catch {
    return null;
  }
}

/** Derive an Argon2id KEK synchronously (child-process bridge). */
export function deriveArgon2Sync(passphrase: string, salt: Buffer, params: KekParams): Buffer {
  const modulePath = argon2ModulePath();
  if (!modulePath) {
    throw storage("argon2 module is not available on this runtime — cannot derive an Argon2id KEK synchronously");
  }
  if (passphrase.length < 8) throw new Error("passphrase must be at least 8 characters");
  // node:sqlite returns BLOB columns as Uint8Array, NOT Buffer — and
  // Uint8Array.toString("base64") ignores the encoding and returns a
  // comma-joined decimal string, which would silently derive a DIFFERENT
  // KEK than the one used at creation. Normalise to a real Buffer first.
  const saltBuf = Buffer.isBuffer(salt) ? salt : Buffer.from(salt);
  const payload = JSON.stringify({
    passphrase,
    saltB64: saltBuf.toString("base64"),
    memoryCost: params.memoryCost ?? ARGON2_MEMORY_COST,
    timeCost: params.timeCost ?? ARGON2_TIME_COST,
    parallelism: params.parallelism ?? ARGON2_PARALLELISM,
  });
  const child = spawnSync(process.execPath, ["-e", ARGON2_SYNC_SCRIPT], {
    input: payload,
    encoding: "utf8",
    maxBuffer: 1024 * 1024,
    timeout: 60_000,
    env: { ...process.env, MEMORY_PACKAGE_ARGON2_PATH: modulePath },
  });
  if (child.error) {
    throw storage(`Argon2id sync bridge failed to start: ${child.error.message}`);
  }
  if (child.status !== 0) {
    throw storage(`Argon2id sync bridge failed: ${(child.stderr ?? "").trim() || "unknown error"}`);
  }
  const out = (child.stdout ?? "").trim();
  if (!out) throw storage("Argon2id sync bridge returned no output");
  const kek = Buffer.from(out, "base64");
  if (kek.length !== 32) throw storage("Argon2id sync bridge returned a malformed KEK");
  return kek;
}

/** Synchronous KEK derivation under the given params (PBKDF2 direct,
 *  Argon2id via the sync bridge). */
export function deriveKekWithParamsSync(passphrase: string, salt: Buffer, params: KekParams): Buffer {
  if (passphrase.length < 8) throw new Error("passphrase must be at least 8 characters");
  // Normalise: node:sqlite BLOBs arrive as Uint8Array, not Buffer.
  const saltBuf = Buffer.isBuffer(salt) ? salt : Buffer.from(salt);
  if (params.kdf === "argon2id") return deriveArgon2Sync(passphrase, saltBuf, params);
  return pbkdf2Sync(passphrase, saltBuf, params.iterations ?? KDF_ITERATIONS, 32, "sha256");
}

/** Derive a KEK under the given params. Argon2id is async (native binding). */
export async function deriveKekWithParams(
  passphrase: string,
  salt: Buffer,
  params: KekParams,
): Promise<Buffer> {
  if (passphrase.length < 8) throw new Error("passphrase must be at least 8 characters");
  if (params.kdf === "argon2id") {
    const argon2 = loadArgon2();
    if (!argon2) {
      // Fallback, never a crash: record the fallback at the call site.
      return deriveKek(passphrase, salt);
    }
    const raw = await argon2.hash(passphrase, {
      salt,
      type: argon2.argon2id,
      memoryCost: params.memoryCost ?? ARGON2_MEMORY_COST,
      timeCost: params.timeCost ?? ARGON2_TIME_COST,
      parallelism: params.parallelism ?? ARGON2_PARALLELISM,
      hashLength: 32,
      raw: true,
    });
    return Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), "utf8").subarray(0, 32);
  }
  return pbkdf2Sync(passphrase, salt, params.iterations ?? KDF_ITERATIONS, 32, "sha256");
}

/** Resolve a requested KDF to the one actually usable on this runtime.
 *  v3: no request (undefined) means the DEFAULT — Argon2id when the native
 *  module is present, PBKDF2 with fellBack: true when it is not. An explicit
 *  "pbkdf2-sha256" request is always honoured. A fallback is never silent:
 *  callers must record it (the vault writes a `kdf-fallback` audit event). */
export function resolveKdf(requested: KdfKind | undefined): { params: KekParams; fellBack: boolean } {
  if (requested === "pbkdf2-sha256") {
    return { params: pbkdf2KekParams(), fellBack: false };
  }
  if (requested === "argon2id" || requested === undefined) {
    if (argon2Available()) {
      return {
        params: {
          kdf: "argon2id",
          memoryCost: ARGON2_MEMORY_COST,
          timeCost: ARGON2_TIME_COST,
          parallelism: ARGON2_PARALLELISM,
        },
        fellBack: false,
      };
    }
    return { params: pbkdf2KekParams(), fellBack: true };
  }
  return { params: pbkdf2KekParams(), fellBack: false };
}

export function encryptWithKey(key: Buffer, plaintext: Buffer): EncryptedBlob {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, ciphertext: Buffer.concat([ciphertext, tag]) };
}

export function decryptWithKey(key: Buffer, iv: Buffer, blob: Buffer): Buffer {
  if (blob.length < 16) throw auth();
  const tag = blob.subarray(blob.length - 16);
  const ciphertext = blob.subarray(0, blob.length - 16);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw auth();
  }
}

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

export function newDek(): Buffer {
  return randomBytes(DEK_BYTES);
}

export function wrapDek(dek: Buffer, kek: Buffer): { iv: Buffer; wrapped: Buffer } {
  const { iv, ciphertext } = encryptWithKey(kek, dek);
  return { iv, wrapped: ciphertext };
}

export function unwrapDek(wrapped: Buffer, iv: Buffer, kek: Buffer): Buffer {
  try {
    return decryptWithKey(kek, iv, wrapped);
  } catch (e) {
    if (e instanceof Error && e.name === "AuthError") throw e;
    throw auth();
  }
}

export function assertBufferLength(buf: Buffer, expected: number, what: string): void {
  if (buf.length !== expected) {
    throw storage(`${what} has wrong length: expected ${expected}, got ${buf.length}`);
  }
}
