// WebAuthn/passkey biometric approval tests.
//
// A software authenticator stands in for the enrolled device: it holds an
// ES256 private key (never given to withME), builds real authenticatorData
// + clientDataJSON, and signs real assertions. The UV flag simulates the
// platform biometric/PIN check the OS performs before signing. Everything
// withME verifies — challenge, origin, RP hash, flags, signature, counter,
// single-use, expiry, revocation — is exercised for real, including the
// adversarial paths.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from "node:crypto";
import { MemoryPackage } from "../src/api";
import { createHttpAdapter } from "../src/http";
import { cleanupVault, makePkg, makeUnlocked, tmpVault } from "./helpers";

const RP_ID = "example.com";
const ORIGIN = "https://example.com";
const PASS = "correct-horse-battery-staple";

function b64u(buf: Buffer): string {
  return buf.toString("base64url");
}
function sha256(buf: Buffer): Buffer {
  return createHash("sha256").update(buf).digest();
}

// --- minimal CBOR encoder for building attestation objects -----------------
function cborHead(major: number, arg: number): Buffer {
  if (arg < 24) return Buffer.from([(major << 5) | arg]);
  if (arg < 256) return Buffer.from([(major << 5) | 24, arg]);
  const b = Buffer.alloc(3);
  b[0] = (major << 5) | 25;
  b.writeUInt16BE(arg, 1);
  return b;
}
function cbor(value: unknown): Buffer {
  if (typeof value === "number") {
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === "string") {
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([cborHead(3, bytes.length), bytes]);
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHead(2, value.length), value]);
  if (Array.isArray(value)) return Buffer.concat([cborHead(4, value.length), ...value.map(cbor)]);
  if (value instanceof Map) {
    const parts = [cborHead(5, value.size)];
    for (const [k, v] of value) parts.push(cbor(k), cbor(v));
    return Buffer.concat(parts);
  }
  throw new Error("unsupported CBOR test value");
}

class SoftwareAuthenticator {
  readonly credentialId: Buffer = randomBytes(32);
  private readonly privateKey: KeyObject;
  private readonly x: Buffer;
  private readonly y: Buffer;
  signCount = 0;

  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    this.x = Buffer.from(jwk.x, "base64url");
    this.y = Buffer.from(jwk.y, "base64url");
  }

  get credentialIdB64u(): string {
    return b64u(this.credentialId);
  }

  private clientData(type: string, challenge: string, origin = ORIGIN, crossOrigin = false): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin }), "utf8");
  }

  private authData(opts: {
    rpId?: string;
    userPresent?: boolean;
    userVerified?: boolean;
    attested?: boolean;
    signCount?: number;
  }): Buffer {
    const flags =
      (opts.userPresent === false ? 0 : 0x01) |
      (opts.userVerified === false ? 0 : 0x04) |
      0x08 | // backup eligible
      (opts.attested ? 0x40 : 0);
    const head = Buffer.alloc(37);
    sha256(Buffer.from(opts.rpId ?? RP_ID, "utf8")).copy(head, 0);
    head[32] = flags;
    head.writeUInt32BE(opts.signCount ?? this.signCount, 33);
    if (!opts.attested) return head;
    const coseKey = new Map<number, unknown>([
      [1, 2], [3, -7], [-1, 1], [-2, this.x], [-3, this.y],
    ]);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(this.credentialId.length, 0);
    return Buffer.concat([head, Buffer.alloc(16), credIdLen, this.credentialId, cbor(coseKey)]);
  }

  registration(
    challenge: string,
    opts: {
      fmt?: string;
      origin?: string;
      rpId?: string;
      userVerified?: boolean;
      userPresent?: boolean;
      attStmt?: Map<string, unknown>;
      packedSignature?: boolean;
    } = {},
  ) {
    const clientDataJSON = this.clientData("webauthn.create", challenge, opts.origin);
    const authData = this.authData({
      attested: true,
      rpId: opts.rpId,
      userVerified: opts.userVerified,
      userPresent: opts.userPresent,
    });
    const fmt = opts.fmt ?? "none";
    let attStmt = opts.attStmt ?? new Map<string, unknown>();
    if (fmt === "packed" && !opts.attStmt) {
      const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
      const sig = cryptoSign("sha256", signed, this.privateKey);
      attStmt = new Map<string, unknown>([["alg", -7], ["sig", opts.packedSignature === false ? randomBytes(64) : sig]]);
    }
    const attestationObject = cbor(new Map<string, unknown>([
      ["fmt", fmt],
      ["attStmt", attStmt],
      ["authData", authData],
    ]));
    return {
      id: this.credentialIdB64u,
      rawId: this.credentialIdB64u,
      type: "public-key" as const,
      response: {
        clientDataJSON: b64u(clientDataJSON),
        attestationObject: b64u(attestationObject),
        transports: ["internal", "hybrid"],
      },
    };
  }

  assertion(
    challenge: string,
    opts: {
      origin?: string;
      rpId?: string;
      userVerified?: boolean;
      userPresent?: boolean;
      crossOrigin?: boolean;
      signCount?: number;
      userHandle?: string | null;
      tamperSignature?: boolean;
      type?: string;
    } = {},
  ) {
    this.signCount = opts.signCount ?? this.signCount + 1;
    const clientDataJSON = this.clientData(opts.type ?? "webauthn.get", challenge, opts.origin, opts.crossOrigin);
    const authData = this.authData({
      rpId: opts.rpId,
      userVerified: opts.userVerified,
      userPresent: opts.userPresent,
      signCount: this.signCount,
    });
    const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
    let signature = cryptoSign("sha256", signed, this.privateKey);
    if (opts.tamperSignature) {
      signature = Buffer.from(signature);
      signature[signature.length - 1] = (signature[signature.length - 1] as number) ^ 0xff;
    }
    return {
      id: this.credentialIdB64u,
      rawId: this.credentialIdB64u,
      type: "public-key" as const,
      response: {
        clientDataJSON: b64u(clientDataJSON),
        authenticatorData: b64u(authData),
        signature: b64u(signature),
        userHandle: opts.userHandle ?? null,
      },
    };
  }
}

function enroll(pkg: MemoryPackage, token: string, authn = new SoftwareAuthenticator()) {
  const begin = pkg.beginWebAuthnRegistration(token, {
    rpId: RP_ID,
    rpName: "withME test",
    expectedOrigins: [ORIGIN],
  });
  const record = pkg.completeWebAuthnRegistration(token, {
    registrationId: begin.registrationId,
    credential: authn.registration(begin.publicKey.challenge),
  });
  return { authn, record, begin };
}

function beginApproval(pkg: MemoryPackage, handle = "alice", passphrase = PASS, timeoutMs?: number) {
  return pkg.beginHeyItsMeUnlock({
    handle,
    passphrase,
    rpId: RP_ID,
    expectedOrigins: [ORIGIN],
    context: "New account sign-in",
    timeoutMs,
  });
}

describe("webauthn biometric approval: hey it's me", () => {
  it("passphrase + enrolled-device biometric approval unlocks; no template/private key stored", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "education.school", value: "Post University", source: "user-stated" });
      const { authn, record } = enroll(pkg, token);
      assert.equal(record.credentialId, authn.credentialIdB64u);
      assert.equal(record.algorithm, -7);
      assert.ok(record.publicKey.length > 20);
      assert.ok(!JSON.stringify(record).includes("private"));
      assert.ok(!("template" in record) && !("sample" in record));
      pkg.lock(token);

      const begin = beginApproval(pkg);
      assert.equal(begin.context, "New account sign-in");
      assert.equal(begin.publicKey.userVerification, "required");
      assert.deepEqual(begin.publicKey.allowCredentials.map((c) => c.id), [authn.credentialIdB64u]);

      const approved = pkg.completeHeyItsMeUnlock({
        approvalId: begin.approvalId,
        assertion: authn.assertion(begin.publicKey.challenge, { userHandle: record.userHandle }),
      });
      assert.ok(approved.token);
      const recalled = pkg.recall(approved.token, { text: "Post University" });
      assert.equal(recalled.length, 1);
      const listed = pkg.listWebAuthnCredentials(approved.token);
      assert.equal(listed[0]?.signCount, 1);
      assert.ok(listed[0]?.lastUsedAt);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("fails closed: wrong passphrase, unknown handle, and no enrolled credential", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      // No credential enrolled yet — even the right passphrase cannot begin.
      assert.throws(() => beginApproval(pkg), /no active WebAuthn biometric credential/);
      enroll(pkg, token);
      pkg.lock(token);
      assert.throws(() => beginApproval(pkg, "alice", "wrong-passphrase-123"), (e: Error) => e.name === "AuthError");
      assert.throws(() => beginApproval(pkg, "nobody", PASS), (e: Error) => e.name === "AuthError");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("approval is single-use: replaying the same assertion fails", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const { authn } = enroll(pkg, token);
      pkg.lock(token);
      const begin = beginApproval(pkg);
      const assertion = authn.assertion(begin.publicKey.challenge);
      const approved = pkg.completeHeyItsMeUnlock({ approvalId: begin.approvalId, assertion });
      assert.ok(approved.token);
      assert.throws(
        () => pkg.completeHeyItsMeUnlock({ approvalId: begin.approvalId, assertion }),
        /unknown, expired, or already used/,
      );
      // A fresh approval cannot reuse the old assertion (challenge differs).
      const begin2 = beginApproval(pkg);
      assert.throws(
        () => pkg.completeHeyItsMeUnlock({ approvalId: begin2.approvalId, assertion }),
        /challenge does not match/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("rejects tampered signature, wrong origin/RP, missing UV/UP, cross-origin, wrong ceremony", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const { authn } = enroll(pkg, token);
      pkg.lock(token);
      const cases: Array<[string, (challenge: string) => ReturnType<SoftwareAuthenticator["assertion"]>]> = [
        ["tampered signature", (c) => authn.assertion(c, { tamperSignature: true })],
        ["wrong origin", (c) => authn.assertion(c, { origin: "https://evil.example.com" })],
        ["wrong rp", (c) => authn.assertion(c, { rpId: "evil.example.com" })],
        ["no user verification", (c) => authn.assertion(c, { userVerified: false })],
        ["no user presence", (c) => authn.assertion(c, { userPresent: false })],
        ["cross-origin", (c) => authn.assertion(c, { crossOrigin: true })],
        ["wrong ceremony type", (c) => authn.assertion(c, { type: "webauthn.create" })],
      ];
      for (const [name, make] of cases) {
        const begin = beginApproval(pkg);
        assert.throws(
          () => pkg.completeHeyItsMeUnlock({ approvalId: begin.approvalId, assertion: make(begin.publicKey.challenge) }),
          (e: Error) => e.name === "AuthError",
          name,
        );
      }
      // And the honest path still works after all those failures.
      const begin = beginApproval(pkg);
      const approved = pkg.completeHeyItsMeUnlock({
        approvalId: begin.approvalId,
        assertion: authn.assertion(begin.publicKey.challenge),
      });
      assert.ok(approved.token);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("expired and cancelled approvals cannot complete", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const { authn } = enroll(pkg, token);
      pkg.lock(token);
      const short = beginApproval(pkg, "alice", PASS, 50);
      await new Promise((r) => setTimeout(r, 80));
      assert.throws(
        () => pkg.completeHeyItsMeUnlock({
          approvalId: short.approvalId,
          assertion: authn.assertion(short.publicKey.challenge),
        }),
        /unknown, expired, or already used/,
      );
      const begin = beginApproval(pkg);
      assert.equal(pkg.cancelHeyItsMeUnlock(begin.approvalId), true);
      assert.equal(pkg.cancelHeyItsMeUnlock(begin.approvalId), false);
      assert.throws(
        () => pkg.completeHeyItsMeUnlock({
          approvalId: begin.approvalId,
          assertion: authn.assertion(begin.publicKey.challenge),
        }),
        /unknown, expired, or already used/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("a credential that was not asked cannot approve; revoked credentials cannot approve", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const { authn, record } = enroll(pkg, token);
      const stranger = new SoftwareAuthenticator();
      pkg.lock(token);
      const begin = beginApproval(pkg);
      assert.throws(
        () => pkg.completeHeyItsMeUnlock({
          approvalId: begin.approvalId,
          assertion: stranger.assertion(begin.publicKey.challenge),
        }),
        /was not asked to approve/,
      );
      // Revoke, then even the enrolled device is refused at begin.
      const tok2 = pkg.unlock({ handle: "alice", passphrase: PASS });
      pkg.revokeWebAuthnCredential(tok2.token, record.credentialId);
      assert.ok(pkg.listWebAuthnCredentials(tok2.token)[0]?.revokedAt);
      pkg.lock(tok2.token);
      assert.throws(() => beginApproval(pkg), /no active WebAuthn biometric credential/);
      void authn;
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("signature-counter rollback (cloned authenticator) is rejected", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const { authn } = enroll(pkg, token);
      pkg.lock(token);
      const b1 = beginApproval(pkg);
      pkg.completeHeyItsMeUnlock({
        approvalId: b1.approvalId,
        assertion: authn.assertion(b1.publicKey.challenge, { signCount: 5 }),
      });
      const b2 = beginApproval(pkg);
      assert.throws(
        () => pkg.completeHeyItsMeUnlock({
          approvalId: b2.approvalId,
          assertion: authn.assertion(b2.publicKey.challenge, { signCount: 5 }),
        }),
        /counter did not advance/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("registration requires a live session, is single-use, and rejects duplicates/bad attestation", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const authn = new SoftwareAuthenticator();
      const begin = pkg.beginWebAuthnRegistration(token, {
        rpId: RP_ID, rpName: "withME test", expectedOrigins: [ORIGIN],
      });
      // Wrong origin attestation fails AND consumes the ceremony.
      assert.throws(
        () => pkg.completeWebAuthnRegistration(token, {
          registrationId: begin.registrationId,
          credential: authn.registration(begin.publicKey.challenge, { origin: "https://evil.example.com" }),
        }),
        (e: Error) => e.name === "AuthError",
      );
      assert.throws(
        () => pkg.completeWebAuthnRegistration(token, {
          registrationId: begin.registrationId,
          credential: authn.registration(begin.publicKey.challenge),
        }),
        /unknown or expired/,
      );
      // Honest enrollment, then the same credential cannot enroll twice.
      enroll(pkg, token, authn);
      const begin2 = pkg.beginWebAuthnRegistration(token, {
        rpId: RP_ID, rpName: "withME test", expectedOrigins: [ORIGIN],
      });
      assert.deepEqual(begin2.publicKey.excludeCredentials.map((c) => c.id), [authn.credentialIdB64u]);
      assert.throws(
        () => pkg.completeWebAuthnRegistration(token, {
          registrationId: begin2.registrationId,
          credential: authn.registration(begin2.publicKey.challenge),
        }),
        /already enrolled/,
      );
      // No UV at enrollment is refused; packed self-attestation is accepted;
      // certificate-chain attestation is refused honestly.
      const noUv = new SoftwareAuthenticator();
      const b3 = pkg.beginWebAuthnRegistration(token, { rpId: RP_ID, rpName: "t", expectedOrigins: [ORIGIN] });
      assert.throws(
        () => pkg.completeWebAuthnRegistration(token, {
          registrationId: b3.registrationId,
          credential: noUv.registration(b3.publicKey.challenge, { userVerified: false }),
        }),
        /user verification/,
      );
      const packed = new SoftwareAuthenticator();
      const b4 = pkg.beginWebAuthnRegistration(token, { rpId: RP_ID, rpName: "t", expectedOrigins: [ORIGIN] });
      const rec = pkg.completeWebAuthnRegistration(token, {
        registrationId: b4.registrationId,
        credential: packed.registration(b4.publicKey.challenge, { fmt: "packed" }),
      });
      assert.equal(rec.credentialId, packed.credentialIdB64u);
      const chained = new SoftwareAuthenticator();
      const b5 = pkg.beginWebAuthnRegistration(token, { rpId: RP_ID, rpName: "t", expectedOrigins: [ORIGIN] });
      assert.throws(
        () => pkg.completeWebAuthnRegistration(token, {
          registrationId: b5.registrationId,
          credential: chained.registration(b5.publicKey.challenge, {
            fmt: "packed",
            attStmt: new Map<string, unknown>([["alg", -7], ["sig", randomBytes(64)], ["x5c", [randomBytes(32)]]]),
          }),
        }),
        /certificate-chain/,
      );
      // Locked-out callers cannot even begin enrollment.
      pkg.lock(token);
      assert.throws(
        () => pkg.beginWebAuthnRegistration(token, { rpId: RP_ID, rpName: "t", expectedOrigins: [ORIGIN] }),
        (e: Error) => e.name === "AuthError",
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("export/import carries credential public keys so the enrolled device still approves on a new account", () => {
    const a = makePkg();
    const bPath = tmpVault();
    const b = new MemoryPackage({ path: bPath });
    try {
      const { token } = makeUnlocked(a.pkg);
      a.pkg.remember(token, { type: "fact", key: "education.school", value: "Post University", source: "user-stated" });
      const { authn } = enroll(a.pkg, token);
      const exported = a.pkg.exportIdentity(token, {
        exportPassphrase: "export-passphrase-123",
        confirm: true,
      });
      // Fresh account/vault, fresh identity — the "hey it's me" cold start.
      const { token: bToken } = makeUnlocked(b, "alice2", "Alice Example", "another-passphrase-456");
      const result = b.importIdentity(bToken, {
        exportData: exported,
        exportPassphrase: "export-passphrase-123",
      });
      assert.equal(result.webauthnCredentialsImported, 1);
      b.lock(bToken);
      const begin = b.beginHeyItsMeUnlock({
        handle: "alice2",
        passphrase: "another-passphrase-456",
        rpId: RP_ID,
        expectedOrigins: [ORIGIN],
        context: "New account sign-in",
      });
      const approved = b.completeHeyItsMeUnlock({
        approvalId: begin.approvalId,
        assertion: authn.assertion(begin.publicKey.challenge),
      });
      assert.ok(approved.token);
      assert.equal(b.recall(approved.token, { text: "Post University" }).length, 1);
    } finally {
      a.pkg.close();
      b.close();
      cleanupVault(a.path);
      cleanupVault(bPath);
    }
  });

  it("rp/origin validation refuses schemes, paths, and off-RP origins", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      for (const input of [
        { rpId: "https://example.com", rpName: "t", expectedOrigins: [ORIGIN] },
        { rpId: RP_ID, rpName: "t", expectedOrigins: ["https://example.com/path"] },
        { rpId: RP_ID, rpName: "t", expectedOrigins: ["https://other.com"] },
        { rpId: RP_ID, rpName: "t", expectedOrigins: ["http://example.com"] },
        { rpId: RP_ID, rpName: "t", expectedOrigins: [] },
      ]) {
        assert.throws(() => pkg.beginWebAuthnRegistration(token, input), (e: Error) => e.name === "ValidationError");
      }
      // Subdomain origin under the RP is fine; localhost http is fine.
      const ok = pkg.beginWebAuthnRegistration(token, {
        rpId: RP_ID, rpName: "t", expectedOrigins: ["https://app.example.com"],
      });
      assert.ok(ok.registrationId);
      const local = pkg.beginWebAuthnRegistration(token, {
        rpId: "localhost", rpName: "t", expectedOrigins: ["http://localhost:3000"],
      });
      assert.ok(local.registrationId);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("full flow over HTTP: register, list, hey-its-me begin/complete, revoke", async () => {
    const path = tmpVault();
    const pkg = new MemoryPackage({ path });
    const adapter = createHttpAdapter({ pkg });
    const { host, port } = await adapter.listen();
    const base = `http://${host}:${port}`;
    const post = async (p: string, body: unknown, token?: string) => {
      const res = await fetch(`${base}${p}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify(body),
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };
    try {
      await post("/v1/identities", { displayName: "Alice Example", handle: "alice", passphrase: PASS });
      const unlocked = await post("/v1/unlock", { handle: "alice", passphrase: PASS });
      const token = (unlocked.json.token as Record<string, unknown>).token as string;

      const authn = new SoftwareAuthenticator();
      const begin = await post("/v5/webauthn/register/begin", {
        rpId: RP_ID, rpName: "withME test", expectedOrigins: [ORIGIN],
      }, token);
      assert.equal(begin.status, 200);
      const challenge = (begin.json.publicKey as Record<string, unknown>).challenge as string;
      const complete = await post("/v5/webauthn/register/complete", {
        registrationId: begin.json.registrationId,
        credential: authn.registration(challenge),
      }, token);
      assert.equal(complete.status, 201);

      const listRes = await fetch(`${base}/v5/webauthn/credentials`, {
        headers: { authorization: `Bearer ${token}` },
      });
      const list = (await listRes.json()) as { credentials: unknown[] };
      assert.equal(list.credentials.length, 1);

      const heyBegin = await post("/v5/hey-its-me/begin", {
        handle: "alice", passphrase: PASS, rpId: RP_ID,
        expectedOrigins: [ORIGIN], context: "New account sign-in",
      });
      assert.equal(heyBegin.status, 200);
      const heyChallenge = (heyBegin.json.publicKey as Record<string, unknown>).challenge as string;
      const heyComplete = await post("/v5/hey-its-me/complete", {
        approvalId: heyBegin.json.approvalId,
        assertion: authn.assertion(heyChallenge),
      });
      assert.equal(heyComplete.status, 200);
      assert.ok((heyComplete.json.token as Record<string, unknown>).token);

      const revoke = await post("/v5/webauthn/credentials/revoke", {
        credentialId: authn.credentialIdB64u,
      }, token);
      assert.equal(revoke.status, 200);
      const heyAgain = await post("/v5/hey-its-me/begin", {
        handle: "alice", passphrase: PASS, rpId: RP_ID, expectedOrigins: [ORIGIN],
      });
      assert.equal(heyAgain.status, 401);
    } finally {
      await adapter.close();
      pkg.close();
      cleanupVault(path);
    }
  });
});
