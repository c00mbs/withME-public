// Enrollment page tests: GET /enroll serves static HTML only — no identity
// data unauthenticated, no external assets, token never persisted client-side.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemoryPackage } from "../src/api";
import { createHttpAdapter } from "../src/http";
import { cleanupVault, tmpVault } from "./helpers";

async function start() {
  const path = tmpVault();
  const pkg = new MemoryPackage({ path });
  const adapter = createHttpAdapter({ pkg });
  const { host, port } = await adapter.listen();
  return {
    base: `http://${host}:${port}`,
    pkg,
    close: async () => {
      await adapter.close();
      pkg.close();
      cleanupVault(path);
    },
  };
}

describe("enrollment page", () => {
  it("serves HTML with no-store + CSP, unauthenticated, leaking no identity data", async () => {
    const h = await start();
    try {
      h.pkg.createIdentity({
        displayName: "Alex Mercer",
        handle: "alex",
        passphrase: "correct-horse-battery-staple",
      });
      const res = await fetch(`${h.base}/enroll`);
      assert.equal(res.status, 200);
      assert.match(res.headers.get("content-type") ?? "", /^text\/html; charset=utf-8/);
      assert.equal(res.headers.get("cache-control"), "no-store");
      const csp = res.headers.get("content-security-policy") ?? "";
      assert.match(csp, /default-src 'none'/);
      assert.match(csp, /connect-src 'self'/);
      assert.match(csp, /frame-ancestors 'none'/);
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
      assert.equal(res.headers.get("referrer-policy"), "no-referrer");

      const html = await res.text();
      assert.match(html, /withME|with<span/);
      assert.match(html, /Enroll this device/);
      // Static page only: no identity data, no tokens.
      assert.ok(!html.includes("Alex Mercer"), "page must not leak display name");
      assert.ok(!html.includes("correct-horse"), "page must not leak passphrase");
      // Zero external assets.
      assert.ok(!/src\s*=\s*"https?:/i.test(html), "no external scripts/images");
      assert.ok(!/href\s*=\s*"https?:/i.test(html), "no external links/stylesheets");
      assert.ok(!html.includes("@import"), "no CSS imports");
      // Token in memory only.
      assert.ok(!html.includes("localStorage"), "token must never touch localStorage");
      assert.ok(!html.includes("sessionStorage"), "token must never touch sessionStorage");
      assert.ok(!html.includes("document.cookie"), "token must never touch cookies");
      // Real flow wiring against the shipped endpoints.
      for (const p of [
        "/v1/unlock",
        "/v5/webauthn/register/begin",
        "/v5/webauthn/register/complete",
        "/v5/webauthn/credentials",
        "/v5/webauthn/credentials/revoke",
        "/v5/hey-its-me/begin",
        "/v5/hey-its-me/complete",
        "/v5/hey-its-me/cancel",
      ]) {
        assert.ok(html.includes(p), `page should call ${p}`);
      }
      assert.ok(html.includes("navigator.credentials.create"));
      assert.ok(html.includes("navigator.credentials.get"));
      // Honest copy.
      assert.match(html, /never a\s+biometric template/i);
      assert.match(html, /signal, never a credential/i);
    } finally {
      await h.close();
    }
  });

  it("only GET serves the page; other methods 404", async () => {
    const h = await start();
    try {
      const res = await fetch(`${h.base}/enroll`, { method: "POST", body: "{}" });
      assert.equal(res.status, 404);
    } finally {
      await h.close();
    }
  });

  it("credential endpoints still require auth (page grants nothing by itself)", async () => {
    const h = await start();
    try {
      const list = await fetch(`${h.base}/v5/webauthn/credentials`);
      assert.equal(list.status, 401);
      const begin = await fetch(`${h.base}/v5/webauthn/register/begin`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ rpId: "localhost", rpName: "withME", expectedOrigins: ["http://localhost"] }),
      });
      assert.equal(begin.status, 401);
    } finally {
      await h.close();
    }
  });
});
