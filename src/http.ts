// HTTP/JSON adapter — the same operations as the TypeScript API, over HTTP,
// so any bot or assistant (any language) can plug in.
// Binds to 127.0.0.1 by default. Never logs values, passphrases, or tokens.
// Auth: `Authorization: Bearer <unlock-token>` on every endpoint except
// /health and /unlock. All bodies are JSON; all errors are
// `{error: {code, message}}` with the HTTP status from SPEC §7.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { MemoryPackage } from "./api";
import { ENROLL_PAGE_HTML } from "./enroll-page";
import { MemoryPackageError } from "./types";

const HTTP_STATUS: Record<string, number> = {
  ValidationError: 400,
  AuthError: 401,
  NotFoundError: 404,
  ConflictError: 409,
  LockedError: 423,
  WorkflowError: 500,
  StorageError: 500,
};

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  res.end(text);
}

function sendError(res: ServerResponse, e: unknown): void {
  if (e instanceof MemoryPackageError) {
    sendJson(res, HTTP_STATUS[e.code] ?? 500, { error: { code: e.code, message: e.message } });
    return;
  }
  sendJson(res, 500, { error: { code: "StorageError", message: "Internal error" } });
}

function bearerToken(req: IncomingMessage): string {
  const h = req.headers.authorization ?? "";
  if (!h.startsWith("Bearer ")) throw new MemoryPackageError("AuthError", "Missing unlock token");
  return h.slice("Bearer ".length);
}

function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 1_048_576) {
        reject(new MemoryPackageError("ValidationError", "Request body too large (max 1 MB)"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          reject(new MemoryPackageError("ValidationError", "Request body must be a JSON object"));
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new MemoryPackageError("ValidationError", "Request body is not valid JSON"));
      }
    });
    req.on("error", reject);
  });
}

export interface HttpAdapterOptions {
  pkg: MemoryPackage;
  host?: string;
  port?: number;
}

export function createHttpAdapter(opts: HttpAdapterOptions) {
  const pkg = opts.pkg;
  const server = createServer((req, res) => {
    void handle(req, res).catch((e: unknown) => sendError(res, e));
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const path = url.pathname;
    const method = req.method ?? "GET";

    if (method === "GET" && path === "/health") {
      sendJson(res, 200, { ok: true, package: "withme", version: "4.5.0" });
      return;
    }

    // Static enrollment page (no identity data; every action it takes goes
    // through the authenticated endpoints below). No-store + strict CSP:
    // inline script/style only, same-origin fetches only, never framed.
    if (method === "GET" && path === "/enroll") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-length": Buffer.byteLength(ENROLL_PAGE_HTML),
        "cache-control": "no-store",
        "content-security-policy":
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
          "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
      });
      res.end(ENROLL_PAGE_HTML);
      return;
    }

    if (method === "POST" && path === "/v1/identities") {
      const body = await readBody(req);
      const identity = pkg.createIdentity({
        displayName: String(body.displayName ?? ""),
        handle: String(body.handle ?? ""),
        passphrase: String(body.passphrase ?? ""),
      });
      sendJson(res, 201, { identity });
      return;
    }

    if (method === "POST" && path === "/v1/unlock") {
      const body = await readBody(req);
      const token = pkg.unlock({
        handle: String(body.handle ?? ""),
        passphrase: String(body.passphrase ?? ""),
      });
      sendJson(res, 200, { token });
      return;
    }

    if (method === "POST" && path === "/v1/lock") {
      pkg.lock(bearerToken(req));
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === "GET" && path === "/v1/identities") {
      bearerToken(req); // any valid token proves the caller is authenticated
      sendJson(res, 200, { identities: pkg.listIdentities() });
      return;
    }

    if (method === "POST" && path === "/v1/remember") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const record = pkg.remember(
        token,
        {
          type: body.type as never,
          key: String(body.key ?? ""),
          value: (body.value ?? null) as never,
          confidence: typeof body.confidence === "number" ? body.confidence : undefined,
          source: String(body.source ?? ""),
        },
        typeof body.idempotencyKey === "string" ? { idempotencyKey: body.idempotencyKey } : undefined,
      );
      sendJson(res, 200, { memory: record });
      return;
    }

    if (method === "GET" && path === "/v1/recall") {
      const token = bearerToken(req);
      const results = pkg.recall(token, {
        type: (url.searchParams.get("type") ?? undefined) as never,
        key: url.searchParams.get("key") ?? undefined,
        text: url.searchParams.get("text") ?? undefined,
        limit: url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined,
      });
      sendJson(res, 200, { results });
      return;
    }

    if (method === "GET" && path === "/v1/memories") {
      const token = bearerToken(req);
      sendJson(res, 200, {
        memories: pkg.listMemories(token, {
          type: (url.searchParams.get("type") ?? undefined) as never,
          limit: url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined,
        }),
      });
      return;
    }

    if (method === "POST" && path === "/v1/forget") {
      const token = bearerToken(req);
      const body = await readBody(req);
      sendJson(res, 200, pkg.forget(token, { type: body.type as never, key: String(body.key ?? "") }));
      return;
    }

    if (method === "POST" && path === "/v1/export") {
      const token = bearerToken(req);
      const body = await readBody(req);
      if (body.confirm !== true) {
        throw new MemoryPackageError("ValidationError", "export requires confirm: true");
      }
      sendJson(res, 200, {
        export: pkg.exportIdentity(token, {
          exportPassphrase: String(body.exportPassphrase ?? ""),
          confirm: true,
        }),
      });
      return;
    }

    if (method === "POST" && path === "/v2/recognize") {
      const body = await readBody(req);
      const result = pkg.recognizeFromText(String(body.text ?? ""));
      sendJson(res, 200, { recognition: result });
      return;
    }

    if (method === "POST" && path === "/v2/share") {
      const token = bearerToken(req);
      const body = await readBody(req);
      // Sharing via HTTP requires the grantee to be unlocked in this process;
      // the HTTP adapter therefore accepts a grantee token in the body.
      const share = pkg.shareMemory(
        token,
        String(body.granteeToken ?? ""),
        {
          type: body.type as never,
          key: String(body.key ?? ""),
          granteeHandle: String(body.granteeHandle ?? ""),
          consent: body.consent === true ? true : (undefined as never),
        },
      );
      sendJson(res, 201, { share });
      return;
    }

    if (method === "POST" && path === "/v3/cross-vault/share") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const created = pkg.createCrossVaultShare(token, {
        type: body.type as never,
        key: String(body.key ?? ""),
        granteeHandle: String(body.granteeHandle ?? ""),
        granteeVaultHint: typeof body.granteeVaultHint === "string" ? body.granteeVaultHint : undefined,
        consent: body.consent === true ? true : (undefined as never),
        consentDetail: typeof body.consentDetail === "string" ? body.consentDetail : undefined,
      });
      sendJson(res, 201, { share: created.share, envelope: created.envelope, shareSecret: created.shareSecret });
      return;
    }

    if (method === "POST" && path === "/v3/cross-vault/accept") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const received = pkg.acceptCrossVaultShare(token, {
        envelope: String(body.envelope ?? ""),
        shareSecret: String(body.shareSecret ?? ""),
        consent: body.consent === true ? true : (undefined as never),
      });
      sendJson(res, 201, { received });
      return;
    }

    if (method === "POST" && path === "/v3/cross-vault/revoke") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const out = pkg.revokeCrossVaultShare(token, String(body.shareId ?? ""), String(body.shareSecret ?? ""));
      sendJson(res, 200, { share: out.share, revocationNotice: out.revocationNotice });
      return;
    }

    if (method === "POST" && path === "/v3/cross-vault/apply-revocation") {
      const token = bearerToken(req);
      const body = await readBody(req);
      sendJson(res, 200, pkg.applyCrossVaultRevocation(token, body.notice as never));
      return;
    }

    // v4: instant revocation channel (sync server) + transformer recall.
    if (method === "POST" && path === "/v4/cross-vault/publish-revocation") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const out = await pkg.publishCrossVaultRevocation(
        String(body.serverUrl ?? ""),
        String(body.deviceId ?? ""),
        token,
        String(body.shareId ?? ""),
        String(body.shareSecret ?? ""),
      );
      sendJson(res, 200, out);
      return;
    }

    if (method === "POST" && path === "/v4/cross-vault/republish-revocation") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const out = await pkg.republishCrossVaultRevocation(
        String(body.serverUrl ?? ""),
        String(body.deviceId ?? ""),
        token,
        String(body.shareId ?? ""),
      );
      sendJson(res, 200, out);
      return;
    }

    if (method === "POST" && path === "/v4/revocations/check") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const out = await pkg.checkRevocations(String(body.serverUrl ?? ""), String(body.deviceId ?? ""), token);
      sendJson(res, 200, out);
      return;
    }

    if (method === "POST" && path === "/v4/cross-vault/accept-via-sync") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const received = await pkg.acceptCrossVaultShareViaSync(
        String(body.serverUrl ?? ""),
        String(body.deviceId ?? ""),
        token,
        {
          envelope: String(body.envelope ?? ""),
          shareSecret: String(body.shareSecret ?? ""),
          consent: body.consent === true ? true : (undefined as never),
        },
      );
      sendJson(res, 201, { received });
      return;
    }

    if (method === "POST" && path === "/v4/recall-async") {
      const token = bearerToken(req);
      const body = await readBody(req);
      const results = await pkg.recallAsync(token, {
        type: body.type as never,
        key: typeof body.key === "string" ? body.key : undefined,
        text: typeof body.text === "string" ? body.text : undefined,
        limit: typeof body.limit === "number" ? body.limit : undefined,
        useVector: body.useVector === true,
      });
      sendJson(res, 200, { results });
      return;
    }

    if (method === "GET" && path === "/v4/transformer-status") {
      sendJson(res, 200, { transformer: pkg.transformerStatus() });
      return;
    }

    if (method === "POST" && path === "/v3/calibrate") {
      const body = await readBody(req);
      sendJson(res, 200, {
        calibration: pkg.calibrateRecognition({
          personas: typeof body.personas === "number" ? body.personas : undefined,
          seed: typeof body.seed === "number" ? body.seed : undefined,
        }),
      });
      return;
    }

    if (method === "POST" && path === "/v1/import") {
      const token = bearerToken(req);
      const body = await readBody(req);
      sendJson(res, 200, pkg.importIdentity(token, {
        exportData: String(body.exportData ?? ""),
        exportPassphrase: String(body.exportPassphrase ?? ""),
        conflictPolicy: (body.conflictPolicy as never) ?? undefined,
      }));
      return;
    }

    // v4.5: WebAuthn/passkey biometric approval ("hey it's me").
    // Registration + credential management require a live session;
    // hey-its-me begin takes handle+passphrase (no session issued) and
    // complete takes the enrolled device's biometric assertion.
    if (method === "POST" && path === "/v5/webauthn/register/begin") {
      const token = bearerToken(req);
      const body = await readBody(req);
      sendJson(res, 200, pkg.beginWebAuthnRegistration(token, {
        rpId: String(body.rpId ?? ""),
        rpName: String(body.rpName ?? ""),
        expectedOrigins: body.expectedOrigins as string[],
        userName: typeof body.userName === "string" ? body.userName : undefined,
        userDisplayName: typeof body.userDisplayName === "string" ? body.userDisplayName : undefined,
        timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
        authenticatorAttachment: body.authenticatorAttachment as never,
      }));
      return;
    }

    if (method === "POST" && path === "/v5/webauthn/register/complete") {
      const token = bearerToken(req);
      const body = await readBody(req);
      sendJson(res, 201, {
        credential: pkg.completeWebAuthnRegistration(token, {
          registrationId: String(body.registrationId ?? ""),
          credential: body.credential as never,
        }),
      });
      return;
    }

    if (method === "GET" && path === "/v5/webauthn/credentials") {
      const token = bearerToken(req);
      sendJson(res, 200, { credentials: pkg.listWebAuthnCredentials(token) });
      return;
    }

    if (method === "POST" && path === "/v5/webauthn/credentials/revoke") {
      const token = bearerToken(req);
      const body = await readBody(req);
      pkg.revokeWebAuthnCredential(token, String(body.credentialId ?? ""));
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === "POST" && path === "/v5/hey-its-me/begin") {
      const body = await readBody(req);
      sendJson(res, 200, pkg.beginHeyItsMeUnlock({
        handle: String(body.handle ?? ""),
        passphrase: String(body.passphrase ?? ""),
        rpId: String(body.rpId ?? ""),
        expectedOrigins: body.expectedOrigins as string[],
        timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
        context: typeof body.context === "string" ? body.context : undefined,
      }));
      return;
    }

    if (method === "POST" && path === "/v5/hey-its-me/complete") {
      const body = await readBody(req);
      sendJson(res, 200, {
        token: pkg.completeHeyItsMeUnlock({
          approvalId: String(body.approvalId ?? ""),
          assertion: body.assertion as never,
        }),
      });
      return;
    }

    if (method === "POST" && path === "/v5/hey-its-me/cancel") {
      const body = await readBody(req);
      sendJson(res, 200, { ok: pkg.cancelHeyItsMeUnlock(String(body.approvalId ?? "")) });
      return;
    }

    sendJson(res, 404, { error: { code: "NotFoundError", message: `No route: ${method} ${path}` } });
  }

  return {
    server,
    listen(): Promise<{ host: string; port: number }> {
      return new Promise((resolve) => {
        const host = opts.host ?? "127.0.0.1";
        const port = opts.port ?? 0;
        server.listen(port, host, () => {
          const addr = server.address();
          const actualPort = typeof addr === "object" && addr !== null ? addr.port : port;
          resolve({ host, port: actualPort });
        });
      });
    },
    close(): Promise<void> {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
