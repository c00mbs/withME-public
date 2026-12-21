// WebAuthn / passkey verification for withME's biometric second factor.
//
// What this module does — and does not do:
//  * It verifies REAL WebAuthn registration ("none" attestation, plus packed
//    self-attestation) and authentication assertions in-process, with no
//    runtime dependencies: CBOR decoding, COSE public-key parsing, and
//    signature verification (ES256/384/512, RS256, EdDSA) via node:crypto.
//  * The host platform (browser / OS) performs the actual biometric check
//    (fingerprint / face / device PIN) when it creates the assertion with
//    userVerification: "required". WebAuthn proves user verification
//    happened (the UV flag) and that the enrolled device's private key
//    signed this exact challenge — it does not tell us WHICH biometric was
//    used, and no biometric template, sample, or private key ever reaches
//    or is stored by withME. Only the credential's public key is stored.
//  * A signature alone never unlocks anything here: vault.ts requires the
//    passphrase FIRST, then a fresh, single-use, expiring assertion from an
//    already-enrolled credential, and only then issues a session.
import { createHash, createPublicKey, timingSafeEqual, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { auth, validation } from "./types";
import type {
  WebAuthnAssertionInput,
  WebAuthnRegistrationCredentialInput,
} from "./types";

export const WEBAUTHN_ALGORITHMS = [-7, -8, -257] as const; // ES256, EdDSA, RS256
const MAX_WEBAUTHN_BYTES = 65_536;
const MAX_CBOR_DEPTH = 16;

export function base64urlEncode(data: Buffer | Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

export function base64urlDecode(value: unknown, what: string): Buffer {
  if (typeof value !== "string" || value.length === 0 || value.length > 100_000) {
    throw validation(`${what} must be a non-empty base64url string`);
  }
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) {
    throw validation(`${what} must be base64url-encoded`);
  }
  const buf = Buffer.from(value, "base64url");
  if (buf.length === 0 || buf.length > MAX_WEBAUTHN_BYTES) {
    throw validation(`${what} has an invalid length`);
  }
  // Reject non-canonical encodings (e.g. ignored characters) rather than
  // silently accepting a different byte string than the caller sent.
  if (buf.toString("base64url") !== value.replace(/=+$/, "")) {
    throw validation(`${what} is not canonical base64url`);
  }
  return buf;
}

function sha256(data: Buffer): Buffer {
  return createHash("sha256").update(data).digest();
}

function equalBytes(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

// ---------------------------------------------------------------------------
// Minimal, bounded CBOR decoder (RFC 8949) — enough for attestation objects
// and COSE keys. Maps decode to Map<string|number, unknown>, byte strings to
// Buffer. Indefinite lengths and tags are rejected: WebAuthn authenticators
// do not need them, and refusing them keeps the parser small and auditable.
// ---------------------------------------------------------------------------

type CborValue = unknown;

function decodeCborAt(buf: Buffer, offset: number, depth: number): { value: CborValue; next: number } {
  if (depth > MAX_CBOR_DEPTH) throw validation("CBOR nesting too deep");
  if (offset >= buf.length) throw validation("truncated CBOR");
  const initial = buf[offset] as number;
  const major = initial >> 5;
  const minor = initial & 0x1f;
  let pos = offset + 1;
  let arg: number;
  if (minor < 24) {
    arg = minor;
  } else if (minor === 24) {
    if (pos + 1 > buf.length) throw validation("truncated CBOR");
    arg = buf[pos] as number;
    pos += 1;
  } else if (minor === 25) {
    if (major === 7) {
      // float16 — not used by WebAuthn structures we accept.
      throw validation("CBOR float16 is not supported");
    }
    if (pos + 2 > buf.length) throw validation("truncated CBOR");
    arg = buf.readUInt16BE(pos);
    pos += 2;
  } else if (minor === 26) {
    if (major === 7) throw validation("CBOR float32 is not supported");
    if (pos + 4 > buf.length) throw validation("truncated CBOR");
    arg = buf.readUInt32BE(pos);
    pos += 4;
  } else if (minor === 27) {
    if (major === 7) throw validation("CBOR float64 is not supported");
    if (pos + 8 > buf.length) throw validation("truncated CBOR");
    const big = buf.readBigUInt64BE(pos);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw validation("CBOR integer too large");
    arg = Number(big);
    pos += 8;
  } else {
    throw validation("indefinite-length CBOR is not supported");
  }

  switch (major) {
    case 0:
      return { value: arg, next: pos };
    case 1:
      return { value: -1 - arg, next: pos };
    case 2: {
      if (pos + arg > buf.length) throw validation("truncated CBOR byte string");
      return { value: Buffer.from(buf.subarray(pos, pos + arg)), next: pos + arg };
    }
    case 3: {
      if (pos + arg > buf.length) throw validation("truncated CBOR text string");
      return { value: buf.subarray(pos, pos + arg).toString("utf8"), next: pos + arg };
    }
    case 4: {
      if (arg > 1024) throw validation("CBOR array too large");
      const arr: CborValue[] = [];
      for (let i = 0; i < arg; i++) {
        const item = decodeCborAt(buf, pos, depth + 1);
        arr.push(item.value);
        pos = item.next;
      }
      return { value: arr, next: pos };
    }
    case 5: {
      if (arg > 1024) throw validation("CBOR map too large");
      const map = new Map<string | number, CborValue>();
      for (let i = 0; i < arg; i++) {
        const key = decodeCborAt(buf, pos, depth + 1);
        if (typeof key.value !== "string" && typeof key.value !== "number") {
          throw validation("CBOR map key must be text or integer");
        }
        if (map.has(key.value)) throw validation("duplicate CBOR map key");
        const val = decodeCborAt(buf, key.next, depth + 1);
        map.set(key.value, val.value);
        pos = val.next;
      }
      return { value: map, next: pos };
    }
    case 7: {
      if (minor === 20) return { value: false, next: pos };
      if (minor === 21) return { value: true, next: pos };
      if (minor === 22) return { value: null, next: pos };
      throw validation("unsupported CBOR simple value");
    }
    default:
      throw validation("unsupported CBOR major type");
  }
}

export function decodeCbor(buf: Buffer): { value: CborValue; bytesRead: number } {
  if (buf.length === 0 || buf.length > MAX_WEBAUTHN_BYTES) {
    throw validation("CBOR input has an invalid length");
  }
  const { value, next } = decodeCborAt(buf, 0, 0);
  return { value, bytesRead: next };
}

function asMap(value: CborValue, what: string): Map<string | number, CborValue> {
  if (!(value instanceof Map)) throw validation(`${what} must be a CBOR map`);
  return value;
}

function asBuffer(value: CborValue, what: string): Buffer {
  if (!Buffer.isBuffer(value)) throw validation(`${what} must be a CBOR byte string`);
  return value;
}

// ---------------------------------------------------------------------------
// COSE public keys -> node KeyObject (via JWK), and signature verification.
// ---------------------------------------------------------------------------

export interface ParsedCoseKey {
  algorithm: number;
  publicKey: KeyObject;
  /** SPKI DER, base64url — the only key material withME stores. Public. */
  publicKeySpki: string;
}

const EC_CURVES: Record<number, { crv: string; coordLen: number }> = {
  1: { crv: "P-256", coordLen: 32 },
  2: { crv: "P-384", coordLen: 48 },
  3: { crv: "P-521", coordLen: 66 },
};

export function parseCosePublicKey(value: CborValue): ParsedCoseKey {
  const key = asMap(value, "COSE public key");
  const kty = key.get(1);
  const alg = key.get(3);
  if (typeof kty !== "number" || typeof alg !== "number") {
    throw validation("COSE public key is missing kty/alg");
  }
  let jwk: Record<string, string>;
  if (kty === 2) {
    // EC2
    const crv = key.get(-1);
    const x = key.get(-2);
    const y = key.get(-3);
    if (typeof crv !== "number" || !EC_CURVES[crv]) throw validation("unsupported EC curve in COSE key");
    const expectedAlg = crv === 1 ? -7 : crv === 2 ? -35 : -36;
    if (alg !== expectedAlg) throw validation("COSE EC key algorithm does not match its curve");
    const { crv: crvName, coordLen } = EC_CURVES[crv] as { crv: string; coordLen: number };
    const xb = asBuffer(x, "COSE EC x coordinate");
    const yb = asBuffer(y, "COSE EC y coordinate");
    if (xb.length !== coordLen || yb.length !== coordLen) {
      throw validation("COSE EC coordinates have the wrong length");
    }
    jwk = { kty: "EC", crv: crvName, x: base64urlEncode(xb), y: base64urlEncode(yb) };
  } else if (kty === 3) {
    // RSA
    if (alg !== -257) throw validation("only RS256 RSA COSE keys are supported");
    const n = asBuffer(key.get(-1), "COSE RSA modulus");
    const e = asBuffer(key.get(-2), "COSE RSA exponent");
    if (n.length < 256 || n.length > 1024 || e.length === 0 || e.length > 8) {
      throw validation("COSE RSA key has an invalid size");
    }
    jwk = { kty: "RSA", n: base64urlEncode(n), e: base64urlEncode(e) };
  } else if (kty === 1) {
    // OKP (Ed25519)
    if (alg !== -8) throw validation("only EdDSA OKP COSE keys are supported");
    if (key.get(-1) !== 6) throw validation("only Ed25519 OKP COSE keys are supported");
    const x = asBuffer(key.get(-2), "COSE OKP x coordinate");
    if (x.length !== 32) throw validation("COSE Ed25519 key has the wrong length");
    jwk = { kty: "OKP", crv: "Ed25519", x: base64urlEncode(x) };
  } else {
    throw validation(`unsupported COSE key type ${kty}`);
  }
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: jwk, format: "jwk" });
  } catch {
    throw validation("COSE public key could not be imported");
  }
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  return { algorithm: alg, publicKey, publicKeySpki: base64urlEncode(spki) };
}

export function importSpkiPublicKey(spkiBase64url: string): KeyObject {
  const der = base64urlDecode(spkiBase64url, "stored WebAuthn public key");
  try {
    return createPublicKey({ key: der, type: "spki", format: "der" });
  } catch {
    throw validation("stored WebAuthn public key is corrupt");
  }
}

const HASH_FOR_ALG: Record<number, string | null> = {
  [-7]: "sha256",
  [-35]: "sha384",
  [-36]: "sha512",
  [-257]: "sha256",
  [-8]: null, // Ed25519 hashes internally
};

export function verifyWebAuthnSignature(
  algorithm: number,
  publicKey: KeyObject,
  signedData: Buffer,
  signature: Buffer,
): boolean {
  if (!(algorithm in HASH_FOR_ALG)) throw validation(`unsupported WebAuthn algorithm ${algorithm}`);
  try {
    return cryptoVerify(HASH_FOR_ALG[algorithm] as string | null, signedData, publicKey, signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Relying-party / origin validation and clientData / authenticatorData.
// ---------------------------------------------------------------------------

const RP_ID_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

export function validateRpAndOrigins(rpId: unknown, expectedOrigins: unknown): { rpId: string; origins: string[] } {
  if (typeof rpId !== "string" || rpId.length === 0 || rpId.length > 253 || !RP_ID_RE.test(rpId)) {
    throw validation("rpId must be a bare lowercase hostname (no scheme, port, or path)");
  }
  if (!Array.isArray(expectedOrigins) || expectedOrigins.length === 0 || expectedOrigins.length > 16) {
    throw validation("expectedOrigins must be a non-empty array of origins");
  }
  const origins: string[] = [];
  for (const raw of expectedOrigins) {
    if (typeof raw !== "string") throw validation("expectedOrigins must contain strings");
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw validation(`invalid origin: ${raw}`);
    }
    const isLocalhost = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
    if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocalhost)) {
      throw validation("WebAuthn origins must be https (http is allowed only for localhost)");
    }
    if (url.pathname !== "/" || url.search || url.hash || url.username || url.password) {
      throw validation("expectedOrigins must be bare origins with no path, query, or credentials");
    }
    const host = url.hostname.toLowerCase();
    if (host !== rpId && !host.endsWith(`.${rpId}`)) {
      throw validation(`origin host ${host} is not within relying party ${rpId}`);
    }
    if (!origins.includes(url.origin)) origins.push(url.origin);
  }
  return { rpId, origins };
}

export function validateTimeoutMs(timeoutMs: unknown): number {
  if (timeoutMs === undefined) return 120_000;
  if (typeof timeoutMs !== "number" || !Number.isInteger(timeoutMs) || timeoutMs < 50 || timeoutMs > 600_000) {
    throw validation("timeoutMs must be an integer between 50 and 600000");
  }
  return timeoutMs;
}

interface ClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin: boolean;
}

function parseClientData(raw: Buffer, expectedType: string, expectedChallenge: string, origins: string[]): ClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch {
    throw auth("WebAuthn clientDataJSON is not valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null) throw auth("WebAuthn clientDataJSON is invalid");
  const cd = parsed as Record<string, unknown>;
  if (cd.type !== expectedType) throw auth(`WebAuthn ceremony type must be ${expectedType}`);
  if (typeof cd.challenge !== "string" || !equalBytes(Buffer.from(cd.challenge), Buffer.from(expectedChallenge))) {
    throw auth("WebAuthn challenge does not match this ceremony");
  }
  if (typeof cd.origin !== "string" || !origins.includes(cd.origin)) {
    throw auth("WebAuthn origin is not an expected origin for this relying party");
  }
  if (cd.crossOrigin === true) throw auth("cross-origin WebAuthn ceremonies are not accepted");
  return {
    type: cd.type,
    challenge: cd.challenge,
    origin: cd.origin,
    crossOrigin: cd.crossOrigin === true,
  };
}

export interface AuthenticatorData {
  flags: { userPresent: boolean; userVerified: boolean; backupEligible: boolean; backupState: boolean; attested: boolean; extensions: boolean };
  signCount: number;
  credentialId?: Buffer;
  cosePublicKey?: CborValue;
}

export function parseAuthenticatorData(authData: Buffer, rpId: string): AuthenticatorData {
  if (authData.length < 37) throw auth("WebAuthn authenticatorData is too short");
  const rpIdHash = authData.subarray(0, 32);
  if (!equalBytes(rpIdHash, sha256(Buffer.from(rpId, "utf8")))) {
    throw auth("WebAuthn authenticatorData was not produced for this relying party");
  }
  const flagByte = authData[32] as number;
  const flags = {
    userPresent: (flagByte & 0x01) !== 0,
    userVerified: (flagByte & 0x04) !== 0,
    backupEligible: (flagByte & 0x08) !== 0,
    backupState: (flagByte & 0x10) !== 0,
    attested: (flagByte & 0x40) !== 0,
    extensions: (flagByte & 0x80) !== 0,
  };
  if (!flags.userPresent) throw auth("WebAuthn user-presence check did not pass");
  if (!flags.userVerified) {
    throw auth("WebAuthn user verification (biometric or device PIN) did not pass");
  }
  const signCount = authData.readUInt32BE(33);
  let pos = 37;
  let credentialId: Buffer | undefined;
  let cosePublicKey: CborValue;
  if (flags.attested) {
    // AAGUID (16) || credentialIdLength (2, BE) || credentialId || COSE key
    if (pos + 18 > authData.length) throw auth("WebAuthn attested credential data is truncated");
    pos += 16;
    const credIdLen = authData.readUInt16BE(pos);
    pos += 2;
    if (credIdLen === 0 || credIdLen > 1024 || pos + credIdLen > authData.length) {
      throw auth("WebAuthn credential id has an invalid length");
    }
    credentialId = Buffer.from(authData.subarray(pos, pos + credIdLen));
    pos += credIdLen;
    const decoded = decodeCbor(authData.subarray(pos));
    cosePublicKey = decoded.value;
    pos += decoded.bytesRead;
  }
  if (flags.extensions) {
    const decoded = decodeCbor(authData.subarray(pos));
    pos += decoded.bytesRead;
  }
  if (pos !== authData.length) throw auth("WebAuthn authenticatorData has trailing bytes");
  return { flags, signCount, credentialId, cosePublicKey };
}

// ---------------------------------------------------------------------------
// Registration + assertion verification (pure; vault.ts owns storage/state).
// ---------------------------------------------------------------------------

export interface VerifiedRegistration {
  credentialId: string;
  publicKeySpki: string;
  algorithm: number;
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  transports: string[];
  attestationFormat: string;
}

const TRANSPORTS = new Set(["usb", "nfc", "ble", "smart-card", "hybrid", "internal"]);

export function verifyRegistration(
  credential: WebAuthnRegistrationCredentialInput,
  expected: { challenge: string; rpId: string; origins: string[] },
): VerifiedRegistration {
  if (!credential || typeof credential !== "object" || credential.type !== "public-key" || !credential.response) {
    throw validation("registration credential must be a WebAuthn public-key credential");
  }
  const clientDataJSON = base64urlDecode(credential.response.clientDataJSON, "clientDataJSON");
  parseClientData(clientDataJSON, "webauthn.create", expected.challenge, expected.origins);
  const attestationObject = base64urlDecode(credential.response.attestationObject, "attestationObject");
  const { value, bytesRead } = decodeCbor(attestationObject);
  if (bytesRead !== attestationObject.length) throw validation("attestationObject has trailing bytes");
  const att = asMap(value, "attestationObject");
  const fmt = att.get("fmt");
  const attStmt = asMap(att.get("attStmt"), "attestation statement");
  const authData = asBuffer(att.get("authData"), "attestation authData");
  const parsed = parseAuthenticatorData(authData, expected.rpId);
  if (!parsed.flags.attested || !parsed.credentialId || parsed.cosePublicKey === undefined) {
    throw auth("WebAuthn registration is missing attested credential data");
  }
  const credentialId = base64urlEncode(parsed.credentialId);
  const claimedId = credential.rawId ?? credential.id;
  if (claimedId !== undefined && claimedId !== credentialId) {
    throw auth("WebAuthn credential id does not match the attested credential");
  }
  const cose = parseCosePublicKey(parsed.cosePublicKey);
  if (typeof fmt !== "string") throw validation("attestation format is missing");
  if (fmt === "none") {
    if (attStmt.size !== 0) throw validation("fmt=none attestation must have an empty attStmt");
  } else if (fmt === "packed") {
    // Self-attestation only. withME requests attestation: "none", so a
    // certificate-chain (x5c) attestation is unexpected; refusing it is
    // honest rather than pretending to validate a chain we do not check.
    if (attStmt.has("x5c") || attStmt.has("ecdaaKeyId")) {
      throw validation("certificate-chain WebAuthn attestation is not supported — request attestation: \"none\"");
    }
    const attAlg = attStmt.get("alg");
    const sig = attStmt.get("sig");
    if (attAlg !== cose.algorithm || !Buffer.isBuffer(sig)) {
      throw auth("packed self-attestation is malformed");
    }
    const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
    if (!verifyWebAuthnSignature(cose.algorithm, cose.publicKey, signed, sig)) {
      throw auth("packed self-attestation signature did not verify");
    }
  } else {
    throw validation(`unsupported WebAuthn attestation format: ${fmt}`);
  }
  const transportsRaw = credential.response.transports ?? [];
  if (!Array.isArray(transportsRaw) || transportsRaw.some((t) => typeof t !== "string" || !TRANSPORTS.has(t))) {
    throw validation("WebAuthn transports contain an unknown value");
  }
  return {
    credentialId,
    publicKeySpki: cose.publicKeySpki,
    algorithm: cose.algorithm,
    signCount: parsed.signCount,
    backupEligible: parsed.flags.backupEligible,
    backupState: parsed.flags.backupState,
    transports: [...new Set(transportsRaw as string[])],
    attestationFormat: fmt,
  };
}

export interface VerifiedAssertion {
  credentialId: string;
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  userHandle: string | null;
}

export function verifyAssertion(
  assertion: WebAuthnAssertionInput,
  expected: {
    challenge: string;
    rpId: string;
    origins: string[];
    algorithm: number;
    publicKeySpki: string;
  },
): VerifiedAssertion {
  if (!assertion || typeof assertion !== "object" || assertion.type !== "public-key" || !assertion.response) {
    throw validation("assertion must be a WebAuthn public-key credential");
  }
  const credentialId = assertion.rawId ?? assertion.id;
  if (typeof credentialId !== "string" || credentialId.length === 0) {
    throw validation("assertion is missing its credential id");
  }
  base64urlDecode(credentialId, "credential id");
  const clientDataJSON = base64urlDecode(assertion.response.clientDataJSON, "clientDataJSON");
  parseClientData(clientDataJSON, "webauthn.get", expected.challenge, expected.origins);
  const authData = base64urlDecode(assertion.response.authenticatorData, "authenticatorData");
  const parsed = parseAuthenticatorData(authData, expected.rpId);
  if (parsed.flags.attested) throw auth("WebAuthn assertion must not carry attested credential data");
  const signature = base64urlDecode(assertion.response.signature, "assertion signature");
  const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
  const publicKey = importSpkiPublicKey(expected.publicKeySpki);
  if (!verifyWebAuthnSignature(expected.algorithm, publicKey, signed, signature)) {
    throw auth("WebAuthn assertion signature did not verify");
  }
  let userHandle: string | null = null;
  if (assertion.response.userHandle !== undefined && assertion.response.userHandle !== null) {
    base64urlDecode(assertion.response.userHandle, "userHandle");
    userHandle = assertion.response.userHandle;
  }
  return {
    credentialId,
    signCount: parsed.signCount,
    backupEligible: parsed.flags.backupEligible,
    backupState: parsed.flags.backupState,
    userHandle,
  };
}

/** Opaque WebAuthn user handle for an identity: a hash, never the handle
 *  or display name, so the authenticator learns nothing about the person. */
export function webAuthnUserHandle(identityId: string): string {
  return base64urlEncode(sha256(Buffer.from(`withme-webauthn-user:${identityId}`, "utf8")));
}
