# Biometric approval — passphrase + enrolled device ("hey it's me")

withME's trust decision for the cold-start "hey, it's me" moment: a fresh
account must prove it is really you, not somebody holding your export file
and passphrase. The answer shipped in v4.5.0 is **biometric approval from a
device you enrolled earlier**, implemented as real WebAuthn/passkey
verification inside the package (`src/webauthn.ts`, zero new dependencies).

## The flow

1. **Enroll once, from a live session.** While unlocked, call
   `beginWebAuthnRegistration(token, { rpId, rpName, expectedOrigins })`,
   hand the returned options to the platform
   (`navigator.credentials.create()` in a browser), then
   `completeWebAuthnRegistration(token, { registrationId, credential })`.
   Enrollment is only reachable from an already-unlocked session, so a
   thief with only your passphrase on a new account cannot enroll their
   own face. withME stores the credential **public key** and metadata —
   never a biometric template, sample, or private key; those never leave
   the device.
2. **"Hey, it's me" on a new account.** `beginHeyItsMeUnlock({ handle,
   passphrase, rpId, expectedOrigins, context })` verifies the passphrase
   **without issuing a session**, then mints a single-use, expiring
   (default 2 minutes) approval challenge bound to that identity, relying
   party, origin list, and context. It fails closed if no active
   credential is enrolled for the relying party.
3. **Approve on the enrolled device.** The host shows the `context`
   (e.g. "New account sign-in") on the enrolled device and calls
   `navigator.credentials.get()` with the returned options
   (`userVerification: "required"`). The OS performs the fingerprint /
   face / device-PIN check and signs the challenge with the device-held
   private key.
4. **Complete.** `completeHeyItsMeUnlock({ approvalId, assertion })`
   verifies the assertion and only then issues the session token. The
   approval is consumed on **any** attempt — success, failure, expiry, or
   cancel — so assertions cannot be replayed or retried against.

Export/import carries credential public keys inside the encrypted export
payload, so after importing into a fresh vault the same enrolled device can
still approve. Revoked credentials travel marked revoked.

HTTP equivalents: `POST /v5/webauthn/register/begin|complete`,
`GET /v5/webauthn/credentials`, `POST /v5/webauthn/credentials/revoke`,
`POST /v5/hey-its-me/begin|complete|cancel`.

## Browser conversion

Options are JSON-serialisable with base64url fields. Convert before calling
the platform APIs, and convert the returned credential back to base64url
JSON for withME:

```js
const b64uToBuf = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const bufToB64u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// Registration
const begin = await api("/v5/webauthn/register/begin", { rpId, rpName, expectedOrigins }, token);
const cred = await navigator.credentials.create({
  publicKey: {
    ...begin.publicKey,
    challenge: b64uToBuf(begin.publicKey.challenge),
    user: { ...begin.publicKey.user, id: b64uToBuf(begin.publicKey.user.id) },
    excludeCredentials: begin.publicKey.excludeCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) })),
  },
});
await api("/v5/webauthn/register/complete", {
  registrationId: begin.registrationId,
  credential: {
    id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
    response: {
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      attestationObject: bufToB64u(cred.response.attestationObject),
      transports: cred.response.getTransports?.() ?? [],
    },
  },
}, token);

// Approval — a fresh ceremony; do not reuse the registration options.
// Show approval.context to the user BEFORE calling credentials.get().
const approval = await api("/v5/hey-its-me/begin", {
  handle, passphrase, rpId, expectedOrigins, context,
});
const assertion = await navigator.credentials.get({
  publicKey: {
    ...approval.publicKey,
    challenge: b64uToBuf(approval.publicKey.challenge),
    allowCredentials: approval.publicKey.allowCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) })),
  },
});
await api("/v5/hey-its-me/complete", {
  approvalId: approval.approvalId,
  assertion: {
    id: assertion.id, rawId: bufToB64u(assertion.rawId), type: assertion.type,
    response: {
      clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
      authenticatorData: bufToB64u(assertion.response.authenticatorData),
      signature: bufToB64u(assertion.response.signature),
      userHandle: assertion.response.userHandle
        ? bufToB64u(assertion.response.userHandle)
        : null,
    },
  },
});
```

## What is verified

- Client data: ceremony type (`webauthn.create` / `webauthn.get`), exact
  challenge match, origin in the expected list, no cross-origin ceremonies.
- Authenticator data: RP ID hash, user-presence **and** user-verification
  flags, signature counter (rollback = possible cloned authenticator =
  refused), no trailing bytes.
- Signature over `authenticatorData || SHA-256(clientDataJSON)` against the
  enrolled public key. Registration advertises ES256, EdDSA, and RS256;
  signature verification additionally supports ES384 and ES512.
- Registration attestation: `none` (what withME requests) and packed
  **self**-attestation. Certificate-chain (`x5c`) attestation is refused
  honestly rather than half-validated.
- Ceremony state: single-use, expiring, bound to identity + RP + origins;
  at most 5 pending approvals per identity; pending DEKs live in memory
  only and are zeroed on completion, failure, expiry, cancel, or close.

## Honest limits

- **User verification ≠ proven biometric.** WebAuthn reports that user
  verification happened; the platform may have accepted a device PIN
  instead of a fingerprint/face. withME requires UV, but cannot tell which
  method the OS used.
- **The host must show the context.** The WebAuthn prompt itself does not
  display withME's `context` string. A host that skips showing it weakens
  the approval to "tap to approve something" — show what is being approved,
  on the enrolled device, before calling `credentials.get()`.
- **Export file + export passphrase still decrypts offline.** Biometric
  approval gates the honest assistant-mediated unlock/import flow; it is
  not cryptographic confidentiality against someone who already holds both
  the export and its passphrase and decrypts outside withME. Guard the
  export passphrase like a passphrase. (A future device-wrapped export key
  would close this; it is not claimed here.)
- **Regular `unlock()` remains passphrase-only** for local use and
  recovery. Biometric approval guards the `beginHeyItsMeUnlock` /
  `completeHeyItsMeUnlock` path. Hosts that want biometric on every unlock
  should route unlocks through that path.
- **Pending ceremonies are in-memory.** Restarting the process abandons a
  pending approval (by design — the DEK is never persisted); begin again.
- **Revocation is not retroactive across old exports.** An export made
  before a credential was revoked still carries it as active. Re-export
  after revoking, and treat old exports as stale.
- **Lost device + lost passphrase is still lost.** Enroll a second device
  or keep a recovery kit (`docs/RECOVERY.md`) before you need it.

## Enrollment page

The HTTP adapter serves a self-contained enrollment page at `GET /enroll`
(inline CSS/JS, zero external assets, token kept in memory only). It walks
the full flow in the browser: unlock → enroll this device → list/revoke
credentials → lock and run the "hey, it's me" approval test. It derives the
RP ID and origin from `location`, so it must be hosted over HTTPS on the
domain the passkey should belong to (localhost works for development);
WebAuthn will refuse anything else, and the page says so instead of
pretending. Serving the page grants nothing by itself — every action still
goes through the authenticated endpoints above.
