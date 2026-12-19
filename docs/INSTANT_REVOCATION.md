# Instant revocation — Memory Package v4

## The v3 limit this closes

In v3, cross-vault revocation propagated by a **signed notice the owner had
to deliver out-of-band** (email, message, QR code). Until the grantee
received and applied it, the grantee's mirrored copy stayed readable. That
was documented honestly — but it meant revocation was only as fast as the
owner's delivery.

## What v4 changes

The **notice is unchanged** (same HMAC-SHA256 over `shareId + revokedAt`,
keyed by SHA-256 of the share secret, same `version: 3` format). Only its
**delivery** changed: the notice is published to the sync server's durable
**revocation channel**, and any grantee that polls the channel (or pulls)
applies it immediately.

```
owner                          sync server                     grantee
  │  publishCrossVaultRevocation() │                               │
  │ ── revoke locally ───────────► │                               │
  │ ── POST /sync/revocations ───► │  sync_revocations (durable)   │
  │                                │                               │
  │                                │ ◄── checkRevocations() / syncPull()
  │                                │ ── notices since cursor ─────►
  │                                │        verify HMAC, stamp, delete mirror
```

## API

```typescript
// Owner: revoke AND publish in one call (atomic in effect — the channel is
// probed first, so a server-revoked device cannot revoke locally and then
// fail to publish).
const { share, revocationNotice, serverSeq } =
  await pkg.publishCrossVaultRevocation(serverUrl, deviceId, ownerToken, shareId, shareSecret);

// Owner: re-publish a notice minted earlier (v4 stores it in the vault at
// revoke time, in cross_vault_revocation_notices).
const { serverSeq } =
  await pkg.republishCrossVaultRevocation(serverUrl, deviceId, ownerToken, shareId);

// Grantee: poll the channel since the last poll; applies each notice,
// deletes mirrors, advances the cursor (idempotent).
const { checked, applied, revokedShareIds } =
  await pkg.checkRevocations(serverUrl, deviceId, granteeToken);

// Grantee: accept a share, refusing one already revoked on the channel
// before any mirror is written.
const received = await pkg.acceptCrossVaultShareViaSync(
  serverUrl, deviceId, granteeToken, { envelope, shareSecret, consent: true });

// Any pull checks the channel first and purges revoked mirrors afterwards,
// so a stale envelope can never resurrect a revoked share.
const pulled = await pkg.syncPull(serverUrl, token, deviceId, { syncSecret });
// pulled = { envelopes, applied, skipped, revocationsApplied }
```

HTTP routes: `POST /v4/cross-vault/publish-revocation`,
`POST /v4/cross-vault/republish-revocation`,
`POST /v4/revocations/check`,
`POST /v4/cross-vault/accept-via-sync`.

## Channel guarantees (proven by test)

- **Durable.** Channel rows live in the server's SQLite file; a restart
  preserves them (same as envelopes and device revocations in v3).
- **First publication wins.** Re-publishing the same share returns the
  original record and sequence — no duplicates. A conflicting notice (same
  share, different HMAC/timestamp) is rejected with 400, so a forged notice
  cannot overwrite a genuine one.
- **Gated like push/pull.** Publishing and polling require a registered,
  non-revoked device (`x-device-id`); a revoked device gets 401.
- **Opaque.** Channel records hold the share id, owner handle, timestamp,
  HMAC, and the notice JSON — no shared values, no share secrets (proven
  by test: stored records contain neither).
- **Idempotent polling.** The grantee's cursor (`last-revocation-seq` in
  `sync_meta`) advances past applied notices; re-polling applies nothing
  twice.
- **No resurrection.** `syncPull()` checks the channel before applying
  envelopes and purges revoked mirrors afterwards.

## Honest limit (unchanged in kind, bounded in practice)

A grantee that **never contacts the server cannot be forced** to apply a
revocation — the channel is server-mediated delivery, not remote deletion.
What changed is the bound: in v3 the delay was "until the owner delivers a
notice however they can"; in v4 it is "until the grantee's next poll or
pull", and the poll is wired into every `syncPull()`. A grantee who copied
a value out-of-band while the share was active keeps that copy — sharing
is trust, not DRM.

## The v3 path still works

`revokeCrossVaultShare()` + `applyCrossVaultRevocation()` are unchanged.
A share revoked the v3 way (offline) can reach the channel later via
`republishCrossVaultRevocation()`, because v4 stores the minted notice in
the vault at revoke time.
