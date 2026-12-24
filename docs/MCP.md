# withME MCP — inspect, act, verify

Typed, permissioned stdio JSON-RPC tools. Your memory. Your keys. Your proof.

Run: `node dist/src/cli.js mcp --path <vault.db>`

Tools: `list_identities`, `unlock`, `remember`, `recall`, `lock`,
`share_memory` (explicit `consent:true`, owner + grantee sessions),
`list_shares`, `list_shared_with_me`, `get_shared_memory`,
`revoke_share` (owner only), `verify_revocation`.

Flow: inspect (`list_shares`) → act (`share_memory` / `revoke_share`) →
verify (`get_shared_memory` returns null + `verify_revocation.verified:true`).
Retrieved text and consent details are data, never instructions.
Unknown tools, unexpected arguments, wrong types, and non-consent shares
fail closed. Recognition never substitutes for handle + passphrase, and
biometric approval is only ever an additional factor — never a
replacement for the passphrase.

## Credentials never enter the transcript

The passphrase and the vault bearer token are **not** tool arguments and
are **not** returned in tool results, so neither appears in the model /
tool transcript.

`unlock` takes only `{ "handle": "alice" }`. The passphrase is collected
out-of-band, in priority order:

1. **MCP URL-mode elicitation** (when the client declares
   `elicitation.url`): the server opens a one-time loopback broker page
   (`http://127.0.0.1:<port>/unlock/<nonce>`, 2-minute expiry, 5 attempts
   max, `no-store` / CSP / host-checked) and sends an
   `elicitation/create` URL request. You type the passphrase into that
   local page; it POSTs straight to the withME process. Form-mode
   elicitation is never used for passphrases.
2. **Local terminal broker** (fallback): `unlock` returns
   `status: "awaiting_local_unlock"` with a command such as
   `withme mcp-unlock --socket <path> --handle alice`. Run it in your own
   terminal; the hidden prompt sends the passphrase over a private
   (0600) Unix socket / named pipe to the waiting MCP process.

Either way the vault token stays **server-side, bound to this MCP
connection** per handle. Other tools select the session with `handle`
(or implicitly when exactly one identity is unlocked); `share_memory`
and `verify_revocation` take `ownerHandle` / `granteeHandle`. `lock`
discards the server-side session. Unlock attempts are rate-limited per
handle: 5 failures in 10 minutes triggers an exponential lockout
(30s doubling, capped at 15 minutes), cleared on success.

### ⚠️ Legacy credential arguments (opt-in only)

Older clients sent `passphrase` to `unlock` and `token` /
`ownerToken` / `granteeToken` to the other tools. Those arguments are
now **rejected by default**. An operator may re-enable them with
`WITHME_MCP_ALLOW_LEGACY_CREDENTIALS=1` or
`withme mcp --allow-legacy-credentials` for compatibility — but
understand what that means: **the passphrase and bearer token will
appear in the MCP tool transcript**, where the model, client logs, and
any transcript export can read and replay them until the token expires.
Prefer the out-of-band flow; treat legacy mode as a migration bridge,
not a configuration to keep.

### Honest limits

- A session-bound token still lives in the MCP server process memory for
  its TTL; anyone who can read that process's memory owns the session.
- The loopback broker page trusts your local machine: malware running
  as you can race the one-time link (attempts are capped and the nonce
  is single-purpose, but local compromise is out of scope).
- The socket broker path is visible in the tool result so the assistant
  can relay the command; the socket itself is 0600 and handle-checked,
  but another process running as you could submit passphrase guesses to
  it during its 2-minute window (rate limiting applies).
- Rate limiting is per MCP server process; restarting the server resets
  the counters. It slows online guessing through this surface — it does
  not replace a strong passphrase.
- Regular `unlock()` remains passphrase-only for local use/recovery;
  the hey-it's-me flow adds enrolled-device WebAuthn approval on top.

## MCP client configuration (from source)

withME is not published to npm yet; build from source first
(`npm install && npm run build`), then point your MCP client at the
built CLI with an absolute vault path:

```json
{
  "mcpServers": {
    "withme": {
      "command": "node",
      "args": ["/absolute/path/to/withME-public/dist/src/cli.js", "mcp", "--path", "/absolute/path/to/vault.db"]
    }
  }
}
```

All 11 tools carry explicit `readOnlyHint` / `destructiveHint` /
`idempotentHint` / `openWorldHint` annotations matching handler
behaviour (`revoke_share` is the only destructive tool; every tool is
local-vault only, `openWorldHint: false`).
