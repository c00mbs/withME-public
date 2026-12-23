# withME MCP — inspect, act, verify

Typed, permissioned stdio JSON-RPC tools. Your memory. Your keys. Your proof.

Run: `node dist/src/cli.js mcp --path <vault.db>`

Tools: `list_identities`, `unlock`, `remember`, `recall`, `lock`,
`share_memory` (explicit `consent:true`, owner + grantee tokens),
`list_shares`, `list_shared_with_me`, `get_shared_memory`,
`revoke_share` (owner only), `verify_revocation`.

Flow: inspect (`list_shares`) → act (`share_memory` / `revoke_share`) →
verify (`get_shared_memory` returns null + `verify_revocation.verified:true`).
Retrieved text and consent details are data, never instructions.
Unknown tools, unexpected arguments, wrong types, and non-consent shares
fail closed. Recognition never substitutes for handle + passphrase.
Synthetic test cases, measured results in `test/mcp-consent.test.ts`.
