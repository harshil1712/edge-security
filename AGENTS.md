# edge-security — agent guide

One file, `alchemy.run.ts`: settings, one shared rule list, and a loop that
puts that list on every active zone in the account (minus `EXCLUDE_ZONES`).
Every zone gets the same rules — there are no per-zone rules.

## Hard rules

1. **Account pin.** `ACCOUNT_ID` is a literal, never env — the credentials in
   use can reach other accounts.
2. **The stack owns each zone's whole `http_request_firewall_custom` phase.**
   Dashboard edits get overwritten on the next deploy; edit `alchemy.run.ts`.
3. **One stage: `prod`.** Use the npm scripts; never bare `alchemy deploy`.
4. **Don't set `name` on the Ruleset** (phantom update on every plan), and pass
   `zone` as only `{ zoneId }`: `Zone.lookup` also tracks `modifiedOn`, so any
   zone edit shows a phantom update.
5. **Changing `scanners`.** Before deploying, check recent traffic (GraphQL
   `httpRequestsAdaptiveGroups`, last 30 days) for 2xx responses the new
   expression would block. Keep the expression under 4096 characters.
6. **Keep it simple.** Don't add per-zone overrides, guards or config layers
   unless the user asks.

## Commands

- `npm run plan` (`-- --no-input` for plain output), `npm run deploy`,
  `npm run drift`, `npm run typecheck`.
- State lives in the `edge-security-state` worker, not the shared
  `alchemy-state-store`.
