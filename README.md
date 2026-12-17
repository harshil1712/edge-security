# edge-security

One file, `alchemy.run.ts`, that applies the same Cloudflare WAF rules to
**every active zone** in an account, using [Alchemy v2](https://alchemy.run).
Zones added later get the rules on the next deploy.

> [!WARNING]
> Deploy **replaces** each zone's whole custom-rules list
> (`http_request_firewall_custom`). Copy any dashboard rules you want to keep
> into `alchemy.run.ts` before the first deploy.

## Quickstart

```sh
npm install
# Edit alchemy.run.ts: ACCOUNT_ID, EXCLUDE_ZONES, and the rule lists.
npx alchemy profile edit --add Cloudflare   # or set CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID
npm run plan
npm run deploy
```

## What the rules block

1. **Spoofed `aocr.org` referers** — referer spam; delete it if you don't see it.
2. **Scanner probes** — all `.php`, `.py`, `.sh` and `.action` files, WordPress
   paths, dotfiles (except `/.well-known/`), and secret/config/backup files
   (`.env`, `.yml`, `.sql`, `.zip`, `.log`, `.pem`, `.ppk`, `.plist`,
   `auth.json`, `credentials.json`, `/config.json`, ...). If your site really
   serves one of these (say, an `install.sh`), remove it from the lists.
3. **Scanner user agents** — known scanner UAs (`TLM-Audit-Scanner`, `l9scan`,
   `wp2shell`, ...).

The scanner rules are built from the plain lists in `scanners` and
`scannerUserAgents`. To change what's blocked, edit a list. Keep each
generated expression under 4,096 characters.

## Commands

| Command | Purpose |
| --- | --- |
| `npm run plan` | Show what would change |
| `npm run deploy` | Apply to every zone |
| `npm run drift` | Fail if rules were changed in the dashboard (doesn't notice new zones; `plan` does) |
| `npm run typecheck` | `tsc --noEmit` |

`.github/workflows/check.yml` runs every Monday and fails if a rule was edited
in the dashboard (`drift`) or a zone doesn't have the rules yet, such as a newly
added zone (`plan`). Fix it with `npm run deploy`. GitHub pauses scheduled workflows in a
public repo after 60 days without commits; re-enable it from the Actions tab.

CI needs the repo secrets `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN`.
Create the token as a custom token with:

| Scope | Permission | Why |
| --- | --- | --- |
| Account | Workers Scripts: Edit | Reach (and, after an Alchemy upgrade, update) the state-store Worker |
| Account | Secrets Store: Edit | Read the state store's auth token |
| Zone (all zones in the account) | Zone: Read | Find the zones |
| Zone (all zones in the account) | Zone WAF: Edit | Read and write the custom rules |

## Notes

- Alchemy v2 is beta (`2.0.0-beta.87`); versions are pinned.
- The npm scripts pin `--stage prod`. Don't deploy another stage: two stages
  would overwrite each other's rules.
- Zones are only looked up, never created or deleted.
