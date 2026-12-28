import * as zones from "@distilled.cloud/cloudflare/zones";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

// The Cloudflare account to manage. Pinned in code because the credentials in
// use can reach other accounts.
const ACCOUNT_ID = "cf583c9be8982922212ed2e432115f57";

// Dedicated state store, so this stack never shares (or upgrades) the
// account's default `alchemy-state-store`.
const STATE_WORKER_NAME = "edge-security-state";

// Every active zone in the account gets the rules, except these.
const EXCLUDE_ZONES: string[] = ["ai-slide.app", "taptaptap.games"];

// ---------------------------------------------------------------------------
// Rules — the same for every zone. Each deploy replaces the zone's whole
// custom-rules list with these.
// ---------------------------------------------------------------------------

// Requests matching any entry are blocked. Keep the generated expression under
// Cloudflare's 4096-character limit.
const scanners = {
  extensions: [
    "php", "env", "yml", "yaml", "sql", "bak", "old", "orig", "swp", "tfstate", "tfvars",
    "pem", "key", "log", "ini", "toml", "zip", "tar", "rar", "7z", "db", "sqlite",
    "sqlite3", "properties", "dist", "py", "php7", "phtml", "sh", "ppk", "plist", "action",
    "gz", "tgz", "bz2", "inc", "rb", "axd", "backup", "rdb", "save",
  ],
  pathEquals: [
    "/env", "/env.txt", "/phpinfo", "/credentials", "/web.config",
    "/composer.json", "/composer.lock", "/sa.json", "/key.json", "/keyfile.json", "/keys.json",
    "/amplifyconfiguration.json", "/client_secrets.json", "/client_secret.json",
    "/google-services.json", "/firebase.json", "/next.config.js", "/next.config.mjs",
    "/app/etc/local.xml", "/config.js", "/app-config.json",
    "/settings.json", "/_netrc", "/fake-env-backup.txt", "/env.development.js",
    "/ftpsync.settings", "/magento_version", "/v1/agent/self", "/two-factor-challenge",
    "/ecosystem.config.js", "/database-config.json", "/firebase-config.json",
    "/claude_desktop_config.json", "/ssh-config.json", "/sftp-config.json",
    "/secret.json", "/cpanel.config", "/Procfile", "/Dockerrun.aws.json",
    "/pip.conf", "/authorized_keys", "/settings.xml",
  ],
  pathContains: [
    ".php", "/wp-", "/wp/", "/wordpress", ".env", "/@fs/", "/var/run/secrets", "/proc/self",
    "/etc/passwd", "credentials.json", "secrets.json", "service-account", "service_account",
    "serviceAccount", "serviceaccount", "firebase-adminsdk", "appsettings",
    "Dockerfile", "Jenkinsfile", "phpinfo", "/_profiler", "/telescope", "/actuator",
    "/server-status", "/server-info", "/storage/logs", "/vendor/phpunit", "/vendor/composer",
    "terraform.", "/cgi-bin/", "/nacos/", "/debug/pprof", "/debug/vars", "/debug/default/",
    "/gcp-", "/___proxy_subdomain",
    "/v2/_catalog", "/_environment", "/backpack/", "/userfiles", "/media/system/js/",
    "/auth.json", "/livewire/", "/_ignition/", "/agents/config/", "aws-config", "aws.config",
    "aws-credentials", "aws-exports.js", "id_rsa", "id_ed25519", "/WEB-INF/", "%252e",
    "/config.json", "aws_credentials", "mcp_settings.json", "/env.js", "/_darcs/", "/CVS/",
  ],
  // Any dotfile or dot-directory ("/.") is blocked, except these.
  dotPathAllow: ["/.well-known/"],
};

const scannerUserAgents = {
  startsWith: ["TLM-Audit-Scanner"],
  contains: ["l9scan"],
  equals: [
    "wp2shell",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
  ],
};

const PATH = "http.request.uri.path";
const UA = "http.user_agent";
const str = (s: string) => JSON.stringify(s);
const set = (xs: string[]) => `{${xs.map(str).join(" ")}}`;

const rules: Cloudflare.Ruleset.Rule[] = [
  {
    ref: "baseline-block-spoofed-referer",
    description: "Block spoofed aocr.org referer",
    action: "block",
    expression: "(lower(http.referer) eq \"aocr.org\" or starts_with(lower(http.referer), \"aocr.org/\") or lower(http.referer) contains \"://aocr.org\" or lower(http.referer) contains \".aocr.org\")",
  },
  {
    ref: "baseline-block-scanners",
    description: "Block scanner probes: PHP/WordPress, dotfiles, secrets & config files, backups",
    action: "block",
    expression: [
      `${PATH}.extension in ${set(scanners.extensions)}`,
      `trim_end(${PATH}, "/") in ${set(scanners.pathEquals)}`,
      ...scanners.pathContains.map((x) => `${PATH} contains ${str(x)}`),
      `(${PATH} contains "/." and ${scanners.dotPathAllow.map((x) => `not ${PATH} contains ${str(x)}`).join(" and ")})`,
    ].join(" or "),
  },
  {
    ref: "baseline-block-scanner-uas",
    description: "Block known scanner user agents",
    action: "block",
    expression: [
      ...scannerUserAgents.startsWith.map((x) => `starts_with(${UA}, ${str(x)})`),
      ...scannerUserAgents.contains.map((x) => `${UA} contains ${str(x)}`),
      `${UA} in ${set(scannerUserAgents.equals)}`,
    ].join(" or "),
  },
];

// ---------------------------------------------------------------------------
// Stack
// ---------------------------------------------------------------------------

const listZones = zones.listZones
  .pages({ account: { id: ACCOUNT_ID }, status: "active", perPage: 50 })
  .pipe(
    Stream.runCollect,
    Effect.map((pages) =>
      Array.from(pages)
        .flatMap((page) => page.result ?? [])
        .filter((zone) => !EXCLUDE_ZONES.includes(zone.name))
        .sort((a, b) => a.name.localeCompare(b.name)),
    ),
  );

export default Alchemy.Stack(
  "edge-security",
  {
    providers: Cloudflare.providers(),
    state: Cloudflare.state({ accountId: ACCOUNT_ID, workerName: STATE_WORKER_NAME }),
  },
  Effect.gen(function* () {
    // Fail loudly if zones can't be listed, rather than planning zero rulesets.
    for (const zone of yield* Effect.orDie(listZones)) {
      // Stable id per zone: `forwardcents.app` -> `waf-forwardcents-app`.
      yield* Cloudflare.Ruleset.Ruleset(`waf-${zone.name.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}`, {
        zone: { zoneId: zone.id } as unknown as Cloudflare.Zone.Zone,
        phase: "http_request_firewall_custom",
        rules,
        // No `name`: Cloudflare keeps an entrypoint's existing name, so setting
        // one shows a phantom update on every plan.
        description: "Managed by edge-security (Alchemy)",
      });
    }
  }),
);
