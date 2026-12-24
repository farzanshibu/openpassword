/**
 * Shell plugins: which environment variables common command-line tools read their credentials from, and which
 * item fields usually hold them. `opw plugin init <plugin>` maps the variables to an item's fields once;
 * `opw plugin run -- <tool> …` then starts the tool with those variables set for that one process.
 *
 * `labels` are field labels tried in order (case-insensitive) when mapping automatically.
 *
 * Variable names come from the vendor's documentation or source code. Check there before adding or renaming one:
 * a wrong name fails silently (the tool just asks to sign in).
 */
import type { CategoryId } from "@openpassword/core";

export interface PluginVar {
  env: string;
  labels: string[];
  secret: boolean;
  optional?: boolean;
  description: string;
  /** the variable gets the path of a private temporary file with this name, holding the field's value or attachment */
  file?: string;
  /** with `file`: the variable gets the folder the file is in, not the file's own path */
  folder?: boolean;
}

export interface PluginDef {
  id: string;
  name: string;
  /** command names it runs as (the plugin is picked from the command's name) */
  executables: string[];
  /** category for new items created by `plugin init --create` */
  category: CategoryId;
  vars: PluginVar[];
  /** the tool can be pointed at another server than the item's: then it doesn't get the item's credentials (otherTarget) */
  target?: {
    env: string;
    /** flags that name a server */
    flags: string[];
    /** flags that pick a saved setup of the tool, with a server of its own */
    contextFlags?: string[];
    /** a variable with more flags */
    optsEnv?: string;
    /** subcommands that take a server as an argument (src login <url>) */
    commands?: string[];
    /** port when none is given (default: 443, or 80 for http) */
    port?: string;
  };
  /** shown by plugin list/inspect */
  note?: string;
  /** the definition file of a user's own plugin (custom-plugins.ts) */
  custom?: string;
}

const TOKEN = ["token", "credential", "personal access token", "access token", "api token", "api key", "password"];
const KEY = ["api key", "secret key", "key", "credential", "token", "password"];
const tok = (env: string, description: string, labels = TOKEN): PluginVar => ({ env, labels, secret: true, description });
const opt = (env: string, labels: string[], description: string, secret = false): PluginVar => ({ env, labels, secret, optional: true, description });
const req = (env: string, labels: string[], description: string): PluginVar => ({ env, labels, secret: false, description });
const host = (env: string, description = "Server address", optional = true): PluginVar => ({ env, labels: ["url", "server", "host", "hostname", "address"], secret: false, optional, description });
const USER = ["username", "user"];
const api = (id: string, name: string, executables: string[], vars: PluginVar[], note?: string, target?: PluginDef["target"]): PluginDef => ({ id, name, executables, category: "API_CREDENTIAL", vars, ...(note ? { note } : {}), ...(target ? { target } : {}) });

export const PLUGINS: PluginDef[] = [
  { id: "gh", name: "GitHub CLI", executables: ["gh"], category: "API_CREDENTIAL", vars: [tok("GH_TOKEN", "Personal access token"), opt("GH_HOST", ["host", "hostname", "server"], "GitHub Enterprise host")] },
  { id: "glab", name: "GitLab CLI", executables: ["glab"], category: "API_CREDENTIAL", vars: [tok("GITLAB_TOKEN", "Personal access token"), opt("GITLAB_HOST", ["host", "hostname", "server", "url"], "GitLab host")] },
  {
    id: "aws",
    name: "AWS CLI",
    executables: ["aws", "cdk", "sam", "eksctl"],
    category: "API_CREDENTIAL",
    vars: [
      { env: "AWS_ACCESS_KEY_ID", labels: ["access key id", "access key", "key id", "username"], secret: false, description: "Access key ID" },
      tok("AWS_SECRET_ACCESS_KEY", "Secret access key", ["secret access key", "secret key", "credential", "password"]),
      opt("AWS_SESSION_TOKEN", ["session token"], "Session token (temporary credentials)", true),
      opt("AWS_DEFAULT_REGION", ["default region", "region"], "Default region"),
    ],
  },
  {
    id: "gcloud",
    name: "Google Cloud CLI",
    executables: ["gcloud", "gsutil", "bq"],
    category: "API_CREDENTIAL",
    vars: [tok("CLOUDSDK_AUTH_ACCESS_TOKEN", "OAuth access token", ["access token", "token", "credential"]), opt("CLOUDSDK_CORE_PROJECT", ["project", "project id"], "Default project")],
    note: "Uses an access token, which Google documents for gcloud (not gsutil or bq). Service account key files aren't supported: they would have to be written to disk.",
  },
  { id: "stripe", name: "Stripe CLI", executables: ["stripe"], category: "API_CREDENTIAL", vars: [tok("STRIPE_API_KEY", "Secret API key", KEY)] },
  { id: "openai", name: "OpenAI", executables: ["openai"], category: "API_CREDENTIAL", vars: [tok("OPENAI_API_KEY", "API key", KEY), opt("OPENAI_ORG_ID", ["organization id", "org id", "organization"], "Organization ID")] },
  { id: "anthropic", name: "Anthropic", executables: ["anthropic"], category: "API_CREDENTIAL", vars: [tok("ANTHROPIC_API_KEY", "API key", KEY)] },
  { id: "heroku", name: "Heroku CLI", executables: ["heroku"], category: "API_CREDENTIAL", vars: [tok("HEROKU_API_KEY", "API key", KEY)] },
  { id: "doctl", name: "DigitalOcean CLI", executables: ["doctl"], category: "API_CREDENTIAL", vars: [tok("DIGITALOCEAN_ACCESS_TOKEN", "Personal access token")] },
  { id: "hcloud", name: "Hetzner Cloud CLI", executables: ["hcloud"], category: "API_CREDENTIAL", vars: [tok("HCLOUD_TOKEN", "API token")] },
  {
    id: "vercel",
    name: "Vercel CLI",
    executables: ["vercel", "vc"],
    category: "API_CREDENTIAL",
    vars: [tok("VERCEL_TOKEN", "Access token"), opt("VERCEL_ORG_ID", ["org id", "team id", "organization id"], "Team / org ID"), opt("VERCEL_PROJECT_ID", ["project id"], "Project ID")],
  },
  {
    id: "npm",
    name: "npm (registry token)",
    executables: ["npm", "npx", "pnpm"],
    category: "API_CREDENTIAL",
    vars: [tok("NPM_TOKEN", "Registry token"), { ...tok("NODE_AUTH_TOKEN", "Registry token (setup-node style .npmrc)"), optional: true }],
    note: 'npm reads the token through .npmrc: //registry.npmjs.org/:_authToken=${NPM_TOKEN}',
  },
  { id: "yarn", name: "Yarn (registry token)", executables: ["yarn"], category: "API_CREDENTIAL", vars: [tok("YARN_NPM_AUTH_TOKEN", "Registry token")] },
  { id: "wrangler", name: "Cloudflare Wrangler", executables: ["wrangler"], category: "API_CREDENTIAL", vars: [tok("CLOUDFLARE_API_TOKEN", "API token"), opt("CLOUDFLARE_ACCOUNT_ID", ["account id"], "Account ID")] },
  { id: "flyctl", name: "Fly.io CLI", executables: ["fly", "flyctl"], category: "API_CREDENTIAL", vars: [tok("FLY_API_TOKEN", "Access token")] },
  { id: "netlify", name: "Netlify CLI", executables: ["netlify", "ntl"], category: "API_CREDENTIAL", vars: [tok("NETLIFY_AUTH_TOKEN", "Personal access token")] },
  { id: "sentry", name: "Sentry CLI", executables: ["sentry-cli"], category: "API_CREDENTIAL", vars: [tok("SENTRY_AUTH_TOKEN", "Auth token"), opt("SENTRY_ORG", ["organization", "org"], "Organization slug")] },
  { id: "huggingface", name: "Hugging Face CLI", executables: ["huggingface-cli", "hf"], category: "API_CREDENTIAL", vars: [tok("HF_TOKEN", "Access token")] },
  { id: "snyk", name: "Snyk CLI", executables: ["snyk"], category: "API_CREDENTIAL", vars: [tok("SNYK_TOKEN", "API token")] },
  { id: "ngrok", name: "ngrok", executables: ["ngrok"], category: "API_CREDENTIAL", vars: [tok("NGROK_AUTHTOKEN", "Authtoken")] },
  { id: "pulumi", name: "Pulumi", executables: ["pulumi"], category: "API_CREDENTIAL", vars: [tok("PULUMI_ACCESS_TOKEN", "Access token")] },
  { id: "terraform", name: "Terraform (HCP Terraform)", executables: ["terraform", "tofu"], category: "API_CREDENTIAL", vars: [tok("TF_TOKEN_app_terraform_io", "API token for app.terraform.io")] },
  {
    id: "circleci",
    name: "CircleCI CLI",
    executables: ["circleci"],
    category: "API_CREDENTIAL",
    vars: [tok("CIRCLE_TOKEN", "Personal API token"), { ...tok("CIRCLECI_CLI_TOKEN", "Personal API token (CircleCI CLI 0.1.x)"), optional: true }],
  },
  { id: "linode", name: "Linode CLI", executables: ["linode-cli", "lin"], category: "API_CREDENTIAL", vars: [tok("LINODE_CLI_TOKEN", "Personal access token")] },
  { id: "cargo", name: "Cargo (crates.io token)", executables: ["cargo"], category: "API_CREDENTIAL", vars: [tok("CARGO_REGISTRY_TOKEN", "crates.io API token")] },
  {
    id: "twilio",
    name: "Twilio CLI",
    executables: ["twilio"],
    category: "API_CREDENTIAL",
    vars: [{ env: "TWILIO_ACCOUNT_SID", labels: ["account sid", "username"], secret: false, description: "Account SID" }, tok("TWILIO_AUTH_TOKEN", "Auth token")],
  },
  {
    id: "databricks",
    name: "Databricks CLI",
    executables: ["databricks"],
    category: "API_CREDENTIAL",
    vars: [{ env: "DATABRICKS_HOST", labels: ["host", "hostname", "server", "url"], secret: false, description: "Workspace URL" }, tok("DATABRICKS_TOKEN", "Personal access token")],
  },
  {
    id: "psql",
    name: "PostgreSQL (psql, pg_dump…)",
    executables: ["psql", "pg_dump", "pg_dumpall", "pg_restore", "createdb", "dropdb"],
    category: "DATABASE",
    vars: [
      { env: "PGHOST", labels: ["server", "host", "hostname"], secret: false, description: "Server" },
      opt("PGPORT", ["port"], "Port"),
      opt("PGDATABASE", ["database", "database name"], "Database"),
      { env: "PGUSER", labels: ["username", "user"], secret: false, description: "User" },
      tok("PGPASSWORD", "Password", ["password"]),
    ],
  },
  api("azure-devops", "Azure DevOps CLI (az devops)", ["az"], [tok("AZURE_DEVOPS_EXT_PAT", "Personal access token")], "Only the azure-devops extension reads it; other az commands use az login."),
  api("vault", "HashiCorp Vault", ["vault"], [tok("VAULT_TOKEN", "Token"), host("VAULT_ADDR"), opt("VAULT_NAMESPACE", ["namespace"], "Namespace")], undefined, { env: "VAULT_ADDR", flags: ["address"] }),
  api("consul", "HashiCorp Consul", ["consul"], [tok("CONSUL_HTTP_TOKEN", "ACL token"), host("CONSUL_HTTP_ADDR")], undefined, { env: "CONSUL_HTTP_ADDR", flags: ["http-addr"] }),
  api("nomad", "HashiCorp Nomad", ["nomad"], [tok("NOMAD_TOKEN", "ACL token"), host("NOMAD_ADDR")], undefined, { env: "NOMAD_ADDR", flags: ["address"] }),
  api("argocd", "Argo CD", ["argocd"], [tok("ARGOCD_AUTH_TOKEN", "Auth token"), host("ARGOCD_SERVER", "Server")], undefined, { env: "ARGOCD_SERVER", flags: ["server"], contextFlags: ["argocd-context"], optsEnv: "ARGOCD_OPTS" }),
  api("buildkite-agent", "Buildkite agent", ["buildkite-agent"], [tok("BUILDKITE_AGENT_TOKEN", "Agent token")]),
  api("datadog-ci", "Datadog CI", ["datadog-ci"], [tok("DATADOG_API_KEY", "API key", KEY), opt("DATADOG_SITE", ["site"], "Datadog site")]),
  api("doppler", "Doppler CLI", ["doppler"], [tok("DOPPLER_TOKEN", "Service token")]),
  api("infisical", "Infisical CLI", ["infisical"], [tok("INFISICAL_TOKEN", "Access token")]),
  api("supabase", "Supabase CLI", ["supabase"], [tok("SUPABASE_ACCESS_TOKEN", "Access token"), opt("SUPABASE_DB_PASSWORD", ["database password", "db password"], "Database password", true)]),
  api("railway", "Railway CLI", ["railway"], [tok("RAILWAY_TOKEN", "Project token")]),
  api("render", "Render CLI", ["render"], [tok("RENDER_API_KEY", "API key", KEY)]),
  api("turso", "Turso CLI", ["turso"], [tok("TURSO_API_TOKEN", "API token")]),
  api("firebase", "Firebase CLI", ["firebase"], [tok("FIREBASE_TOKEN", "CI token")]),
  api("eas", "Expo (EAS CLI)", ["eas", "expo"], [tok("EXPO_TOKEN", "Access token")]),
  api("deployctl", "Deno Deploy", ["deployctl"], [tok("DENO_DEPLOY_TOKEN", "Access token")]),
  api("fastly", "Fastly CLI", ["fastly"], [tok("FASTLY_API_TOKEN", "API token")]),
  api("scw", "Scaleway CLI", ["scw"], [
    req("SCW_ACCESS_KEY", ["access key", "access key id", "username"], "Access key"),
    tok("SCW_SECRET_KEY", "Secret key", ["secret key", "credential", "password"]),
    opt("SCW_DEFAULT_PROJECT_ID", ["project id"], "Default project"),
  ]),
  api("vultr", "Vultr CLI", ["vultr-cli"], [tok("VULTR_API_KEY", "API key", KEY)]),
  api("b2", "Backblaze B2 CLI", ["b2"], [
    req("B2_APPLICATION_KEY_ID", ["application key id", "key id", "username"], "Application key ID"),
    tok("B2_APPLICATION_KEY", "Application key", ["application key", "secret key", "credential", "password"]),
  ]),
  api("openstack", "OpenStack CLI", ["openstack"], [
    host("OS_AUTH_URL", "Identity (Keystone) URL", false),
    req("OS_USERNAME", USER, "User"),
    tok("OS_PASSWORD", "Password", ["password"]),
    opt("OS_PROJECT_NAME", ["project", "project name"], "Project"),
  ]),
  api("govc", "VMware govc", ["govc"], [host("GOVC_URL", "vCenter or ESXi URL", false), req("GOVC_USERNAME", USER, "User"), tok("GOVC_PASSWORD", "Password", ["password"])]),
  api("atlas", "MongoDB Atlas CLI", ["atlas"], [
    req("MONGODB_ATLAS_PUBLIC_API_KEY", ["public key", "public api key", "username"], "Public API key"),
    tok("MONGODB_ATLAS_PRIVATE_API_KEY", "Private API key", ["private key", "private api key", "credential", "password"]),
  ]),
  api("sonar-scanner", "SonarQube / SonarCloud scanner", ["sonar-scanner"], [tok("SONAR_TOKEN", "Token"), host("SONAR_HOST_URL")]),
  api("semgrep", "Semgrep", ["semgrep"], [tok("SEMGREP_APP_TOKEN", "API token")]),
  api("codecov", "Codecov uploader", ["codecov", "codecovcli"], [tok("CODECOV_TOKEN", "Upload token")]),
  api("cachix", "Cachix", ["cachix"], [tok("CACHIX_AUTH_TOKEN", "Auth token")]),
  api("cloudsmith", "Cloudsmith CLI", ["cloudsmith"], [tok("CLOUDSMITH_API_KEY", "API key", KEY)]),
  api("twine", "PyPI (twine)", ["twine"], [opt("TWINE_USERNAME", USER, "User (__token__ for API tokens)"), tok("TWINE_PASSWORD", "Password or API token"), opt("TWINE_REPOSITORY_URL", ["repository url", "url"], "Repository URL")]),
  api("poetry", "Poetry (PyPI token)", ["poetry"], [tok("POETRY_PYPI_TOKEN_PYPI", "PyPI API token")]),
  api("uv", "uv (publish token)", ["uv"], [tok("UV_PUBLISH_TOKEN", "Publish token")]),
  api("gem", "RubyGems", ["gem"], [tok("GEM_HOST_API_KEY", "API key", KEY)]),
  api("replicate", "Replicate", ["replicate"], [tok("REPLICATE_API_TOKEN", "API token")]),
  api("gemini", "Gemini CLI", ["gemini"], [tok("GEMINI_API_KEY", "API key", KEY)]),
  api("restic", "restic", ["restic"], [tok("RESTIC_PASSWORD", "Repository password", ["password"]), opt("RESTIC_REPOSITORY", ["repository", "repo", "url"], "Repository")]),
  api("borg", "BorgBackup", ["borg"], [tok("BORG_PASSPHRASE", "Repository passphrase", ["passphrase", "password"]), opt("BORG_REPO", ["repository", "repo", "url"], "Repository")]),
  api("rclone", "rclone (encrypted config)", ["rclone"], [tok("RCLONE_CONFIG_PASS", "Config file password", ["password"])]),
  api("redis", "Redis (redis-cli)", ["redis-cli"], [tok("REDISCLI_AUTH", "Password", ["password", "credential"])]),
  api("influx", "InfluxDB CLI", ["influx"], [tok("INFLUX_TOKEN", "API token"), host("INFLUX_HOST"), opt("INFLUX_ORG", ["organization", "org"], "Organization")], undefined, { env: "INFLUX_HOST", flags: ["host"], contextFlags: ["active-config"] }),
  {
    id: "mysql",
    name: "MySQL (mysql, mysqldump…)",
    executables: ["mysql", "mysqldump", "mysqladmin"],
    category: "DATABASE",
    vars: [tok("MYSQL_PWD", "Password", ["password"]), host("MYSQL_HOST", "Server"), opt("MYSQL_TCP_PORT", ["port"], "Port")],
    note: "MySQL has no variable for the user name: pass it with -u. Only mysql reads MYSQL_HOST: give mysqldump and mysqladmin -h.",
  },
  {
    id: "sqlcmd",
    name: "SQL Server (sqlcmd)",
    executables: ["sqlcmd"],
    category: "DATABASE",
    vars: [tok("SQLCMDPASSWORD", "Password", ["password"]), host("SQLCMDSERVER", "Server"), opt("SQLCMDUSER", USER, "User"), opt("SQLCMDDBNAME", ["database", "database name"], "Database")],
  },
  {
    id: "snowsql",
    name: "Snowflake (SnowSQL)",
    executables: ["snowsql"],
    category: "DATABASE",
    vars: [tok("SNOWSQL_PWD", "Password", ["password"]), opt("SNOWSQL_ACCOUNT", ["account", "account identifier"], "Account"), opt("SNOWSQL_USER", USER, "User")],
  },
  {
    id: "cockroach",
    name: "CockroachDB (cockroach sql)",
    executables: ["cockroach"],
    category: "DATABASE",
    vars: [
      req("COCKROACH_HOST", ["server", "host", "hostname"], "Server"),
      opt("COCKROACH_PORT", ["port"], "Port"),
      opt("COCKROACH_DATABASE", ["database", "database name"], "Database"),
      req("COCKROACH_USER", USER, "User"),
      tok("PGPASSWORD", "Password", ["password"]),
    ],
    target: { env: "COCKROACH_HOST", flags: ["host", "url"], port: "26257" },
  },
  // the variable's name is lower case
  api("duckdb", "DuckDB (MotherDuck)", ["duckdb"], [tok("motherduck_token", "MotherDuck access token")]),
  api("localxpose", "LocalXpose", ["loclx"], [tok("ACCESS_TOKEN", "Access token")]),
  api("octopus", "Octopus Deploy CLI", ["octopus"], [tok("OCTOPUS_API_KEY", "API key", KEY), host("OCTOPUS_URL", "Server URL", false), opt("OCTOPUS_SPACE", ["space", "space id"], "Space")], undefined, { env: "OCTOPUS_URL", flags: ["server"] }),
  api("octo", "Octopus Deploy (older octo CLI)", ["octo"], [tok("OCTOPUS_CLI_API_KEY", "API key", KEY), host("OCTOPUS_CLI_SERVER", "Server URL", false)], undefined, { env: "OCTOPUS_CLI_SERVER", flags: ["server"] }),
  api("openbao", "OpenBao", ["bao"], [tok("BAO_TOKEN", "Token"), host("BAO_ADDR"), opt("BAO_NAMESPACE", ["namespace"], "Namespace")], undefined, { env: "BAO_ADDR", flags: ["address"] }),
  api("postman", "Postman CLI", ["postman"], [tok("POSTMAN_API_KEY", "API key", KEY)]),
  api("spacelift", "Spacelift (spacectl)", ["spacectl"], [
    host("SPACELIFT_API_KEY_ENDPOINT", "Account URL (https://<account>.app.spacelift.io)", false),
    req("SPACELIFT_API_KEY_ID", ["api key id", "key id", "username"], "API key ID"),
    tok("SPACELIFT_API_KEY_SECRET", "API key secret", ["api key secret", "secret", "secret key", "credential", "password"]),
  ]),
  api("stackhero", "Stackhero CLI", ["stackhero"], [tok("STACKHERO_TOKEN", "Access token")]),
  api("grok", "xAI Grok CLI", ["grok"], [tok("XAI_API_KEY", "API key", KEY)]),
  api("localstack", "LocalStack CLI", ["localstack"], [tok("LOCALSTACK_AUTH_TOKEN", "Auth token", ["auth token", ...TOKEN])]),
  api("sourcegraph", "Sourcegraph CLI (src)", ["src"], [tok("SRC_ACCESS_TOKEN", "Access token"), host("SRC_ENDPOINT", "Sourcegraph URL", false)], undefined, { env: "SRC_ENDPOINT", flags: ["endpoint"], contextFlags: ["config"], commands: ["login"] }),
  api("gitea", "Gitea CLI (tea)", ["tea"], [tok("GITEA_TOKEN", "Access token"), host("GITEA_INSTANCE_URL", "Gitea URL", false)]),
  api("argo", "Argo Workflows", ["argo"], [tok("ARGO_TOKEN", 'Token, starting with "Bearer "'), host("ARGO_SERVER", "Server (host:port)", false)], undefined, { env: "ARGO_SERVER", flags: ["argo-server", "s"], contextFlags: ["context", "cluster", "kubeconfig"] }),
  api("akamai", "Akamai CLI", ["akamai"], [
    { env: "AKAMAI_EDGERC", labels: ["edgerc", ".edgerc", "credentials file", "credentials"], secret: true, file: "edgerc", description: "API credentials (the .edgerc file)" },
    opt("AKAMAI_EDGERC_SECTION", ["section", "edgerc section"], "Section of the file"),
  ], "Attach your .edgerc file to the item. It's written to a private temporary file that is removed when the command ends."),
  api("exercism", "Exercism CLI", ["exercism"], [
    { env: "EXERCISM_CONFIG_HOME", labels: ["user.json", "config", "credentials"], secret: true, file: "user.json", folder: true, description: "Configuration (the user.json file)" },
  ], "Attach the user.json file that \"exercism configure\" wrote (its folder is shown by \"exercism troubleshoot\"). It's written to a private temporary folder that is removed when the command ends. macOS and Linux."),
];

export const pluginById = (id: string, list: PluginDef[] = PLUGINS) => list.find((p) => p.id === id.toLowerCase());

/** The plugin for a command (by its file name: /usr/local/bin/gh → gh, aws.exe → aws). */
export function pluginForCommand(cmd: string, list: PluginDef[] = PLUGINS): PluginDef | undefined {
  const base = cmd.split(/[\\/]/).pop()!.replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
  return list.find((p) => p.executables.includes(base)) ?? pluginById(base, list);
}

/** Values given to a flag: --server X, --server=X, Go's -server forms, and -sX for a single letter. */
function flagValues(args: string[], names: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length && args[i] !== "--"; i++) {
    const m = /^--?([^=]+)(?:=(.*))?$/s.exec(args[i]);
    if (m && names.includes(m[1])) out.push(m[2] ?? args[i + 1] ?? "");
    else if (/^-[a-z]./i.test(args[i]) && names.includes(args[i][1])) out.push(args[i].slice(2));
  }
  return out;
}

function sameServer(saved: string, given: string, port?: string): boolean {
  const parse = (s: string) => {
    const x = s.trim().replace(/^["']|["']$/g, "");
    try {
      const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(x) ? x : `https://${x}`);
      return { host: u.hostname.toLowerCase(), port: u.port || (port ?? (u.protocol === "http:" ? "80" : "443")), plain: u.protocol === "http:" };
    } catch {
      return null;
    }
  };
  const a = parse(saved);
  const b = parse(given);
  return !!a && !!b && a.host === b.host && a.port === b.port && (a.plain || !b.plain);
}

/**
 * Why a command isn't for the server the item's credentials belong to, or null. `argocd --server other` would otherwise
 * send this server's token to the other one.
 */
export function otherTarget(plugin: PluginDef, args: string[], saved: string | undefined, env: Record<string, string | undefined> = {}): string | null {
  const t = plugin.target;
  if (!t) return null;
  const all = [...(t.optsEnv ? (env[t.optsEnv] ?? "").split(/\s+/).filter(Boolean) : []), ...args];
  const given = flagValues(all, t.flags);
  if (t.commands?.some((c) => args.includes(c))) given.push(...args.filter((a) => /^https?:\/\//i.test(a)));
  const other = given.find((g) => !saved || !sameServer(saved, g, t.port));
  if (other !== undefined) return saved ? `this command is for ${other}, and the item's credentials are for ${saved}` : `this command is for ${other}, and the item doesn't say which server its credentials are for`;
  const context = given.length ? undefined : flagValues(all, t.contextFlags ?? [])[0];
  return context === undefined ? null : `this command uses the saved context "${context}"`;
}
