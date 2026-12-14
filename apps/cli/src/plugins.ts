/**
 * Shell plugins: which environment variables common command-line tools read their credentials from, and which
 * item fields usually hold them. `opw plugin init <plugin>` maps the variables to an item's fields once;
 * `opw plugin run -- <tool> …` then starts the tool with those variables set for that one process.
 *
 * `labels` are field labels tried in order (case-insensitive) when mapping automatically.
 */
import type { CategoryId } from "@openpassword/core";

export interface PluginVar {
  env: string;
  labels: string[];
  secret: boolean;
  optional?: boolean;
  description: string;
}

export interface PluginDef {
  id: string;
  name: string;
  /** command names it runs as (the plugin is picked from the command's name) */
  executables: string[];
  /** category for new items created by `plugin init --create` */
  category: CategoryId;
  vars: PluginVar[];
  /** shown by plugin list/inspect */
  note?: string;
}

const TOKEN = ["token", "credential", "personal access token", "access token", "api token", "api key", "password"];
const KEY = ["api key", "secret key", "key", "credential", "token", "password"];
const tok = (env: string, description: string, labels = TOKEN): PluginVar => ({ env, labels, secret: true, description });
const opt = (env: string, labels: string[], description: string, secret = false): PluginVar => ({ env, labels, secret, optional: true, description });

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
    note: "Uses an access token. Service account key files aren't supported: they would have to be written to disk.",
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
  { id: "circleci", name: "CircleCI CLI", executables: ["circleci"], category: "API_CREDENTIAL", vars: [tok("CIRCLECI_CLI_TOKEN", "Personal API token")] },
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
];

export const pluginById = (id: string) => PLUGINS.find((p) => p.id === id.toLowerCase());

/** The plugin for a command (by its file name: /usr/local/bin/gh → gh, aws.exe → aws). */
export function pluginForCommand(cmd: string): PluginDef | undefined {
  const base = cmd.split(/[\\/]/).pop()!.replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
  return PLUGINS.find((p) => p.executables.includes(base)) ?? pluginById(base);
}
