/** The command tree: names, flags, help text and handlers. */
import { helpText, parseArgs, type CommandSpec, type FlagSpec, type Invocation } from "./args.ts";
import { usageError } from "./errors.ts";
import { bashCompletion, fishCompletion, zshCompletion } from "./completion.ts";
import { accountForgetCmd, accountListCmd, signinCmd, signoutCmd, whoamiCmd } from "./commands/account.ts";
import { documentCreateCmd, documentDeleteCmd, documentEditCmd, documentGetCmd, documentListCmd } from "./commands/document.ts";
import { ENV_EXPORT_FORMATS, ENV_OUTPUT_FORMATS, PUSH_TARGETS, environmentCreateCmd, environmentDeleteCmd, environmentExportCmd, environmentGetCmd, environmentImportCmd, environmentListCmd, environmentMountCmd, environmentPushCmd, environmentRenameCmd, environmentSecretCreateCmd, environmentSecretEditCmd, environmentSecretGetCmd, environmentSecretListCmd, environmentSetCmd, environmentUnsetCmd } from "./commands/environment.ts";
import { itemCreateCmd, itemDeleteCmd, itemEditCmd, itemGetCmd, itemListCmd, itemMoveCmd, itemRestoreCmd, itemShareCmd, templateGetCmd, templateListCmd } from "./commands/item.ts";
import { injectCmd, readCmd, runCmd } from "./commands/secrets.ts";
import { itemChangePasswordCmd } from "./commands/change-password.ts";
import { DEFAULT_MODELS } from "./changepw/providers.ts";
import { mcpServeCmd } from "./commands/mcp.ts";
import { agentHookCmd } from "./commands/agent.ts";
import { googleSyncCmd } from "./commands/provisioning.ts";
import { scimBridgeCmd } from "./commands/scim-bridge.ts";
import { serviceAccountRotateCmd } from "./commands/service-account.ts";
import { connectServeCmd, connectTokenCreateCmd, connectTokenListCmd, connectTokenRevokeCmd, connectTrustAddCmd, connectTrustListCmd, connectTrustRemoveCmd } from "./commands/connect.ts";
import { pluginClearCmd, pluginCreateCmd, pluginDeleteCmd, pluginInitCmd, pluginInspectCmd, pluginListCmd, pluginRunCmd } from "./commands/plugin.ts";
import { USER_COMMAND } from "./commands/user.ts";
import { GROUP_COMMAND } from "./commands/group.ts";
import { generateCmd, syncCmd, totpCmd, watchtowerCmd } from "./commands/tools.ts";
import { IMPORT_FORMATS, importCmd } from "./commands/import.ts";
import { EXPORT_FORMATS, exportCmd } from "./commands/export.ts";
import { PERMISSIONS, VAULT_ICONS, vaultCreateCmd, vaultDeleteCmd, vaultEditCmd, vaultGetCmd, vaultGroupGrantCmd, vaultGroupListCmd, vaultGroupRevokeCmd, vaultListCmd, vaultUserGrantCmd, vaultUserListCmd, vaultUserRevokeCmd } from "./commands/vault.ts";
import { isJson, out, outJson } from "./output.ts";
import { VERSION } from "./version.ts";

export const GLOBAL_FLAGS: FlagSpec[] = [
  { name: "account", type: "string", value: "account", description: "Account to use: shorthand, email, user id or account name (default: the latest sign-in; env OPENPASSWORD_ACCOUNT)" },
  { name: "format", type: "string", value: "format", choices: ["human", "json"], description: "Output format (env OPENPASSWORD_FORMAT)" },
  { name: "json", type: "boolean", description: "Same as --format json", hidden: true },
  { name: "offline", type: "boolean", description: "Don't contact the server: read from the encrypted offline copy" },
  { name: "no-color", type: "boolean", description: "Don't use colors (also NO_COLOR)" },
  { name: "debug", type: "boolean", description: "Show stack traces for unexpected errors", hidden: true },
];

const VAULT_FLAG: FlagSpec = { name: "vault", type: "string", value: "vault", description: "Look in this vault (name or id)" };
const ENV_FORMAT: FlagSpec = { name: "format", type: "string", value: "format", choices: ENV_OUTPUT_FORMATS, description: "human (default), json, or dotenv (.env lines)" };
const REVEAL: FlagSpec = { name: "reveal", type: "boolean", description: "Show concealed values (passwords, card numbers, keys)" };
const FORCE: FlagSpec = { name: "force", short: "f", type: "boolean", description: "Overwrite the output file if it exists" };
const ACCEPT_KEY: FlagSpec = { name: "accept-changed-key", type: "boolean", description: "Share even though the recipient's public key changed since it was last seen (compare the fingerprint first)" };
const FILE_MODE: FlagSpec = { name: "file-mode", type: "string", value: "mode", description: "Permissions for the output file (default 0600)" };
const GENERATE: FlagSpec = { name: "generate-password", type: "string", optionalValue: true, value: "recipe", description: "Generate a password, e.g. --generate-password='random,24' or ='memorable,5' (see opw generate --help)" };

const SIGNIN_FLAGS: FlagSpec[] = [
  { name: "setup-code", type: "string", optionalValue: true, value: "code", description: "Sign in with an openpassword://setup code (prompts to paste it; env OPENPASSWORD_SETUP_CODE)" },
  { name: "server", type: "string", value: "url", description: "Server address, e.g. https://vault.example.com" },
  { name: "email", type: "string", value: "email", description: "Email address" },
  { name: "shorthand", type: "string", value: "name", description: "Short name for this account (used by --account and OPENPASSWORD_SESSION_<shorthand>)" },
  { name: "keychain", type: "boolean", negatable: true, description: "Keep the session in the OS keychain instead of an environment variable" },
  { name: "raw", type: "boolean", description: "Print only the session secret" },
  { name: "shell", type: "string", value: "shell", choices: ["sh", "bash", "zsh", "fish", "powershell"], description: "Shell syntax for the export line" },
  { name: "idle-timeout", type: "string", value: "duration", description: "End the session after this much inactivity (default 30m; capped by the account's auto-lock policy)" },
  { name: "desktop", type: "boolean", negatable: true, description: "Approve in the OpenPassword desktop app instead of typing the password (default at a terminal, when the app offers it)" },
  { name: "force", type: "boolean", description: "Sign in again even if there's a valid session" },
];

const ITEM_EDIT_FLAGS: FlagSpec[] = [
  { name: "title", type: "string", value: "title", description: "Item title" },
  { name: "url", type: "string", repeatable: true, value: "url", description: "Website (repeat for several; the first is the primary one)" },
  { name: "tags", type: "list", value: "tags", description: "Tags, comma-separated (nested tags use /, e.g. Work/AWS)" },
  { name: "favorite", type: "boolean", negatable: true, description: "Mark as a favorite" },
  { name: "notes", type: "string", value: "text", description: "Notes (Markdown)" },
  GENERATE,
  { name: "sign-in-with", type: "string", repeatable: true, value: "provider[:account]", description: 'Signs in with another account, e.g. google or "google:me@gmail.com" (repeatable)' },
  { name: "sign-in-with-item", type: "string", repeatable: true, value: "item", description: "Link the provider account item it signs in with (your Google login, say)" },
  { name: "template", type: "string", value: "file", description: 'JSON template ("-" for stdin), see "opw item template get"' },
  { name: "dry-run", type: "boolean", description: "Show the result without saving" },
  REVEAL,
];

const completion = (shell: string) => (inv: Invocation) => {
  const root = ROOT;
  const script = shell === "bash" ? bashCompletion(root, GLOBAL_FLAGS) : shell === "zsh" ? zshCompletion(root, GLOBAL_FLAGS) : fishCompletion(root, GLOBAL_FLAGS);
  void inv;
  process.stdout.write(script);
  return Promise.resolve();
};

export const ROOT: CommandSpec = {
  name: "opw",
  summary: "OpenPassword command-line tool",
  description: "opw — the OpenPassword command-line tool. Read and change your end-to-end encrypted vaults, items and files, and load secrets into scripts, config files and environment variables.",
  usage: "<command> [flags]",
  examples: [
    "eval $(opw signin)                         # sign in (prints a session for this shell)",
    "opw item list --vault Personal",
    "opw item get GitHub --fields username,password --reveal",
    'opw item create --category login --title "AWS" --url https://aws.amazon.com username=me --generate-password',
    "opw read opw://Personal/GitHub/password",
    "opw run --env-file .env -- ./deploy.sh",
  ],
  commands: [
    {
      name: "signin",
      summary: "Sign in to an account (prints a session to eval)",
      description:
        "Sign in to an OpenPassword account. Asks for the server, email address and Secret Key the first time (or paste a setup code), then the account password and two-factor code.\n\nIt prints a session for this shell: run it as `eval $(opw signin)`. With --keychain the session goes in the OS keychain instead. Later commands don't need the password until the session expires.\n\nWith \"Unlock opw with OpenPassword\" turned on in the desktop app (macOS, Linux), an account you've signed in to before can be approved there with Touch ID or a dialog; that session also ends when the app locks.\n\nWhen stdin isn't a terminal, each prompt reads one line of stdin. The password can also come from OPENPASSWORD_PASSWORD and the two-factor code from OPENPASSWORD_MFA_CODE.",
      flags: SIGNIN_FLAGS,
      examples: ["eval $(opw signin)", "eval $(opw signin --setup-code)", "eval $(opw signin --account work)", "opw signin --keychain", "OPENPASSWORD_SESSION_me=$(opw signin --raw)"],
      run: signinCmd,
    },
    {
      name: "signout",
      summary: "End the session (and the offline copy) on this computer",
      flags: [
        { name: "all", type: "boolean", description: "Sign out of every account" },
        { name: "forget", type: "boolean", description: "Also remove the account from this computer" },
      ],
      run: signoutCmd,
    },
    { name: "whoami", summary: "Show the signed-in account and session", run: whoamiCmd },
    {
      name: "account",
      summary: "Manage the accounts on this computer",
      commands: [
        { name: "list", aliases: ["ls"], summary: "List accounts and their sign-in status", run: accountListCmd },
        { name: "add", summary: "Add another account and sign in to it", flags: SIGNIN_FLAGS, run: signinCmd },
        {
          name: "forget",
          summary: "Remove an account, its session, offline copy and keychain entries",
          args: [{ name: "account", description: "Shorthand, email or user id" }],
          flags: [{ name: "all", type: "boolean", description: "Remove every account" }],
          run: accountForgetCmd,
        },
      ],
    },
    {
      name: "vault",
      summary: "Manage vaults",
      commands: [
        { name: "list", aliases: ["ls"], summary: "List vaults", flags: [{ name: "permission", type: "string", value: "permission", choices: PERMISSIONS, description: "Only vaults where you have at least this permission" }], run: vaultListCmd },
        { name: "get", summary: "Show a vault", args: [{ name: "vault", required: true, description: "Name or id" }], run: vaultGetCmd },
        {
          name: "create",
          summary: "Create a shared vault",
          args: [{ name: "name", required: true }],
          flags: [
              ACCEPT_KEY,
            { name: "description", type: "string", value: "text", description: "Description" },
            { name: "icon", type: "string", value: "icon", choices: VAULT_ICONS, description: "Icon" },
            { name: "color", type: "string", value: "hex", description: "Color, e.g. #4f7cff" },
          ],
          run: vaultCreateCmd,
        },
        {
          name: "edit",
          summary: "Rename a vault or change its details",
          args: [{ name: "vault", required: true }],
          flags: [
            { name: "name", type: "string", value: "name", description: "New name" },
            { name: "description", type: "string", value: "text", description: "Description" },
            { name: "icon", type: "string", value: "icon", choices: VAULT_ICONS, description: "Icon" },
            { name: "color", type: "string", value: "hex", description: "Color, e.g. #4f7cff" },
            { name: "travel-safe", type: "boolean", negatable: true, description: "Keep the vault available in Travel Mode" },
          ],
          run: vaultEditCmd,
        },
        { name: "delete", aliases: ["rm"], summary: "Delete a vault and everything in it", args: [{ name: "vault", required: true }], run: vaultDeleteCmd },
        {
          name: "user",
          summary: "People with access to a vault",
          commands: [
            { name: "list", aliases: ["ls"], summary: "List people with access", args: [{ name: "vault", required: true }], run: vaultUserListCmd },
            {
              name: "grant",
              summary: "Give someone access (the vault key is encrypted to their public key)",
              args: [{ name: "vault", required: true }],
              flags: [
              ACCEPT_KEY,
                { name: "user", type: "string", value: "email", description: "Email address or user id (service accounts too)" },
                { name: "permission", type: "string", value: "permission", choices: PERMISSIONS, description: "Permission (default view)" },
              ],
              run: vaultUserGrantCmd,
            },
            { name: "revoke", summary: "Remove someone's access", args: [{ name: "vault", required: true }], flags: [{ name: "user", type: "string", value: "email", description: "Email address or user id" }], run: vaultUserRevokeCmd },
          ],
        },
        {
          name: "group",
          summary: "Groups with access to a vault",
          commands: [
            { name: "list", aliases: ["ls"], summary: "List groups with access", args: [{ name: "vault", required: true }], run: vaultGroupListCmd },
            {
              name: "grant",
              summary: "Give a group access",
              args: [{ name: "vault", required: true }],
              flags: [
              ACCEPT_KEY,
                { name: "group", type: "string", value: "group", description: "Group name or id" },
                { name: "permission", type: "string", value: "permission", choices: PERMISSIONS, description: "Permission (default view)" },
              ],
              run: vaultGroupGrantCmd,
            },
            { name: "revoke", summary: "Remove a group's access", args: [{ name: "vault", required: true }], flags: [{ name: "group", type: "string", value: "group", description: "Group name or id" }], run: vaultGroupRevokeCmd },
          ],
        },
      ],
    },
    USER_COMMAND,
    GROUP_COMMAND,
    {
      name: "item",
      summary: "Manage items",
      commands: [
        {
          name: "list",
          aliases: ["ls"],
          summary: "List items",
          flags: [
            VAULT_FLAG,
            { name: "categories", type: "list", value: "categories", description: "Only these categories, e.g. login,secure-note" },
            { name: "tags", type: "list", value: "tags", description: "Only items with one of these tags (nested tags included)" },
            { name: "favorite", type: "boolean", description: "Only favorites" },
            { name: "include-archive", type: "boolean", description: "Include archived items" },
            { name: "include-deleted", type: "boolean", description: "Include items in Recently Deleted" },
            { name: "templates", type: "boolean", description: "List item templates instead (left out otherwise)" },
            { name: "search", type: "string", value: "text", description: "Only items whose title, website, tags or subtitle contain this" },
            { name: "query", type: "string", value: "search", description: "The apps' search: words, \"exact phrases\" and the filters =passkey, =otp, =file, =location, =favorite, =untagged, =tag:name, =vault:name" },
          ],
          examples: ["opw item list --categories login --tags Work", "opw item list --vault Engineering --format json", "opw item list --query '=passkey =vault:Personal'"],
          run: itemListCmd,
        },
        {
          name: "get",
          summary: "Show an item",
          args: [{ name: "item", required: true, description: "Name, id or website host" }],
          flags: [VAULT_FLAG, REVEAL, { name: "fields", type: "list", value: "fields", description: "Only these fields: labels, or label=…, type=…, id=…, Section.label" }, { name: "otp", type: "boolean", description: "Print the current one-time password" }],
          examples: ["opw item get GitHub", "opw item get GitHub --fields username,password --reveal", "opw item get GitHub --otp", "opw item get GitHub --format json --reveal"],
          run: itemGetCmd,
        },
        {
          name: "create",
          summary: "Create an item",
          description:
            "Create an item of any category. Fields come from the category's template; set them with assignments:\n\n  [<section>.]<field>[[<type>]]=<value>\n\nTypes: text, password, email, url, phone, date, monthYear, otp, address, menu, multiline, sshKey, creditCardNumber, creditCardType, reference, file (a path to attach), delete. Escape . = [ ] \\ in names with a backslash. 'notesPlain=…' sets the notes.\n\nValues on the command line can end up in your shell history: for secrets, prefer --generate-password, or a JSON --template read from stdin.",
          args: [{ name: "assignment", variadic: true, description: "field=value, e.g. username=alice 'password[password]=…' 'Server.port[text]=5432'" }],
          flags: [
            { name: "category", type: "string", value: "category", description: "Category, e.g. login, password, secure-note, credit-card, api-credential, database, server, ssh-key (see item template list)" },
            { name: "vault", type: "string", value: "vault", description: "Vault (default: Personal)" },
            ...ITEM_EDIT_FLAGS,
            { name: "template-item", type: "string", value: "template", description: "Start from an item template saved in OpenPassword: its name or id (see opw item list --templates)" },
            { name: "ssh-generate-key", type: "boolean", description: "Generate an Ed25519 SSH key (SSH Key items)" },
          ],
          examples: [
            "opw item create --category login --title GitHub --url https://github.com username=alice --generate-password=random,24",
            "opw item create --category database --title Prod --vault Engineering server=db.internal port=5432 'database[text]=app' username=app 'password[password]=…'",
            "opw item create --category secure-note --title 'Wi-Fi notes' 'notesPlain=Guest network is open'",
            "opw item create --category ssh-key --title deploy --ssh-generate-key",
            'opw item create --category login --title Figma --url https://figma.com --sign-in-with "google:me@gmail.com"',
            'opw item create --template-item "Staging server" --title staging-3 server=10.0.0.3',
            "opw item template get credit-card > card.json && opw item create --template card.json",
          ],
          run: itemCreateCmd,
        },
        {
          name: "edit",
          summary: "Change an item (the previous version is kept in its history)",
          args: [
            { name: "item", required: true, description: "Name or id" },
            { name: "assignment", variadic: true, description: "field=value; 'field[delete]' removes a field" },
          ],
          flags: [VAULT_FLAG, ...ITEM_EDIT_FLAGS, { name: "remove-sign-in-with", type: "string", repeatable: true, value: "provider[:account]", description: "Remove a sign-in method" }],
          examples: ["opw item edit GitHub --generate-password", "opw item edit Notion --sign-in-with google:me@gmail.com", "opw item edit GitHub 'Recovery.codes[multiline]=…' --tags Work,Dev", "opw item edit GitHub 'old field[delete]'"],
          run: itemEditCmd,
        },
        {
          name: "delete",
          aliases: ["rm"],
          summary: "Move an item to Recently Deleted (or archive it, or delete it permanently)",
          args: [{ name: "item", required: true }],
          flags: [VAULT_FLAG, { name: "archive", type: "boolean", description: "Archive instead" }, { name: "permanent", type: "boolean", description: "Delete permanently, with its files (can't be undone)" }],
          run: itemDeleteCmd,
        },
        { name: "restore", summary: "Restore an archived or deleted item", args: [{ name: "item", required: true }], flags: [VAULT_FLAG], run: itemRestoreCmd },
        {
          name: "move",
          summary: "Move (or copy) an item to another vault",
          args: [{ name: "item", required: true }],
          flags: [VAULT_FLAG, { name: "destination-vault", aliases: ["to"], type: "string", value: "vault", description: "Vault to move it to (required)" }, { name: "copy", type: "boolean", description: "Copy instead of moving" }],
          run: async (inv) => {
            if (!inv.flags["destination-vault"]) throw usageError("--destination-vault is required.");
            return itemMoveCmd(inv);
          },
        },
        {
          name: "share",
          summary: "Create a share link (end-to-end encrypted; the key is only in the link)",
          args: [{ name: "item", required: true }],
          flags: [
            VAULT_FLAG,
            { name: "expires-in", type: "string", value: "duration", description: "How long the link works, e.g. 1h, 1d, 7d (default 7d; capped by policy)" },
            { name: "view-once", type: "boolean", description: "The link works only once" },
            { name: "emails", type: "list", value: "emails", description: "Only these people can open it (they get a code by email)" },
            { name: "list", type: "boolean", description: "List the item's active links" },
            { name: "history", type: "boolean", description: "List the item's last 20 links, also expired, used and revoked ones, with their views" },
            { name: "revoke", type: "string", value: "id", description: "Revoke a link (or 'all')" },
            { name: "reveal", type: "boolean", description: "With --list or --history: show the links that still work" },
          ],
          examples: ["opw item share GitHub --expires-in 1d --view-once", "opw item share GitHub --emails alice@example.com", "opw item share GitHub --list --reveal", "opw item share GitHub --history"],
          run: itemShareCmd,
        },
        {
          name: "change-password",
          summary: "Change a login's password on its website, in a browser, and save the new one",
          description:
            "Opens the site in a browser — a sandbox opw starts itself (a new, empty profile deleted afterwards, no extensions, reachable only by opw), or yours with --cdp-endpoint — finds its change-password form — /.well-known/change-password, a list of known sites, then its own rules — signs in if the site asks, fills the current password and a new one it generates, submits, and checks what the site says.\n\nThe new password is saved in the item as a pending change before it goes into the form. When the site confirms, it becomes the item's password and the old one goes into the item's history. If the site doesn't confirm (or the run is interrupted), the item keeps its old password and the pending one, marked unconfirmed: check which one the site accepts, then run this again with --use-pending or --discard-pending.\n\nWith --model, a small model helps when the rules don't know the next step. It gets an outline of the page (headings, labels, buttons, links, messages), never a value: no password, code or cookie, and not your username unless --model-sees-username. It answers with one step from a fixed list, which is checked before it is done. CAPTCHAs, second factors the login doesn't have, security questions and emails to confirm are left to you, in the browser window. See docs/password-changer.md.",
          args: [{ name: "item", required: true, description: "Name or id" }],
          flags: [
            VAULT_FLAG,
            { name: "url", type: "string", value: "url", description: "Start at this page of the site (default: its /.well-known/change-password)" },
            { name: "model", type: "string", value: "provider[:model]", description: `Let a model help: gemini (GEMINI_API_KEY; default ${DEFAULT_MODELS.gemini}), anthropic (ANTHROPIC_API_KEY; default ${DEFAULT_MODELS.anthropic}), openai:<model> (an OpenAI-compatible endpoint such as Ollama), none (default; env OPENPASSWORD_MODEL)` },
            { name: "model-url", type: "string", value: "url", description: "Base URL of the OpenAI-compatible endpoint (default http://127.0.0.1:11434/v1; env OPENPASSWORD_MODEL_URL)" },
            { name: "model-sees-username", type: "boolean", description: "Let the model see your username where pages show it (hidden by default)" },
            { name: "recipe", type: "string", value: "recipe", description: "Recipe for the new password, e.g. random,32 (default: the item's, else random,24)" },
            { name: "cdp-endpoint", type: "string", value: "url", description: "Use a browser you started with remote debugging instead of starting one" },
            { name: "browser", type: "string", value: "path", description: "The browser to start (default: Chrome, Chromium, Edge, Brave or Playwright's Chromium; env OPENPASSWORD_BROWSER)" },
            { name: "browser-profile", type: "string", value: "dir", description: "Keep this profile directory between runs (default: a new, empty one, deleted afterwards)" },
            { name: "headless", type: "boolean", hidden: true, description: "Start the browser without a window (you can't step in)" },
            { name: "use-pending", type: "boolean", description: "An unconfirmed change worked: make the pending password the item's password" },
            { name: "discard-pending", type: "boolean", description: "An unconfirmed change didn't work: remove the pending password" },
            { name: "yes", short: "y", type: "boolean", description: "Don't ask before changing it" },
          ],
          examples: [
            "opw item change-password GitHub",
            "GEMINI_API_KEY=opw://Private/Gemini/credential opw item change-password GitHub --model gemini",
            "opw item change-password 'Home router' --model openai:llama3.2 --model-url http://127.0.0.1:11434/v1",
            "opw item change-password GitHub --use-pending",
          ],
          run: itemChangePasswordCmd,
        },
        {
          name: "template",
          summary: "Item templates for every category",
          commands: [
            { name: "list", aliases: ["ls"], summary: "List categories and their fields", run: () => templateListCmd() },
            {
              name: "get",
              summary: "Print a category's JSON template (to fill in and pass to item create --template)",
              args: [{ name: "category", required: true }],
              flags: [{ name: "out-file", short: "o", type: "string", value: "file", description: "Write it to a file" }, FORCE],
              run: templateGetCmd,
            },
          ],
        },
      ],
    },
    {
      name: "document",
      summary: "Manage documents (encrypted files)",
      commands: [
        {
          name: "list",
          aliases: ["ls"],
          summary: "List documents",
          flags: [VAULT_FLAG, { name: "include-archive", type: "boolean", description: "Include archived items" }, { name: "all", type: "boolean", description: "Also list files attached to other items" }],
          run: documentListCmd,
        },
        {
          name: "get",
          summary: "Download and decrypt a document (or an item's attachment)",
          args: [{ name: "item", required: true }],
          flags: [VAULT_FLAG, { name: "file-name", type: "string", value: "name", description: "Which file, when the item has several" }, { name: "out-file", short: "o", type: "string", value: "file", description: "Write to a file instead of stdout" }, FILE_MODE, FORCE],
          run: documentGetCmd,
        },
        {
          name: "create",
          summary: "Encrypt and upload a file as a Document item",
          args: [{ name: "file", required: true, description: 'Path, or "-" for stdin (with --file-name)' }],
          flags: [
            { name: "title", type: "string", value: "title", description: "Title (default: the file name)" },
            { name: "vault", type: "string", value: "vault", description: "Vault (default: Personal)" },
            { name: "tags", type: "list", value: "tags", description: "Tags" },
            { name: "file-name", type: "string", value: "name", description: "File name to store" },
            { name: "favorite", type: "boolean", description: "Mark as a favorite" },
          ],
          run: documentCreateCmd,
        },
        {
          name: "edit",
          summary: "Replace a document's file",
          args: [{ name: "item", required: true }, { name: "file", required: true }],
          flags: [VAULT_FLAG, { name: "file-name", type: "string", value: "name", description: "Which file to replace / name to store" }, { name: "title", type: "string", value: "title", description: "New title" }],
          run: documentEditCmd,
        },
        {
          name: "delete",
          aliases: ["rm"],
          summary: "Delete a document",
          args: [{ name: "item", required: true }],
          flags: [VAULT_FLAG, { name: "archive", type: "boolean", description: "Archive instead" }, { name: "permanent", type: "boolean", description: "Delete permanently (can't be undone)" }],
          run: documentDeleteCmd,
        },
      ],
    },
    {
      name: "read",
      summary: "Print a secret: opw read opw://vault/item/[section/]field",
      description:
        "Print the value a secret reference points to:\n\n  opw://<vault>/<item>/[<section>/]<field>[?attribute=otp|totp|type|id|label|public-key|fingerprint]\n\nVaults and items by name or id; fields by label or id (also username, password, notesPlain, title, website). File fields print the file's contents. $VAR and ${VAR} are taken from the environment.",
      args: [{ name: "reference", required: true }],
      flags: [{ name: "out-file", short: "o", type: "string", value: "file", description: "Write to a file instead of stdout" }, FILE_MODE, FORCE, { name: "no-newline", short: "n", type: "boolean", description: "Don't print a trailing newline" }],
      examples: ["opw read opw://Personal/GitHub/password", "opw read 'opw://Personal/GitHub/one-time password?attribute=otp'", "opw read opw://Engineering/Prod/Server/port", "export DB_PASSWORD=$(opw read opw://Engineering/Prod/password)"],
      run: readCmd,
    },
    {
      name: "inject",
      summary: "Fill a template's {{ opw://… }} references with secrets",
      flags: [{ name: "in-file", short: "i", type: "string", value: "file", description: "Template (default: stdin)" }, { name: "out-file", short: "o", type: "string", value: "file", description: "Output file (default: stdout)" }, { name: "strict", type: "boolean", description: "Fail, writing nothing, when a value has a line break, quote, backslash, backtick or $" }, { name: "no-warning", type: "boolean", description: "Don't warn about such values" }, FILE_MODE, FORCE],
      examples: ["opw inject -i config.yml.tpl -o config.yml", "echo 'password: {{ opw://Personal/db/password }}' | opw inject"],
      run: injectCmd,
    },
    {
      name: "environment",
      aliases: ["env"],
      summary: "Named variables for programs (shared, encrypted .env files)",
      description:
        "An environment is a set of named variables, kept as an encrypted item in a vault: shared through the vault, with history, and readable as opw://<vault>/<environment>/<NAME>. Use one with \"opw run --environment\", or mount it as a .env file. See docs/environments.md.",
      commands: [
        { name: "list", aliases: ["ls"], summary: "List environments", flags: [VAULT_FLAG], run: environmentListCmd },
        { name: "get", summary: "Show an environment's variables", args: [{ name: "environment", required: true, description: "Name or id" }], flags: [VAULT_FLAG, REVEAL, ENV_FORMAT], examples: ["opw environment get Production", "opw environment get Production --format dotenv --reveal"], run: environmentGetCmd },
        {
          name: "create",
          summary: "Create an environment",
          args: [{ name: "name", required: true }, { name: "assignment", variadic: true, description: "KEY=value; a bare KEY reads its value from stdin or a hidden prompt" }],
          flags: [
            { name: "vault", type: "string", value: "vault", description: "Vault (default: Personal)" },
            { name: "plain", type: "boolean", description: "The variables given aren't secrets (shown without --reveal, not masked)" },
            { name: "notes", type: "string", value: "text", description: "Notes" },
          ],
          examples: ["opw environment create Production --vault Engineering", "opw environment create Staging LOG_LEVEL=debug --plain"],
          run: environmentCreateCmd,
        },
        {
          name: "set",
          summary: "Set variables",
          args: [{ name: "environment", required: true }, { name: "assignment", variadic: true, description: "KEY=value; a bare KEY reads its value from stdin or a hidden prompt" }],
          flags: [
            VAULT_FLAG,
            { name: "plain", type: "boolean", description: "Mark these as not secret (shown without --reveal, not masked)" },
            { name: "secret", type: "boolean", description: "Mark these as secret (the default for new variables)" },
          ],
          examples: ["opw environment set Production LOG_LEVEL=info --plain", "opw environment set Production API_KEY", "openssl rand -hex 32 | opw environment set Production SESSION_KEY"],
          run: environmentSetCmd,
        },
        { name: "unset", summary: "Remove variables", args: [{ name: "environment", required: true }, { name: "name", variadic: true }], flags: [VAULT_FLAG], run: environmentUnsetCmd },
        { name: "rename", summary: "Rename an environment", args: [{ name: "environment", required: true }, { name: "new-name", required: true }], flags: [VAULT_FLAG], run: environmentRenameCmd },
        {
          name: "delete",
          aliases: ["rm"],
          summary: "Move an environment to Recently Deleted (or delete it permanently)",
          args: [{ name: "environment", required: true }],
          flags: [VAULT_FLAG, { name: "archive", type: "boolean", description: "Archive instead" }, { name: "permanent", type: "boolean", description: "Delete permanently (can't be undone)" }],
          run: environmentDeleteCmd,
        },
        {
          name: "secret",
          summary: "One variable at a time: list, get, create, edit, delete",
          commands: [
            { name: "list", aliases: ["ls"], summary: "List the variables (secret values hidden)", args: [{ name: "environment", required: true }], flags: [VAULT_FLAG, REVEAL, ENV_FORMAT], run: environmentSecretListCmd },
            {
              name: "get",
              summary: "Print one variable's value",
              args: [{ name: "environment", required: true }, { name: "name", required: true }],
              flags: [VAULT_FLAG, ENV_FORMAT, { name: "no-newline", short: "n", type: "boolean", description: "Don't add a newline" }],
              examples: ["opw environment secret get Production API_KEY"],
              run: environmentSecretGetCmd,
            },
            {
              name: "create",
              summary: "Add a variable (fails if it exists)",
              args: [{ name: "environment", required: true }, { name: "assignment", required: true, description: "NAME=value; a bare NAME reads its value from stdin or a hidden prompt" }],
              flags: [VAULT_FLAG, { name: "plain", type: "boolean", description: "Not a secret (shown without --reveal, not masked)" }, { name: "secret", type: "boolean", description: "A secret (the default)" }],
              examples: ["opw environment secret create Production API_KEY", "opw environment secret create Production LOG_LEVEL=info --plain"],
              run: environmentSecretCreateCmd,
            },
            {
              name: "edit",
              summary: "Change a variable's value or name, or whether it's secret",
              args: [{ name: "environment", required: true }, { name: "assignment", required: true, description: "NAME=value; a bare NAME reads its value from stdin or a hidden prompt, unless a flag says what to change" }],
              flags: [
                VAULT_FLAG,
                { name: "name", type: "string", value: "new-name", description: "Rename it" },
                { name: "plain", type: "boolean", description: "Mark it as not secret (shown without --reveal, not masked)" },
                { name: "secret", type: "boolean", description: "Mark it as secret" },
                { name: "value", type: "boolean", description: "Also read a new value from stdin or a hidden prompt (with --name, --plain or --secret)" },
              ],
              examples: ["opw environment secret edit Production API_KEY", "opw environment secret edit Production API_KEY --name STRIPE_KEY", "opw environment secret edit Production LOG_LEVEL --plain"],
              run: environmentSecretEditCmd,
            },
            { name: "delete", aliases: ["rm"], summary: "Remove variables", args: [{ name: "environment", required: true }, { name: "name", variadic: true }], flags: [VAULT_FLAG], run: environmentUnsetCmd },
          ],
        },
        {
          name: "import",
          summary: "Set variables from a .env file (creates the environment if needed)",
          args: [{ name: "environment", required: true }, { name: "file", required: true, description: 'A .env file, or "-" for stdin' }],
          flags: [
            { name: "vault", type: "string", value: "vault", description: "Vault (for a new environment, default: Personal)" },
            { name: "replace", type: "boolean", description: "Also remove variables that aren't in the file" },
            { name: "plain", type: "boolean", description: "Mark the file's variables as not secret" },
            { name: "secret", type: "boolean", description: "Mark the file's variables as secret (the default for new ones)" },
          ],
          examples: ["opw environment import Production .env --vault Engineering", "opw environment import Staging - --replace < .env.staging"],
          run: environmentImportCmd,
        },
        {
          name: "export",
          summary: "Write the variables as a .env file or JSON (plaintext)",
          args: [{ name: "environment", required: true }],
          flags: [
            VAULT_FLAG,
            { name: "format", type: "string", value: "format", choices: ENV_EXPORT_FORMATS, description: "Format (default dotenv)" },
            { name: "out-file", short: "o", type: "string", value: "file", description: "Write to a file instead of stdout" },
            FILE_MODE,
            FORCE,
          ],
          examples: ["opw environment export Production -o .env", "opw environment export Production --format json | jq -r .API_URL"],
          run: environmentExportCmd,
        },
        {
          name: "mount",
          summary: "Serve a .env file through a named pipe, so the values are never on disk (stops with Ctrl-C)",
          args: [{ name: "environment", required: true }, { name: "path", required: true, description: "Where the .env appears" }],
          flags: [
            VAULT_FLAG,
            { name: "force", short: "f", type: "boolean", description: "Replace a named pipe left behind at the path (never a regular file)" },
            { name: "cache-ttl", type: "string", value: "duration", description: "Re-sync with the server at most this often (default 1s)" },
            { name: "quiet", short: "q", type: "boolean", description: "Don't log reads" },
          ],
          examples: ["opw environment mount Development .env"],
          run: environmentMountCmd,
        },
        {
          name: "push",
          summary: "Copy the variables to a cloud secret store (AWS Secrets Manager, through your aws CLI)",
          args: [{ name: "environment", required: true }],
          flags: [
            VAULT_FLAG,
            { name: "to", type: "string", value: "target", choices: PUSH_TARGETS, description: "Where to push" },
            { name: "secret-id", type: "string", value: "id", description: "The AWS secret's name or ARN" },
            { name: "region", type: "string", value: "region", description: "AWS region (default: your aws configuration)" },
            { name: "profile", type: "string", value: "name", description: "AWS profile" },
            { name: "create", type: "boolean", description: "Create the secret if it doesn't exist" },
          ],
          examples: ["opw environment push Production --to aws-secrets-manager --secret-id prod/app --region eu-west-1"],
          run: environmentPushCmd,
        },
      ],
    },
    {
      name: "run",
      summary: "Run a command with an environment and secrets from opw:// references",
      description:
        "Runs a command with the variables of one or more environments, and with environment variables whose values are secret references (opw://… or text with {{ opw://… }}) replaced by the secrets.\n\nLater ones win: this shell's environment, then each --environment, then each --env-file. Values from an environment are used as stored (references in them aren't followed). Secrets printed by the command are masked unless --no-masking.",
      passthrough: true,
      flags: [
        { name: "environment", type: "string", repeatable: true, value: "name", description: "Load an environment's variables (name or id; repeatable)" },
        { name: "vault", type: "string", value: "vault", description: "Look for --environment in this vault" },
        { name: "env-file", type: "string", repeatable: true, value: "file", description: "Load variables from a .env file (repeatable)" },
        { name: "no-masking", type: "boolean", description: "Don't mask secrets in the command's output" },
        { name: "allow-unsafe-names", type: "boolean", description: "Load environment variables such as PATH or NODE_OPTIONS that change how programs run" },
      ],
      examples: ["opw run --environment Production -- ./deploy.sh", "opw run --env-file .env -- npm start", "DB_PASSWORD=opw://Engineering/Prod/password opw run -- ./migrate.sh"],
      run: runCmd,
    },
    {
      name: "mcp",
      summary: "A Model Context Protocol server for AI agents (no secret values)",
      commands: [
        {
          name: "serve",
          summary: "Serve MCP over stdin and stdout",
          description:
            "A Model Context Protocol server for AI agents such as Claude Code and Cursor. Its tools list vaults, environments, variable names and items, give opw:// references and add variable names; none returns a secret value. It uses this shell's session, the keychain session or OPENPASSWORD_SERVICE_ACCOUNT_TOKEN.\n\n--allow-run and --allow-mount let the agent put secrets into programs it starts. A program can send them anywhere: masking the output is not a security boundary.\n\n--allow-sign-in lets an agent that drives a browser sign in to websites: OpenPassword fills the login into the tab through the browser's DevTools endpoint and returns only whether it worked. You approve each site (when the agent's app can ask you) or name the sites in advance with --sign-in-site. Anything with DevTools access to that browser can read what is filled: use a browser profile just for the agent. See docs/ai-agents.md.\n\n--allow-password-change lets the agent ask OpenPassword to change a login's password on its website. It does it in a sandbox browser of its own, which the agent can't reach (--password-change-browser agent uses the agent's browser instead). You approve every change in the agent's app (a client that can't ask gets a refusal). See docs/password-changer.md.",
          flags: [
            { name: "vault", type: "string", repeatable: true, value: "vault", description: "Only show this vault (repeatable)" },
            { name: "environment", type: "string", repeatable: true, value: "environment", description: "Only show this environment (name, id or vault/name; repeatable)" },
            { name: "read-only", type: "boolean", description: "No tools that create or change environments" },
            { name: "allow-run", type: "boolean", description: "Let the agent run commands with an environment's secrets (output masked)" },
            { name: "allow-mount", type: "boolean", description: "Let the agent mount an environment as a .env file (macOS, Linux)" },
            { name: "allow-sign-in", type: "boolean", description: "Let the agent sign in to websites in a browser (values never returned)" },
            { name: "sign-in-site", type: "string", repeatable: true, value: "site", description: "Sign in to this site and its subdomains without asking each time (repeatable)" },
            { name: "cdp-endpoint", type: "string", value: "url", description: "The browser's DevTools endpoint for signing in, and for --password-change-browser agent (default http://127.0.0.1:9222)" },
            { name: "sign-in-show-username", type: "boolean", description: "Name the account that was signed in to in results" },
            { name: "allow-password-change", type: "boolean", description: "Let the agent change website passwords (you approve each one; values never returned)" },
            { name: "password-change-browser", type: "string", value: "sandbox|headless|agent", description: "Where changes run: sandbox, a browser window opw starts that the agent can't reach (default); headless, the same without a window; agent, the browser at --cdp-endpoint" },
            { name: "password-change-model", type: "string", value: "provider[:model]", description: "A model that helps find the change-password form when the rules can't (outlines only, never values): gemini, anthropic, openai:<model>" },
            { name: "password-change-model-url", type: "string", value: "url", description: "Base URL of an OpenAI-compatible endpoint for --password-change-model openai:<model>" },
          ],
          examples: [
            '{ "command": "opw", "args": ["mcp", "serve"] }                 # in the agent\'s MCP configuration',
            "claude mcp add openpassword -- opw mcp serve --vault Engineering --read-only",
            "claude mcp add openpassword -- opw mcp serve --vault 'Agent logins' --allow-sign-in --sign-in-site staging.example.com",
          ],
          run: mcpServeCmd,
        },
      ],
    },
    {
      name: "agent",
      summary: "Guards for AI coding agents",
      commands: [
        {
          name: "hook",
          summary: "Hook for Claude Code and Cursor: keep secrets out of the agent's context",
          description:
            "Reads a Claude Code or Cursor hook event on stdin and answers it. It blocks reading .env and other secret files and mounted environments, commands that print secrets, and — when .openpassword/agent.json declares environments that aren't available — shell commands. It guards against accidents, not against an agent determined to get around it. See docs/ai-agents.md.",
          run: agentHookCmd,
        },
      ],
    },
    {
      name: "generate",
      summary: "Generate a password",
      description: "Generate a password, like the generator in the apps. Recipes: random,24 · letters,digits,32 · memorable,5,space · pin,6 (see the README for every option).",
      flags: [
        { name: "recipe", type: "string", value: "recipe", description: "Recipe, e.g. random,24 or memorable,5,space" },
        { name: "memorable", type: "boolean", description: "Words instead of characters" },
        { name: "pin", type: "boolean", description: "Digits only" },
        { name: "length", short: "l", type: "number", value: "n", description: "Characters (random 8–100, PIN 3–12)" },
        { name: "words", type: "number", value: "n", description: "Words (memorable, 3–15)" },
        { name: "digits", type: "boolean", negatable: true, description: "Include digits (random)" },
        { name: "symbols", type: "boolean", negatable: true, description: "Include symbols (random)" },
        { name: "separator", type: "string", value: "sep", description: "Word separator: hyphen, space, period, comma, underscore, digits, digits-symbols" },
        { name: "capitalize", type: "boolean", negatable: true, description: "Capitalize one word (memorable)" },
        { name: "syllables", type: "boolean", description: "Pronounceable made-up words (memorable)" },
        { name: "count", short: "c", type: "number", value: "n", description: "How many to generate" },
      ],
      examples: ["opw generate", "opw generate --length 32 --no-symbols", "opw generate --memorable --words 5 --separator space", "opw generate --pin --length 8"],
      run: generateCmd,
    },
    {
      name: "plugin",
      summary: "Give command-line tools (gh, aws, stripe, psql…) their credentials from OpenPassword",
      description:
        "Shell plugins start command-line tools with their credentials in environment variables — only for that one process, never exported to your shell or written to disk. Set a tool up once with \"opw plugin init <plugin>\" (which item, which fields), then run it as \"opw plugin run -- <tool> …\", or load the generated aliases (alias gh=\"opw plugin run -- gh\").",
      commands: [
        { name: "list", aliases: ["ls"], summary: "List the plugins and which are set up", run: () => pluginListCmd() },
        {
          name: "init",
          summary: "Set up a plugin: choose the item (and fields) its credentials come from",
          args: [{ name: "plugin", required: true, description: 'Plugin id or command name, e.g. gh, aws, stripe (see "opw plugin list")' }],
          flags: [
            { name: "item", type: "string", value: "item", description: "Item with the credentials (name or id); asks when not given" },
            { name: "vault", type: "string", value: "vault", description: "Vault to look in (or to create the item in)" },
            { name: "create", type: "boolean", description: "Create a new item: asks for each value (hidden input for secrets)" },
            { name: "title", type: "string", value: "title", description: "Title for a new item (--create)" },
            { name: "map", type: "string", repeatable: true, value: "VAR=field", description: 'Which field a variable comes from, e.g. --map GH_TOKEN="token" (or Section.field)' },
            { name: "directory", type: "string", optionalValue: true, value: "path", description: "Only in this directory and below (default: the current one); otherwise everywhere" },
          ],
          examples: ['opw plugin init gh --item "GitHub token"', "opw plugin init aws --create --vault Engineering", "opw plugin init psql --item \"Prod DB\" --directory", "opw plugin init stripe --item Stripe --map STRIPE_API_KEY=\"secret key\""],
          run: pluginInitCmd,
        },
        { name: "inspect", summary: "Show how plugins are set up (no secret values)", args: [{ name: "plugin" }], run: pluginInspectCmd },
        {
          name: "clear",
          summary: "Remove a plugin's configuration",
          args: [{ name: "plugin", required: true }],
          flags: [
            { name: "directory", type: "string", optionalValue: true, value: "path", description: "The configuration for this directory (default: the current one) instead of the global one" },
            { name: "all", type: "boolean", description: "Every configuration of the plugin" },
          ],
          run: pluginClearCmd,
        },
        {
          name: "run",
          summary: "Run a tool with its credentials from OpenPassword",
          passthrough: true,
          flags: [{ name: "plugin", type: "string", value: "plugin", description: "Which plugin (default: from the command's name)" }],
          examples: ["opw plugin run -- gh repo list", "opw plugin run --plugin anthropic -- python agent.py"],
          run: pluginRunCmd,
        },
        {
          name: "create",
          summary: "Define your own plugin (which commands, which variables)",
          description:
            "Writes a plugin definition to <config>/plugins.d/<plugin>.json: command names, and environment variables with the field labels they usually come from. It holds no secrets and can't run anything by itself. Variables that make programs run code (PATH, LD_PRELOAD, NODE_OPTIONS…) are refused. Definitions that another user owns or can change are refused. Then set it up like any plugin with \"opw plugin init <plugin>\".",
          args: [{ name: "plugin", description: "Its id, e.g. acme (optional with --from)" }],
          flags: [
            { name: "name", type: "string", value: "name", description: "Display name" },
            { name: "command", type: "string", repeatable: true, value: "command", description: "Command it applies to (repeatable; default: the id)" },
            { name: "env", type: "string", repeatable: true, value: "VAR[=labels]", description: "Variable, and field labels to look for, comma-separated (repeatable)" },
            { name: "optional", type: "string", repeatable: true, value: "VAR", description: "This variable may be left unset" },
            { name: "plain", type: "string", repeatable: true, value: "VAR", description: "This variable isn't a secret (a host, a user name)" },
            { name: "file", type: "string", repeatable: true, value: "VAR[=file name]", description: "Give this variable the path of a temporary file holding the field or attachment" },
            { name: "category", type: "string", value: "category", description: "Category of items made by init --create (default api-credential)" },
            { name: "from", type: "string", value: "file", description: "Take the definition from a JSON file" },
            { name: "force", short: "f", type: "boolean", description: "Replace your plugin of the same id" },
          ],
          examples: ["opw plugin create acme --env ACME_TOKEN=token --env ACME_URL=url,server --plain ACME_URL --optional ACME_URL", "opw plugin create gcp --command gcp-deploy --env GOOGLE_APPLICATION_CREDENTIALS=key --file GOOGLE_APPLICATION_CREDENTIALS=key.json", "opw plugin create --from acme.json"],
          run: pluginCreateCmd,
        },
        { name: "delete", aliases: ["rm"], summary: "Delete your own plugin and its setup", args: [{ name: "plugin", required: true }], run: pluginDeleteCmd },
      ],
    },
    {
      name: "connect",
      summary: "A local REST server for secrets automation, with its own access tokens",
      description:
        "opw connect serves secrets over HTTP on this machine, for programs that can't run opw or use the SDK. It serves the account of the session it starts with (a service account token is best) and every request needs an access token of its own: create them with \"opw connect token create\" (read-only unless --write, limited to the vaults you name). It listens on 127.0.0.1 only. See docs/connect.md for the endpoints and the security model.",
      commands: [
        {
          name: "serve",
          summary: "Start the server (stops with Ctrl-C)",
          flags: [
            { name: "port", short: "p", type: "number", value: "port", description: "Port (default 8484; 0 picks a free one; the address is printed on stdout)" },
            { name: "host", type: "string", value: "address", description: "Address to listen on (default 127.0.0.1)" },
            { name: "allow-remote", type: "boolean", description: "Allow an address other than loopback (plain HTTP: put a TLS proxy in front)" },
            { name: "cache-ttl", type: "string", value: "duration", description: "Re-sync with the server at most this often (default 10s)" },
            { name: "quiet", short: "q", type: "boolean", description: "Don't log requests" },
          ],
          examples: ["OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=… opw connect serve --port 8484", 'curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8484/v1/secrets?ref=opw://Prod/db/password"'],
          run: connectServeCmd,
        },
        {
          name: "token",
          summary: "Access tokens for opw connect",
          commands: [
            {
              name: "create",
              summary: "Create an access token (shown once)",
              flags: [
                { name: "name", type: "string", value: "name", description: "What will use it" },
                { name: "vault", type: "string", repeatable: true, value: "vault", description: "Limit it to this vault (repeatable; default: every vault)" },
                { name: "write", type: "boolean", description: "Allow creating, changing and deleting items (default: read-only)" },
                { name: "expires-in", type: "string", value: "duration", description: "Expire after this long, e.g. 30d" },
              ],
              run: connectTokenCreateCmd,
            },
            { name: "list", aliases: ["ls"], summary: "List access tokens", run: () => connectTokenListCmd() },
            { name: "revoke", summary: "Revoke an access token", args: [{ name: "token", required: true, description: "Its id or name" }], run: connectTokenRevokeCmd },
          ],
        },
        {
          name: "trust",
          summary: "Workload identity: accept OIDC ID tokens (GitHub Actions, GitLab CI, Kubernetes…) instead of an access token",
          commands: [
            {
              name: "add",
              summary: "Trust ID tokens from an issuer, for the workloads you name",
              flags: [
                { name: "name", type: "string", value: "name", description: "What will use it" },
                { name: "issuer", type: "string", value: "url", description: "The token's iss (https)" },
                { name: "audience", type: "string", repeatable: true, value: "aud", description: "The token's aud: a value of your own, e.g. this server's URL (repeatable)" },
                { name: "subject", type: "string", repeatable: true, value: "pattern", description: "The token's sub; * after an owner or namespace (repeatable: any of them)" },
                { name: "claim", type: "string", repeatable: true, value: "name=pattern", description: "Another claim it must have (repeatable; all claims named must match)" },
                { name: "vault", type: "string", repeatable: true, value: "vault", description: "A vault it may use (repeatable)" },
                { name: "all-vaults", type: "boolean", description: "Every vault of the account" },
                { name: "write", type: "boolean", description: "Allow creating, changing and deleting items (default: read-only)" },
                { name: "max-token-age", type: "string", value: "duration", description: "Refuse tokens issued longer ago than this (default 1h)" },
                { name: "expires-in", type: "string", value: "duration", description: "Stop trusting after this long, e.g. 90d" },
                { name: "jwks-url", type: "string", value: "url", description: "Where the issuer's keys are (default: OpenID discovery)" },
                { name: "jwks-file", type: "string", value: "file", description: "The issuer's keys from a file, for issuers Connect can't reach" },
              ],
              examples: ["opw connect trust add --name deploy --issuer https://token.actions.githubusercontent.com --audience https://connect.example.com --subject 'repo:acme/app:ref:refs/heads/main' --vault Production"],
              run: connectTrustAddCmd,
            },
            { name: "list", aliases: ["ls"], summary: "List trust rules", run: () => connectTrustListCmd() },
            { name: "remove", aliases: ["rm"], summary: "Stop trusting a rule's tokens", args: [{ name: "rule", required: true, description: "Its id or name" }], run: connectTrustRemoveCmd },
          ],
        },
      ],
    },
    {
      name: "service-account",
      summary: "Manage the service account token in use",
      commands: [
        {
          name: "rotate",
          summary: "Replace the token in OPENPASSWORD_SERVICE_ACCOUNT_TOKEN with a new one (printed once)",
          description:
            "Gives the service account a new Secret Key and password, proven with the current token, and prints the new token once. The old token and its sessions stop working immediately, so update wherever it's stored. The account keeps its keys and vault access; its expiry date, if it has one, doesn't move. If a token leaked, ask an administrator to rotate it in the admin console instead, which also replaces the keys. See docs/service-accounts.md.",
          flags: [
            { name: "out-file", short: "o", type: "string", value: "file", description: "Write the new token to this file (mode 0600) instead of stdout" },
            { name: "yes", short: "y", type: "boolean", description: "Don't ask before replacing the token" },
            FORCE,
          ],
          examples: ["opw service-account rotate", "opw service-account rotate --yes -o /run/secrets/opw-token --force"],
          run: serviceAccountRotateCmd,
        },
      ],
    },
    {
      name: "scim-bridge",
      summary: "Confirm the people your identity provider invites (SCIM provisioning)",
      description:
        "The bridge holds the keys of SCIM groups and confirms provisioned people, so access follows your identity provider's groups. It signs in with OPENPASSWORD_SERVICE_ACCOUNT_TOKEN, which must be a bridge account created by an owner under Admin console → Integrations → SCIM provisioning, and serves /health and /metrics. Run it somewhere as trusted as your identity provider. See docs/scim.md.",
      flags: [
        { name: "interval", type: "number", value: "seconds", description: "How often to check for work (default 30, minimum 10; env OPENPASSWORD_BRIDGE_INTERVAL)" },
        { name: "server", type: "string", value: "url", description: "Reach the server at this address instead of the one in the token (env OPENPASSWORD_SERVER)" },
        { name: "port", short: "p", type: "number", value: "port", description: "Port for /health and /metrics (default 8485; 0 picks a free one)" },
        { name: "host", type: "string", value: "address", description: "Address for /health and /metrics (default 127.0.0.1)" },
        { name: "once", type: "boolean", description: "Do one pass and exit" },
      ],
      examples: ["OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=… opw scim-bridge", "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=… opw scim-bridge --once"],
      run: scimBridgeCmd,
    },
    {
      name: "provisioning",
      summary: "Bring people and groups over from a directory",
      commands: [
        {
          name: "google",
          summary: "Google Workspace",
          commands: [
            {
              name: "sync",
              summary: "Invite, suspend and group people as in Google Workspace",
              description:
                "Reads users and groups from Google Workspace (read-only, with a service account key and domain-wide delegation) and makes the same changes in OpenPassword through its SCIM endpoint. People in the chosen groups are invited; people it manages who leave them, or are suspended in Google, are suspended. Run \"opw scim-bridge\" too: it confirms people and hands out group keys. See docs/scim.md.\n\nThe key and the SCIM token are given as a file or an opw:// reference, or in OPENPASSWORD_GOOGLE_KEY and OPENPASSWORD_SCIM_TOKEN; never on the command line.\n\nNothing is changed when Google can't be read completely, or when more than --max-suspend percent of the people it manages would be suspended.",
              flags: [
                { name: "key", type: "string", value: "file|opw://…", description: "The Google service account's JSON key (env OPENPASSWORD_GOOGLE_KEY: a file, a reference or the JSON itself)" },
                { name: "admin", type: "string", value: "email", description: "The Google Workspace administrator to read as (env OPENPASSWORD_GOOGLE_ADMIN)" },
                { name: "token", type: "string", value: "file|opw://…", description: "The SCIM token (env OPENPASSWORD_SCIM_TOKEN: a file, a reference or the token itself)" },
                { name: "server", type: "string", value: "url", description: "The OpenPassword server (env OPENPASSWORD_SERVER)" },
                { name: "group", type: "string", repeatable: true, value: "email", description: "Sync this Google group and its members (email, name or id; repeatable)" },
                { name: "all-groups", type: "boolean", description: "Sync every Google group and its members" },
                { name: "all-users", type: "boolean", description: "Bring everyone, also people in none of the groups" },
                { name: "take-over", type: "string", repeatable: true, value: "email", description: "Manage this person although another provider, or an earlier Google account with this address, does now (repeatable)" },
                { name: "max-suspend", type: "number", value: "percent", description: "Stop, changing nothing, when more of the people it manages would be suspended (default 20)" },
                { name: "dry-run", type: "boolean", description: "Show what would change" },
                { name: "watch", type: "string", value: "interval", description: "Keep running and sync this often, e.g. 15m (at least 1m); logs JSON lines" },
              ],
              examples: [
                "opw provisioning google sync --key key.json --admin admin@example.com --token opw://Ops/SCIM/token --server https://vault.example.com --group engineering@example.com --dry-run",
                "opw provisioning google sync --all-users --all-groups --watch 15m      # the rest from environment variables",
              ],
              run: googleSyncCmd,
            },
          ],
        },
      ],
    },
    { name: "totp", summary: "Print an item's current one-time password", args: [{ name: "item", required: true }], flags: [VAULT_FLAG], run: totpCmd },
    {
      name: "watchtower",
      summary: "Check passwords for problems (weak, reused, unsecured, missing two-factor…)",
      description: "Checks your items on this computer: weak, reused passwords, http:// websites, sites that support two-factor authentication without a saved one-time password, and expiring items. Nothing is sent to the server. --breaches also downloads the server's list of breached websites.",
      flags: [VAULT_FLAG, { name: "breaches", type: "boolean", description: "Also check websites against the server's breach list" }, { name: "only", type: "string", value: "alerts", description: "Only these alerts: weak, reused, unsecured, 2fa-missing, expiring, compromised" }],
      run: watchtowerCmd,
    },
    {
      name: "import",
      summary: "Import items from another password manager, a browser, CXF or an OpenPassword export",
      description:
        "Reads an export file on this computer, encrypts every item (and attachment) with your vault keys and saves it. Formats are detected from the file: 1Password .1pux and CSV, Bitwarden JSON/CSV, LastPass, Chrome/Edge/Brave, Firefox, Safari/Apple Passwords, Dashlane, Proton Pass, KeePass/KeePassXC XML, Keeper, Enpass, NordPass, Credential Exchange (CXF) and OpenPassword's own exports. Items already in your vaults are skipped.\n\nThe passphrase of an encrypted OpenPassword export (.opwex) is asked for (hidden), or read from OPENPASSWORD_EXPORT_PASSPHRASE. Output format: --json or OPENPASSWORD_FORMAT=json.",
      args: [{ name: "file", required: true, description: "The export file" }],
      flags: [
              ACCEPT_KEY,
        { name: "format", type: "string", value: "format", choices: IMPORT_FORMATS, description: "The file's format (default: auto)" },
        { name: "vault", type: "string", value: "vault", description: "Vault to import into (default: Personal)" },
        { name: "create-vaults", type: "boolean", description: "Recreate the file's vaults (1Password, Proton Pass, Bitwarden collections, CXF, OpenPassword) as new vaults" },
        { name: "include-duplicates", type: "boolean", description: "Also import items that are already in your vaults" },
        { name: "dry-run", type: "boolean", description: "Show what would be imported without saving anything" },
        { name: "yes", short: "y", type: "boolean", description: "Don't ask before creating vaults" },
      ],
      examples: ["opw import ~/Downloads/1PasswordExport.1pux --dry-run", "opw import bitwarden_export.json --vault Work", "opw import export.1pux --create-vaults", "opw import OpenPassword-export.opwex --create-vaults", "opw import passwords.csv --format chrome-csv"],
      run: importCmd,
    },
    {
      name: "export",
      summary: "Export your items: encrypted (OpenPassword), CXF, CSV or JSON",
      description:
        "Writes your items to a file. The default, --format openpassword, is an encrypted export with everything — items, attachments and history — protected by a passphrase you choose (asked for twice, hidden, or OPENPASSWORD_EXPORT_PASSPHRASE); import it with \"opw import\". CXF is the FIDO Credential Exchange Format other password managers import; CSV and JSON are plain text. Plain exports aren't encrypted, so they ask for confirmation (or --yes). Items in Recently Deleted aren't exported. Your administrator can turn exporting off.",
      flags: [
        { name: "format", type: "string", value: "format", choices: EXPORT_FORMATS, description: "Export format (default: openpassword)" },
        { name: "out-file", short: "o", type: "string", value: "file", description: "Write to this file (default: stdout when it's piped)" },
        { name: "vault", type: "string", value: "vault", description: "Only this vault" },
        { name: "yes", short: "y", type: "boolean", description: "Don't ask before writing an unencrypted export" },
        FORCE,
        FILE_MODE,
      ],
      examples: ["opw export -o ~/backup.opwex", "opw export --format cxf -o export.cxf.json", "opw export --format csv --vault Work --yes -o work.csv"],
      run: exportCmd,
    },
    { name: "sync", summary: "Sync with the server and update the offline copy", flags: [{ name: "full", type: "boolean", description: "Fetch everything, not just changes" }], run: syncCmd },
    {
      name: "completion",
      summary: "Print a shell completion script",
      commands: [
        { name: "bash", summary: "bash completion (source <(opw completion bash))", run: completion("bash") },
        { name: "zsh", summary: "zsh completion (source <(opw completion zsh))", run: completion("zsh") },
        { name: "fish", summary: "fish completion (opw completion fish | source)", run: completion("fish") },
      ],
    },
    {
      name: "version",
      summary: "Print the version",
      run: async () => {
        if (isJson()) outJson({ version: VERSION, runtime: process.versions.bun ? `bun ${process.versions.bun}` : `node ${process.versions.node}`, platform: `${process.platform}-${process.arch}` });
        else out(VERSION);
      },
    },
    {
      name: "help",
      summary: "Show help for a command",
      args: [{ name: "command", variadic: true }],
      run: async (inv) => out(helpText(parseArgs(ROOT, inv.args, GLOBAL_FLAGS).path, GLOBAL_FLAGS)),
    },
  ],
};
