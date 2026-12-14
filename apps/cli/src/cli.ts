/** The command tree: names, flags, help text and handlers. */
import { helpText, parseArgs, type CommandSpec, type FlagSpec, type Invocation } from "./args.ts";
import { usageError } from "./errors.ts";
import { bashCompletion, fishCompletion, zshCompletion } from "./completion.ts";
import { accountForgetCmd, accountListCmd, signinCmd, signoutCmd, whoamiCmd } from "./commands/account.ts";
import { documentCreateCmd, documentDeleteCmd, documentEditCmd, documentGetCmd, documentListCmd } from "./commands/document.ts";
import { itemCreateCmd, itemDeleteCmd, itemEditCmd, itemGetCmd, itemListCmd, itemMoveCmd, itemRestoreCmd, itemShareCmd, templateGetCmd, templateListCmd } from "./commands/item.ts";
import { injectCmd, readCmd, runCmd } from "./commands/secrets.ts";
import { scimBridgeCmd } from "./commands/scim-bridge.ts";
import { connectServeCmd, connectTokenCreateCmd, connectTokenListCmd, connectTokenRevokeCmd } from "./commands/connect.ts";
import { pluginClearCmd, pluginInitCmd, pluginInspectCmd, pluginListCmd, pluginRunCmd } from "./commands/plugin.ts";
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
        "Sign in to an OpenPassword account. Asks for the server, email address and Secret Key the first time (or paste a setup code), then the account password and two-factor code.\n\nIt prints a session for this shell: run it as `eval $(opw signin)`. With --keychain the session goes in the OS keychain instead. Later commands don't need the password until the session expires.\n\nWhen stdin isn't a terminal, each prompt reads one line of stdin. The password can also come from OPENPASSWORD_PASSWORD and the two-factor code from OPENPASSWORD_MFA_CODE.",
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
            { name: "search", type: "string", value: "text", description: "Only items whose title, website, tags or subtitle contain this" },
          ],
          examples: ["opw item list --categories login --tags Work", "opw item list --vault Engineering --format json"],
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
            { name: "ssh-generate-key", type: "boolean", description: "Generate an Ed25519 SSH key (SSH Key items)" },
          ],
          examples: [
            "opw item create --category login --title GitHub --url https://github.com username=alice --generate-password=random,24",
            "opw item create --category database --title Prod --vault Engineering server=db.internal port=5432 'database[text]=app' username=app 'password[password]=…'",
            "opw item create --category secure-note --title 'Wi-Fi notes' 'notesPlain=Guest network is open'",
            "opw item create --category ssh-key --title deploy --ssh-generate-key",
            'opw item create --category login --title Figma --url https://figma.com --sign-in-with "google:me@gmail.com"',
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
            { name: "revoke", type: "string", value: "id", description: "Revoke a link (or 'all')" },
            { name: "reveal", type: "boolean", description: "With --list: show the links" },
          ],
          examples: ["opw item share GitHub --expires-in 1d --view-once", "opw item share GitHub --emails alice@example.com", "opw item share GitHub --list --reveal"],
          run: itemShareCmd,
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
      flags: [{ name: "in-file", short: "i", type: "string", value: "file", description: "Template (default: stdin)" }, { name: "out-file", short: "o", type: "string", value: "file", description: "Output file (default: stdout)" }, FILE_MODE, FORCE],
      examples: ["opw inject -i config.yml.tpl -o config.yml", "echo 'password: {{ opw://Personal/db/password }}' | opw inject"],
      run: injectCmd,
    },
    {
      name: "run",
      summary: "Run a command with secrets from opw:// references in its environment",
      description:
        "Runs a command with environment variables whose values are secret references (opw://… or text with {{ opw://… }}) replaced by the secrets. Variables come from this environment and from --env-file files. Secrets printed by the command are masked unless --no-masking.",
      passthrough: true,
      flags: [{ name: "env-file", type: "string", repeatable: true, value: "file", description: "Load variables from a .env file (repeatable)" }, { name: "no-masking", type: "boolean", description: "Don't mask secrets in the command's output" }],
      examples: ["opw run --env-file .env -- npm start", "DB_PASSWORD=opw://Engineering/Prod/password opw run -- ./migrate.sh"],
      run: runCmd,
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
