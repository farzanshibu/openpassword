# OpenPassword for Cursor

Copy (or merge) these into your project's `.cursor/` directory, or into `~/.cursor/` for every project:

| File | What it does |
| --- | --- |
| [mcp.json](mcp.json) | the `openpassword` MCP server: names and `opw://` references, never values |
| [hooks.json](hooks.json) | `opw agent hook`: blocks reading secret files and printing secrets; holds commands while a project's declared environments are missing |

Both need `opw` on the `PATH` Cursor sees. An app started from the dock doesn't get your shell's session variables:
sign in with `opw signin --keychain`, or give the MCP server a service account token.

The permission hooks set `failClosed`, so a missing or crashing `opw` blocks the action.

To let the agent sign in to websites in a browser it drives without seeing the password, add `--allow-sign-in` to
the server's `args` ([setup and risks](../../docs/ai-agents.md#signing-in-to-websites)).

Setup, options and what this does and doesn't protect against: [docs/ai-agents.md](../../docs/ai-agents.md).
