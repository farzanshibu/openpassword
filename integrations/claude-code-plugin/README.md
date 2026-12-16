# OpenPassword plugin for Claude Code

- the `openpassword` MCP server (`opw mcp serve`): vaults, environments, variable names and `opw://` references,
  never values. Add `--allow-sign-in` to its arguments in `.mcp.json` to let Claude sign in to websites in a
  browser it drives, without seeing the password
  ([setup and risks](../../docs/ai-agents.md#signing-in-to-websites))
- hooks (`opw agent hook`) that keep Claude from reading secret files or printing secrets, and hold shell commands
  while a project's declared environments are missing
- the `using-secrets` skill

It needs `opw` on your `PATH` and a session: `opw signin --keychain`, or `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` in the
environment Claude Code starts from.

```sh
claude --plugin-dir /path/to/openpassword/integrations/claude-code-plugin
```

The hooks fail closed: if `opw` can't be found or crashes, the tools they guard are blocked until it works again
(Claude Code 2.1.295 or later; older versions let the call through).

Setup, options and what this does and doesn't protect against: [docs/ai-agents.md](../../docs/ai-agents.md).
