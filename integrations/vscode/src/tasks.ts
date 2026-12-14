/** Turning a task's execution into a plain argument list that can go after `opw run … --`. */
import * as vscode from "vscode";

const kindOf = (shell: string) => {
  const name = shell.split(/[\\/]/).pop()!.toLowerCase();
  return name.startsWith("cmd") ? "cmd" : /^(pwsh|powershell)/.test(name) ? "powershell" : "posix";
};

function quote(value: string | vscode.ShellQuotedString, kind: "cmd" | "powershell" | "posix"): string {
  const s = typeof value === "string" ? value : value.value;
  const quoting = typeof value === "string" ? null : value.quoting;
  if (quoting === null && /^[A-Za-z0-9_@%+=:,./\\-]+$/.test(s)) return s;
  if (kind === "cmd") return `"${s.replace(/"/g, '""')}"`;
  if (quoting === vscode.ShellQuoting.Weak) return `"${s.replace(/(["\\`])/g, kind === "powershell" ? "`$1" : "\\$1")}"`;
  if (quoting === vscode.ShellQuoting.Escape && kind === "posix") return s.replace(/[^A-Za-z0-9_./-]/g, "\\$&");
  return kind === "powershell" ? `'${s.replace(/'/g, "''")}'` : `'${s.replace(/'/g, "'\\''")}'`;
}

export function commandOf(execution: vscode.ProcessExecution | vscode.ShellExecution, defaultShell: string): string[] {
  if (execution instanceof vscode.ProcessExecution) return [execution.process, ...execution.args];
  const shell = execution.options?.executable ?? defaultShell;
  const kind = kindOf(shell);
  const flags = execution.options?.shellArgs ?? (kind === "cmd" ? ["/d", "/s", "/c"] : kind === "powershell" ? ["-Command"] : ["-c"]);
  let line = execution.commandLine;
  if (line === undefined) {
    const command = execution.command!;
    const args = execution.args ?? [];
    // a command given alone as a string is a command line already
    line = [typeof command === "string" && !/\s/.test(command) ? command : quote(command, kind), ...args.map((a) => quote(a, kind))].join(" ");
    if (!args.length && typeof command === "string") line = command;
  }
  return [shell, ...flags, line];
}
