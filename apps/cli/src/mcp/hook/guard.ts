/**
 * `opw agent hook`: the input and output of agent hooks, and the decision.
 *
 *  Claude Code  https://code.claude.com/docs/en/hooks
 *    PreToolUse in: {tool_name, tool_input, cwd}. Deny: hookSpecificOutput.permissionDecision "deny". To allow,
 *    print nothing, so the normal permission flow still applies ("allow" would skip the user's prompt).
 *    Exit 2 blocks too: that's how failures fail closed.
 *    SessionStart out: hookSpecificOutput.additionalContext.
 *
 *  Cursor  https://cursor.com/docs/hooks
 *    beforeShellExecution {command, cwd}, beforeReadFile / beforeTabFileRead {file_path}, preToolUse
 *    {tool_name, tool_input}. Out: {permission: "allow" | "deny", user_message, agent_message}; an empty or
 *    malformed answer blocks, and so does exit 2.
 */
import fs from "node:fs";
import path from "node:path";
import { expandHome, findProject, isProjectConfig, secrecy, type Project, type ProjectEnvironment } from "./project.ts";
import { checkShell, onlyOpw } from "./shell.ts";

export interface HookInput {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: unknown;
  cwd?: string;
  workspace_roots?: string[];
  command?: string;
  file_path?: string;
}

export interface HookDeps {
  env: NodeJS.ProcessEnv;
  /** why an environment the project declares without a mount can't be used, or null */
  account: (e: ProjectEnvironment) => Promise<string | null>;
}

export interface HookOutput {
  stdout: string;
  stderr: string;
  code: number;
}

const HELP =
  "Use the secret without reading it: refer to it as opw://vault/item/field, run programs with `opw run -- …` or `opw run --environment <name> -- …`, and list names with the OpenPassword MCP tools or `opw environment get <name>`.";

const str = (v: unknown) => (typeof v === "string" ? v : "");
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Why the project's declared environments aren't there, one line each. */
export async function unavailable(project: Project, deps: HookDeps): Promise<string[]> {
  const problems: string[] = [];
  for (const e of project.environments) {
    const label = e.environment ?? e.mount!;
    if (e.mount) {
      const target = path.resolve(project.root, expandHome(e.mount));
      const st = fs.statSync(target, { throwIfNoEntry: false });
      // Windows has no named pipes, so there a file is as good as it gets
      const ok = st && (st.isFIFO() || (process.platform === "win32" && st.isFile()));
      if (!ok) {
        const how = `opw environment mount ${JSON.stringify(e.environment ?? "<environment>")} ${JSON.stringify(target)}${e.vault ? ` --vault ${JSON.stringify(e.vault)}` : ""}`;
        problems.push(`"${label}" ${st ? `isn't mounted: ${e.mount} is an ordinary file` : `isn't mounted at ${e.mount}`}. The user runs: ${how}`);
      }
      continue;
    }
    const why = await deps.account(e);
    if (why) problems.push(`"${label}": ${why}`);
  }
  return problems;
}

interface Call {
  kind: "shell" | "read" | "edit" | "write" | "grep" | "other";
  command: string;
  file: string;
  input: Record<string, unknown>;
}

function describeCall(i: HookInput): Call {
  let input: Record<string, unknown> = isObject(i.tool_input) ? i.tool_input : {};
  if (typeof i.tool_input === "string") {
    try {
      const parsed = JSON.parse(i.tool_input);
      if (isObject(parsed)) input = parsed;
    } catch {
      /* not JSON */
    }
  }
  const call: Call = { kind: "other", command: str(i.command) || str(input.command), file: str(i.file_path) || str(input.file_path) || str(input.notebook_path) || str(input.target_file) || str(input.path), input };
  switch (i.hook_event_name) {
    case "beforeShellExecution":
      return { ...call, kind: "shell" };
    case "beforeReadFile":
    case "beforeTabFileRead":
      return { ...call, kind: "read" };
  }
  const tool = str(i.tool_name);
  if (["Bash", "PowerShell", "Monitor", "Shell"].includes(tool)) return { ...call, kind: "shell" };
  if (tool === "Read") return { ...call, kind: "read" };
  if (tool === "Edit" || tool === "NotebookEdit") return { ...call, kind: "edit" };
  if (tool === "Write" || tool === "Delete") return { ...call, kind: "write" };
  if (tool === "Grep") return { ...call, kind: "grep" };
  return call;
}

/** Secret files directly in `dir` whose contents the search would show. */
function grepHits(dir: string, pattern: string, project: Project | null, insensitive: boolean): string | null {
  let re: RegExp;
  try {
    re = new RegExp(pattern, insensitive ? "i" : "");
  } catch {
    re = new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
  }
  let names: string[];
  try {
    names = fs.readdirSync(dir);
  } catch {
    return null;
  }
  for (const n of names) {
    const file = path.join(dir, n);
    // ordinary files only: reading a mounted pipe would hand this process the secrets (and a search skips pipes)
    const st = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!st?.isFile() || st.size > 1_000_000 || secrecy(file, project) !== "file") continue;
    if (re.test(fs.readFileSync(file, "utf8"))) return n;
  }
  return null;
}

/** Why the tool call must not happen, or null. */
export async function decide(i: HookInput, deps: HookDeps): Promise<string | null> {
  const call = describeCall(i);
  if (call.kind === "other") return null;
  const cwd = path.resolve(str(i.cwd) || str(call.input.working_directory) || i.workspace_roots?.[0] || process.cwd());
  const file = call.file ? path.resolve(cwd, expandHome(call.file)) : "";
  const project = findProject(cwd) ?? (file ? findProject(path.dirname(file)) : null);
  if (project?.error) return `${project.error}. Ask the user to fix it; nothing is allowed until then.`;

  if (call.kind === "shell") {
    const why = checkShell(call.command, { cwd, project, env: deps.env });
    if (why) return `${why}. ${HELP}`;
    if (project?.environments.length && !onlyOpw(call.command)) {
      const problems = await unavailable(project, deps);
      if (problems.length) return `This project needs environments that aren't available, so commands are held:\n- ${problems.join("\n- ")}\nTell the user; don't work around it.`;
    }
    return null;
  }

  if (call.kind === "grep") {
    const target = file || cwd;
    if (secrecy(target, project)) return `Searching ${path.basename(target)} would show secret values. ${HELP}`;
    const glob = str(call.input.glob);
    if (/(^|[/{,*])\.env(?![\w])/i.test(glob) && !/example|sample|template|dist/i.test(glob)) return `The glob ${glob} searches .env files. ${HELP}`;
    const contents = str(call.input.output_mode) === "content" || (i.hook_event_name !== "PreToolUse" && str(call.input.output_mode) === "");
    const pattern = str(call.input.pattern);
    if (contents && !glob && !call.input.type && pattern && fs.statSync(target, { throwIfNoEntry: false })?.isDirectory()) {
      const hit = grepHits(target, pattern, project, !!call.input["-i"]);
      if (hit) return `This search would show lines of ${hit}, which holds secrets. Narrow it with a glob or a path. ${HELP}`;
    }
    return null;
  }

  if (!file) return null;
  if (call.kind !== "read" && isProjectConfig(file) && fs.existsSync(file)) return "The agent can't change the hook's configuration (.openpassword/agent.json): ask the user.";
  const kind = secrecy(file, project);
  if (!kind) return null;
  // creating a new .env (say from .env.example) shows nothing; changing an existing one shows its contents
  if (call.kind === "write" && kind === "file" && !fs.existsSync(file)) return null;
  const what = kind === "mount" ? "is a mounted environment" : kind === "config" ? "is one of opw's own files" : "holds secrets in plain text";
  return `${path.basename(file)} ${what}, so the agent can't ${call.kind === "read" ? "read" : "change"} it. ${HELP}`;
}

async function sessionContext(i: HookInput, deps: HookDeps): Promise<string> {
  const project = findProject(path.resolve(str(i.cwd) || i.workspace_roots?.[0] || process.cwd()));
  const lines = ["Secrets in this session are handled by OpenPassword (opw). Never read or print secret values: use opw:// references and `opw run`. Reading .env files is blocked."];
  if (project?.error) lines.push(`${project.error}: commands and reads are blocked until the user fixes it.`);
  else if (project?.environments.length) {
    const problems = await unavailable(project, deps);
    lines.push(`This project's environments: ${project.environments.map((e) => e.environment ?? e.mount).join(", ")}.`);
    if (problems.length) lines.push(`Not available now (shell commands are blocked until they are):\n- ${problems.join("\n- ")}`);
  }
  return lines.join("\n");
}

const PERMISSION_EVENTS = new Set(["beforeShellExecution", "beforeReadFile", "beforeTabFileRead", "preToolUse", "beforeMCPExecution", "subagentStart"]);

/** Takes a hook's stdin and says what to print and how to exit. Anything unexpected blocks (fail closed). */
export async function runHook(stdin: string, deps: HookDeps): Promise<HookOutput> {
  const output = (stdout: unknown): HookOutput => ({ stdout: JSON.stringify(stdout) + "\n", stderr: "", code: 0 });
  try {
    const input = JSON.parse(stdin) as HookInput;
    const event = isObject(input) ? str(input.hook_event_name) : "";
    if (!event) throw new Error("the hook input has no hook_event_name");
    if (event === "SessionStart") return output({ hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: await sessionContext(input, deps) } });
    if (event === "sessionStart") return output({ additional_context: await sessionContext(input, deps) });
    if (event === "PreToolUse") {
      const why = await decide(input, deps);
      return why ? output({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: `OpenPassword: ${why}` } }) : { stdout: "", stderr: "", code: 0 };
    }
    if (PERMISSION_EVENTS.has(event)) {
      const why = await decide(input, deps);
      return output(why ? { permission: "deny", user_message: `OpenPassword blocked this: ${why}`, agent_message: `OpenPassword: ${why}` } : { permission: "allow" });
    }
    return { stdout: "", stderr: "", code: 0 };
  } catch (e) {
    return { stdout: "", stderr: `OpenPassword couldn't check this, so it is blocked: ${e instanceof Error ? e.message : String(e)}\n`, code: 2 };
  }
}
