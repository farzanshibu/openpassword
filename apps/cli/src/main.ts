/**
 * opw — the OpenPassword command-line tool. Entry point: parses the command line, runs the command, maps errors
 * to messages on stderr and exit codes (see errors.ts).
 */
import { ApiError } from "@openpassword/core";
import { checkArgs, helpText, parseArgs, type CommandSpec } from "./args.ts";
import { GLOBAL_FLAGS, ROOT } from "./cli.ts";
import { CliError, EXIT, toCliError } from "./errors.ts";
import { apiFailure } from "./net.ts";
import { flushUsage } from "./session.ts";
import { configureOutput, drainStdout, errorLine, out, type Format } from "./output.ts";
import { VERSION } from "./version.ts";

function colorWanted(argv: string[]) {
  return !!process.stdout.isTTY && !process.env.NO_COLOR && !argv.includes("--no-color") && process.env.TERM !== "dumb";
}

function reportError(err: unknown, debug: boolean): number {
  const e = toCliError(err) ?? err;
  if (e instanceof CliError) {
    errorLine(e.message, e.hint);
    if (debug && e.stack) process.stderr.write(e.stack + "\n");
    return e.exitCode;
  }
  if (e instanceof ApiError) {
    const c = apiFailure(e, "the server");
    errorLine(c.message, c.hint);
    return c.exitCode;
  }
  const msg = e instanceof Error ? e.message : String(e);
  errorLine(msg || "Something went wrong.");
  if (debug && e instanceof Error && e.stack) process.stderr.write(e.stack + "\n");
  return EXIT.ERROR;
}

export async function main(argv: string[]): Promise<number> {
  const debug = argv.includes("--debug") || process.env.OPENPASSWORD_DEBUG === "1";
  const envFormat = process.env.OPENPASSWORD_FORMAT === "json" ? "json" : "human";
  configureOutput({ format: argv.includes("--json") || argv.includes("--format=json") ? "json" : envFormat, color: colorWanted(argv) });
  let parsed;
  try {
    parsed = parseArgs(ROOT, argv, GLOBAL_FLAGS);
  } catch (e) {
    return reportError(e, debug);
  }
  // import/export have their own --format (the file's format); there, output is JSON only with --json or OPENPASSWORD_FORMAT
  // (commands that only add a format to the usual ones, such as environment get, list "human" too)
  const ownFormat = parsed.path[parsed.path.length - 1].flags?.some((f) => f.name === "format" && !f.choices?.includes("human")) ?? false;
  const format: Format = parsed.flags.json ? "json" : ownFormat ? envFormat : parsed.flags.format === undefined ? envFormat : parsed.flags.format === "json" ? "json" : "human";
  configureOutput({ format, color: colorWanted(argv) && !parsed.flags["no-color"] });
  const path: CommandSpec[] = parsed.path;
  const cmd = path[path.length - 1];

  if (path.length === 1 && (argv[0] === "--version" || argv[0] === "-v")) {
    out(VERSION);
    return EXIT.OK;
  }
  if (parsed.help) {
    out(helpText(path, GLOBAL_FLAGS));
    return EXIT.OK;
  }
  if (!cmd.run) {
    if (path.length === 1 && !parsed.args.length) {
      out(helpText(path, GLOBAL_FLAGS));
      return EXIT.OK;
    }
    process.stderr.write(helpText(path, GLOBAL_FLAGS) + "\n");
    return EXIT.USAGE;
  }
  try {
    checkArgs(path, parsed.args);
    const code = await cmd.run({ command: cmd, path: path.slice(1).map((c) => c.name).join(" "), flags: parsed.flags, args: parsed.args, rest: parsed.rest });
    return typeof code === "number" ? code : EXIT.OK;
  } catch (e) {
    return reportError(e, debug);
  } finally {
    await flushUsage();
  }
}

const argv = process.argv.slice(2);
// "-v" / "--version" anywhere before a command
if (argv.length === 1 && (argv[0] === "-v" || argv[0] === "--version")) {
  process.stdout.write(VERSION + "\n");
} else {
  main(argv).then(
    (code) => {
      process.exitCode = code;
      // let stdout drain completely, then don't wait for idle keep-alive sockets or a paused stdin
      void drainStdout().then(() => setTimeout(() => process.exit(code), 10).unref());
    },
    (e) => {
      process.stderr.write(`[ERROR] ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(EXIT.ERROR);
    },
  );
}
