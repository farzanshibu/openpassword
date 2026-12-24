/** read, inject, run — secret references */
import { findEnvironment, readableVariables } from "@openpassword/sdk/environments";
import { changesHowProgramsRun } from "@openpassword/core";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import type { Invocation } from "../args.ts";
import { parseEnvFile } from "../envfile.ts";
import { CliError, EXIT, usageError } from "../errors.ts";
import { parseFileMode, readStdin, writeOutputFile } from "../files.ts";
import { injectTemplate, isReferenceValue, resolveEnvValue } from "../inject.ts";
import { Masker } from "../mask.ts";
import { info, isJson, outJson, outRaw, warn } from "../output.ts";
import { findVault } from "../lookup.ts";
import { expandEnv, parseRef, resolveRef, resolveText, type ResolveDeps } from "../refs.ts";
import type { Ctx } from "../session.ts";
import { downloadAttachment, flagList, flagStr, openCtx } from "./common.ts";

const depsOf = (ctx: Ctx, action: "reveal" | "fill" = "fill"): ResolveDeps => ({ data: ctx, readFile: (item, field) => downloadAttachment(ctx, item, field), used: ctx.usedReference(action) });

function fileMode(inv: Invocation) {
  try {
    return parseFileMode(flagStr(inv, "file-mode"));
  } catch (e) {
    throw usageError((e as Error).message);
  }
}

export async function readCmd(inv: Invocation) {
  const ref = parseRef(expandEnv(inv.args[0]));
  const ctx = await openCtx(inv);
  const r = await resolveRef(depsOf(ctx, "reveal"), ref);
  const file = flagStr(inv, "out-file");
  if (file) {
    if (!writeOutputFile(file, r.value, { force: !!inv.flags.force, mode: fileMode(inv) })) throw usageError(`"${file}" already exists.`, "Add --force to overwrite it.");
    if (isJson()) return outJson({ reference: ref.raw, path: file });
    return info(`Wrote ${ref.raw} to ${file}.`);
  }
  if (isJson()) return outJson({ reference: ref.raw, value: typeof r.value === "string" ? r.value : Buffer.from(r.value).toString("base64"), encoding: typeof r.value === "string" ? "utf8" : "base64" });
  await outRaw(r.value);
  if (typeof r.value === "string" && !inv.flags["no-newline"]) await outRaw("\n");
}

export async function injectCmd(inv: Invocation) {
  const input = flagStr(inv, "in-file");
  let text: string;
  if (input) {
    try {
      text = fs.readFileSync(input, "utf8");
    } catch {
      throw new CliError(`Can't read "${input}".`, { exit: EXIT.NOT_FOUND, code: "no_file" });
    }
  } else {
    if (process.stdin.isTTY) throw usageError("Give a template with -i <file>, or pipe one in.");
    text = (await readStdin()).toString("utf8");
  }
  const outFile = flagStr(inv, "out-file");
  if (outFile && fs.existsSync(outFile) && !inv.flags.force) throw usageError(`"${outFile}" already exists.`, "Add --force to overwrite it.");
  const ctx = await openCtx(inv);
  const deps = depsOf(ctx);
  const { output, unsafe } = await injectTemplate(text, (ref) => resolveText(deps, ref), undefined, { strict: !!inv.flags.strict });
  if (unsafe.length && !inv.flags["no-warning"] && process.env.OPENPASSWORD_INJECT_NO_WARNING !== "1") {
    // the references are the template's text: nothing that moves the cursor
    for (const ref of unsafe) warn(`${ref.replace(/[\x00-\x1f\x7f-\x9f]/g, "?")}: the value has characters that can change what the rest of the file means. Check the result.`);
    info("Use --strict to fail instead, or --no-warning to hide this.");
  }
  if (outFile) {
    writeOutputFile(outFile, output, { force: true, mode: fileMode(inv) });
    if (isJson()) return outJson({ path: outFile });
    return info(`Wrote ${outFile}.`);
  }
  await outRaw(output);
}

const SIGNALS: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"];

/**
 * Variables, later ones winning: this shell's environment, then each --environment (in the order given), then each
 * --env-file (in the order given), so a local file can override a shared environment. Values that are references
 * (opw://… or {{ opw://… }}) are resolved, except those that come from an environment, which are used as stored.
 */
export async function runCmd(inv: Invocation): Promise<number> {
  if (!inv.rest.length) throw usageError("Give the command to run after --.", "Example: opw run --env-file .env -- npm start");
  const names = flagList(inv, "environment");
  const vaultQ = flagStr(inv, "vault");
  if (vaultQ && !names.length) throw usageError("--vault says where to look for --environment: give one.");
  // read the files before signing anything in: a wrong path fails fast
  const files = flagList(inv, "env-file").map((f) => {
    let text: string;
    try {
      text = fs.readFileSync(f, "utf8");
    } catch {
      throw new CliError(`Can't read the env file "${f}".`, { exit: EXIT.NOT_FOUND, code: "no_file" });
    }
    return parseEnvFile(text, f);
  });
  let ctx: Ctx | null = null;
  const env: NodeJS.ProcessEnv = { ...process.env };
  /** variables taken from an environment (and not overridden since): name → whether it's secret */
  const stored = new Map<string, boolean>();
  if (names.length) {
    ctx = await openCtx(inv);
    const vault = vaultQ ? findVault(ctx, vaultQ) : null;
    for (const name of names) {
      const environment = findEnvironment(ctx, name, vault);
      ctx.used(environment, "fill", "other");
      for (const v of readableVariables(ctx, environment)) {
        if (v.value.includes("\0")) throw usageError(`The value of ${v.name} in "${name}" has a NUL byte, which environment variables can't hold.`);
        env[v.name] = v.value;
        stored.set(v.name, v.secret);
      }
    }
  }
  for (const vars of files) {
    Object.assign(env, vars);
    for (const k of Object.keys(vars)) stored.delete(k);
  }
  // an env file is yours; an environment can be edited by everyone who can edit its vault
  const unsafe = [...stored.keys()].filter(changesHowProgramsRun);
  if (unsafe.length && !inv.flags["allow-unsafe-names"]) {
    throw usageError(
      `Not running: ${unsafe.join(", ")} from the environment would change how programs run.`,
      "Anyone who can edit that environment could run code here. Remove the variable, or add --allow-unsafe-names if you trust them all.",
    );
  }
  const refKeys = Object.keys(env).filter((k) => !stored.has(k) && typeof env[k] === "string" && isReferenceValue(env[k]!));
  const secrets: string[] = [...stored].filter(([, secret]) => secret).map(([k]) => env[k]!);
  if (refKeys.length) {
    ctx ??= await openCtx(inv);
    const deps = depsOf(ctx);
    for (const k of refKeys) {
      try {
        const r = await resolveEnvValue(env[k]!, (ref) => resolveText(deps, ref), env);
        env[k] = r.value;
        secrets.push(...r.secrets);
      } catch (e) {
        if (e instanceof Error) e.message = `${k}: ${e.message}`;
        throw e;
      }
    }
  }
  const mask = !inv.flags["no-masking"] && secrets.length > 0;
  const [cmd, ...args] = inv.rest;
  const child = spawn(cmd, args, { env, stdio: mask ? ["inherit", "pipe", "pipe"] : "inherit", shell: process.platform === "win32" && !/\.(exe|com)$/i.test(cmd) });
  const forward = (sig: NodeJS.Signals) => () => {
    if (!child.killed) child.kill(sig);
  };
  const handlers = SIGNALS.map((s) => [s, forward(s)] as const);
  for (const [s, h] of handlers) process.on(s, h);
  let outMask: Masker | null = null;
  let errMask: Masker | null = null;
  if (mask) {
    outMask = new Masker(secrets, (s) => process.stdout.write(s));
    errMask = new Masker(secrets, (s) => process.stderr.write(s));
    child.stdout!.on("data", (c: Buffer) => outMask!.push(c));
    child.stderr!.on("data", (c: Buffer) => errMask!.push(c));
  }
  return new Promise<number>((resolve) => {
    let spawnError: NodeJS.ErrnoException | null = null;
    child.on("error", (e: NodeJS.ErrnoException) => {
      spawnError = e;
    });
    child.on("close", (code, signal) => {
      outMask?.flush();
      errMask?.flush();
      for (const [s, h] of handlers) process.removeListener(s, h);
      if (spawnError) {
        process.stderr.write(`[ERROR] Can't run "${cmd}": ${spawnError.code === "ENOENT" ? "command not found" : spawnError.message}\n`);
        return resolve(spawnError.code === "ENOENT" ? 127 : 126);
      }
      if (signal) return resolve(128 + (os.constants.signals[signal] ?? 1));
      resolve(code ?? 0);
    });
  });
}
