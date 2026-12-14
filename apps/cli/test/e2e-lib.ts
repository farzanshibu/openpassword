/**
 * Helpers for the end-to-end test (test/e2e.ts): a proxy in front of the server (stopping it simulates
 * being offline), test accounts created with the real client protocol, and a runner for the CLI.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import {
  ApiClient,
  createAccountMaterial,
  generateSecretKey,
  newVaultRecord,
  parseOtp,
  totp,
  type OtpParams,
  type UnlockedKeyset,
} from "../../../packages/core/src/index.ts";

// ───────────────────────────── proxy ─────────────────────────────

/** TCP proxy: the CLI talks to it; stop() makes the server unreachable (connection refused). */
export class Proxy {
  port = 0;
  private server: net.Server | null = null;
  private sockets = new Set<net.Socket>();
  private target: URL;
  constructor(target: string) {
    this.target = new URL(target);
  }
  get url() {
    return `http://127.0.0.1:${this.port}`;
  }
  async start(): Promise<void> {
    this.server = net.createServer((client) => {
      const upstream = net.connect(Number(this.target.port || 80), this.target.hostname);
      this.sockets.add(client).add(upstream);
      const drop = () => {
        client.destroy();
        upstream.destroy();
        this.sockets.delete(client);
        this.sockets.delete(upstream);
      };
      client.on("error", drop).on("close", drop);
      upstream.on("error", drop).on("close", drop);
      client.pipe(upstream).pipe(client);
    });
    await new Promise<void>((r) => this.server!.listen(this.port, "127.0.0.1", () => r()));
    this.port = (this.server.address() as net.AddressInfo).port;
  }
  async stop(): Promise<void> {
    for (const s of this.sockets) s.destroy();
    this.sockets.clear();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
  }
}

// ───────────────────────────── accounts ─────────────────────────────

export function emailCode(dataDir: string, email: string): string {
  const outbox = path.join(dataDir, "outbox");
  for (const f of fs.readdirSync(outbox).filter((n) => n.endsWith(".eml")).sort().reverse()) {
    const lines = fs.readFileSync(path.join(outbox, f), "utf8").split(/\r?\n/);
    if (!lines.some((l) => l.trim().toLowerCase() === `to: ${email}`)) continue;
    const code = lines.find((l) => /^\d{6}$/.test(l.trim()));
    if (code) return code.trim();
  }
  throw new Error(`no verification email for ${email}`);
}

export interface TestAccount {
  server: string;
  email: string;
  password: string;
  secretKey: string;
  userId: string;
  personalVaultId: string;
  api: ApiClient;
  keys: UnlockedKeyset;
}

export async function createAccount(server: string, dataDir: string, email: string, password: string, type: "individual" | "business" = "business"): Promise<TestAccount> {
  const api = new ApiClient({ baseUrl: server });
  let emailToken: string | undefined;
  if ((await api.signupConfig()).emailVerification) {
    const { verificationId } = await api.signupEmail(email);
    for (let i = 0; ; i++) {
      try {
        ({ emailToken } = await api.signupEmailVerify(verificationId, emailCode(dataDir, email)));
        break;
      } catch (e) {
        if (i > 20) throw e;
        await new Promise((r) => setTimeout(r, 150));
      }
    }
  }
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: { name: `CLI Test ${email.split("@")[0]}`, type },
    user: { name: "CLI Tester", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "cli e2e setup",
    emailToken,
  });
  api.token = s.token;
  return { server, email, password, secretKey, userId: s.user.id, personalVaultId: v.record.id, api, keys: m.keys };
}

/** TOTP codes that the server hasn't seen yet (it refuses a code at or before the last one used). */
export class OtpClock {
  private p: OtpParams;
  private last = 0;
  constructor(uri: string) {
    this.p = parseOtp(uri)!;
  }
  async next(): Promise<string> {
    for (;;) {
      const now = Date.now();
      for (const drift of [0, 1]) {
        const t = now + drift * this.p.period * 1000;
        const counter = Math.floor(t / 1000 / this.p.period);
        if (counter > this.last) {
          this.last = counter;
          return (await totp(this.p, t)).code;
        }
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
}

// ───────────────────────────── the CLI ─────────────────────────────

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface Runner {
  /** how to start the CLI, e.g. ["node", "dist/opw.mjs"] or ["dist/bin/opw-darwin-arm64"] */
  command: string[];
  env: NodeJS.ProcessEnv;
}

export function runCli(r: Runner, args: string[], o: { input?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number; cwd?: string } = {}): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const [cmd, ...pre] = r.command;
    const child = spawn(cmd, [...pre, ...args], { env: { ...r.env, ...o.env }, stdio: ["pipe", "pipe", "pipe"], cwd: o.cwd });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (d) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d) => (stderr += d));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`timeout: opw ${args.join(" ")}\n${stderr}`));
    }, o.timeoutMs ?? 60_000);
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? -1, stdout, stderr });
    });
    if (o.input !== undefined) child.stdin.end(o.input);
    else child.stdin.end();
  });
}

/** Runs the CLI and returns stdout as bytes (binary output). Async: the proxy lives in this process. */
export function runCliBytes(r: Runner, args: string[]): Promise<{ code: number; stdout: Buffer; stderr: string }> {
  return new Promise((resolve, reject) => {
    const [cmd, ...pre] = r.command;
    const child = spawn(cmd, [...pre, ...args], { env: r.env, stdio: ["ignore", "pipe", "pipe"] });
    const out: Buffer[] = [];
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => out.push(d));
    child.stderr.setEncoding("utf8").on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code: code ?? -1, stdout: Buffer.concat(out), stderr }));
  });
}

/** Runs the CLI and checks the exit code; returns the result. */
export async function ok(r: Runner, args: string[], o: { input?: string; env?: NodeJS.ProcessEnv; code?: number; cwd?: string } = {}): Promise<RunResult> {
  const res = await runCli(r, args, o);
  const want = o.code ?? 0;
  if (res.code !== want) {
    assert.fail(`opw ${args.join(" ")} exited ${res.code} (wanted ${want})\n--- stdout\n${res.stdout}\n--- stderr\n${res.stderr}`);
  }
  return res;
}

export async function json<T = unknown>(r: Runner, args: string[], o: { input?: string; env?: NodeJS.ProcessEnv; cwd?: string } = {}): Promise<T> {
  const res = await ok(r, [...args, "--format", "json"], o);
  try {
    return JSON.parse(res.stdout) as T;
  } catch {
    assert.fail(`opw ${args.join(" ")} didn't print JSON:\n${res.stdout}\n${res.stderr}`);
  }
}

export function mkTemp(base: string, name: string): string {
  const dir = path.join(base, `${name}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/** a tiny HTTP GET helper (share link checks) */
export function httpGet(url: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let body = "";
      res.setEncoding("utf8").on("data", (d) => (body += d)).on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    }).on("error", reject);
  });
}
