/**
 * Windows Hello unlock: the platform-independent half (no Electron), so it can be tested with a fake helper.
 *
 * Windows Hello keeps an RSA key per user in the TPM where the PC has one (WinRT KeyCredentialManager). Signing needs
 * the person's face, fingerprint or PIN, and an RSA PKCS#1 v1.5 signature of the same bytes is always the same. So:
 * sign a fixed random per-install challenge → HKDF-SHA256 → an AES-256-GCM key that only exists after a Hello prompt,
 * and encrypt the account key with it. The file holds the challenge (not secret) and the ciphertext; neither the
 * signature nor the derived key is ever written anywhere.
 *
 * The signing happens in a short-lived Windows PowerShell process (no native module). The script is a constant; the
 * request goes to it as JSON on stdin and the answer comes back on stdout, so nothing is on a command line and no
 * value is ever part of the script.
 */
import { spawn } from "node:child_process";
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { t } from "@openpassword/core/i18n/index";

export type HelloRequest =
  | { op: "check" }
  /** create (replacing) the credential and sign the challenge with it */
  | { op: "enroll"; name: string; challenge: string }
  | { op: "sign"; name: string; challenge: string }
  | { op: "delete"; name: string };

export interface HelloResponse {
  ok: boolean;
  /** why not: a KeyCredentialStatus name (UserCanceled, NotFound, …) or "Error" */
  status?: string;
  message?: string;
  supported?: boolean;
  /** base64 */
  signature?: string;
}

export type HelloRunner = (req: HelloRequest) => Promise<HelloResponse>;

/** enroll/sign wait for the person at the Hello prompt */
const PROMPT_TIMEOUT_MS = 2 * 60_000;
const QUICK_TIMEOUT_MS = 30_000;

/** Runs a helper process: one JSON request on stdin, one JSON line back on stdout. */
export function processRunner(command: string, args: string[], env?: NodeJS.ProcessEnv): HelloRunner {
  return (req) =>
    new Promise((resolve) => {
      const fail = (message: string) => resolve({ ok: false, status: "Error", message });
      let child;
      try {
        child = spawn(command, args, { stdio: ["pipe", "pipe", "ignore"], windowsHide: true, env: env ?? process.env });
      } catch (e) {
        return fail(e instanceof Error ? e.message : String(e));
      }
      let out = "";
      const timer = setTimeout(() => child.kill(), req.op === "enroll" || req.op === "sign" ? PROMPT_TIMEOUT_MS : QUICK_TIMEOUT_MS);
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (d: string) => {
        if (out.length < 64_000) out += d;
      });
      child.on("error", (e) => (clearTimeout(timer), fail(e.message)));
      child.on("close", (code) => {
        clearTimeout(timer);
        const line = out.trim().split(/\r?\n/).pop() ?? "";
        out = "";
        try {
          const r = JSON.parse(line) as HelloResponse;
          if (typeof r?.ok === "boolean") return resolve(r);
        } catch {
          /* fall through */
        }
        fail(t("The Windows Hello helper stopped without an answer ({code}).", { code: code ?? t("timed out") }));
      });
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(req));
    });
}

/** Windows PowerShell 5.1 (PowerShell 7 can't load WinRT types this way). */
export const HELLO_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Reply($o) { [Console]::Out.WriteLine((ConvertTo-Json -InputObject $o -Compress)) }
try {
  $req = [Console]::In.ReadToEnd() | ConvertFrom-Json
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $null = [Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType = WindowsRuntime]
  $null = [Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType = WindowsRuntime]
  $methods = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 }
  $asOperation = $methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -like 'IAsyncOperation*1' } | Select-Object -First 1
  $asAction = $methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' } | Select-Object -First 1
  # The Hello dialog of a background process can open behind the app: bring it forward (best effort).
  $focus = $null
  try {
    $focus = Add-Type -PassThru -Namespace OpenPassword -Name Win -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern System.IntPtr FindWindow(string c, string w); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);'
  } catch { }
  function Await($operation, $type) {
    $task = $asOperation.MakeGenericMethod($type).Invoke($null, @($operation))
    while (-not $task.Wait(200)) {
      if ($focus) {
        $h = $focus::FindWindow('Credential Dialog Xaml Host', $null)
        if ($h -ne [System.IntPtr]::Zero) { $null = $focus::SetForegroundWindow($h) }
      }
    }
    $task.Result
  }
  $manager = [Windows.Security.Credentials.KeyCredentialManager]
  $retrieval = [Windows.Security.Credentials.KeyCredentialRetrievalResult]
  if ($req.op -eq 'check') { Reply @{ ok = $true; supported = [bool](Await ($manager::IsSupportedAsync()) ([bool])) }; exit 0 }
  if ($req.name -notmatch '^[A-Za-z0-9._-]{1,100}$') { throw 'bad name' }
  if ($req.op -eq 'delete') {
    $asAction.Invoke($null, @($manager::DeleteAsync([string]$req.name))).Wait()
    Reply @{ ok = $true }; exit 0
  }
  if ($req.op -eq 'enroll') {
    $r = Await ($manager::RequestCreateAsync([string]$req.name, [Windows.Security.Credentials.KeyCredentialCreationOption]::ReplaceExisting)) $retrieval
  } elseif ($req.op -eq 'sign') {
    $r = Await ($manager::OpenAsync([string]$req.name)) $retrieval
  } else { throw 'bad operation' }
  if ([string]$r.Status -ne 'Success') { Reply @{ ok = $false; status = [string]$r.Status }; exit 0 }
  $data = [Windows.Security.Cryptography.CryptographicBuffer]::DecodeFromBase64String([string]$req.challenge)
  $s = Await ($r.Credential.RequestSignAsync($data)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
  if ([string]$s.Status -ne 'Success') { Reply @{ ok = $false; status = [string]$s.Status }; exit 0 }
  Reply @{ ok = $true; signature = [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($s.Result) }
} catch {
  Reply @{ ok = $false; status = 'Error'; message = [string]$_.Exception.Message }
}
`;

/** The real helper: Windows PowerShell by its full path, the constant script, nothing else on the command line. */
export function powershellRunner(systemRoot = process.env.SystemRoot ?? "C:\\Windows"): HelloRunner {
  return processRunner(`${systemRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-EncodedCommand",
    Buffer.from(HELLO_SCRIPT, "utf16le").toString("base64"),
  ]);
}

// ───────────────────────────── what's stored ─────────────────────────────

/** One per installation: the credential's name and the challenge every unlock signs. Neither is secret. */
export interface HelloInstall {
  name: string;
  challenge: string;
}

export interface HelloSealed {
  salt: string;
  iv: string;
  data: string;
  tag: string;
}

export const newInstall = (): HelloInstall => ({ name: `OpenPassword-${randomBytes(9).toString("base64url")}`, challenge: randomBytes(32).toString("base64") });

export class HelloError extends Error {
  status: string;
  constructor(status: string, message: string) {
    super(message);
    this.status = status;
  }
}

export function helloMessage(status: string | undefined): string {
  if (status === "UserCanceled" || status === "UserPrefersPassword") return t("Windows Hello was cancelled.");
  if (status === "NotFound") return t("Windows Hello was reset on this PC. Turn Windows Hello unlock on again.");
  if (status === "SecurityDeviceLocked") return t("Windows Hello is locked after too many attempts. Unlock Windows with your PIN, then try again.");
  return t("Windows Hello didn't work.");
}

/** Asks the person (a Hello prompt) and returns the signature. Enrolling may show two prompts. */
export async function helloSignature(run: HelloRunner, op: "enroll" | "sign", install: HelloInstall): Promise<Buffer> {
  const r = await run({ op, name: install.name, challenge: install.challenge });
  const signature = r.ok && typeof r.signature === "string" ? Buffer.from(r.signature, "base64") : null;
  // an RSA-2048 signature: anything shorter is not a key to derive from
  if (!signature || signature.length < 256) throw new HelloError(r.status ?? "Error", r.message ?? helloMessage(r.status));
  return signature;
}

const keyFrom = (signature: Buffer, salt: Buffer) => Buffer.from(hkdfSync("sha256", signature, salt, "OpenPassword Windows Hello unlock v1", 32));
const aadFor = (origin: string, userId: string) => Buffer.from(JSON.stringify(["OPW-HELLO", origin, userId]));

export function helloSeal(signature: Buffer, origin: string, userId: string, secret: string): HelloSealed {
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const key = keyFrom(signature, salt);
  const cipher = createCipheriv("aes-256-gcm", key, iv).setAAD(aadFor(origin, userId));
  const data = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
  key.fill(0);
  return { salt: salt.toString("base64"), iv: iv.toString("base64"), data: data.toString("base64"), tag: cipher.getAuthTag().toString("base64") };
}

/** Throws when the signature isn't the one it was sealed with, or the entry was moved or changed. */
export function helloOpen(signature: Buffer, origin: string, userId: string, sealed: HelloSealed): string {
  const key = keyFrom(signature, Buffer.from(sealed.salt, "base64"));
  const tag = Buffer.from(sealed.tag, "base64");
  if (tag.length !== 16) throw new Error("Invalid entry");
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(sealed.iv, "base64")).setAAD(aadFor(origin, userId)).setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(Buffer.from(sealed.data, "base64")), decipher.final()]).toString("utf8");
  } finally {
    key.fill(0);
  }
}
