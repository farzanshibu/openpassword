/**
 * The operating system's credential store, used for the Secret Key and (with `opw signin --keychain`) the
 * session secret:
 *   macOS    login keychain, through /usr/bin/security (secrets go in on stdin via `security -i`, never argv)
 *   Linux    Secret Service (GNOME Keyring, KWallet…), through `secret-tool` (secret on stdin)
 *   Windows  Credential Manager (generic credentials), through PowerShell + CredRead/CredWrite
 *            (the script is passed with -EncodedCommand and holds no secret; the secret goes in on stdin)
 *
 * OPENPASSWORD_KEYCHAIN=0 turns it off (then the Secret Key is kept in config.json, mode 0600, and sessions use
 * the environment variable).
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export interface Keychain {
  name: string;
  get(account: string): string | null;
  set(account: string, secret: string): void;
  delete(account: string): void;
}

const SERVICE = "OpenPassword CLI";

function onPath(bin: string): boolean {
  const dirs = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
  const exts = process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""];
  return dirs.some((d) => exts.some((e) => fs.existsSync(path.join(d, bin + e))));
}

const run = (cmd: string, args: string[], input?: string) => spawnSync(cmd, args, { input, encoding: "utf8", timeout: 20_000, windowsHide: true });

const quote = (s: string) => `"${s.replace(/(["\\])/g, "\\$1")}"`;

const macos: Keychain = {
  name: "macOS keychain",
  get(account) {
    const r = run("/usr/bin/security", ["find-generic-password", "-s", SERVICE, "-a", account, "-w"]);
    if (r.status !== 0) return null;
    return r.stdout.replace(/\n$/, "") || null;
  },
  set(account, secret) {
    if (/[\r\n"\\]/.test(secret)) throw new Error("This value can't be stored in the keychain");
    // `security -i` reads commands from stdin, so the secret never appears in a process list
    const r = run("/usr/bin/security", ["-i"], `add-generic-password -U -s ${quote(SERVICE)} -a ${quote(account)} -l ${quote(SERVICE)} -w ${quote(secret)}\n`);
    if (r.status !== 0 || /error/i.test(r.stderr ?? "")) throw new Error(`Couldn't save to the macOS keychain: ${(r.stderr || "").trim() || `exit ${r.status}`}`);
  },
  delete(account) {
    run("/usr/bin/security", ["delete-generic-password", "-s", SERVICE, "-a", account]);
  },
};

const linux: Keychain = {
  name: "Secret Service keyring",
  get(account) {
    const r = run("secret-tool", ["lookup", "service", SERVICE, "account", account]);
    if (r.status !== 0) return null;
    return r.stdout.replace(/\n$/, "") || null;
  },
  set(account, secret) {
    const r = run("secret-tool", ["store", `--label=${SERVICE} (${account})`, "service", SERVICE, "account", account], secret);
    if (r.status !== 0) throw new Error(`Couldn't save to the keyring: ${(r.stderr || "").trim() || `exit ${r.status}`}`);
  },
  delete(account) {
    run("secret-tool", ["clear", "service", SERVICE, "account", account]);
  },
};

const WIN_TYPES = `
using System; using System.Runtime.InteropServices; using System.Text;
public static class OpwCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob;
    public int Persist; public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredWrite(ref CREDENTIAL c, int flags);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredRead(string target, int type, int flags, out IntPtr c);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredDelete(string target, int type, int flags);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr p);
  public static void Write(string target, string secret) {
    byte[] b = Encoding.UTF8.GetBytes(secret); var c = new CREDENTIAL(); c.Type = 1; c.TargetName = target; c.UserName = "opw";
    c.CredentialBlobSize = b.Length; c.CredentialBlob = Marshal.AllocHGlobal(b.Length); c.Persist = 2;
    try { Marshal.Copy(b, 0, c.CredentialBlob, b.Length); if (!CredWrite(ref c, 0)) throw new System.ComponentModel.Win32Exception(); }
    finally { Marshal.FreeHGlobal(c.CredentialBlob); } }
  public static string Read(string target) {
    IntPtr p; if (!CredRead(target, 1, 0, out p)) return null;
    try { var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL)); byte[] b = new byte[c.CredentialBlobSize];
      Marshal.Copy(c.CredentialBlob, b, 0, c.CredentialBlobSize); return Encoding.UTF8.GetString(b); } finally { CredFree(p); } }
  public static void Delete(string target) { CredDelete(target, 1, 0); }
}`;

function powershell(script: string, input?: string) {
  const full = `$ErrorActionPreference = 'Stop'\nAdd-Type -TypeDefinition @'\n${WIN_TYPES}\n'@\n${script}`;
  const encoded = Buffer.from(full, "utf16le").toString("base64");
  return run("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded], input);
}

const winTarget = (account: string) => `${SERVICE}:${account}`.replace(/'/g, "");

const windows: Keychain = {
  name: "Windows Credential Manager",
  get(account) {
    const r = powershell(`$v = [OpwCred]::Read('${winTarget(account)}'); if ($v -ne $null) { [Console]::Out.Write($v) }`);
    if (r.status !== 0) return null;
    return r.stdout || null;
  },
  set(account, secret) {
    const r = powershell(`$s = [Console]::In.ReadLine(); [OpwCred]::Write('${winTarget(account)}', $s)`, secret + "\n");
    if (r.status !== 0) throw new Error(`Couldn't save to Windows Credential Manager: ${(r.stderr || "").trim() || `exit ${r.status}`}`);
  },
  delete(account) {
    powershell(`[OpwCred]::Delete('${winTarget(account)}')`);
  },
};

let cached: Keychain | null | undefined;

/** The OS keychain, or null when there isn't a usable one (or OPENPASSWORD_KEYCHAIN=0). */
export function keychain(): Keychain | null {
  if (cached !== undefined) return cached;
  const off = /^(0|false|no|off)$/i.test(process.env.OPENPASSWORD_KEYCHAIN ?? "");
  if (off) return (cached = null);
  if (process.platform === "darwin" && fs.existsSync("/usr/bin/security")) return (cached = macos);
  if (process.platform === "linux" && onPath("secret-tool") && process.env.DBUS_SESSION_BUS_ADDRESS) return (cached = linux);
  if (process.platform === "win32" && onPath("powershell")) return (cached = windows);
  return (cached = null);
}

export const keychainAccount = {
  secretKey: (userId: string) => `${userId}:secret-key`,
  session: (userId: string) => `${userId}:session`,
};
