/**
 * Quick Access → Fill: types the username, Tab, the password (and optionally Return) into the app that was in
 * front when Quick Access opened. This module only plans the commands; src/main/autotype.ts runs them.
 *
 * Secrets never appear in a command line (other processes of the same user can read those): each step gets its
 * script or text on stdin.
 *
 *   macOS    osascript → System Events "keystroke" (needs the Accessibility permission, and the Automation
 *            permission for System Events, both asked for by macOS on first use)
 *   Windows  PowerShell → System.Windows.Forms.SendKeys
 *   Linux    xdotool (X11) or ydotool (Wayland), whichever is installed
 */

import { t } from "@openpassword/core/i18n/index";
export type AutoTypePlatform = "darwin" | "win32" | "linux";

export interface AutoTypeRequest {
  username: string;
  password: string;
  pressEnter: boolean;
}

export interface AutoTypeTarget {
  /** macOS: pid of the app that was frontmost when Quick Access opened */
  pid?: number | null;
  /** macOS: OpenPassword itself was in front, so there's no other app to type into */
  own?: boolean;
  /** Linux/X11: window id from `xdotool getactivewindow` */
  window?: string | null;
  /** Linux: which typing tool is installed */
  linuxTool?: "xdotool" | "ydotool" | null;
}

export interface AutoTypeStep {
  command: string;
  args: string[];
  /** script or text for the command; the only place a secret may appear */
  stdin?: string;
}

export interface AutoTypePlan {
  platform: AutoTypePlatform;
  steps: AutoTypeStep[];
}

export type AutoTypeErrorCode = "empty" | "unsupported-characters" | "no-tool" | "unsupported-platform";

export class AutoTypeError extends Error {
  code: AutoTypeErrorCode;
  constructor(code: AutoTypeErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/** Control characters (newlines, escape…) would press keys other than the ones in the value: refuse them. */
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

function check(req: AutoTypeRequest) {
  if (!req.username && !req.password) throw new AutoTypeError("empty", t("This item has no username or password to fill."));
  if (CONTROL.test(req.username) || CONTROL.test(req.password)) {
    throw new AutoTypeError("unsupported-characters", t("This item contains characters that can't be typed (like line breaks). Copy it instead."));
  }
}

// ── macOS ──────────────────────────────────────────────

export const appleScriptString = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

const KEY_TAB = 48;
const KEY_RETURN = 36;

/** the script's own error when the app in front has nowhere to type */
export const NO_INPUT = 7001;

function macPlan(req: AutoTypeRequest, target: AutoTypeTarget): AutoTypePlan {
  const lines: string[] = [];
  if (target.pid && Number.isSafeInteger(target.pid) && target.pid > 0) {
    lines.push(
      'tell application "System Events"',
      `  set opwApp to first process whose unix id is ${target.pid}`,
      `  set frontmost of (first process whose unix id is ${target.pid}) to true`,
      "end tell",
      "delay 0.25",
      // An app without a window (the Finder's desktop, one that only sits in the menu bar) would beep, or take the
      // letters as commands. Some apps don't tell about their windows but do about the field the cursor is in.
      'tell application "System Events"',
      "  set canType to true",
      "  try",
      "    if (count of windows of opwApp) is 0 then",
      '      set canType to role of (value of attribute "AXFocusedUIElement" of opwApp) is in {"AXTextField", "AXTextArea", "AXComboBox", "AXWebArea"}',
      "    end if",
      "  on error number n",
      "    if n is in {-1728, -1700} then set canType to false",
      "  end try",
      `  if not canType then error "no input" number ${NO_INPUT}`,
      "end tell",
    );
  } else {
    lines.push("delay 0.25");
  }
  lines.push('tell application "System Events"');
  if (req.username) lines.push(`  keystroke ${appleScriptString(req.username)}`);
  if (req.username && req.password) lines.push(`  key code ${KEY_TAB}`, "  delay 0.05");
  if (req.password) lines.push(`  keystroke ${appleScriptString(req.password)}`);
  if (req.pressEnter) lines.push("  delay 0.05", `  key code ${KEY_RETURN}`);
  lines.push("end tell");
  return { platform: "darwin", steps: [{ command: "/usr/bin/osascript", args: ["-"], stdin: lines.join("\n") + "\n" }] };
}

/** `xprop _NET_WM_WINDOW_TYPE`: the desktop, a panel or a splash screen, which take no typing */
export const isInputlessWindow = (xprop: string) => /_NET_WM_WINDOW_TYPE_(DESKTOP|DOCK|SPLASH|NOTIFICATION|TOOLTIP)\b/.test(xprop) && !/_NET_WM_WINDOW_TYPE_(NORMAL|DIALOG)\b/.test(xprop);

// ── Windows ────────────────────────────────────────────

/** SendKeys gives + ^ % ~ ( ) { } [ ] special meaning; wrapped in braces they're typed literally. */
export const sendKeysEscape = (s: string) => s.replace(/[+^%~(){}[\]]/g, (c) => `{${c}}`);
/** PowerShell single-quoted string; PowerShell also treats the typographic single quotes as quote characters. */
export const powerShellString = (s: string) => `'${s.replace(/['‘’‚‛]/g, (c) => c + c)}'`;

function windowsPlan(req: AutoTypeRequest): AutoTypePlan {
  const send = (keys: string) => `[System.Windows.Forms.SendKeys]::SendWait(${powerShellString(keys)})`;
  const lines = ["$ErrorActionPreference = 'Stop'", "Add-Type -AssemblyName System.Windows.Forms", "Start-Sleep -Milliseconds 300"];
  if (req.username) lines.push(send(sendKeysEscape(req.username)));
  if (req.username && req.password) lines.push(send("{TAB}"), "Start-Sleep -Milliseconds 50");
  if (req.password) lines.push(send(sendKeysEscape(req.password)));
  if (req.pressEnter) lines.push("Start-Sleep -Milliseconds 50", send("{ENTER}"));
  lines.push("exit 0");
  return {
    platform: "win32",
    steps: [{ command: "powershell.exe", args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"], stdin: lines.join("\r\n") + "\r\n" }],
  };
}

// ── Linux ──────────────────────────────────────────────

function linuxPlan(req: AutoTypeRequest, target: AutoTypeTarget): AutoTypePlan {
  const steps: AutoTypeStep[] = [];
  if (target.linuxTool === "xdotool") {
    if (target.window && /^\d+$/.test(target.window)) steps.push({ command: "xdotool", args: ["windowactivate", "--sync", target.window] });
    const type = (text: string): AutoTypeStep => ({ command: "xdotool", args: ["type", "--clearmodifiers", "--delay", "12", "--file", "-"], stdin: text });
    const key = (k: string): AutoTypeStep => ({ command: "xdotool", args: ["key", "--clearmodifiers", k] });
    if (req.username) steps.push(type(req.username));
    if (req.username && req.password) steps.push(key("Tab"));
    if (req.password) steps.push(type(req.password));
    if (req.pressEnter) steps.push(key("Return"));
  } else if (target.linuxTool === "ydotool") {
    // ydotool ≥ 1.0 syntax: raw Linux key codes (15 = Tab, 28 = Enter), press then release
    const type = (text: string): AutoTypeStep => ({ command: "ydotool", args: ["type", "--key-delay", "12", "--file", "-"], stdin: text });
    const key = (code: number): AutoTypeStep => ({ command: "ydotool", args: ["key", `${code}:1`, `${code}:0`] });
    if (req.username) steps.push(type(req.username));
    if (req.username && req.password) steps.push(key(15));
    if (req.password) steps.push(type(req.password));
    if (req.pressEnter) steps.push(key(28));
  } else {
    throw new AutoTypeError("no-tool", t("Filling into other apps on Linux needs xdotool (X11) or ydotool (Wayland). Install one of them, or copy the username and password instead."));
  }
  return { platform: "linux", steps };
}

export function planAutoType(platform: string, req: AutoTypeRequest, target: AutoTypeTarget = {}): AutoTypePlan {
  check(req);
  if (platform === "darwin") return macPlan(req, target);
  if (platform === "win32") return windowsPlan(req);
  if (platform === "linux") return linuxPlan(req, target);
  throw new AutoTypeError("unsupported-platform", t("Filling isn't supported on {platform}.", { platform }));
}
