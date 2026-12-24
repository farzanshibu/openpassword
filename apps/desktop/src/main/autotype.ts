import { execFile, spawn } from "node:child_process";
import { shell, systemPreferences } from "electron";
import { AutoTypeError, NO_INPUT, isInputlessWindow, planAutoType, type AutoTypePlan, type AutoTypeRequest, type AutoTypeTarget } from "../shared/autotype.ts";
import type { AccessibilityStatus } from "../shared/protocol.ts";
import { isTestMode } from "./env.ts";
import { t } from "@openpassword/core/i18n/index";

/** Runs a short helper and returns its stdout ("" on any failure). Never used with secrets. */
function run(cmd: string, args: string[], timeout = 2000): Promise<string> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, encoding: "utf8" }, (err, stdout) => resolve(err ? "" : String(stdout)));
  });
}

let linuxTool: Promise<"xdotool" | "ydotool" | null> | null = null;

function detectLinuxTool() {
  linuxTool ??= (async () => {
    const wayland = process.env.XDG_SESSION_TYPE === "wayland" || (!!process.env.WAYLAND_DISPLAY && !process.env.DISPLAY);
    const has = async (t: string) => (await run("/bin/sh", ["-c", `command -v ${t}`])).trim() !== "";
    if (!wayland && (await has("xdotool"))) return "xdotool";
    if (await has("ydotool")) return "ydotool";
    if (await has("xdotool")) return "xdotool"; // XWayland apps
    return null;
  })();
  return linuxTool;
}

/**
 * What's in front, as the system names it: an app (macOS) or a window (Linux/X11). The one thing to find out before
 * Quick Access opens over it, so that opening waits for nothing else; targetOf() and frontApp() look the rest up after.
 */
export async function captureFront(): Promise<string> {
  if (process.platform === "darwin") return (await run("/usr/bin/lsappinfo", ["front"])).trim();
  if (process.platform === "linux" && (await detectLinuxTool()) === "xdotool") return (await run("xdotool", ["getactivewindow"])).trim();
  return "";
}

/** The app (macOS) or window (Linux/X11) to type into. */
export async function targetOf(front: string): Promise<AutoTypeTarget> {
  if (process.platform === "darwin") {
    if (!front) return {};
    const info = await run("/usr/bin/lsappinfo", ["info", "-only", "pid", front]);
    const pid = Number(info.match(/"pid"\s*=\s*(\d+)/)?.[1]);
    if (pid === process.pid) return { own: true };
    return Number.isSafeInteger(pid) && pid > 0 ? { pid } : {};
  }
  if (process.platform === "linux") return { linuxTool: await detectLinuxTool(), window: /^\d+$/.test(front) ? front : null };
  return {};
}

export interface FrontApp {
  name?: string;
  /** the address of the page it shows, for a browser we may ask */
  url?: Promise<string | undefined>;
}

/** Browsers that tell their front page's address, and how; Chromium's private windows are left out. */
const CHROMIUM = ["com.google.Chrome", "com.google.Chrome.beta", "org.chromium.Chromium", "com.microsoft.edgemac", "com.brave.Browser", "com.vivaldi.Vivaldi"];
const pageScript = (bundle: string) =>
  bundle === "com.apple.Safari"
    ? 'tell application id "com.apple.Safari" to get URL of front document'
    : `tell application id "${bundle}" to if mode of front window is "normal" then get URL of active tab of front window`;

/**
 * The app in front, to suggest its items in Quick Access. `website` (a setting, off by default): also the address of
 * the page a browser shows; macOS asks once whether OpenPassword may control that browser.
 */
export async function frontApp(front: string, website: boolean): Promise<FrontApp> {
  if (process.platform === "darwin") {
    const info = front ? await run("/usr/bin/lsappinfo", ["info", front]) : "";
    const name = /^\s*"([^"\n]+)"/.exec(info)?.[1];
    const bundle = /bundleID="([\w.-]+)"/.exec(info)?.[1] ?? "";
    if (!name || Number(/\bpid = (\d+)/.exec(info)?.[1]) === process.pid) return {};
    if (!website || !(bundle === "com.apple.Safari" || CHROMIUM.includes(bundle))) return { name };
    const url = run("/usr/bin/osascript", ["-e", pageScript(bundle)], 60_000).then((s) => (/^https?:\/\/\S+$/.test(s.trim()) ? s.trim().slice(0, 2048) : undefined));
    return { name, url };
  }
  if (process.platform === "linux" && /^\d+$/.test(front)) {
    const name = (await run("xdotool", ["getwindowclassname", front])).trim();
    return name ? { name } : {};
  }
  return {};
}

export async function accessibilityStatus(prompt = false): Promise<AccessibilityStatus> {
  if (process.platform === "darwin") {
    const ready = systemPreferences.isTrustedAccessibilityClient(prompt);
    return ready
      ? { ready: true }
      : {
          ready: false,
          canOpenSettings: true,
          message: t("To fill into other apps, allow OpenPassword in System Settings → Privacy & Security → Accessibility. macOS also asks once whether OpenPassword may control System Events."),
        };
  }
  if (process.platform === "linux") {
    const tool = await detectLinuxTool();
    return tool ? { ready: true } : { ready: false, message: t("Filling into other apps needs xdotool (X11) or ydotool (Wayland). Install one, or use Copy instead.") };
  }
  return { ready: true };
}

export function openAccessibilitySettings() {
  if (process.platform !== "darwin") return;
  systemPreferences.isTrustedAccessibilityClient(true); // adds OpenPassword to the list and shows macOS's own prompt
  void shell.openExternal("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility");
}

/** Test hook: the last plan, with every secret replaced (lets tests check the generated commands). */
export let lastPlanForTests: AutoTypePlan | null = null;

/** The same plan with placeholders instead of the values (escaping included), for the test hook. */
function redacted(req: AutoTypeRequest, target: AutoTypeTarget): AutoTypePlan {
  return planAutoType(process.platform, { ...req, username: req.username && "«username»", password: req.password && "«password»" }, target);
}

function runStep(step: AutoTypePlan["steps"][number]): Promise<{ code: number; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(step.command, step.args, { stdio: ["pipe", "ignore", "pipe"], windowsHide: true });
    let stderr = "";
    const timer = setTimeout(() => child.kill(), 20_000);
    child.stderr.on("data", (d) => (stderr += String(d)).length > 4000 && (stderr = stderr.slice(-4000)));
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ code: -1, stderr: e.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? -1, stderr });
    });
    child.stdin.end(step.stdin ?? "");
  });
}

export interface FillOutcome {
  ok: boolean;
  error?: string;
  needsPermission?: boolean;
}

/**
 * Types the credentials into the target app. Errors are mapped to friendly messages; tool output is never
 * passed on as-is (it could echo part of the script).
 */
export async function autoType(req: AutoTypeRequest, target: AutoTypeTarget): Promise<FillOutcome> {
  let plan: AutoTypePlan;
  try {
    plan = planAutoType(process.platform, req, process.platform === "linux" ? { ...target, linuxTool: target.linuxTool ?? (await detectLinuxTool()) } : target);
  } catch (e) {
    return { ok: false, error: e instanceof AutoTypeError ? e.message : t("Couldn't fill.") };
  }
  if (isTestMode()) lastPlanForTests = redacted(req, process.platform === "linux" ? { ...target, linuxTool: target.linuxTool ?? (await detectLinuxTool()) } : target);
  if (isTestMode() && process.env.OPENPASSWORD_DESKTOP_TEST_AUTOTYPE !== "run") return { ok: true };
  if (process.platform === "darwin" && !systemPreferences.isTrustedAccessibilityClient(false)) {
    return { ok: false, needsPermission: true, error: t("OpenPassword needs the Accessibility permission to type into other apps.") };
  }
  // our own window: the letters would land in the vault's search field
  const nowhere = target.own || (process.platform === "linux" && !!target.window && isInputlessWindow(await run("xprop", ["-id", target.window, "_NET_WM_WINDOW_TYPE"])));
  const noInput = (): FillOutcome => ({ ok: false, error: t("There's no window to type into. Click the field in the other app first, then open Quick Access.") });
  if (nowhere) return noInput();
  for (const step of plan.steps) {
    const r = await runStep(step);
    if (r.code !== 0) {
      if (process.platform === "darwin" && r.stderr.includes(`(${NO_INPUT})`)) return noInput();
      if (process.platform === "darwin" && /-1743|not authori[sz]ed to send apple events/i.test(r.stderr)) {
        return { ok: false, needsPermission: true, error: t("Allow OpenPassword to control System Events in System Settings → Privacy & Security → Automation.") };
      }
      if (process.platform === "darwin" && /-1719|-25211|assistive access|not allowed to send keystrokes/i.test(r.stderr)) {
        return { ok: false, needsPermission: true, error: t("OpenPassword needs the Accessibility permission to type into other apps.") };
      }
      return { ok: false, error: t("Couldn't type into the other app ({command} exited with {code}).", { command: step.command, code: String(r.code) }) };
    }
  }
  return { ok: true };
}
