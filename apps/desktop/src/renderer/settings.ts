import { rich } from "./i18n.ts";
import { msg, t, tn } from "@openpassword/core/i18n/index";
import type { DesktopSettings } from "../shared/settings.ts";
import type { SshActivity } from "../shared/ssh-activity.ts";
import { hostConfigSnippet, isHostPattern } from "../shared/ssh-config.ts";
import type { SnippetInfo } from "../shared/snippets.ts";

interface PrefsView {
  settings: DesktopSettings;
  platform: string;
  version: string;
  launchAtLoginSupported: boolean;
  shortcutRegistered: boolean;
  accessibility: { ready: boolean | null; message?: string; canOpenSettings?: boolean };
  ssh: { enabled: boolean; running: boolean; socketPath: string; error: string | null; pageSupport: boolean | null; approval: DesktopSettings["sshApproval"]; config: SshKeyList["config"] };
  update: { state: string; version?: string; percent?: number; message?: string; reason?: string };
  sshHosts: { enabled: boolean; path: string; error: string | null; include: string; included: boolean };
  cli: { supported: boolean; enabled: boolean; running: boolean; socketPath: string; error: string | null };
  browser: {
    supported: boolean;
    enabled: boolean;
    running: boolean;
    error: string | null;
    extensionIds: string[];
    places: { name: string; folder: string; added: boolean; ready: boolean; error: string | null }[];
    browsers: { id: string; name: string; exe: string; at: number }[];
  };
  snippets: { supported: boolean; state: SnippetState; list: SnippetInfo[] };
  vault: string;
  homeDir: string;
}
type SnippetState = "off" | "locked" | "server" | "none" | "permission" | "missing" | "failed" | "starting" | "on";

interface SshKeyList {
  keys: { itemId: string; title: string; vault?: string; publicKey: string }[];
  config: { path: string; state: "none" | "ok" | "error"; error: string | null; total: number; offered: number; unmatched: string[] };
}

interface HostView {
  id: string;
  title: string;
  vault: string;
  address: string;
  hasKey: boolean;
  shared: boolean;
  inConfig: boolean;
}

interface DiskCheck {
  folder: string;
  exists: boolean;
  locked: boolean;
  truncated: boolean;
  links: string[];
  keys: { id: number; path: string; name: string; keyType: string; fingerprint: string | null; comment: string; encrypted: boolean; weak: "weak" | "short" | null; loose: boolean; inVault: boolean | null }[];
}

interface PrefsApi {
  sshHosts(): Promise<HostView[]>;
  openSshHost(id: string): Promise<void>;
  allowSshHost(id: string, allow: boolean): Promise<void>;
  addSshInclude(): Promise<boolean>;
  checkDiskKeys(): Promise<DiskCheck>;
  importDiskKey(id: number): Promise<void>;
  get(): Promise<PrefsView>;
  set(patch: Partial<DesktopSettings>): Promise<PrefsView>;
  sshKeys(): Promise<SshKeyList>;
  sshActivity(): Promise<SshActivity[]>;
  clearSshActivity(): Promise<void>;
  createSshConfig(): Promise<void>;
  revealSshConfig(): Promise<void>;
  savePublicKey(itemId: string): Promise<string>;
  checkForUpdates(): Promise<PrefsView["update"]>;
  copy(text: string): Promise<void>;
  openAccessibilitySettings(): Promise<void>;
  changeServer(): Promise<void>;
  addBrowser(): Promise<void>;
  removeBrowser(folder: string): Promise<void>;
  allowExtension(id: string): Promise<void>;
  disallowExtension(id: string): Promise<void>;
  forgetBrowser(id: string): Promise<void>;
  addSnippetApp(): Promise<void>;
  removeSnippetApp(id: string): Promise<void>;
  openSnippet(itemId: string): Promise<void>;
  onChanged(fn: () => void): void;
}
declare global {
  interface Window {
    prefs: PrefsApi;
  }
}

const api = window.prefs;
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
let view: PrefsView | null = null;
const mac = () => view?.platform === "darwin";
const errorText = (e: unknown) => String((e as Error).message ?? e).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> & { className?: string } = {}, ...children: (Node | string)[]) {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...children);
  return n;
}

let toastTimer: ReturnType<typeof setTimeout> | null = null;
function toast(message: string, ms = 2200) {
  const box = $("toast");
  box.textContent = message;
  box.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (box.hidden = true), ms);
}

async function update(patch: Partial<DesktopSettings>) {
  try {
    view = await api.set(patch);
    render();
  } catch (e) {
    toast(errorText(e));
    await load();
  }
}

for (const key of ["launchAtLogin", "startInTray", "fillPressEnter", "quickAccessWebsite", "sshAgent", "sshHostConfig", "cliUnlock", "browserUnlock", "snippets", "snippetsShared", "autoUpdate"] as const) {
  $(key).addEventListener("click", () => view && void update({ [key]: !view.settings[key] }));
}
for (const key of ["expiryNotifications", "sshApproval", "sshTerminal"] as const) {
  $<HTMLSelectElement>(key).addEventListener("change", (e) => void update({ [key]: (e.target as HTMLSelectElement).value }));
}
/** the time chosen before "Every time", to come back to */
let approvalTime: DesktopSettings["sshApproval"] = "app";
for (const r of document.querySelectorAll<HTMLInputElement>("input[name=approval]")) {
  r.addEventListener("change", () => void update(r.value === "always" ? { sshApproval: "always" } : { sshApproval: approvalTime, sshApprovalAllApps: r.value === "all" }));
}
for (const b of document.querySelectorAll<HTMLButtonElement>("[data-copy]")) {
  b.addEventListener("click", () => void api.copy($(b.dataset.copy!).textContent ?? "").then(() => toast(t("Copied"))));
}
$("activity-clear").addEventListener("click", () => void api.clearSshActivity().then(load));
$("ssh-config-create").addEventListener("click", async () => {
  try {
    if (view?.ssh.config.state === "none") await api.createSshConfig();
    else await api.revealSshConfig();
    await load();
  } catch (e) {
    toast(errorText(e));
  }
});
$<HTMLFormElement>("host-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!view) return;
  const err = $("host-error");
  const box = $("host-snippet-box");
  err.hidden = box.hidden = true;
  const host = $<HTMLInputElement>("host").value.trim();
  if (!isHostPattern(host)) {
    err.textContent = t("Enter a host name, like example.com.");
    err.hidden = false;
    return;
  }
  try {
    const file = await api.savePublicKey($<HTMLSelectElement>("host-key").value);
    const snippet = hostConfigSnippet({ host, identityFile: tilde(file), socket: view.platform === "win32" ? null : tilde(view.ssh.socketPath) });
    $("host-snippet").textContent = snippet;
    box.hidden = false;
    await api.copy(snippet);
    toast(t("Copied — add it to ~/.ssh/config"));
  } catch (ex) {
    err.textContent = errorText(ex);
    err.hidden = false;
  }
});
$("snippets-allow").addEventListener("click", () => void api.openAccessibilitySettings());
$("snippets-add-app").addEventListener("click", () => void api.addSnippetApp().then(load, (e) => toast(errorText(e))));
$("browser-add").addEventListener("click", () => void api.addBrowser().then(load, (e) => toast(errorText(e))));
$<HTMLFormElement>("browser-id-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("browser-id-error");
  const box = $<HTMLInputElement>("browser-id");
  err.hidden = true;
  try {
    await api.allowExtension(box.value);
    box.value = "";
    await load();
  } catch (ex) {
    err.textContent = errorText(ex);
    err.hidden = false;
  }
});
$<HTMLFormElement>("terminal-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("terminal-error");
  err.hidden = true;
  try {
    view = await api.set({ sshTerminalCommand: $<HTMLInputElement>("terminal-command").value });
    render();
    toast(t("Terminal command saved"));
  } catch (ex) {
    err.textContent = errorText(ex);
    err.hidden = false;
  }
});
$("include-add").addEventListener("click", async () => {
  try {
    if (await api.addSshInclude()) toast(t("Added to ~/.ssh/config"));
    await load();
  } catch (e) {
    toast(errorText(e), 7000);
  }
});
$("disk-check").addEventListener("click", () => void checkDisk());
$("access-open").addEventListener("click", () => void api.openAccessibilitySettings());
$("change-server").addEventListener("click", () => void api.changeServer());
$("check-now").addEventListener("click", async () => {
  $("update-status").textContent = t("Checking…");
  await api.checkForUpdates();
  await load();
});
$<HTMLFormElement>("feed-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("feed-error");
  err.hidden = true;
  try {
    view = await api.set({ updateFeedUrl: $<HTMLInputElement>("feed").value.trim() || null });
    render();
    toast(t("Update address saved"));
  } catch (ex) {
    err.textContent = errorText(ex);
    err.hidden = false;
  }
});

// ── shortcut recorder ──
const recorder = $<HTMLButtonElement>("shortcut");
let recording = false;
function keysOf(accel: string): string[] {
  return accel.split("+").map((p) => {
    const k = p.toLowerCase();
    if (k === "commandorcontrol" || k === "cmdorctrl") return mac() ? "⌘" : "Ctrl";
    if (k === "command" || k === "cmd" || k === "super" || k === "meta") return mac() ? "⌘" : "Super";
    if (k === "control" || k === "ctrl") return mac() ? "⌃" : "Ctrl";
    if (k === "alt" || k === "option") return mac() ? "⌥" : "Alt";
    if (k === "shift") return mac() ? "⇧" : "Shift";
    return p;
  });
}
function renderShortcut() {
  recorder.classList.toggle("recording", recording);
  recorder.replaceChildren(...(recording ? [t("Press a shortcut…")] : keysOf(view?.settings.quickAccessShortcut ?? "").map((k) => el("kbd", {}, k))));
}
recorder.addEventListener("click", () => ((recording = true), renderShortcut()));
recorder.addEventListener("blur", () => ((recording = false), renderShortcut()));
recorder.addEventListener("keydown", (e) => {
  if (!recording) return;
  e.preventDefault();
  if (e.key === "Escape") return ((recording = false), renderShortcut());
  const c = e.code;
  const named: Record<string, string> = { Space: "Space", Period: ".", Comma: ",", Slash: "/", Semicolon: ";", Quote: "'", BracketLeft: "[", BracketRight: "]", Backslash: "\\", Minus: "-", Equal: "=", Backquote: "`" };
  const key = /^Key[A-Z]$/.test(c) ? c.slice(3) : /^Digit\d$/.test(c) ? c.slice(5) : /^F\d{1,2}$/.test(c) ? c : named[c];
  if (!key) return;
  const mods: string[] = [];
  if (mac() ? e.metaKey : e.ctrlKey) mods.push("CommandOrControl");
  if (mac() && e.ctrlKey) mods.push("Control");
  if (!mac() && e.metaKey) mods.push("Super");
  if (e.altKey) mods.push("Alt");
  if (e.shiftKey) mods.push("Shift");
  recording = false;
  void update({ quickAccessShortcut: [...mods, key].join("+") });
});

function setSwitch(id: string, on: boolean, disabled = false) {
  const b = $<HTMLButtonElement>(id);
  b.setAttribute("aria-checked", String(on));
  b.disabled = disabled;
}

const tilde = (p: string) => (view && p.startsWith(view.homeDir + "/") ? `~${p.slice(view.homeDir.length)}` : p);

function updateText(u: PrefsView["update"]): [string, string] {
  switch (u.state) {
    case "disabled": return [u.reason ?? t("Off."), ""];
    case "checking": return [t("Checking…"), ""];
    case "not-available": return [t("OpenPassword {version} is up to date.", { version: view?.version ?? "" }), "ok"];
    case "available": return [t("Version {version} is available.", { version: u.version ?? "" }), "ok"];
    case "downloading": return [t("Downloading {version}… {percent}%", { version: u.version ?? "", percent: u.percent ?? 0 }), ""];
    case "downloaded": return [t("Version {version} is ready — restart OpenPassword to install it.", { version: u.version ?? "" }), "ok"];
    case "error": return [u.message ?? t("Update check failed."), "err"];
    default: return [t("Not checked yet."), ""];
  }
}

function renderConfig(c: SshKeyList["config"]) {
  $("ssh-config-file").textContent = tilde(c.path);
  const state = $("ssh-config-state");
  state.className = c.state === "error" ? "d err" : "d";
  state.textContent =
    c.state === "error"
      ? t("No keys are offered: {reason}", { reason: c.error ?? "" })
      : c.state === "none"
        ? t("Not used: every key is offered.")
        : [c.total ? t("Offering {count} of {total} keys, in the file's order.", { count: c.offered, total: c.total }) : t("In use."), c.unmatched.length ? t("Entries that match no key: {names}", { names: c.unmatched.join(", ") }) : ""].filter(Boolean).join(" ");
  $("ssh-config-create").textContent = c.state === "none" ? t("Create File") : t("Show File");
}

async function renderActivity() {
  const log = await api.sshActivity();
  $<HTMLButtonElement>("activity-clear").disabled = !log.length;
  if (!log.length) return $("activity").replaceChildren(el("p", { className: "d" }, t("Nothing yet.")));
  const when = new Intl.DateTimeFormat(document.documentElement.lang || undefined, { dateStyle: "short", timeStyle: "medium" });
  $("activity").replaceChildren(
    ...log
      .slice(-100)
      .reverse()
      .map((a) => {
        const who = a.app ? `${a.client} (${a.app})` : a.client;
        const result = a.result === "allowed" ? (a.remembered ? t("Allowed (approved earlier)") : t("Allowed")) : a.result === "denied" ? t("Denied") : t("Failed");
        return el(
          "div",
          { className: "entry" },
          el("div", { className: "t" }, `${who} — ${a.key}`),
          el("div", { className: "d" }, `${a.purpose} · ${a.fingerprint}`),
          el("div", { className: a.result === "allowed" ? "d ok" : "d err" }, `${result} · ${when.format(a.at)}`),
        );
      }),
  );
}

async function renderKeys() {
  const box = $("ssh-keys");
  if (!view?.settings.sshAgent) return;
  const locked = view.vault !== "unlocked";
  renderConfig(view.ssh.config);
  if (locked) {
    // only hidden when there's nothing to choose: hiding it on every redraw would take the focus out of its field
    $("ssh-host-block").hidden = true;
    return box.replaceChildren(el("p", { className: "d" }, t("Unlock OpenPassword to see your SSH keys.")));
  }
  const list = await api.sshKeys().catch(() => null);
  const keys = list?.keys ?? [];
  if (list) renderConfig(list.config);
  const select = $<HTMLSelectElement>("host-key");
  const chosen = select.value;
  select.replaceChildren(...keys.map((k) => el("option", { value: k.itemId }, k.title)));
  if (keys.some((k) => k.itemId === chosen)) select.value = chosen;
  $("ssh-host-block").hidden = !keys.length;
  if (!keys.length) {
    return box.replaceChildren(
      el(
        "p",
        { className: "d" },
        view.ssh.pageSupport === false
          ? t("This server's OpenPassword web app doesn't offer SSH keys to the desktop app yet — update the server.")
          : list?.config.total
            ? t("The configuration file offers none of your keys.")
            : t("No SSH Key items in your vaults yet. Add one in OpenPassword (New Item → SSH Key)."),
      ),
    );
  }
  box.replaceChildren(
    ...keys.map((k) => {
      const copyPub = el("button", { className: "sm", type: "button", textContent: t("Copy public key") });
      copyPub.addEventListener("click", () => void api.copy(k.publicKey).then(() => toast(t("Public key copied"))));
      const git = el("button", { className: "sm", type: "button", textContent: t("Copy Git signing setup") });
      const gitText = `git config --global gpg.format ssh\ngit config --global user.signingkey "key::${k.publicKey.split(" ").slice(0, 2).join(" ")}"\ngit config --global commit.gpgsign true`;
      git.title = gitText;
      git.addEventListener("click", () => void api.copy(gitText).then(() => toast(t("Git commands copied"))));
      return el("div", { className: "key" }, el("div", { className: "key-head" }, el("div", { className: "t" }, k.vault ? `${k.title} · ${k.vault}` : k.title), copyPub, git), el("div", { className: "mono" }, k.publicKey));
    }),
  );
}

/** one line of a list, with a button at its end */
function entry(title: string, detail: string, cls: string, button: string, run: (() => Promise<void>) | null) {
  const b = el("button", { className: "sm", type: "button", textContent: button });
  b.setAttribute("aria-label", `${button}: ${title}`);
  if (run) b.addEventListener("click", () => void run().then(load, (e) => toast(errorText(e))));
  return el("div", { className: "key" }, el("div", { className: "key-head" }, el("div", { className: "t" }, title), ...(run ? [b] : [])), el("div", { className: cls }, detail));
}

function renderBrowsers(b: PrefsView["browser"]) {
  setSwitch("browserUnlock", b.enabled && b.supported, !b.supported);
  const status = $("browser-status");
  status.className = b.error ? "d err" : "d";
  status.textContent = b.supported ? (b.error ?? "") : t("Not available on Windows: OpenPassword can't check which program is asking there.");
  $("browser-on").hidden = !(b.enabled && b.supported);
  $("browser-ids").replaceChildren(...b.extensionIds.map((id) => entry(id, "", "d", t("Remove"), () => api.disallowExtension(id))));
  const needsId = !b.extensionIds.length;
  $("browser-places").replaceChildren(
    ...(b.places.length
      ? b.places.map((p) => entry(p.name, p.error ?? (p.ready ? tilde(p.folder) : needsId ? t("Add the extension's ID first.") : t("Not set up")), p.error ? "d err" : "d", t("Remove"), p.added ? () => api.removeBrowser(p.folder) : null))
      : [el("p", { className: "d" }, t("None found. Add one with its profile folder."))]),
  );
  const when = new Intl.DateTimeFormat(document.documentElement.lang || undefined, { dateStyle: "medium" });
  $("browser-connected").replaceChildren(
    ...(b.browsers.length ? b.browsers.map((x) => entry(x.name, `${tilde(x.exe)} · ${when.format(x.at)}`, "d", t("Disconnect"), () => api.forgetBrowser(x.id))) : [el("p", { className: "d" }, t("No browser yet."))]),
  );
}

// ── text snippets ──

const SNIPPET_STATE: Record<SnippetState, string> = {
  off: "",
  locked: msg("Waiting until OpenPassword is unlocked."),
  server: msg("Your OpenPassword server needs an update for this."),
  none: msg("No shortcut works yet. Add one to an item with Edit → add text snippet."),
  permission: msg("Allow OpenPassword in System Settings → Privacy & Security → Accessibility, so that it can notice shortcuts and type."),
  missing: msg("This build of OpenPassword doesn't include text snippets."),
  failed: msg("Text snippets stopped working. Turn them off and on again."),
  starting: msg("Starting…"),
  on: msg("On"),
};
const SNIPPET_PROBLEM: Record<NonNullable<SnippetInfo["problem"]>, string> = {
  shared: msg("In a shared vault: include them above to use it."),
  empty: msg("The item has no text for it."),
  "fill-only": msg("You can only fill this value, not type it."),
  clash: msg("Another shortcut starts or ends the same way, or it isn't a valid one. Change one of them."),
};

function renderSnippets(v: PrefsView) {
  const { supported, state, list } = v.snippets;
  const on = v.settings.snippets && supported;
  setSwitch("snippets", on, !supported);
  setSwitch("snippetsShared", v.settings.snippetsShared);
  const status = $("snippets-status");
  status.className = state === "on" ? "d ok" : ["server", "permission", "missing", "failed"].includes(state) ? "d err" : "d";
  status.textContent = supported ? t(SNIPPET_STATE[state]) : t("Only on macOS for now: on Windows and Linux, OpenPassword can't tell reliably when you're typing in a password field.");
  $("snippets-allow").hidden = state !== "permission";
  $("snippets-on").hidden = !on;
  $("snippets-list").replaceChildren(
    ...(list.length
      ? list.map((s) => entry(s.shortcut, s.problem ? t(SNIPPET_PROBLEM[s.problem]) : [s.title || t("Untitled"), s.label, s.vault].filter(Boolean).join(" · "), s.problem ? "d err" : "d", t("Show Item"), () => api.openSnippet(s.itemId)))
      : [el("p", { className: "d" }, t("None yet."))]),
  );
  $("snippets-apps").replaceChildren(...v.settings.snippetApps.map((a) => entry(a.name, a.id, "d", t("Remove"), () => api.removeSnippetApp(a.id))));
}

// ── SSH servers ──

async function renderHosts() {
  if (!view) return;
  const box = $("hosts");
  if (view.vault !== "unlocked") return box.replaceChildren(el("p", { className: "d" }, t("Unlock OpenPassword to see your servers.")));
  const hosts = await api.sshHosts().catch(() => []);
  const config = view.sshHosts.enabled;
  if (!hosts.length) return box.replaceChildren(el("p", { className: "d" }, t("No servers yet. Edit an SSH key in OpenPassword and add the servers it's for.")));
  box.replaceChildren(
    ...hosts.map((h) => {
      const open = el("button", { className: "sm", type: "button", textContent: t("Open") });
      open.setAttribute("aria-label", t("Open {address}", { address: h.address }));
      open.addEventListener("click", () => void api.openSshHost(h.id).then(() => toast(t("Opened in your terminal")), (e) => toast(errorText(e), 7000)));
      const row = el("div", { className: "key" }, el("div", { className: "key-head" }, el("div", { className: "t" }, [h.title || t("Untitled"), h.vault].filter(Boolean).join(" · ")), open), el("div", { className: "mono" }, h.address));
      // others can edit it: the person decides about this address with this key
      if (config && h.hasKey && h.shared) {
        const box = document.createElement("input");
        box.type = "checkbox";
        box.checked = h.inConfig;
        box.addEventListener("change", () => void api.allowSshHost(h.id, box.checked).then(load, (e) => toast(errorText(e))));
        row.append(el("label", { className: "check" }, box, t("Use in the ssh configuration. People you share this vault with can change its servers, so check the address first.")));
      }
      return row;
    }),
  );
}

function renderHostConfig() {
  if (!view) return;
  const s = view.settings;
  const c = view.sshHosts;
  setSwitch("sshHostConfig", s.sshHostConfig);
  const status = $("host-config-status");
  status.className = c.error ? "d err" : "d mono";
  status.textContent = c.error ?? (c.enabled ? tilde(c.path) : "");
  $("include-block").hidden = !c.enabled;
  $("include-line").textContent = c.include;
  $("include-add").hidden = c.included;
  rich($("include-desc"), c.included ? t("{file} includes it:") : t("Add this line at the top of {file} to use it:"), { file: el("span", { className: "mono" }, "~/.ssh/config") });
  const terminal = $<HTMLSelectElement>("sshTerminal");
  terminal.value = s.sshTerminal;
  for (const o of terminal.options) if (o.value === "iterm") o.hidden = !mac();
  $("terminal-desc").textContent =
    s.sshTerminal === "custom" ? t("The command and its arguments. {ssh} is replaced by ssh and the server.", { ssh: "{ssh}" }) : mac() ? t("Opens with the ssh configuration on this computer.") : "";
  $("terminal-form").hidden = s.sshTerminal !== "custom";
  const command = $<HTMLInputElement>("terminal-command");
  if (document.activeElement !== command) command.value = s.sshTerminalCommand;
}

// ── keys on disk ──

async function checkDisk() {
  const button = $<HTMLButtonElement>("disk-check");
  button.disabled = true;
  try {
    renderDisk(await api.checkDiskKeys());
  } catch (e) {
    toast(errorText(e), 7000);
  } finally {
    button.disabled = false;
  }
}

function renderDisk(r: DiskCheck) {
  $("disk-block").hidden = false;
  const bare = r.keys.filter((k) => !k.encrypted).length;
  $("disk-summary").textContent = [
    !r.exists ? t("There's no {folder} folder.", { folder: r.folder }) : !r.keys.length ? t("No private keys in {folder}.", { folder: r.folder }) : tn("{count} private key, {bare} without a passphrase.", "{count} private keys, {bare} without a passphrase.", r.keys.length, { bare }),
    r.links.length ? t("Links to other places weren't followed: {names}", { names: r.links.slice(0, 5).join(", ") }) : "",
    r.truncated ? t("There are too many files to look at all of them.") : "",
    r.locked && r.keys.length ? t("Unlock OpenPassword to see which keys are in your vaults.") : "",
  ]
    .filter(Boolean)
    .join(" ");
  $("disk-keys").replaceChildren(
    ...r.keys.map((k) => {
      const chips = [
        k.encrypted ? ["ok", t("Has a passphrase")] : ["err", t("No passphrase")],
        ...(k.weak === "weak" ? [["err", t("Weak: replace it")]] : k.weak === "short" ? [["warn", t("Shorter than the 3072 bits advised")]] : []),
        ...(k.loose ? [["err", t("Others on this computer can read it")]] : []),
        ...(k.inVault ? [["ok", t("In your vault")]] : []),
      ].map(([cls, text]) => el("span", { className: `chip ${cls}` }, text));
      const head = el("div", { className: "key-head" }, el("div", { className: "t" }, k.name));
      const notes: string[] = [];
      if (k.inVault === false && !k.encrypted) {
        const add = el("button", { className: "sm", type: "button", textContent: t("Import into Vault") });
        add.setAttribute("aria-label", t("Import {name} into your vault", { name: k.name }));
        add.addEventListener("click", async () => {
          add.disabled = true;
          try {
            await api.importDiskKey(k.id);
            await checkDisk();
            toast(t("Imported “{name}”", { name: k.name }));
          } catch (e) {
            add.disabled = false;
            toast(errorText(e), 7000);
          }
        });
        head.append(add);
      }
      if (k.inVault && !k.encrypted) notes.push(t("Once signing in works through OpenPassword's agent, delete {path} yourself. Keep a backup until then.", { path: k.path }));
      else if (k.encrypted && k.inVault === false) notes.push(t("OpenPassword's agent can't use keys with a passphrase. To move it into the vault, remove the passphrase from a copy first: ssh-keygen -p -f <copy>"));
      if (k.loose) notes.push(t("To fix who can read it, run: chmod 600 on {path}", { path: k.path }));
      return el(
        "div",
        { className: "key" },
        head,
        el("div", { className: "d" }, [k.keyType, k.comment].filter(Boolean).join(" · ")),
        ...(k.fingerprint ? [el("div", { className: "mono" }, k.fingerprint)] : []),
        el("div", { className: "chips" }, ...chips),
        ...notes.map((n) => el("div", { className: "d" }, n)),
      );
    }),
  );
}

function render() {
  if (!view) return;
  const s = view.settings;
  $("about").textContent = t("Version {version}", { version: view.version });
  $("server").textContent = s.serverUrl ?? t("Not set up");
  setSwitch("launchAtLogin", s.launchAtLogin, !view.launchAtLoginSupported);
  $("login-desc").textContent = view.launchAtLoginSupported ? t("Start OpenPassword when you log in to this computer.") : t("Available in the installed app.");
  $("tray-title").textContent = mac() ? t("Start in the menu bar") : t("Start in the system tray");
  setSwitch("startInTray", s.startInTray);
  setSwitch("fillPressEnter", s.fillPressEnter);
  $<HTMLSelectElement>("expiryNotifications").value = s.expiryNotifications;
  if (s.sshApproval !== "always") approvalTime = s.sshApproval;
  $<HTMLSelectElement>("sshApproval").value = approvalTime;
  $("approval-time").hidden = s.sshApproval === "always";
  const approval = s.sshApproval === "always" ? "always" : s.sshApprovalAllApps ? "all" : "app";
  for (const r of document.querySelectorAll<HTMLInputElement>("input[name=approval]")) r.checked = r.value === approval;
  $("website-row").hidden = !mac();
  setSwitch("quickAccessWebsite", s.quickAccessWebsite);
  renderShortcut();
  $("shortcut-desc").textContent = view.shortcutRegistered ? t("Search your vaults from any app.") : t("This shortcut is used by another app — choose another one.");
  $("shortcut-desc").className = view.shortcutRegistered ? "d" : "d err";
  const a = view.accessibility;
  $("access-desc").textContent = a.ready ? t("Allowed — Quick Access can type into the app you were using.") : (a.message ?? t("Checking…"));
  $("access-desc").className = a.ready ? "d ok" : "d";
  $("access-open").hidden = !(a.ready === false && a.canOpenSettings);

  setSwitch("sshAgent", s.sshAgent);
  $("ssh-on").hidden = !s.sshAgent;
  const sock = tilde(view.ssh.socketPath);
  $("ssh-status").textContent = view.ssh.error ? view.ssh.error : view.ssh.running ? t("Running at {path}", { path: sock }) : t("Starting…");
  $("ssh-status").className = view.ssh.error ? "d err" : view.ssh.running ? "d ok" : "d";
  if (view.platform === "win32") {
    $("ssh-config-desc").textContent = t("OpenSSH for Windows uses this agent automatically (stop the “OpenSSH Authentication Agent” service first).");
    $("ssh-config").textContent = view.ssh.socketPath;
    $("ssh-env").textContent = `$env:SSH_AUTH_SOCK = "${view.ssh.socketPath}"`;
  } else {
    rich($("ssh-config-desc"), t("Add this to {file}:"), { file: el("span", { className: "mono" }, "~/.ssh/config") });
    $("ssh-config").textContent = `Host *\n  IdentityAgent "${sock}"`;
    $("ssh-env").textContent = `export SSH_AUTH_SOCK="${sock.replace(/^~/, "$HOME")}"`;
  }
  void renderKeys();
  renderHostConfig();
  void renderHosts();
  if (s.sshAgent) void renderActivity();

  setSwitch("cliUnlock", s.cliUnlock && view.cli.supported, !view.cli.supported);
  const cli = $("cli-status");
  cli.className = view.cli.error ? "d err" : "d";
  cli.textContent = !view.cli.supported
    ? t("Not available on Windows: OpenPassword can't check which program is asking there.")
    : (view.cli.error ?? (view.cli.running ? t("Running at {path}", { path: tilde(view.cli.socketPath) }) : ""));

  renderBrowsers(view.browser);
  renderSnippets(view);

  setSwitch("autoUpdate", s.autoUpdate);
  const feed = $<HTMLInputElement>("feed");
  if (document.activeElement !== feed) feed.value = s.updateFeedUrl ?? "";
  const [text, cls] = updateText(view.update);
  $("update-status").textContent = text;
  $("update-status").className = `d ${cls}`;
  $<HTMLButtonElement>("check-now").disabled = !s.autoUpdate || !s.updateFeedUrl;
}

async function load() {
  view = await api.get();
  render();
}

api.onChanged(() => void load());
void load();
export {};
