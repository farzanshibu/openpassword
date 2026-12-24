import assert from "node:assert/strict";
import { test } from "node:test";
import { AutoTypeError, NO_INPUT, appleScriptString, isInputlessWindow, planAutoType, powerShellString, sendKeysEscape } from "./autotype.ts";

const USER = "alice@acme.test";
const PASS = 'p"a\\s+s^%~(1){2}[3]\'’';

const allArgs = (p: ReturnType<typeof planAutoType>) => p.steps.flatMap((s) => [s.command, ...s.args]).join(" ");

for (const platform of ["darwin", "win32", "linux"] as const) {
  test(`${platform}: secrets only travel on stdin, never in arguments`, () => {
    const p = planAutoType(platform, { username: USER, password: PASS, pressEnter: true }, { linuxTool: "xdotool", pid: 42, window: "123" });
    assert.ok(!allArgs(p).includes(USER));
    assert.ok(!allArgs(p).includes("p\"a"));
    assert.ok(p.steps.some((s) => s.stdin?.includes("alice@acme.test")));
  });
}

test("macOS: osascript script types username, Tab, password, Return into the remembered app", () => {
  const p = planAutoType("darwin", { username: USER, password: "pw", pressEnter: true }, { pid: 4242 });
  assert.equal(p.steps.length, 1);
  assert.deepEqual([p.steps[0].command, ...p.steps[0].args], ["/usr/bin/osascript", "-"]);
  const script = p.steps[0].stdin!;
  assert.match(script, /set frontmost of \(first process whose unix id is 4242\) to true/);
  assert.ok(script.indexOf(`keystroke "${USER}"`) < script.indexOf("key code 48"));
  assert.ok(script.indexOf("key code 48") < script.indexOf('keystroke "pw"'));
  assert.match(script, /key code 36/);
});

test("macOS: nothing is typed into an app without a window, and the script says so with its own error", () => {
  const script = planAutoType("darwin", { username: USER, password: "pw", pressEnter: false }, { pid: 4242 }).steps[0].stdin!;
  assert.ok(script.indexOf(`number ${NO_INPUT}`) > 0);
  assert.ok(script.indexOf(`number ${NO_INPUT}`) < script.indexOf("keystroke"));
});

test("Linux: the desktop and panels take no typing", () => {
  assert.ok(isInputlessWindow("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DESKTOP"));
  assert.ok(isInputlessWindow("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DOCK"));
  for (const ok of ["", "_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_NORMAL", "_NET_WM_WINDOW_TYPE:  not found.", "_NET_WM_WINDOW_TYPE(ATOM) = _KDE_NET_WM_WINDOW_TYPE_OVERRIDE, _NET_WM_WINDOW_TYPE_NORMAL"]) assert.ok(!isInputlessWindow(ok), ok);
});

test("macOS: no Return unless asked; username only skips Tab", () => {
  const p = planAutoType("darwin", { username: USER, password: "", pressEnter: false });
  assert.doesNotMatch(p.steps[0].stdin!, /key code (36|48)/);
});

test("AppleScript strings escape quotes and backslashes", () => {
  assert.equal(appleScriptString('a"b\\c'), '"a\\"b\\\\c"');
});

test("Windows: SendKeys specials are braced and PowerShell quotes doubled", () => {
  assert.equal(sendKeysEscape("a+b^c%d~e(f)g{h}i[j]"), "a{+}b{^}c{%}d{~}e{(}f{)}g{{}h{}}i{[}j{]}");
  assert.equal(powerShellString("it's ’x’"), "'it''s ’’x’’'");
  const p = planAutoType("win32", { username: "u", password: "p+1", pressEnter: true });
  const script = p.steps[0].stdin!;
  assert.deepEqual(p.steps[0].args.slice(-2), ["-Command", "-"]);
  assert.match(script, /SendWait\('u'\)/);
  assert.match(script, /SendWait\('\{TAB\}'\)/);
  assert.match(script, /SendWait\('p\{\+\}1'\)/);
  assert.match(script, /SendWait\('\{ENTER\}'\)/);
});

test("Linux: xdotool reads text from stdin; ydotool uses key codes", () => {
  const x = planAutoType("linux", { username: "u", password: "p", pressEnter: false }, { linuxTool: "xdotool", window: "77" });
  assert.deepEqual(x.steps.map((s) => s.args[0]), ["windowactivate", "type", "key", "type"]);
  assert.deepEqual(x.steps[1].args.slice(-2), ["--file", "-"]);
  const y = planAutoType("linux", { username: "u", password: "p", pressEnter: true }, { linuxTool: "ydotool" });
  assert.deepEqual(y.steps.map((s) => s.args.join(" ")), ["type --key-delay 12 --file -", "key 15:1 15:0", "type --key-delay 12 --file -", "key 28:1 28:0"]);
});

test("Linux without a typing tool explains what to install", () => {
  assert.throws(() => planAutoType("linux", { username: "u", password: "p", pressEnter: false }, { linuxTool: null }), (e) => e instanceof AutoTypeError && e.code === "no-tool");
});

test("refuses values with line breaks or other control characters, and empty items", () => {
  assert.throws(() => planAutoType("darwin", { username: "u", password: "a\nb", pressEnter: false }), (e) => e instanceof AutoTypeError && e.code === "unsupported-characters");
  assert.throws(() => planAutoType("darwin", { username: "u ", password: "", pressEnter: false }), (e) => e instanceof AutoTypeError && e.code === "unsupported-characters");
  assert.throws(() => planAutoType("darwin", { username: "", password: "", pressEnter: false }), (e) => e instanceof AutoTypeError && e.code === "empty");
});
