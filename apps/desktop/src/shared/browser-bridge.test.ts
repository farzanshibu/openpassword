/** The desktop app's half of the browser protocol against the extension's (apps/extension/src/shared/desktopbridge.ts). */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { newBrowserKey, resumeRequest, startPairing, unlockRequest } from "../../../extension/src/shared/desktopbridge.ts";
import {
  FrameReader,
  HOST_NAME,
  browserId,
  browserPlaces,
  commitment,
  frame,
  hostManifest,
  isExtensionId,
  pairingCode,
  parseBridgeRequest,
  random32,
  readBrowsers,
  relayScript,
  resumeText,
  sameProgram,
  sealKey,
  unlockText,
  verified,
} from "./browser-bridge.ts";

const wire = (m: object) => parseBridgeRequest(JSON.stringify({ v: 1, ...m }));

test("connecting: both ends show the same six digits, and the app checks what was committed to", async () => {
  const pair = await newBrowserKey();
  const p = await startPairing(pair);
  const challenge = random32();
  const nonce = random32();
  assert.deepEqual(wire({ op: "pair", commit: p.commit }), { op: "pair", commit: p.commit });
  const reveal = wire({ op: "reveal", ...p.reveal });
  assert.ok(reveal?.op === "reveal");
  assert.equal(commitment(reveal.key, reveal.nonce), p.commit);
  const code = pairingCode(challenge, reveal.key, reveal.nonce, nonce);
  assert.match(code, /^\d{3} \d{3}$/);
  assert.equal(await p.code(challenge, nonce), code);
  // another key can't be swapped in under the same commitment
  const other = await startPairing(await newBrowserKey());
  assert.notEqual(commitment(other.reveal.key, reveal.nonce), p.commit);
});

test("unlocking: only the extension that signed the request can open the answer", async () => {
  const pair = await newBrowserKey();
  const { key } = (await startPairing(pair)).reveal;
  const challenge = random32();
  const id = browserId(key);
  const u = await unlockRequest(pair, challenge, id, "https://vault.example.com", "user1");
  const req = wire(u.request);
  assert.ok(req?.op === "unlock");
  assert.equal(await verified(key, req.sig, unlockText(challenge, req)), true);
  const accountKey = randomBytes(32);
  const sealed = await sealKey(accountKey, challenge, req);
  assert.ok(!JSON.stringify(sealed).includes(accountKey.toString("base64url")));
  assert.deepEqual(Buffer.from(await u.open(sealed)), accountKey);

  // a replay on another connection, another account, another recipient, or another browser's key
  assert.equal(await verified(key, req.sig, unlockText(random32(), req)), false);
  assert.equal(await verified(key, req.sig, unlockText(challenge, { ...req, userId: "user2" })), false);
  const thief = await unlockRequest(await newBrowserKey(), challenge, id, req.server, req.userId);
  assert.equal(await verified(key, req.sig, unlockText(challenge, { ...req, eph: thief.request.eph })), false);
  assert.equal(await verified(key, thief.request.sig, unlockText(challenge, thief.request)), false);
  await assert.rejects(thief.open(sealed), "someone in between can't open it");
  const elsewhere = await sealKey(accountKey, challenge, { ...req, server: "https://other.example.com" });
  await assert.rejects(u.open(elsewhere), "an answer for another server isn't accepted");
});

test("resuming needs the browser's key too", async () => {
  const pair = await newBrowserKey();
  const { key } = (await startPairing(pair)).reveal;
  const challenge = random32();
  const req = wire(await resumeRequest(pair, challenge, browserId(key), "grant1"));
  assert.ok(req?.op === "resume");
  assert.equal(await verified(key, req.sig, resumeText(challenge, "grant1")), true);
  assert.equal(await verified(key, req.sig, resumeText(challenge, "grant2")), false);
});

test("frames arrive in any pieces; too long ones and nonsense are refused", () => {
  const two = Buffer.concat([frame({ op: "ok" }), frame({ op: "refused", code: "denied" })]);
  const r = new FrameReader();
  const got = [...two].flatMap((b) => r.push(Buffer.from([b])));
  assert.deepEqual(got.map((g) => JSON.parse(g)), [{ v: 1, op: "ok" }, { v: 1, op: "refused", code: "denied" }]);
  assert.throws(() => new FrameReader().push(Buffer.from([0xff, 0xff, 0xff, 0x7f])));
  for (const bad of ["", "{", "null", "[]", '{"v":2,"op":"pair","commit":"x"}', '{"v":1,"op":"pair","commit":"short"}', '{"v":1,"op":"unlock"}', '{"v":1,"op":"quit"}']) assert.equal(parseBridgeRequest(bad), null, bad);
  const ok = { op: "unlock", browser: "b", server: "https://x", userId: "u", eph: randomBytes(65).toString("base64url"), sig: randomBytes(64).toString("base64url") };
  assert.ok(wire(ok));
  assert.equal(wire({ ...ok, server: "https://x\nevil" }), null, "nothing that could change what's signed or shown");
  assert.equal(wire({ ...ok, userId: "../u" }), null);
});

test("the host manifest names only our extensions, and the relay only the socket", () => {
  const id = "abcdefghijklmnopabcdefghijklmnop";
  assert.ok(isExtensionId(id));
  for (const bad of ["*", "", "abcdefghijklmnopabcdefghijklmnoz", `${id}a`]) assert.equal(isExtensionId(bad), false);
  assert.equal(hostManifest("chromium", "/x/relay", []), null, "no manifest without an extension id");
  assert.deepEqual(JSON.parse(hostManifest("chromium", "/x/relay", [id])!), { name: HOST_NAME, description: "OpenPassword desktop app", path: "/x/relay", type: "stdio", allowed_origins: [`chrome-extension://${id}/`] });
  assert.deepEqual(JSON.parse(hostManifest("firefox", "/x/relay", [])!).allowed_extensions, ["openpassword@extension.self-hosted"]);
  assert.match(relayScript("darwin", "/Users/o'hara/.openpassword/browser.sock", "/app"), /^#!\/bin\/sh\n#.*\nexec \/usr\/bin\/nc -U '\/Users\/o'\\''hara\/\.openpassword\/browser\.sock'\n$/);
  assert.match(relayScript("linux", "/home/a/s.sock", "/opt/OpenPassword/openpassword"), /exec '\/opt\/OpenPassword\/openpassword' --browser-relay '\/home\/a\/s\.sock'/);
  for (const name of ["Google Chrome", "Chromium", "Microsoft Edge", "Brave", "Vivaldi", "Arc", "Opera", "Firefox", "Zen"]) assert.ok(browserPlaces("darwin").some((p) => p.name === name), name);
  for (const [name, folder] of [["Firefox", ".config/mozilla/firefox"], ["Zen", ".config/zen"]]) {
    const p = browserPlaces("linux").find((x) => x.name === name);
    assert.equal(p?.hosts, ".mozilla/native-messaging-hosts");
    assert.ok(p.otherFolders?.includes(folder), "newer versions keep their profiles there");
  }
  assert.deepEqual(browserPlaces("win32"), []);
});

test("a connected browser is recognised by who signed it, else by its file", () => {
  const signed = { exe: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", team: "EQHXZ8M8AV" };
  assert.ok(sameProgram(signed, { exe: "/Users/me/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", team: "EQHXZ8M8AV" }));
  assert.ok(!sameProgram(signed, { exe: signed.exe, team: null }), "the same place, no longer signed");
  assert.ok(!sameProgram(signed, { exe: signed.exe, team: "AAAAAAAAAA" }));
  // updated while it runs: macOS can only vouch for the app that's in its place now
  const updated = { exe: "/Applications/Google Chrome.app/Contents/Frameworks/x/Google Chrome", team: null, updatedTeam: "EQHXZ8M8AV" };
  assert.ok(sameProgram(signed, updated));
  assert.ok(!sameProgram(signed, { ...updated, updatedTeam: "AAAAAAAAAA" }), "someone else's app is there now");
  assert.ok(!sameProgram(signed, { ...updated, exe: "/tmp/Google Chrome.app/Contents/MacOS/Google Chrome" }), "not the app that was approved");
  assert.ok(!sameProgram({ exe: updated.exe, team: null }, updated));
  assert.ok(sameProgram({ exe: "/snap/chromium/2900/usr/lib/chrome", team: null }, { exe: "/snap/chromium/2911/usr/lib/chrome", team: null }));
  assert.ok(!sameProgram({ exe: "/usr/bin/chromium", team: null }, { exe: "/tmp/chromium", team: null }));
});

test("the stored list of browsers holds public keys only, and is checked", async () => {
  const { key } = (await startPairing(await newBrowserKey())).reveal;
  const good = { id: browserId(key), key, name: "Chrome", exe: "/x", team: null, at: 1 };
  assert.deepEqual(readBrowsers({ browsers: [good, { ...good, id: "else" }, { ...good, key: "AAAA" }, null, 3] }), [good]);
  assert.deepEqual(readBrowsers(null), []);
});
