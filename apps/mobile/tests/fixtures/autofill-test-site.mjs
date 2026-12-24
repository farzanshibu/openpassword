// A tiny relying party for testing autofill and passkeys on a simulator / emulator.
//
//   node tests/fixtures/autofill-test-site.mjs            # http://localhost:3450
//   adb reverse tcp:3450 tcp:3450                         # Android emulator → host
//
// Pages: /.well-known/assetlinks.json   the contents of $ASSETLINKS_FILE (Digital Asset Links tests)
//        /            login form (username + password, autocomplete attributes)
//        /signup      new-account form (new-password) → triggers save prompts
//        /card        credit-card form
//        /address     address form
//        /passkey     WebAuthn: register a passkey, then sign in with it. The server parses the attestation
//                     (CBOR, "none"), stores the COSE public key and verifies every assertion signature itself.
// Everything submitted is echoed back on the result page so a test can read it.
import { createServer } from "node:http";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";

const PORT = Number(process.env.PORT ?? 3450);
const creds = new Map(); // credentialId (b64url) -> { jwk, user, rpId }
const challenges = new Set();
const b64url = (b) => Buffer.from(b).toString("base64url");

function cbor(buf) {
  let p = 0;
  const read = () => {
    const ib = buf[p++];
    const major = ib >> 5;
    let n = ib & 31;
    if (n === 24) n = buf[p++];
    else if (n === 25) { n = buf.readUInt16BE(p); p += 2; }
    else if (n === 26) { n = buf.readUInt32BE(p); p += 4; }
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: { const v = buf.subarray(p, p + n); p += n; return v; }
      case 3: { const v = buf.subarray(p, p + n).toString("utf8"); p += n; return v; }
      case 4: return Array.from({ length: n }, read);
      case 5: { const m = new Map(); for (let i = 0; i < n; i++) { const k = read(); m.set(k, read()); } return m; }
      case 7: return n === 21 ? true : n === 20 ? false : null;
    }
    throw new Error("cbor: unsupported");
  };
  const v = read();
  return { v, end: p };
}

function parseAuthData(ad) {
  const flags = ad[32];
  const out = { rpIdHash: ad.subarray(0, 32), flags, signCount: ad.readUInt32BE(33) };
  if (flags & 0x40) {
    out.aaguid = ad.subarray(37, 53).toString("hex");
    const len = ad.readUInt16BE(53);
    out.credentialId = ad.subarray(55, 55 + len);
    const { v } = cbor(ad.subarray(55 + len));
    out.cose = v;
  }
  return out;
}

const page = (title, body) => `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title><style>body{font:17px system-ui;margin:24px;max-width:480px}input,button{font:inherit;padding:10px;margin:6px 0;width:100%;box-sizing:border-box}
pre{white-space:pre-wrap;background:#eee;padding:10px}a{margin-right:12px}</style></head><body><h1>${title}</h1>
<nav><a href="/">Login</a><a href="/signup">Sign up</a><a href="/otp">Code</a><a href="/card">Card</a><a href="/address">Address</a><a href="/passkey">Passkey</a></nav>${body}</body></html>`;

const forms = {
  "/": page("Test login", `<form method="post" action="/result"><input type="hidden" name="form" value="login">
<label>Username<input name="username" id="username" autocomplete="username"></label>
<label>Password<input name="password" id="password" type="password" autocomplete="current-password"></label>
<button id="signin">Sign in</button></form>`),
  "/signup": page("Create account", `<form method="post" action="/result"><input type="hidden" name="form" value="signup">
<label>Email<input name="email" id="email" type="email" autocomplete="username"></label>
<label>New password<input name="password" id="new-password" type="password" autocomplete="new-password"></label>
<button id="create">Create account</button></form>`),
  "/otp": page("Two-step verification", `<form method="post" action="/result"><input type="hidden" name="form" value="otp">
<label>Verification code<input name="code" id="code" autocomplete="one-time-code" inputmode="numeric"></label>
<button id="verify">Verify</button></form>`),
  "/card": page("Checkout", `<form method="post" action="/result"><input type="hidden" name="form" value="card">
<label>Name on card<input name="ccname" autocomplete="cc-name"></label>
<label>Card number<input name="cardnumber" autocomplete="cc-number" inputmode="numeric"></label>
<label>Expiry (MM/YY)<input name="exp" autocomplete="cc-exp"></label>
<label>CVC<input name="cvc" autocomplete="cc-csc" inputmode="numeric"></label>
<button id="pay">Pay</button></form>`),
  "/address": page("Shipping address", `<form method="post" action="/result"><input type="hidden" name="form" value="address">
<label>Full name<input name="name" autocomplete="name"></label>
<label>Email<input name="email" type="email" autocomplete="email"></label>
<label>Phone<input name="tel" type="tel" autocomplete="tel"></label>
<label>Street<input name="street" autocomplete="address-line1"></label>
<label>City<input name="city" autocomplete="address-level2"></label>
<label>ZIP<input name="zip" autocomplete="postal-code"></label>
<button id="ship">Ship here</button></form>`),
  "/passkey": page("Passkey test", `<label>Username<input id="user" value="pk-tester" autocomplete="username webauthn"></label>
<button id="register">Create a passkey</button><button id="login">Sign in with a passkey</button><pre id="out">ready</pre>
<script>
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
const out = document.getElementById("out");
// the PRF extension: passkeyPrf(hmac, { first: "b3B3LXByZi10ZXN0" }) in packages/core must give the same
const prf = { eval: { first: new TextEncoder().encode("opw-prf-test") } };
const prfLine = (c) => { const p = c.getClientExtensionResults().prf; return "\\nprf: " + (p?.results?.first ? b64u(p.results.first) : JSON.stringify(p ?? null)); };
const show = (s) => { out.textContent = s; document.title = s.split("\\n")[0]; };
document.getElementById("register").onclick = async () => {
  try {
    const o = await (await fetch("/webauthn/options")).json();
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { id: location.hostname, name: "OpenPassword Test Site" },
      user: { id: new TextEncoder().encode(document.getElementById("user").value), name: document.getElementById("user").value, displayName: "Passkey Tester" },
      challenge: unb64u(o.challenge), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" }, attestation: "none", extensions: { prf } } });
    const r = await fetch("/webauthn/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({
      id: cred.id, clientDataJSON: b64u(cred.response.clientDataJSON), attestationObject: b64u(cred.response.attestationObject) }) });
    show((await r.text()) + prfLine(cred));
  } catch (e) { show("REGISTER ERROR " + e.name + ": " + e.message); }
};
document.getElementById("login").onclick = async () => {
  try {
    const o = await (await fetch("/webauthn/options")).json();
    const allowCredentials = (o.allow || []).map((id) => ({ type: "public-key", id: unb64u(id) }));
    const a = await navigator.credentials.get({ publicKey: { challenge: unb64u(o.challenge), rpId: location.hostname, userVerification: "required", allowCredentials, extensions: { prf } } });
    const r = await fetch("/webauthn/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({
      id: a.id, clientDataJSON: b64u(a.response.clientDataJSON), authenticatorData: b64u(a.response.authenticatorData),
      signature: b64u(a.response.signature), userHandle: a.response.userHandle ? b64u(a.response.userHandle) : null }) });
    show((await r.text()) + prfLine(a));
  } catch (e) { show("LOGIN ERROR " + e.name + ": " + e.message); }
};
</script>`),
};

async function body(req) {
  let s = "";
  for await (const c of req) s += c;
  return s;
}

createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  try {
    if (url.pathname === "/.well-known/assetlinks.json") {
      // Digital Asset Links for the DAL test app (tests/fixtures/android-dal-app): ASSETLINKS_FILE, read per request
      const file = process.env.ASSETLINKS_FILE;
      let body = "[]";
      try {
        if (file) body = (await import("node:fs")).readFileSync(file, "utf8");
      } catch {
        body = "[]";
      }
      console.log("[assetlinks]", body.replace(/\s+/g, " ").slice(0, 160));
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(body);
    }
    if (req.method === "GET" && forms[url.pathname]) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(forms[url.pathname]);
    }
    if (req.method === "POST" && url.pathname === "/result") {
      const data = Object.fromEntries(new URLSearchParams(await body(req)));
      console.log("[form]", JSON.stringify(data));
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(page("Submitted", `<pre id="result">${Object.entries(data).map(([k, v]) => `${k}=${k.includes("pass") || k === "cvc" ? "•".repeat(v.length) + " (" + v.length + ")" : v}`).join("\n")}</pre>`));
    }
    if (url.pathname === "/webauthn/options") {
      const c = b64url(randomBytes(32));
      challenges.add(c);
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ challenge: c, allow: [...creds.keys()] }));
    }
    if (req.method === "POST" && url.pathname === "/webauthn/register") {
      const b = JSON.parse(await body(req));
      const cd = JSON.parse(Buffer.from(b.clientDataJSON, "base64url").toString());
      if (cd.type !== "webauthn.create" || !challenges.delete(cd.challenge)) throw new Error("bad clientData " + JSON.stringify(cd));
      const att = cbor(Buffer.from(b.attestationObject, "base64url")).v;
      const ad = parseAuthData(att.get("authData"));
      const host = url.hostname;
      if (!ad.rpIdHash.equals(createHash("sha256").update(host).digest())) throw new Error("rpIdHash mismatch");
      const cose = ad.cose;
      const jwk = { kty: "EC", crv: "P-256", x: b64url(cose.get(-2)), y: b64url(cose.get(-3)) };
      creds.set(b64url(ad.credentialId), { jwk, rpId: host });
      const msg = `REGISTERED OK\ncredential ${b64url(ad.credentialId)}\naaguid ${ad.aaguid}\nflags 0x${ad.flags.toString(16)} fmt=${att.get("fmt")}\norigin ${cd.origin}`;
      console.log("[webauthn]", msg.replace(/\n/g, " | "));
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end(msg);
    }
    if (req.method === "POST" && url.pathname === "/webauthn/login") {
      const b = JSON.parse(await body(req));
      const c = creds.get(b.id);
      if (!c) throw new Error("unknown credential " + b.id);
      const cdRaw = Buffer.from(b.clientDataJSON, "base64url");
      const cd = JSON.parse(cdRaw.toString());
      if (cd.type !== "webauthn.get" || !challenges.delete(cd.challenge)) throw new Error("bad clientData");
      const ad = Buffer.from(b.authenticatorData, "base64url");
      const signed = Buffer.concat([ad, createHash("sha256").update(cdRaw).digest()]);
      const ok = verify("sha256", signed, createPublicKey({ key: c.jwk, format: "jwk" }), Buffer.from(b.signature, "base64url"));
      const msg = `${ok ? "SIGNED IN OK" : "SIGNATURE INVALID"}\ncredential ${b.id}\nuser ${b.userHandle ? Buffer.from(b.userHandle, "base64url").toString() : "?"}\nflags 0x${ad[32].toString(16)}\norigin ${cd.origin}`;
      console.log("[webauthn]", msg.replace(/\n/g, " | "));
      res.writeHead(ok ? 200 : 400, { "content-type": "text/plain" });
      return res.end(msg);
    }
    res.writeHead(404);
    res.end("not found");
  } catch (e) {
    console.log("[error]", e.message);
    res.writeHead(400, { "content-type": "text/plain" });
    res.end("ERROR " + e.message);
  }
}).listen(PORT, "127.0.0.1", () => console.log(`autofill test site on http://localhost:${PORT}`));
