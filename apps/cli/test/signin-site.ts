/**
 * A mock website with sign-in pages, for test/signin.e2e.ts:
 *
 *   /one-step     a classic form (username + password) posted to the server, which redirects to /welcome
 *   /two-step     a single-page app: email → password → one-time code, sent with fetch, no navigation; the
 *                 app keeps what was typed from input events, like a framework would
 *   /sso          a username form whose next step is on another host (127.0.0.1 instead of localhost)
 *   /signup       a form for a new password, which must not be filled
 *
 * It records every credential it receives, to check what the browser actually sent.
 */
import http from "node:http";
import type { AddressInfo } from "node:net";

export interface Account {
  username: string;
  password: string;
  /** checks a one-time code; absent: no code asked */
  otp?: (code: string) => Promise<boolean>;
}

export interface Received {
  page: string;
  username?: string;
  password?: string;
  otp?: string;
}

const page = (title: string, body: string) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`;
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const oneStep = (error = "") =>
  page(
    "Sign in",
    `<h1>Sign in</h1>${error ? `<p role="alert">${esc(error)}</p>` : ""}
<form method="post" action="/one-step">
  <label for="login">Username or email</label> <input id="login" name="login" type="text" autocomplete="username">
  <label for="password">Password</label> <input id="password" name="password" type="password" autocomplete="current-password">
  <a href="/forgot">Forgot password?</a>
  <button type="button" onclick="location.href='/signup'">Create account</button>
  <button type="submit">Sign in</button>
</form>`,
  );

const twoStep = page(
  "Two-step sign in",
  `<main id="app"></main>
<script>
const app = document.getElementById("app");
const state = { email: "", password: "", code: "" };
function bind(input, key) { input.addEventListener("input", (e) => (state[key] = e.target.value)); }
function emailStep() {
  app.innerHTML = '<h1>Sign in</h1><form id="f"><label>Email <input id="email" type="email" autocomplete="username"></label><button type="submit">Next</button></form>';
  bind(document.getElementById("email"), "email");
  document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); if (state.email) setTimeout(passwordStep, 300); });
}
function passwordStep(error) {
  app.innerHTML = '<h1>Welcome back</h1><p id="who"></p>' + (error ? '<p role="alert">' + error + '</p>' : '') +
    '<form id="f"><label>Password <input id="password" type="password" autocomplete="current-password"></label><button type="submit">Sign in</button></form>';
  document.getElementById("who").textContent = state.email;
  state.password = "";
  bind(document.getElementById("password"), "password");
  document.getElementById("f").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await fetch("/api/two-step/password", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: state.email, password: state.password }) });
    const j = await r.json();
    if (!j.ok) return passwordStep("Wrong password");
    if (j.otp) codeStep(); else done();
  });
}
function codeStep() {
  app.innerHTML = '<h1>Two-factor authentication</h1><form id="f"><label>Authentication code <input id="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></label><button type="submit">Verify</button></form>';
  bind(document.getElementById("code"), "code");
  document.getElementById("f").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await fetch("/api/two-step/otp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: state.email, code: state.code }) });
    if ((await r.json()).ok) done(); else codeStep();
  });
}
function done() { app.innerHTML = '<h1 id="welcome">Welcome, ' + state.email.replace(/</g, "") + '</h1><p>Dashboard</p>'; }
emailStep();
</script>`,
);

const ssoStart = page(
  "SSO",
  `<h1>Sign in</h1><form method="post" action="/sso"><label>Email <input name="email" type="email" autocomplete="username"></label><button type="submit">Continue</button></form>`,
);
const signup = page(
  "Create account",
  `<h1>Create account</h1><form method="post" action="/signup"><label>Email <input name="email" type="email" autocomplete="username"></label>
<label>Password <input name="password" type="password" autocomplete="new-password"></label><label>Again <input name="again" type="password" autocomplete="new-password"></label><button type="submit">Create account</button></form>`,
);
const ssoPassword = page("Identity provider", `<h1>Password</h1><form method="post" action="/sso-password"><input name="password" type="password"><button type="submit">Sign in</button></form>`);

async function body(req: http.IncomingMessage): Promise<string> {
  let s = "";
  for await (const c of req) s += c;
  return s;
}

export async function startSite(accounts: Account[]) {
  const received: Received[] = [];
  const find = (u?: string) => accounts.find((a) => a.username === u);
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const html = (s: string, status = 200, headers: Record<string, string> = {}) => res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...headers }).end(s);
    const json = (o: unknown) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(o));
    try {
      if (req.method === "GET" && url.pathname === "/one-step") return html(oneStep());
      if (req.method === "POST" && url.pathname === "/one-step") {
        const f = new URLSearchParams(await body(req));
        const r: Received = { page: "one-step", username: f.get("login") ?? undefined, password: f.get("password") ?? undefined };
        received.push(r);
        const a = find(r.username);
        if (!a || a.password !== r.password) return html(oneStep("Wrong username or password"));
        return res.writeHead(303, { location: "/welcome", "set-cookie": `user=${encodeURIComponent(a.username)}; Path=/; HttpOnly` }).end();
      }
      if (req.method === "GET" && url.pathname === "/welcome") {
        const user = decodeURIComponent(/user=([^;]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "");
        return html(page("Welcome", `<h1 id="welcome">Welcome, ${esc(user)}</h1>`));
      }
      if (req.method === "GET" && url.pathname === "/two-step") return html(twoStep);
      if (req.method === "POST" && url.pathname === "/api/two-step/password") {
        const j = JSON.parse(await body(req)) as { email: string; password: string };
        received.push({ page: "two-step", username: j.email, password: j.password });
        const a = find(j.email);
        return json({ ok: !!a && a.password === j.password, otp: !!a?.otp });
      }
      if (req.method === "POST" && url.pathname === "/api/two-step/otp") {
        const j = JSON.parse(await body(req)) as { email: string; code: string };
        received.push({ page: "two-step-otp", username: j.email, otp: j.code });
        const a = find(j.email);
        return json({ ok: !!a?.otp && (await a.otp(j.code)) });
      }
      if (req.method === "GET" && url.pathname === "/sso") return html(ssoStart);
      if (req.method === "POST" && url.pathname === "/sso") {
        const f = new URLSearchParams(await body(req));
        received.push({ page: "sso", username: f.get("email") ?? undefined });
        const port = (server.address() as AddressInfo).port;
        return res.writeHead(303, { location: `http://127.0.0.1:${port}/sso-password` }).end();
      }
      if (req.method === "GET" && url.pathname === "/sso-password") return html(ssoPassword);
      if (req.method === "GET" && url.pathname === "/signup") return html(signup);
      if (req.method === "POST" && url.pathname === "/sso-password") {
        received.push({ page: "sso-password", password: new URLSearchParams(await body(req)).get("password") ?? undefined });
        return html(page("Signed in", "<h1>Signed in</h1>"));
      }
      if (url.pathname === "/favicon.ico") return res.writeHead(404).end();
      html(page("Home", "<h1>Home</h1>"));
    } catch (e) {
      res.writeHead(500).end(String(e));
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    received,
    close: () => new Promise<void>((r) => (server.closeAllConnections(), server.close(() => r()))),
  };
}
