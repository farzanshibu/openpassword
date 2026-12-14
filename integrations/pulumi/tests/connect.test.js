// Unit tests of the built helpers: a fake Connect server, and Pulumi's own secret tracking.
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const pulumi = require("@pulumi/pulumi");
const connect = require("../dist/connect");
const opw = require("../dist/index");

const TOKEN = "opwc_unit_token";
const SECRET = "very-secret-value-123";
let replies = [];
let seen = [];
const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    seen.push({ url: req.url, method: req.method, auth: req.headers.authorization, body });
    const [status, payload, headers = {}] = replies.shift();
    res.writeHead(status, headers);
    res.end(typeof payload === "string" ? payload : JSON.stringify(payload));
  });
});
let url;
test.before(async () => {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${server.address().port}`;
  delete process.env.OPENPASSWORD_CONNECT_TOKEN;
  delete process.env.OPENPASSWORD_CONNECT_URL;
});
test.after(() => server.close());
test.beforeEach(() => ((replies = []), (seen = [])));

const value = (output) => new Promise((resolve) => output.apply(resolve));
const clean = (e) => {
  const all = `${e.message}\n${e.stack}\n${JSON.stringify(e)}`;
  assert.ok(!all.includes(SECRET) && !all.includes(TOKEN), all);
  return true;
};

test("values are Pulumi secrets", async () => {
  replies.push([200, { value: SECRET }]);
  const out = opw.secret("opw://v/i/f", { url, token: TOKEN });
  assert.equal(await pulumi.isSecret(out), true);
  assert.equal(await value(out), SECRET);
  assert.equal(seen[0].auth, `Bearer ${TOKEN}`);
  assert.equal(seen[0].url, "/v1/secrets?ref=opw%3A%2F%2Fv%2Fi%2Ff");

  replies.push([200, { values: { A: SECRET } }]);
  const many = opw.secrets({ A: "opw://v/i/f" }, { url, token: pulumi.secret(TOKEN) });
  assert.equal(await pulumi.isSecret(many), true);
  assert.equal(await pulumi.isSecret(many.A), true);
  assert.deepEqual(await value(many), { A: SECRET });

  replies.push([200, { values: { B: SECRET } }]);
  const env = opw.environment("my env/x", { url, token: TOKEN, vault: "A&B" });
  assert.equal(await pulumi.isSecret(env), true);
  assert.deepEqual(await value(env), { B: SECRET });
  assert.equal(seen[2].url, "/v1/environments/my%20env%2Fx?vault=A%26B");
});

test("errors carry the server's message, never tokens or bodies", async () => {
  replies.push([404, { error: { code: "not_found", message: `No item "x" ${TOKEN}` } }]);
  await assert.rejects(connect.readSecret("opw://v/x/f", { url, token: TOKEN }), (e) => e.status === 404 && e.code === "not_found" && clean(e));
  replies.push([200, `{"value":"${SECRET}`]);
  await assert.rejects(connect.readSecret("opw://v/x/f", { url, token: TOKEN }), (e) => e.code === "invalid_response" && clean(e));
  replies.push([200, { unexpected: SECRET }]);
  await assert.rejects(connect.readSecret("opw://v/x/f", { url, token: TOKEN }), clean);
  await assert.rejects(connect.readSecret("opw://v/x/f", { url: "http://127.0.0.1:1", token: TOKEN }), (e) => e.code === "unreachable" && clean(e));
});

test("redirects aren't followed", async () => {
  replies.push([302, "", { location: `${url}/elsewhere` }]);
  await assert.rejects(connect.readSecret("opw://v/x/f", { url, token: TOKEN }), (e) => e.status === 302);
  assert.equal(seen.length, 1);
});

test("bad input is refused without echoing it, before anything is sent", async () => {
  await assert.rejects(connect.readSecret(SECRET, { url, token: TOKEN }), clean);
  await assert.rejects(connect.readSecret("opw://v/i/f", { url, token: `${SECRET}\r\nx: y` }), clean);
  await assert.rejects(connect.readSecret("opw://v/i/f", { url }), /No Connect access token/);
  await assert.rejects(connect.readSecret("opw://v/i/f", { url: "http://connect.example.com", token: TOKEN }), /plain HTTP/);
  await assert.rejects(connect.readSecret("opw://v/i/f", { url: `https://u:${SECRET}@h`, token: TOKEN }), clean);
  assert.equal(seen.length, 0);
});
