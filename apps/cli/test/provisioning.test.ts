import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { afterEach, beforeEach, test } from "node:test";
import { toCliError } from "../src/errors.ts";
import { GoogleDirectory, parseGoogleKey, type Directory } from "../src/provisioning/google.ts";
import { backoff } from "../src/provisioning/http.ts";
import type { ScimState, ScimUser } from "../src/provisioning/scim.ts";
import { checkSuspensions, makePlan, pickGroups, type Scope } from "../src/provisioning/sync.ts";
import { GoogleMock } from "./google-mock.ts";

backoff.ms = 1;
let google: GoogleMock;
beforeEach(async () => {
  google = await new GoogleMock().start();
  process.env.OPENPASSWORD_TEST_GOOGLE_URL = google.url;
  google.users = [1, 2, 3, 4, 5].map((n) => ({ id: `u${n}`, primaryEmail: `P${n}@corp.example`, name: { fullName: `Person ${n}` }, ...(n === 4 ? { suspended: true } : n === 5 ? { archived: true } : {}) }));
  google.groups = [
    { id: "g1", email: "eng@corp.example", name: "Engineering", aliases: ["dev@corp.example"], members: [{ id: "u1", type: "USER" }, { id: "u4", type: "USER" }, { id: "g2", type: "GROUP" }, { id: "out", type: "USER" }] },
    { id: "g2", email: "ops@corp.example", name: "Ops", members: [{ id: "u2", type: "USER" }] },
    { id: "g3", email: "all@corp.example", name: "Everyone", members: [{ id: "customer", type: "CUSTOMER" }] },
  ];
});
afterEach(() => {
  google.stop();
  delete process.env.OPENPASSWORD_TEST_GOOGLE_URL;
});

const client = (admin = google.admin) => new GoogleDirectory(parseGoogleKey(google.keyFile), admin);
const scope = (s: Partial<Scope> = {}): Scope => ({ groups: [], allGroups: false, allUsers: false, takeOver: [], ...s });
const readWith = (s: Scope) => client().read((g) => pickGroups(s, g));
const code = (c: string) => (e: unknown) => toCliError(e)?.code === c;

test("reads every page of users, groups and members", async () => {
  const d = await readWith(scope({ allGroups: true }));
  assert.equal(d.users.size, 5);
  assert.deepEqual(d.users.get("u1"), { id: "u1", email: "p1@corp.example", name: "Person 1", active: true });
  assert.deepEqual([...d.users.values()].filter((u) => !u.active).map((u) => u.id), ["u4", "u5"]);
  assert.deepEqual(d.groups.map((g) => [g.name, [...g.members]]), [["Engineering", ["u1", "u4"]], ["Ops", ["u2"]], ["Everyone", ["u1", "u2", "u3", "u4", "u5"]]]);
  assert.equal(d.external, 1);
});

test("groups by email, alias, id or name; an unknown one is an error", async () => {
  for (const q of ["eng@corp.example", "DEV@corp.example", "g1", "engineering"]) assert.deepEqual((await readWith(scope({ groups: [q] }))).groups.map((g) => g.id), ["g1"], q);
  await assert.rejects(readWith(scope({ groups: ["nope@corp.example"] })), code("not_found"));
  google.groups[1].name = "Engineering";
  await assert.rejects(readWith(scope({ groups: ["Engineering"] })), code("usage"));
});

test("busy answers are tried again; other errors and refusals throw, without secrets", async () => {
  google.faults = [
    { path: /users/, status: 503 },
    { path: /users/, status: 403, body: { error: { errors: [{ reason: "userRateLimitExceeded" }], message: "slow down" } } },
    { path: /members/, status: 500 },
  ];
  assert.equal((await readWith(scope({ allGroups: true }))).users.size, 5);
  google.faults = [{ path: /members/, status: 404 }];
  await assert.rejects(readWith(scope({ allGroups: true })), code("http_404"));
  google.faults = [{ path: /users/, status: 403, body: { error: { message: "Not Authorized to access this resource/api" } } }];
  await assert.rejects(readWith(scope({ allUsers: true })), code("http_403"));
  const refused = await client("someone@corp.example").read(() => []).catch((e: unknown) => toCliError(e)!);
  assert.ok(refused instanceof Error && /invalid_grant/.test(refused.message));
  assert.ok(!JSON.stringify({ ...refused, m: refused.message, h: refused.hint }).includes("PRIVATE KEY"));
  google.users = [];
  await assert.rejects(readWith(scope({ allUsers: true })), /no users/);
});

test("the test address must be on this computer", () => {
  for (const bad of ["https://evil.example", "http://evil.example", "http://127.0.0.1.evil.example", "http://x@127.0.0.1", "nonsense"]) {
    process.env.OPENPASSWORD_TEST_GOOGLE_URL = bad;
    assert.throws(() => client(), code("usage"), bad);
  }
});

test("key files: refused without quoting them", () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" });
  for (const bad of ["SECRETVALUE", '{"type":"authorized_user","refresh_token":"SECRETVALUE"}', '{"type":"service_account","client_email":"a@b","private_key":"SECRETVALUE"}', JSON.stringify({ type: "service_account", client_email: "a@b", private_key: ec })]) {
    assert.throws(() => parseGoogleKey(bad), (e: unknown) => code("usage")(e) && !(e as Error).message.includes("SECRETVALUE"));
  }
});

// ───────────────────────────── the plan ─────────────────────────────

const directory = (users: [string, boolean?][], groups: Record<string, string[]> = {}): Directory => ({
  users: new Map(users.map(([id, active = true]) => [id, { id, email: `${id}@corp.example`, name: `Name ${id}`, active }])),
  groupIds: new Set(Object.keys(groups)),
  groups: Object.entries(groups).map(([id, m]) => ({ id, email: `${id}@corp.example`, name: `Group ${id}`, aliases: [], members: new Set(m) })),
  external: 0,
});
const person = (id: string, o: Partial<ScimUser> = {}): ScimUser => ({ id: `s-${id}`, email: `${id}@corp.example`, name: `Name ${id}`, externalId: `google:${id}`, active: true, guest: false, ...o });
const scim = (users: ScimUser[], groups: ScimState["groups"] = []): ScimState => ({ users, groups });
const people = (p: ReturnType<typeof makePlan>) => p.people.map((x) => `${x.action} ${x.googleId}`).sort();

test("plan: invite, suspend and reactivate; nobody the sync doesn't manage is suspended", () => {
  const dir = directory([["a"], ["b", false], ["c"], ["d"], ["new"], ["off", false]]);
  const state = scim([person("a"), person("b"), person("gone"), person("c", { active: false, externalId: "google-suspended:c" }), person("d", { active: false }), person("byhand", { externalId: "" }), person("okta", { externalId: "00u1" })]);
  const p = makePlan(dir, state, scope({ allUsers: true }));
  assert.deepEqual(people(p), ["invite new", "reactivate c", "suspend b", "suspend gone"]);
  assert.equal(p.people.find((x) => x.googleId === "b")!.externalId, "google-suspended:b");
  assert.equal(p.managed, 3);
  assert.deepEqual(makePlan(directory([["byhand", false], ["x"]]), state, scope({ allUsers: true })).skipped.map((s) => s.who), ["byhand@corp.example"], "still active, and said so");
  assert.deepEqual(p.skipped.map((s) => s.who), ["d@corp.example"], "suspended by an administrator: stays so");
});

test("plan: adopts someone by address, but not another provider's person or an earlier holder of the address", () => {
  const dir = directory([["a"], ["b"], ["c"], ["d"]]);
  const state = scim([person("a", { externalId: "", name: "Old" }), person("b", { externalId: "00u1" }), person("c", { externalId: "google-suspended:previous", active: false }), person("d", { externalId: "d" })]);
  const p = makePlan(dir, state, scope({ allUsers: true }));
  assert.deepEqual(people(p), ["update a", "update d"]);
  assert.deepEqual(p.people[0], { action: "update", email: "a@corp.example", googleId: "a", id: "s-a", name: "Name a", externalId: "google:a" });
  assert.deepEqual(p.skipped.map((s) => s.who), ["b@corp.example", "c@corp.example"]);
  assert.deepEqual(people(makePlan(dir, state, scope({ allUsers: true, takeOver: ["B@corp.example", "c@corp.example"] }))), ["reactivate c", "update a", "update b", "update d"]);
});

test("plan: groups are created, adopted, renamed and changed; a deleted one is emptied, an unselected one left alone", () => {
  const dir = directory([["a"], ["b"], ["new"], ["s", false]], { one: ["a", "new", "s"], two: ["a", "b"], three: ["b"] });
  dir.groupIds.add("unselected");
  const state = scim(
    [person("a"), person("b"), person("s"), person("g", { guest: true })],
    [
      { id: "G1", name: "Old name", externalId: "google:one", members: ["s-b", "s-s"] },
      { id: "G2", name: "group TWO", externalId: "", members: [] },
      { id: "G4", name: "Deleted", externalId: "google:deleted", members: ["s-a"] },
      { id: "G5", name: "Unselected", externalId: "google:unselected", members: ["s-a"] },
      { id: "G6", name: "Someone else's", externalId: "okta", members: ["s-a"] },
    ],
  );
  const p = makePlan(dir, state, scope({ allGroups: true }));
  const g = Object.fromEntries(p.groups.map((x) => [x.googleId, x]));
  assert.deepEqual(Object.keys(g).sort(), ["deleted", "one", "three", "two"]);
  assert.deepEqual([g.one.rename, g.one.add, g.one.remove], ["Group one", ["a", "new"], ["s-b"]], "someone suspended keeps the group");
  assert.deepEqual([g.two.id, g.two.externalId, g.two.rename, g.two.add], ["G2", "google:two", "Group two", ["a", "b"]]);
  assert.deepEqual([g.three.action, g.three.add], ["create", ["b"]]);
  assert.deepEqual([g.deleted.add, g.deleted.remove], [[], ["s-a"]]);
  assert.deepEqual(p.skipped.map((s) => s.who), ["Unselected"]);
});

test("plan: guests aren't put in groups; nothing to do gives an empty plan", () => {
  const p = makePlan(directory([["a"], ["b"]], { one: ["a", "b"] }), scim([person("a", { guest: true }), person("b")], [{ id: "G1", name: "Group one", externalId: "google:one", members: ["s-b"] }]), scope({ allGroups: true }));
  assert.deepEqual([p.people, p.groups], [[], []]);
  assert.match(p.skipped[0].reason, /guest/);
});

test("the suspension limit", () => {
  const plan = (leaving: number, total: number) => makePlan(directory([["x"], ...Array.from({ length: total - leaving }, (_, i): [string] => [`u${i + leaving}`])]), scim(Array.from({ length: total }, (_, i) => person(`u${i}`))), scope({ allUsers: true }));
  checkSuspensions(plan(0, 5), 0);
  checkSuspensions(plan(1, 5), 20);
  assert.throws(() => checkSuspensions(plan(2, 5), 20), (e: unknown) => code("too_many_suspensions")(e) && /2 of 5/.test((e as Error).message));
  assert.throws(() => checkSuspensions(plan(1, 5), 0), code("too_many_suspensions"));
  checkSuspensions(plan(5, 5), 100);
});
