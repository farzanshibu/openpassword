import assert from "node:assert/strict";
import { test } from "node:test";
import { fromB64, toB64Url } from "@openpassword/core";
import { PrfError, extensionResults, prfOptions } from "./prf.ts";

const b64 = (b: BufferSource) => toB64Url(b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength));
const one = new Uint8Array([1, 2, 3]);
const read = (prf: unknown, allow: string[] | null = null) => prfOptions(prf, allow, b64);
const rejects = (name: string, prf: unknown, allow: string[] | null = null) => assert.throws(() => read(prf, allow), (e) => e instanceof PrfError && e.name === name, `${name}: ${JSON.stringify(prf)}`);

test("PRF inputs: buffers and views become base64url, nothing asked stays nothing", () => {
  assert.equal(read(undefined), undefined);
  assert.deepEqual(read({}), {});
  assert.deepEqual(read({ eval: { first: one } }), { eval: { first: "AQID" } });
  assert.deepEqual(read({ eval: { first: new Uint8Array([9, 1, 2, 3, 9]).subarray(1, 4), second: new ArrayBuffer(0) } }), { eval: { first: "AQID", second: "" } });
  const byId = read({ evalByCredential: { AAAA: { first: one } } }, ["AAAA", "BBBB"]);
  assert.deepEqual({ ...byId!.evalByCredential }, { AAAA: { first: "AQID" } });
});

test("PRF inputs: the errors of WebAuthn L3", () => {
  rejects("TypeError", { eval: {} });
  rejects("TypeError", { eval: { first: "text" } });
  rejects("TypeError", { eval: { first: one, second: 5 } });
  // evalByCredential is for sign-ins with a list of credentials, by their ids
  rejects("NotSupportedError", { evalByCredential: { AAAA: { first: one } } });
  rejects("NotSupportedError", { evalByCredential: {} });
  rejects("NotSupportedError", { evalByCredential: { AAAA: { first: one } } }, []);
  assert.doesNotThrow(() => read({ evalByCredential: {} }, []));
  rejects("SyntaxError", { evalByCredential: { "": { first: one } } }, ["AAAA"]);
  rejects("SyntaxError", { evalByCredential: { "AA+/": { first: one } } }, ["AA-_"]);
  rejects("SyntaxError", { evalByCredential: { CCCC: { first: one } } }, ["AAAA"]);
});

test("PRF results: ArrayBuffers for getClientExtensionResults, base64url in JSON", () => {
  const json = { credProps: { rk: true }, prf: { enabled: true, results: { first: "AQID", second: "BAUG" } } };
  const toBuf = (s: string) => fromB64(s).buffer;
  const r = extensionResults(json, toBuf) as { credProps: unknown; prf: { enabled: boolean; results: { first: ArrayBuffer; second: ArrayBuffer } } };
  assert.deepEqual(r.credProps, { rk: true });
  assert.equal(r.prf.enabled, true);
  assert.ok(r.prf.results.first instanceof ArrayBuffer);
  assert.deepEqual([...new Uint8Array(r.prf.results.second)], [4, 5, 6]);
  assert.equal(json.prf.results.first, "AQID");
  assert.deepEqual(extensionResults({ prf: { enabled: true } }, toBuf), { prf: { enabled: true } });
  assert.deepEqual(extensionResults({}, toBuf), {});
});
