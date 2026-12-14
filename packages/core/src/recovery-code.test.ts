import assert from "node:assert/strict";
import { test } from "node:test";
import { createKeyset, decryptBytes, importAesKey, randomBytes, unlockKeysetWithSymKey } from "./crypto.ts";
import { srpClientProof, srpServerStart, srpServerVerify } from "./srp.ts";
import { RC_BACKUP_AAD, RECOVERY_CODE_CHARS, RecoveryCodeFormatError, createRecoveryCode, deriveRecoveryCodeKeys, formatRecoveryCode, openRecoveryCodeSymKey, parseRecoveryCode } from "./recovery-code.ts";

test("recovery codes: 54 characters in 9 groups, round trip, checksum catches typos", async () => {
  for (let i = 0; i < 20; i++) {
    const rc = randomBytes(32);
    const s = await formatRecoveryCode(rc);
    assert.match(s, /^([2-9A-HJ-NP-Z]{6}-){8}[2-9A-HJ-NP-Z]{6}$/);
    assert.equal(s.replace(/-/g, "").length, RECOVERY_CODE_CHARS);
    assert.deepEqual(await parseRecoveryCode(s.toLowerCase().replace(/-/g, " ")), rc);
  }
  const s = await formatRecoveryCode(randomBytes(32));
  // single-character typos are caught by the 14-bit checksum (each slips through with probability 2^-14)
  let caught = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "-") continue;
    const typo = s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1);
    if (await parseRecoveryCode(typo).then(() => false, (e) => e instanceof RecoveryCodeFormatError)) caught++;
  }
  assert.ok(caught >= RECOVERY_CODE_CHARS - 1, `${caught} of ${RECOVERY_CODE_CHARS} typos caught`);
  await assert.rejects(parseRecoveryCode(s.slice(0, -1)), /54 characters/);
  await assert.rejects(parseRecoveryCode(s.replace(/[A-Z]/, "0")), /isn't used/);
});

test("recovery code material: independent id/auth/enc keys, SRP works, the account key unwraps", async () => {
  const { keyset, unlocked } = await createKeyset(await importAesKey(randomBytes(32)));
  const { code, setup } = await createRecoveryCode(unlocked.symKey);
  const rc = await parseRecoveryCode(code);
  const k = await deriveRecoveryCodeKeys(rc);
  assert.equal(k.id, setup.codeId);
  assert.notEqual(k.authKey, k.id);
  // SRP with the code's auth key against the stored verifier
  const hs = await srpServerStart(setup.verifier);
  const p = await srpClientProof(k.authKey, hs.B);
  assert.ok(await srpServerVerify(setup.verifier, hs, p.A, p.M1));
  const other = await deriveRecoveryCodeKeys(randomBytes(32));
  const bad = await srpClientProof(other.authKey, hs.B);
  assert.equal(await srpServerVerify(setup.verifier, hs, bad.A, bad.M1), null);
  // the released account key opens the keyset
  const sym = await openRecoveryCodeSymKey(k, setup.encSymKey);
  await unlockKeysetWithSymKey(sym, keyset);
  await assert.rejects(openRecoveryCodeSymKey(other, setup.encSymKey));
  // the backup copy opens with the account key
  assert.deepEqual(await decryptBytes(unlocked.symKey, setup.encCodeBackup, RC_BACKUP_AAD), rc);
});
