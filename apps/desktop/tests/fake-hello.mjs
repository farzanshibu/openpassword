// Stands in for the Windows Hello PowerShell helper (src/shared/hello.ts) in tests: same JSON on stdin and stdout,
// with RSA keys kept in FAKE_HELLO_DIR. FAKE_HELLO=cancel|unsupported|garbage changes how it answers;
// FAKE_HELLO_DIR/mode does the same while an app is running.
import { generateKeyPairSync, createPrivateKey, sign } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

const dir = process.env.FAKE_HELLO_DIR;
mkdirSync(dir, { recursive: true });
const modeFile = path.join(dir, "mode");
const mode = existsSync(modeFile) ? readFileSync(modeFile, "utf8").trim() : (process.env.FAKE_HELLO ?? "");
const req = JSON.parse(readFileSync(0, "utf8"));
appendFileSync(path.join(dir, "log"), `${req.op} ${process.argv.length}\n`);
const reply = (r) => process.stdout.write(`${JSON.stringify(r)}\n`);
const keyFile = () => path.join(dir, `${req.name}.pem`);

if (mode === "garbage") process.stdout.write("not json\n");
else if (req.op === "check") reply({ ok: true, supported: mode !== "unsupported" });
else if (req.op === "delete") {
  rmSync(keyFile(), { force: true });
  reply({ ok: true });
} else if (mode === "cancel") reply({ ok: false, status: "UserCanceled" });
else {
  if (req.op === "enroll") writeFileSync(keyFile(), generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }));
  if (!existsSync(keyFile())) reply({ ok: false, status: "NotFound" });
  else reply({ ok: true, signature: sign("sha256", Buffer.from(req.challenge, "base64"), createPrivateKey(readFileSync(keyFile()))).toString("base64") });
}
