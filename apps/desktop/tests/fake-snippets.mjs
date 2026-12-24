// Stands in for the macOS snippet helper (native/macos/Snippets) in tests: same JSON lines, no keyboard. What the app
// sends is appended to FAKE_SNIPPETS_DIR/log; a shortcut written to FAKE_SNIPPETS_DIR/typed is "typed".
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";

const dir = process.env.FAKE_SNIPPETS_DIR;
mkdirSync(dir, { recursive: true });
const typed = path.join(dir, "typed");
let id = 1;
const say = (m) => process.stdout.write(`${JSON.stringify(m)}\n`);
createInterface({ input: process.stdin })
  .on("line", (l) => appendFileSync(path.join(dir, "log"), `${l}\n`))
  .on("close", () => process.exit(0));
setInterval(() => {
  if (!existsSync(typed)) return;
  const shortcut = readFileSync(typed, "utf8");
  if (!shortcut) return;
  rmSync(typed);
  say({ op: "match", id: id++, shortcut });
}, 50);
say({ op: "ready" });
