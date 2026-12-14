/**
 * The opw installer shared by the CI templates:
 *   node --experimental-strip-types --no-warnings --test integrations/jenkins/test/installer.test.ts
 * resources/org/openpassword/install-opw.sh is the original; the CircleCI orb and the GitLab include embed it, because
 * each has to be a single file.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const integrations = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const installer = path.join(integrations, "jenkins", "resources", "org", "openpassword", "install-opw.sh");
const script = fs.readFileSync(installer, "utf8");

/** lines without indentation, so a copy inside a YAML block compares equal */
const flat = (s: string) => s.split("\n").map((l) => l.trim()).join("\n");

test("the orb and the GitLab include carry the same installer", () => {
  const body = flat(script.slice(script.indexOf("\n") + 1).trimEnd());
  for (const f of ["circleci/orb.yml", "gitlab/openpassword.gitlab-ci.yml"]) {
    assert.ok(flat(fs.readFileSync(path.join(integrations, f), "utf8")).includes(body), `${f}: update its copy of install-opw.sh`);
  }
});

test("installs only a binary whose checksum matches", { skip: process.platform === "win32" }, () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "opw-install-"));
  const downloads = path.join(tmp, "downloads");
  fs.mkdirSync(downloads);
  const binary = "#!/bin/sh\necho fake-opw\n";
  const name = `opw-${process.platform === "darwin" ? "darwin" : "linux"}-${process.arch === "arm64" ? "arm64" : "x64"}`;
  const sum = createHash("sha256").update(binary).digest("hex");
  fs.writeFileSync(path.join(downloads, name), binary);
  fs.writeFileSync(path.join(downloads, "SHA256SUMS"), `${"0".repeat(64)}  other\n${sum}  ${name}\n`);
  let n = 0;
  const install = (env: Record<string, string>) => {
    const dir = path.join(tmp, `bin-${++n}`);
    const r = spawnSync("sh", [installer], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", OPW_INSTALL_DIR: dir, OPW_DOWNLOAD_BASE_URL: pathToFileURL(downloads).href, ...env } });
    return { code: r.status, out: r.stdout + r.stderr, installed: fs.existsSync(path.join(dir, "opw")) };
  };
  try {
    for (const env of [{}, { OPW_SHA256: sum }, { OPW_DOWNLOAD_HEADER: "Authorization: Bearer x" }]) {
      const r = install(env);
      assert.deepEqual([r.code, r.installed], [0, true], r.out);
      assert.match(r.out, /fake-opw/);
    }
    const wrong = install({ OPW_SHA256: "1".repeat(64) });
    assert.deepEqual([wrong.code, wrong.installed], [1, false]);
    assert.match(wrong.out, /checksum mismatch/);
    fs.writeFileSync(path.join(downloads, name), binary + "# changed\n");
    assert.equal(install({}).installed, false);
    assert.match(install({ OPW_DOWNLOAD_BASE_URL: "" }).out, /no public release downloads/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
