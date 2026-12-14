// Writes the privileged-browser allowlist the Android autofill code trusts with web origins:
//   modules/opw-autofill/android/src/main/assets/privileged_browsers.json
//
// Source: Google's list for Credential Manager providers (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json),
// release signing certificates only (userdebug builds are signed with test keys), plus your own additions from
// scripts/privileged-browsers.extra.json (same format: package name + SHA-256 of the release signing certificate,
// from `apksigner verify --print-certs <apk>` or `keytool -printcert -jarfile <apk>`).
//
// A browser on this list is trusted to report which website a form or a WebAuthn call belongs to — both for
// autofill (Chrome & co. report the page's domain) and for passkeys (CallingAppInfo.getOrigin). An app that isn't
// on it is a native app: it only gets logins linked to its package name, or website logins whose
// assetlinks.json lists its package and signing certificate (OpwDal.kt).
//
//   node scripts/gen-privileged-browsers.mjs
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const SOURCE = "https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json";
const res = await fetch(SOURCE);
if (!res.ok) throw new Error(`download failed: ${res.status}`);
const google = await res.json();
const extraUrl = new URL("./privileged-browsers.extra.json", import.meta.url);
const extra = existsSync(extraUrl) ? JSON.parse(readFileSync(extraUrl, "utf8")) : { apps: [] };

const FP = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;
const byPkg = new Map();
for (const app of [...google.apps, ...extra.apps]) {
  if (app.type !== "android") continue;
  const pkg = app.info?.package_name;
  if (!pkg) continue;
  for (const s of app.info.signatures ?? []) {
    const fp = String(s.cert_fingerprint_sha256 ?? "").toUpperCase();
    if (s.build !== "release" || !FP.test(fp)) continue;
    if (!byPkg.has(pkg)) byPkg.set(pkg, new Set());
    byPkg.get(pkg).add(fp);
  }
}
const apps = [...byPkg.entries()]
  .sort(([a], [b]) => a.localeCompare(b))
  .map(([package_name, fps]) => ({ type: "android", info: { package_name, signatures: [...fps].sort().map((cert_fingerprint_sha256) => ({ build: "release", cert_fingerprint_sha256 })) } }));
const out = new URL("../modules/opw-autofill/android/src/main/assets/privileged_browsers.json", import.meta.url);
writeFileSync(out, JSON.stringify({ source: SOURCE, generated: new Date().toISOString().slice(0, 10), apps }, null, 1) + "\n");
console.log(`${apps.length} apps → ${out.pathname}`);
