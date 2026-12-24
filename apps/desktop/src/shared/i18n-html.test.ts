/** The local pages' HTML isn't seen by scripts/i18n-check.mjs: every text in it must be in the catalogs. */
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8");

/** shown as they are in every language */
const SAME = new Set(["OpenPassword", "iTerm", "wezterm start -- {ssh}", "abcdefghijklmnopabcdefghijklmnop", "~/.ssh/config", "openpassword://setup?…", "https://downloads.example.com/openpassword/", "vault.example.com", "example.com"]);

const catalog = (path: string) => Object.keys(JSON.parse(read(path)) as object);

function texts(html: string): string[] {
  const body = html
    .replace(/<!doctype[^>]*>|<!--[\s\S]*?-->|<(svg|script|style)\b[\s\S]*?<\/\1>/gi, "")
    // built by the page's script with rich()
    .replace(/<(\w+)\b[^>]*\bdata-i18n-skip\b[^>]*>[\s\S]*?<\/\1>/g, "");
  const attributes = [...body.matchAll(/\s(?:placeholder|title|aria-label)="([^"]*)"/g)].map((m) => m[1]);
  return [...body.split(/<[^>]*>/), ...attributes].map((s) => s.replace(/\s+/g, " ").trim()).filter(Boolean);
}

test("every text in the local pages is translated in every language", () => {
  const pages = readdirSync(new URL("src/renderer/", root)).filter((f) => f.endsWith(".html"));
  for (const locale of ["es", "fr", "de", "pt-BR", "ja", "zh-CN"]) {
    const keys = new Set([...catalog(`src/locales/${locale}.json`), ...catalog(`../../packages/core/src/i18n/locales/${locale}.json`)]);
    for (const page of pages) {
      const missing = texts(read(`src/renderer/${page}`)).filter((s) => !SAME.has(s) && !keys.has(s));
      assert.deepEqual(missing, [], `${locale}: ${page}`);
    }
  }
});
