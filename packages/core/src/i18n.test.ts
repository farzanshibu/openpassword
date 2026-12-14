import { test } from "node:test";
import assert from "node:assert/strict";
import { addMessages, matchLocale, setLocale, t, tn } from "./i18n/index.ts";

test("language matching", () => {
  assert.equal(matchLocale(["pt-PT"]), "pt-BR");
  assert.equal(matchLocale(["de-AT", "en"]), "de");
  assert.equal(matchLocale(["zh-Hans-SG"]), "zh-CN");
  assert.equal(matchLocale(["zh-TW", "ja"]), "ja");
  assert.equal(matchLocale(["ko"]), "en");
});

test("translation, interpolation, plurals and English fallback", () => {
  addMessages("fr", { Save: "Enregistrer", "Hi {name}": "Bonjour {name}", "{count} items": { one: "{count} élément", other: "{count} éléments" } });
  assert.equal(t("Save"), "Save");
  assert.equal(tn("{count} item", "{count} items", 1), "1 item");
  setLocale("fr");
  assert.equal(t("Save"), "Enregistrer");
  assert.equal(t("Hi {name}", { name: "$& {name}" }), "Bonjour $& {name}");
  assert.equal(tn("{count} item", "{count} items", 0), "0 élément");
  assert.equal(tn("{count} item", "{count} items", 5), "5 éléments");
  assert.equal(t("Not translated"), "Not translated");
  setLocale("en");
});
