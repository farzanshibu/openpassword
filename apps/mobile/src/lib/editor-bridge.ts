/** Passes values between modal screens without putting secrets in route params. */
import { router } from "expo-router";
import { Keyboard } from "react-native";
import type { Item } from "@openpassword/core";

let generatorTarget: ((value: string) => void) | null = null;
export function openGenerator(onUse: ((value: string) => void) | null) {
  generatorTarget = onUse;
  Keyboard.dismiss();
  router.push("/generator");
}
export const generatorCallback = () => generatorTarget;
export const clearGenerator = () => {
  generatorTarget = null;
};

/** a draft to open in the editor (e.g. from an autofill save request) */
let draft: Item | null = null;
export function openEditorWithDraft(item: Item) {
  draft = item;
  router.push({ pathname: "/edit", params: { draft: "1" } });
}
export function takeDraft(): Item | null {
  const d = draft;
  draft = null;
  return d;
}
