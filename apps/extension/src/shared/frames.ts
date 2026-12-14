/**
 * Which frames of a tab may receive card or address data. Pure, so it is unit-tested.
 *
 * - The top-level page always may (it's the site the person is on), except for cards on a page that
 *   isn't a secure context (https, or localhost).
 * - A cross-origin frame only when its origin is the origin of the frame the person chose: the frame
 *   where they picked the item in the inline menu, or the focused frame for the popup and the keyboard
 *   shortcut. Other frames of that same origin are included, so a payment provider that puts the
 *   number, expiry and CVC in separate iframes is filled in one go.
 * - Frames with an opaque origin (sandboxed, data:) never.
 */
import { msg, t } from "@openpassword/core/i18n/index";
export interface FrameRef {
  frameId: number;
  /** location.origin as the frame reports it ("null" for opaque origins) */
  origin: string;
  /** window.isSecureContext (false for an https frame inside an http page) */
  secure: boolean;
  /** this document has focus and the focus isn't in one of its own iframes */
  focused: boolean;
}

export type FormFillPlan<F extends FrameRef = FrameRef> = { ok: true; chosen: F; targets: F[] } | { ok: false; error: string };

export const INSECURE_CARD_ERROR = msg("OpenPassword only fills cards on secure (HTTPS) pages.");

export function formFillTargets<F extends FrameRef>(frames: F[], kind: "card" | "identity", chosenFrameId: number | null): FormFillPlan<F> {
  const usable = frames.filter((f) => f.origin && f.origin !== "null");
  const top = usable.find((f) => f.frameId === 0);
  if (!top) return { ok: false, error: t("OpenPassword can't fill this page.") };
  const chosen = (chosenFrameId != null ? usable.find((f) => f.frameId === chosenFrameId) : usable.find((f) => f.focused)) ?? top;
  if (kind === "card" && !chosen.secure) return { ok: false, error: t(INSECURE_CARD_ERROR) };
  const origins = new Set([top.origin, chosen.origin]);
  const targets = usable.filter((f) => origins.has(f.origin) && (kind !== "card" || f.secure));
  return { ok: true, chosen, targets };
}
