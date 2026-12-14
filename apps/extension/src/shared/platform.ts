/** Which browser the extension runs in, from its own URL scheme (no build flag needed). */
export type Platform = "chrome" | "firefox" | "safari";

export function platform(): Platform {
  let u = "";
  try {
    u = chrome.runtime.getURL("");
  } catch {
    return "chrome";
  }
  return u.startsWith("moz-extension:") ? "firefox" : u.startsWith("safari-web-extension:") ? "safari" : "chrome";
}
