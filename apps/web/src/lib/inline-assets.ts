/**
 * The app's own inline <script>s and <style>. The Content-Security-Policy allows each by the SHA-256 of its exact
 * text (src/lib/csp.ts), so changing one changes the policy at the next build — keep them here, and keep them static
 * (no interpolation). Next.js's own inline scripts carry the request's nonce (src/proxy.ts); any other inline script
 * or style is blocked.
 */

/**
 * The default Trusted Types policy (the CSP requires Trusted Types for script sinks). Code that assigns a plain
 * string to a sink ends up here: the Next.js/Turbopack chunk loader and the service worker registration may load
 * this origin's build files and /sw.js, and React may create an empty <script> element. Everything else is refused.
 * (No literal script tag in the text: it would end the inline element.)
 */
export const TRUSTED_TYPES_SCRIPT = `if(window.trustedTypes&&trustedTypes.createPolicy)trustedTypes.createPolicy("default",{createScriptURL:function(u){var a=new URL(u,location.href);return a.origin===location.origin&&(a.pathname.indexOf("/_next/static/")===0||a.pathname==="/sw.js")?u:null},createHTML:function(h){return h==="<scr"+"ipt></scr"+"ipt>"?h:null}})`;

/** Runs before first paint (app/layout.tsx) so the saved theme never flashes. */
export const THEME_SCRIPT = `try{var p=JSON.parse(localStorage.getItem("opw.prefs")||"{}");var t=p.theme||"system";if(t==="system")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";document.documentElement.dataset.theme=t}catch(e){document.documentElement.dataset.theme="dark"}`;

/** Stylesheet of the printable Emergency Kit (components/auth/emergency-kit.ts), also in the print window the app opens. */
export const KIT_CSS = `
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1b1b1d;margin:0;padding:48px;background:#fff}
.kit{max-width:720px;margin:0 auto;border:2px solid #1b1b1d;border-radius:16px;padding:40px}
h1{font-size:28px;margin:0 0 4px}.sub{color:#5f5f66;margin:0 0 28px}
.row{margin:18px 0}.lab{font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#5f5f66;margin-bottom:6px}
.val{font-size:17px;border:1px solid #c9c9cf;border-radius:8px;padding:12px 14px;background:#f6f6f7}
.sk{font-family:"SF Mono",Menlo,Consolas,monospace;font-size:19px;letter-spacing:.04em;background:#fff8e6;border-color:#f5b83d}
.blank{height:52px;background:#fff}
.note{margin-top:28px;padding:16px;border-radius:10px;background:#eef3ff;color:#1e3a8a;font-size:13px}
.foot{margin-top:24px;font-size:12px;color:#8e8e96;display:flex;justify-content:space-between}
.brand{display:flex;align-items:center;gap:10px;font-size:17px;font-weight:700;letter-spacing:-.01em;margin:0 0 22px;-webkit-print-color-adjust:exact;print-color-adjust:exact}
@media print{body{padding:0}.noprint{display:none}}
`;
