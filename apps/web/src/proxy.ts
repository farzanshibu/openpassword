import { randomBytes } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { contentSecurityPolicy } from "@/lib/csp";

/**
 * A fresh CSP nonce for every page request: Next.js reads it from the request's Content-Security-Policy header and
 * puts it on the script elements it renders; the browser gets the same policy with the response. See src/lib/csp.ts.
 */
export function proxy(request: NextRequest) {
  const policy = contentSecurityPolicy({ dev: process.env.NODE_ENV === "development", nonce: randomBytes(16).toString("base64") });
  const headers = new Headers(request.headers);
  headers.set("content-security-policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("content-security-policy", policy);
  return response;
}

export const config = {
  // Pages only. Not the APIs (/api, /scim): they render no documents, and a proxy buffers (and caps) request bodies, which would
  // break large attachment uploads. Not build or public files: they keep the policy from next.config.ts.
  matcher: ["/((?!api/|scim/|_next/static/|_next/image|icons/|sw\\.js$|\\.well-known/).*)"],
};
