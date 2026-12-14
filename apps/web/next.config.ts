import path from "node:path";
import type { NextConfig } from "next";
import { securityHeaders } from "./src/lib/csp.ts";

const nextConfig: NextConfig = {
  // Self-contained server in .next/standalone, for the Docker image (its build sets NEXT_OUTPUT=standalone;
  // plain `npm run build && npm start` keeps the regular output). The tracing root is the monorepo root so
  // workspace packages (packages/core) and hoisted node_modules are included.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,
  outputFileTracingRoot: path.join(import.meta.dirname, "../.."),
  // The app doesn't use next/image, so leave sharp's native image libraries (~37 MB) out of it.
  outputFileTracingExcludes: {
    "next-server": ["../../node_modules/sharp/**", "../../node_modules/@img/**"],
    "/*": ["../../node_modules/sharp/**", "../../node_modules/@img/**"],
  },
  poweredByHeader: false,
  experimental: {
    // integrity="sha384-…" on the script files Next.js emits (checked by the browser against what it downloads)
    sri: { algorithm: "sha384" },
  },
  // No Cache Components / partial prerendering: the Content-Security-Policy uses a per-request nonce, so every page
  // is rendered at request time (app/layout.tsx, src/proxy.ts).
  transpilePackages: ["@openpassword/core"],
  devIndicators: false,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  // src/proxy.ts replaces the Content-Security-Policy of pages with one carrying the request's nonce.
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders({ dev: process.env.NODE_ENV === "development" }) }];
  },
  async redirects() {
    return [{ source: "/", destination: "/app", permanent: false }];
  },
};

export default nextConfig;
