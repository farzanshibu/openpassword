import type { Metadata, Viewport } from "next";
import { ServiceWorker } from "@/components/offline/service-worker";
import { THEME_SCRIPT, TRUSTED_TYPES_SCRIPT } from "@/lib/inline-assets";
import "./globals.css";
import { msg } from "@openpassword/core";
import { LocaleProvider } from "@/components/i18n/locale-provider";
import { requestLocale, translated } from "@/server/locale";

// Every page is rendered per request: Next.js has to put the request's CSP nonce (src/proxy.ts) on its script
// elements, which a page prerendered at build time can't have.
export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  return {
    title: { default: "OpenPassword", template: "%s — OpenPassword" },
    description: await translated(msg("An end-to-end encrypted password manager.")),
    robots: { index: false, follow: false },
  };
}

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#101010" },
    { media: "(prefers-color-scheme: light)", color: "#ececee" },
  ],
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  const locale = await requestLocale();
  return (
    <html lang={locale} data-theme="dark" suppressHydrationWarning>
      <head>
        {/* First: the fallback Trusted Types policy (src/lib/inline-assets.ts). */}
        <script dangerouslySetInnerHTML={{ __html: TRUSTED_TYPES_SCRIPT }} />
        {/* No nonce: tells ui-sdk to add its CSS as constructed style sheets, which the CSP doesn't block (src/lib/csp.ts). */}
        <meta property="csp-nonce" />
        {/* Runs before first paint so the saved theme never flashes. The CSP allows it by hash (src/lib/csp.ts). */}
        <script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />
      </head>
      <body>
        <LocaleProvider locale={locale}>{children}</LocaleProvider>
        <ServiceWorker />
      </body>
    </html>
  );
}
