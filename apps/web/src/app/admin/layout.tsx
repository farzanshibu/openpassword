import type { Metadata } from "next";
import { Suspense, type ReactNode } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { msg } from "@openpassword/core";
import { translated } from "@/server/locale";
import { AdminShell } from "@/components/admin/shell";

export async function generateMetadata(): Promise<Metadata> {
  return { title: { template: `%s — ${await translated(msg("OpenPassword Admin"))}`, default: `${await translated(msg("Admin console"))} — OpenPassword` } };
}

/** The admin console renders only in the browser (keys live in memory), behind the lock screen. */
export default function AdminLayout({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<Splash />}>
      <AdminShell>{children}</AdminShell>
    </Suspense>
  );
}
