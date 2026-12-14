"use client";
import { use, useEffect, type ReactNode } from "react";
import { browser } from "react-dom";
import { useRouter } from "next/navigation";
import { boot, useVault } from "@/lib/vault";
import { applyTheme } from "@/lib/prefs";
import { LockScreen } from "./lock-screen";
import { Toaster } from "@/components/ui/toast";
import { DialogHost } from "@/components/ui/modal";
import { ContextMenuHost } from "@/components/ui/menu";
import { Logo } from "@/components/icons/logo";

export function Splash() {
  return (
    <div className="flex h-dvh items-center justify-center bg-app">
      <div className="animate-pulse">
        <Logo size={48} />
      </div>
    </div>
  );
}

/** Global hosts (toasts, dialogs, context menu) + theme follow system. */
export function AppHosts() {
  useEffect(() => {
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const on = () => applyTheme();
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return (
    <>
      <Toaster />
      <DialogHost />
      <ContextMenuHost />
    </>
  );
}

/** Renders children only when an account is unlocked; shows the lock screen or sends to sign-in otherwise. */
export function AuthGate({ children }: { children: ReactNode }) {
  use(browser("The vault lives only in this browser's memory."));
  const phase = useVault((s) => s.phase);
  const router = useRouter();
  useEffect(() => {
    if (phase === "boot") boot();
    if (phase === "signedOut") router.replace("/signin");
  }, [phase, router]);
  return (
    <>
      {phase === "unlocked" ? children : phase === "locked" ? <LockScreen /> : <Splash />}
      <AppHosts />
    </>
  );
}
