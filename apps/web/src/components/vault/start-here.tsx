"use client";
import { toast } from "@/components/ui/toast";
import { CheckCircle2, Circle, Download, KeyRound, Plus, ShieldCheck, X } from "lucide-react";
import { Modal } from "@/components/ui/modal";
import { Button, cx } from "@/components/ui";
import { markStartHere, setPrefs, usePrefs } from "@/lib/prefs";
import { activeKnown, useVault } from "@/lib/vault";
import { navigate } from "@/lib/router";
import { downloadEmergencyKit } from "@/components/auth/emergency-kit";
import { ui, useUI } from "./ui-store";
import { msg, t, tn } from "@openpassword/core";

const STEPS = [
  { id: "kit", title: msg("Save your Emergency Kit"), text: msg("Your Secret Key and sign-in details, in case you lose access to your devices."), icon: Download },
  { id: "item", title: msg("Save your first item"), text: msg("Add a login, credit card, secure note or anything else you want to keep safe."), icon: Plus },
  { id: "generator", title: msg("Create a strong password"), text: msg("Use the password generator to replace a weak or reused password."), icon: KeyRound },
  { id: "watchtower", title: msg("Check your security"), text: msg("Watchtower tells you about weak, reused and compromised passwords."), icon: ShieldCheck },
];

/** SSO accounts have no Secret Key, so no Emergency Kit. */
function useSteps() {
  const sso = useVault((s) => s.me?.authMethod === "sso");
  return sso ? STEPS.filter((s) => s.id !== "kit") : STEPS;
}

export function StartHereCard() {
  const done = usePrefs((p) => p.startHereDone);
  const dismissed = usePrefs((p) => p.dismissedStartHere);
  const steps = useSteps();
  const left = steps.filter((s) => !done.includes(s.id)).length;
  if (dismissed || left === 0) return null;
  return (
    <button
      onClick={() => ui.set({ startHereOpen: true })}
      className="mt-2 flex h-9 w-full items-center gap-2 rounded-lg bg-gradient-to-r from-[#1e2d52] to-[#2a2a40] px-2.5 text-left text-white ring-1 ring-white/15 hover:brightness-110"
    >
      <span className="flex-1 text-[13px] font-semibold">{t("Start here")}</span>
      <span className="rounded-full bg-accent px-2 py-0.5 text-[12px] font-medium">
        {tn("{count} step left", "{count} steps left", left)}
      </span>
    </button>
  );
}

export function StartHereDialog() {
  const open = useUI((s) => s.startHereOpen);
  const done = usePrefs((p) => p.startHereDone);
  const steps = useSteps();
  const me = useVault((s) => s.me);
  const account = useVault((s) => s.account);
  const close = () => ui.set({ startHereOpen: false });
  const run = (id: string) => {
    close();
    if (id === "kit") {
      const k = activeKnown();
      if (k && !k.secretKey) return toast(t("Your Secret Key isn't on this device: you signed in with a passkey."));
      if (k && me && account) downloadEmergencyKit({ name: me.name, email: me.email, secretKey: k.secretKey, accountName: account.name });
      markStartHere("kit");
    } else if (id === "item") ui.openNewItem();
    else if (id === "generator") ui.set({ generatorOpen: true });
    else if (id === "watchtower") {
      navigate({ view: { kind: "watchtower" } });
      markStartHere("watchtower");
    }
  };
  return (
    <Modal open={open} onClose={close} title={t("Get started with OpenPassword")} width={520}>
      <div className="p-5">
        <div className="mb-4 h-1.5 overflow-hidden rounded-full bg-line">
          <div className="h-full bg-accent transition-all" style={{ width: `${(steps.filter((s) => done.includes(s.id)).length / steps.length) * 100}%` }} />
        </div>
        <ul className="space-y-2">
          {steps.map((s) => {
            const isDone = done.includes(s.id);
            return (
              <li key={s.id}>
                <button onClick={() => run(s.id)} className="flex w-full items-start gap-3 rounded-lg p-3 text-left ring-1 ring-line hover:bg-hover">
                  {isDone ? <CheckCircle2 size={20} className="mt-0.5 text-success" /> : <Circle size={20} className="mt-0.5 text-fg3" />}
                  <span className="flex-1">
                    <span className={cx("block text-[14px] font-semibold", isDone && "text-fg2 line-through")}>{t(s.title)}</span>
                    <span className="mt-0.5 block text-[12.5px] text-fg2">{t(s.text)}</span>
                  </span>
                  <s.icon size={18} className="mt-0.5 text-accent" />
                </button>
              </li>
            );
          })}
        </ul>
        <div className="mt-5 flex justify-between">
          <Button variant="ghost" icon={<X size={14} />} onClick={() => (setPrefs({ dismissedStartHere: true }), close())}>
            {t("Hide for now")}
          </Button>
          <Button variant="primary" onClick={close}>
            {t("Done")}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
