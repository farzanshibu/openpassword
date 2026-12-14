"use client";
import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { Copy, QrCode, Smartphone } from "lucide-react";
import { encodeSetupCode } from "@openpassword/core";
import { Button } from "@/components/ui";
import { Modal } from "@/components/ui/modal";
import { copyText } from "@/lib/clipboard";
import { activeKnown, useVault } from "@/lib/vault";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

/**
 * "Set up another device": a QR code (and copyable code) with the server address, email and Secret Key, for the
 * mobile app, desktop app, browser extension or CLI. The account password is never included.
 */
export function SetupAnotherDevice() {
  const me = useVault((s) => s.me);
  const [open, setOpen] = useState(false);
  if (!me || me.authMethod === "sso") return null;
  return (
    <>
      <div className="mb-5 flex items-center gap-3 rounded-xl bg-card p-4 ring-1 ring-line">
        <Smartphone size={22} className="shrink-0 text-accent" />
        <div className="min-w-0 flex-1">
          <div className="text-[13.5px] font-medium">{t("Set up another device")}</div>
          <div className="text-[12.5px] text-fg2">{t("Sign in on your phone, another computer or the command line by scanning a code instead of typing your Secret Key.")}</div>
        </div>
        <Button size="sm" icon={<QrCode size={14} />} onClick={() => setOpen(true)}>
          {t("Show setup code")}
        </Button>
      </div>
      <SetupCodeModal open={open} onClose={() => setOpen(false)} />
    </>
  );
}

function SetupCodeModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [code, setCode] = useState<{ text: string; qr: string } | null>(null);
  useEffect(() => {
    if (!open) return;
    let alive = true;
    const k = activeKnown();
    if (!k?.secretKey) return;
    const text = encodeSetupCode({ server: window.location.origin, email: k.email, secretKey: k.secretKey });
    void QRCode.toDataURL(text, { margin: 1, width: 360, errorCorrectionLevel: "M" }).then((qr) => alive && setCode({ text, qr }));
    return () => {
      alive = false;
      setCode(null); // don't keep the Secret Key around after closing
    };
  }, [open]);
  return (
    <Modal open={open} onClose={onClose} title={t("Set up another device")} width={460}>
      <div className="p-6 text-center">
        <p className="text-[13px] leading-relaxed text-fg2">
          {rich(t("In the OpenPassword app on your other device, choose <b>Scan setup code</b>. It fills in this server, your email and your Secret Key — you'll still enter your account password there."), { b: (c) => <b>{c}</b> })}
        </p>
        <div className="mx-auto mt-5 flex size-[240px] items-center justify-center rounded-xl bg-white p-2 ring-1 ring-line">
          {/* eslint-disable-next-line @next/next/no-img-element -- a generated data: URL, nothing to optimise */}
          {code ? <img src={code.qr} alt={t("Setup code")} className="size-full" /> : activeKnown()?.secretKey ? null : <p className="px-4 text-[13px] text-black">{t("This device doesn't have your Secret Key, because you signed in with a passkey.")}</p>}
        </div>
        <Button
          className="mt-4"
          size="sm"
          icon={<Copy size={13} />}
          disabled={!code}
          onClick={() => code && void copyText(code.text, t("Setup code copied"), { sensitive: true })}
        >
          {t("Copy setup code")}
        </Button>
        <p className="mt-4 text-[12px] text-fg3">{t("Anyone who sees this code learns your Secret Key. Only show it to devices you own.")}</p>
      </div>
    </Modal>
  );
}
