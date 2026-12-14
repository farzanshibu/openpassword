"use client";
import { useEffect, useState } from "react";
import { Fingerprint } from "lucide-react";
import type { AccountPasskeyInfo } from "@openpassword/core";
import { Button } from "@/components/ui";
import { Badge } from "@/components/ui/badge";
import { confirmDialog, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { addPasskey, listPasskeys, removePasskey, renamePasskey } from "@/lib/account-security";
import { useVault } from "@/lib/vault";
import { webauthnSupported } from "@/lib/webauthn";
import { t } from "@openpassword/core";
import { uiLocale } from "@/lib/locale";

const fmt = (t_: number | null) => (t_ ? new Date(t_).toLocaleDateString(uiLocale(), { dateStyle: "medium" }) : "never");

/** Settings → Security: passkeys that sign in to and unlock this account. */
export function PasskeysSection() {
  const me = useVault((s) => s.me)!;
  const allowed = useVault((s) => s.policies.passkeySignIn !== false);
  const [list, setList] = useState<AccountPasskeyInfo[] | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () => listPasskeys().then(setList).catch(toastError);
  useEffect(() => {
    if (me.authMethod !== "sso") void load();
  }, [me.authMethod]);
  if (me.authMethod === "sso" || !list) return null;

  const add = async () => {
    const name = await promptDialog({ title: t("Add a passkey"), message: t("Give it a name you'll recognize, like “MacBook” or “YubiKey”."), initial: list.length ? t("Passkey {number}", { number: list.length + 1 }) : t("Passkey"), confirmLabel: t("Continue") });
    if (name === null) return;
    const password = await promptDialog({ title: t("Confirm it's you"), message: t("Enter your account password. Your browser then asks you to create the passkey (and may ask a second time to use it)."), inputType: "password", confirmLabel: t("Create Passkey") });
    if (!password) return;
    setBusy(true);
    try {
      const k = await addPasskey(name.trim() || t("Passkey"), password);
      toast(t("{name} added", { name: k.name }));
      await load();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  const rename = async (k: AccountPasskeyInfo) => {
    const name = await promptDialog({ title: t("Rename passkey"), initial: k.name, confirmLabel: t("Save") });
    if (!name?.trim()) return;
    await renamePasskey(k.id, name.trim()).then(load).catch(toastError);
  };
  const remove = async (k: AccountPasskeyInfo) => {
    if (!(await confirmDialog({ title: t("Remove {name}?", { name: k.name }), message: t("It can't sign in or unlock any more. You can also delete it from your device or password manager."), confirmLabel: t("Remove"), danger: true }))) return;
    await removePasskey(k.id)
      .then(() => (toast(t("{name} removed", { name: k.name })), load()))
      .catch(toastError);
  };

  return (
    <div className="py-3.5" data-testid="passkeys">
      <div className="flex items-center justify-between gap-6">
        <div>
          <div className="text-[14px]">{t("Passkeys")}</div>
          <div className="mt-0.5 text-[12.5px] text-fg2">
            {allowed ? t("Sign in and unlock with your fingerprint, face, PIN or security key instead of your password and Secret Key. Keep your Emergency Kit: passkeys don't replace it.") : t("Your administrator has turned off passkey sign-in. Passkeys added earlier don't work while it's off.")}
          </div>
        </div>
        {allowed && (
          <Button size="sm" loading={busy} disabled={!webauthnSupported()} onClick={add} title={webauthnSupported() ? undefined : t("This browser doesn't support passkeys")}>
            {t("Add Passkey")}
          </Button>
        )}
      </div>
      {list.length > 0 && (
        <ul className="mt-3 space-y-1.5" aria-label={t("Passkeys")}>
          {list.map((k) => (
            <li key={k.id} className="flex items-center gap-2 rounded-lg bg-card px-3 py-2 text-[13px] ring-1 ring-line">
              <Fingerprint size={16} className="shrink-0 text-fg2" />
              <span className="min-w-0 flex-1 truncate">
                <span className="font-medium">{k.name}</span>
                {k.synced && <Badge variant="secondary" className="ml-2">{t("Synced")}</Badge>}
                <span className="block text-[11.5px] text-fg2">
                  {t("Added {fmt} · last used {fmt2}", { fmt: fmt(k.createdAt), fmt2: fmt(k.lastUsedAt) })}
                </span>
              </span>
              <Button size="sm" variant="ghost" onClick={() => rename(k)}>
                {t("Rename")}
              </Button>
              <Button size="sm" variant="ghost" className="text-danger" onClick={() => remove(k)}>
                {t("Remove")}
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
