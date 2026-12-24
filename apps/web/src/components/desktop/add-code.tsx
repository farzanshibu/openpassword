"use client";
import { useMemo, useState } from "react";
import { create } from "zustand";
import { ChevronRight, Plus } from "lucide-react";
import { getOtpField, itemSubtitle, parseOtp, primaryUrl, withHistory, t, type Item } from "@openpassword/core";
import { Input } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { CategoryIcon } from "@/components/icons/category-icon";
import { ui } from "@/components/vault/ui-store";
import { defaultVault } from "@/lib/account-prefs";
import { loginForCode, rankLogins, withCode } from "@/lib/code-target";
import { navigate } from "@/lib/router";
import { canEdit, saveItem, useVault } from "@/lib/vault";
import { can } from "@/lib/vault-model";

/**
 * A one-time password link (otpauth:) opened with the desktop app: into which login does the code go? Any website or app
 * can open such a link, so nothing is saved before the person chose.
 */
const useCode = create<{ otp: string | null }>(() => ({ otp: null }));
export const openAddCode = (otp: string) => useCode.setState({ otp });
const close = () => useCode.setState({ otp: null });

export function AddCodeDialog() {
  const otp = useCode((s) => s.otp);
  return (
    <Modal open={!!otp} onClose={close} title={t("Add One-Time Password")} width={480} className="h-[70vh]">
      {otp && <ChooseLogin key={otp} otp={otp} />}
    </Modal>
  );
}

const MAX = 100;

function ChooseLogin({ otp }: { otp: string }) {
  const items = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const code = useMemo(() => parseOtp(otp), [otp]);
  const logins = useMemo(() => (code ? rankLogins(Object.values(items), code, q, canEdit) : []), [items, code, q]);
  if (!code) return null;
  const usual = defaultVault();
  const vault = usual && can(usual.id, "create_items") ? usual : vaults.find((v) => can(v.id, "create_items"));

  const pick = async (id: string) => {
    if (busy) return;
    const title = (i: Item) => i.title || t("Untitled");
    const chosen = items[id];
    if (
      getOtpField(chosen) &&
      !(await confirmDialog({
        title: t("Replace the one-time password?"),
        message: t("“{title}” already has one. It's replaced by the new code; the old one stays in the item's history.", { title: title(chosen) }),
        confirmLabel: t("Replace"),
        danger: true,
      }))
    )
      return;
    setBusy(true);
    try {
      // as it is now: it may have changed while the question was open
      const { items: now, me } = useVault.getState();
      const item = now[id];
      if (!item) throw new Error(t("That item isn't in your vaults anymore."));
      await saveItem(withHistory(item, withCode(item, otp), me?.id));
      close();
      toast(t("One-time password added to “{title}”", { title: title(item) }));
      // (an item being edited stays in front)
      if (!ui.get().editingId && !ui.get().newItem.open) navigate({ itemId: id });
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };

  const createNew = async () => {
    if (!vault) return;
    if (ui.get().dirty && !(await confirmDialog({ title: t("Discard changes?"), message: t("Your changes to this item won't be saved."), confirmLabel: t("Discard"), danger: true }))) return;
    ui.closeNewItem();
    close();
    // once the dialogs are gone
    setTimeout(() => ui.set({ editingId: null, newItem: { open: true, category: "LOGIN", draft: loginForCode(code, otp, vault.id, useVault.getState().me?.id) } }), 50);
  };

  const suggested = q ? [] : logins.filter((l) => l.suggested);
  const others = q ? logins : logins.filter((l) => !l.suggested);
  const list = (rows: typeof logins) => (
    <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
      {rows.slice(0, MAX).map(({ item }) => (
        <button key={item.id} type="button" disabled={busy} onClick={() => void pick(item.id)} className="flex w-full items-center gap-3 px-3 py-2.5 text-left hover:bg-hover/60">
          <CategoryIcon category={item.category} size={28} url={primaryUrl(item)} title={item.title} />
          <span className="min-w-0 flex-1">
            <span className="block truncate text-[14px]">{item.title || t("Untitled")}</span>
            <span className="block truncate text-[12px] text-fg2">{itemSubtitle(item)}</span>
          </span>
          {getOtpField(item) && <span className="shrink-0 text-[12px] text-fg3">{t("Has a code")}</span>}
          <ChevronRight size={15} className="shrink-0 text-fg3" />
        </button>
      ))}
    </div>
  );
  return (
    <div className="space-y-3 p-5" data-testid="add-code">
      <div>
        <div className="text-[15px] font-semibold">{[code.issuer, code.account].filter(Boolean).join(" · ") || t("one-time password")}</div>
        <p className="mt-0.5 text-[13px] text-fg2">{t("Choose the login this code belongs to, or make a new one.")}</p>
      </div>
      {vault && (
        <button type="button" onClick={() => void createNew()} className="flex w-full items-center gap-2 rounded-xl bg-card px-4 py-3 text-[14px] font-medium text-link ring-1 ring-line hover:bg-hover/60">
          <Plus size={15} /> {t("New Login")}
        </button>
      )}
      <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Search logins")} aria-label={t("Search logins")} data-autofocus="" />
      {suggested.length > 0 && (
        <section>
          <h3 className="mb-1.5 px-1 text-[12px] font-semibold text-fg2">{t("Suggested")}</h3>
          {list(suggested)}
        </section>
      )}
      {others.length > 0 && (
        <section>
          {suggested.length > 0 && <h3 className="mb-1.5 px-1 text-[12px] font-semibold text-fg2">{t("Other logins")}</h3>}
          {list(others)}
        </section>
      )}
      {!logins.length && <p className="px-1 text-[13px] text-fg2">{t("No logins found.")}</p>}
    </div>
  );
}
