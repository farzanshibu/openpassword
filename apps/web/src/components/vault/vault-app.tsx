"use client";
import { RecoveryBanner } from "./recovery-banner";
import { useEffect, useRef, useState } from "react";
import { getOtpField, getPassword, getUsername, parseOtp, totp, duplicateItem } from "@openpassword/core";
import { cx, isMac } from "@/components/ui";
import { toastError } from "@/components/ui/toast";
import { AuthGate } from "@/components/auth/auth-gate";
import { copyText } from "@/lib/clipboard";
import { onActivity } from "@/lib/activity";
import { setPrefs, usePrefs } from "@/lib/prefs";
import { accountPrefs, setAccountPrefs } from "@/lib/account-prefs";
import { getRoute, navigate, useRoute, type View } from "@/lib/router";
import { loadZxcvbn } from "@/lib/strength";
import { DeviceApproval, canEdit, denyDevice, lock, saveItem, setFavorite, sync, useVault } from "@/lib/vault";
import { can, reportUsage } from "@/lib/vault-model";
import { CloudOff, Laptop } from "lucide-react";
import { Button } from "@/components/ui";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { toast } from "@/components/ui/toast";
import { MfaRequiredScreen } from "./mfa-setup";
import { DeviceApprovalDialog } from "./device-approval";
import { TopBar } from "./top-bar";
import { Sidebar } from "./sidebar";
import { ItemList, confirmTrash } from "./item-list";
import { ItemDetail } from "./item-detail";
import { WatchtowerOverview } from "./watchtower";
import { NewItemModal } from "./new-item";
import { GeneratorDialog } from "./generator";
import { HistoryDialog, LargeType, MoveDialog, ShareDialog, ShortcutsDialog, VaultDialog } from "./dialogs";
import { SettingsDialog } from "./settings";
import { ShareHistoryDialog } from "./share-history";
import { StartHereDialog } from "./start-here";
import { AddCodeDialog } from "@/components/desktop/add-code";
import { ui, useUI } from "./ui-store";
import { CommandPalette } from "./command-palette";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

const inField = (t_: EventTarget | null) => t_ instanceof HTMLElement && (t_.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t_.tagName));

function useShortcuts(searchRef: React.RefObject<HTMLInputElement | null>) {
  useEffect(() => {
    const onKey = async (e: KeyboardEvent) => {
      const mod = isMac() ? e.metaKey : e.ctrlKey;
      const k = e.key.toLowerCase();
      const modalOpen = !!document.querySelector("[role=dialog]");
      const current = (() => {
        const id = getRoute().itemId;
        return id ? useVault.getState().items[id] : undefined;
      })();
      if (mod && e.shiftKey && k === "l") return e.preventDefault(), lock();
      if (modalOpen) return;
      if ((mod && k === "f") || (k === "/" && !mod && !inField(e.target))) return e.preventDefault(), searchRef.current?.focus(), searchRef.current?.select();
      if (mod && k === "k") return e.preventDefault(), ui.set({ paletteOpen: true });
      if (mod && k === "n") return e.preventDefault(), ui.openNewItem();
      if (mod && k === ",") return e.preventDefault(), ui.set({ settings: "account" });
      if (mod && (k === "/" || k === "?")) return e.preventDefault(), ui.set({ shortcutsOpen: true });
      if (mod && k === "g") return e.preventDefault(), ui.set({ generatorOpen: true });
      if (!current || useUI.getState().editingId) return;
      if (mod && k === "e" && canEdit(current.vaultId) && !current.trashedAt) return e.preventDefault(), ui.set({ editingId: current.id });
      if (mod && e.shiftKey && k === "f") return e.preventDefault(), setFavorite([current.id], !current.favorite).catch(toastError);
      if (mod && k === "d" && can(current.vaultId, "create_items") && can(current.vaultId, "copy_and_share_items")) {
        e.preventDefault();
        const copy = await saveItem(duplicateItem(current)).catch(toastError);
        if (copy) navigate({ itemId: copy.id });
        return;
      }
      if (mod && e.altKey && (k === "c" || e.code === "KeyC")) {
        const otp = getOtpField(current);
        const p = otp && parseOtp(otp.value);
        if (p && can(current.vaultId, "view_and_copy_passwords")) return e.preventDefault(), reportUsage(current, "copy", "otp"), copyText((await totp(p)).code, t("One-time password copied"), { sensitive: true });
      }
      if (mod && e.shiftKey && k === "c") {
        const pw = getPassword(current);
        if (pw && can(current.vaultId, "view_and_copy_passwords")) return e.preventDefault(), reportUsage(current, "copy", "password"), copyText(pw, t("Password copied"), { sensitive: true });
      }
      if (mod && !e.shiftKey && !e.altKey && k === "c" && !inField(e.target) && !window.getSelection()?.toString()) {
        const u = getUsername(current);
        if (u) return e.preventDefault(), copyText(u, t("Username copied"));
      }
      if ((e.key === "Delete" || (e.key === "Backspace" && mod)) && !inField(e.target) && can(current.vaultId, "delete_items") && !current.trashedAt) {
        e.preventDefault();
        const sel = useUI.getState().selection;
        confirmTrash(sel.length > 1 ? sel : [current.id]);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [searchRef]);
}

function useAutoLock() {
  const minutes = usePrefs((p) => p.autoLockMinutes);
  const lockOnHidden = usePrefs((p) => p.lockOnHidden);
  const policyMax = useVault((s) => s.policies.autoLockMinutes);
  useEffect(() => {
    let last = Date.now();
    const bump = () => (last = Date.now());
    const limit = Math.min(minutes || policyMax, policyMax) * 60_000;
    const t_ = setInterval(() => Date.now() - last > limit && lock(), 5_000);
    const vis = () => {
      if (document.hidden && lockOnHidden) lock();
      if (!document.hidden) {
        if (Date.now() - last > limit) lock();
        else sync();
      }
    };
    const events = ["mousemove", "keydown", "pointerdown", "wheel", "touchstart"] as const;
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));
    const offActivity = onActivity(bump); // e.g. the desktop app: the person is active elsewhere on this computer
    document.addEventListener("visibilitychange", vis);
    return () => {
      clearInterval(t_);
      events.forEach((ev) => window.removeEventListener(ev, bump));
      offActivity();
      document.removeEventListener("visibilitychange", vis);
    };
  }, [minutes, lockOnHidden, policyMax]);
}

function useBackgroundSync() {
  useEffect(() => {
    const t_ = setInterval(() => !document.hidden && sync(), 30_000);
    const now = () => void sync();
    window.addEventListener("focus", now);
    window.addEventListener("online", now); // reconnect as soon as the network is back
    return () => {
      clearInterval(t_);
      window.removeEventListener("focus", now);
      window.removeEventListener("online", now);
    };
  }, []);
}

function useTitle() {
  const route = useRoute();
  const item = useVault((s) => (route.itemId ? s.items[route.itemId] : undefined));
  const vault = useVault((s) => (route.view.kind === "vault" ? s.vaults.find((v) => v.id === (route.view as { id: string }).id) : undefined));
  useEffect(() => {
    const v = route.view;
    const name =
      v.kind === "all" ? t("All Items") : v.kind === "environments" ? t("Environments") : v.kind === "templates" ? t("Templates") : v.kind === "favorites" ? t("Favorites") : v.kind === "watchtower" ? "Watchtower" : v.kind === "vault" ? (vault?.name ?? t("Vault")) : v.kind === "tag" ? v.path : v.kind === "archive" ? t("Archive") : t("Recently Deleted");
    document.title = `${item ? item.title + " — " : ""}${name} — OpenPassword`;
  }, [route, item, vault]);
}

/** The item list and the detail pane, with a handle between them (drag, or arrow keys when focused). */
function ListDetailPanes({ listWidth }: { listWidth: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const route = useRoute();
  return (
    <ResizablePanelGroup
      ref={ref}
      onLayoutCommit={(layout) => {
        const w = ref.current?.clientWidth;
        if (w && layout[0]) setPrefs({ listWidth: Math.round(Math.max(260, Math.min(520, (layout[0] / 100) * w))) });
      }}
      step={2}
    >
      <ResizablePanel id="list" defaultSize={`${listWidth}px`} minSize="260px" maxSize="520px" className="no-print h-full min-w-0">
        <ItemList />
      </ResizablePanel>
      <ResizableHandle aria-label={t("Resize item list")} className="no-print" />
      <ResizablePanel id="detail" minSize="320px" className="h-full min-w-0 bg-pane">
        <div key={route.itemId ?? "none"} className="animate-fade h-full">
          <ItemDetail />
        </div>
      </ResizablePanel>
    </ResizablePanelGroup>
  );
}

/** Below the `md` breakpoint the sidebar is a sheet instead of a column. */
function useNarrow() {
  const [narrow, setNarrow] = useState(() => typeof window !== "undefined" && matchMedia("(max-width: 767px)").matches);
  useEffect(() => {
    const mq = matchMedia("(max-width: 767px)");
    const on = () => setNarrow(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return narrow;
}

/** A view as it's remembered on this device; null for tags, whose names come from the items. */
const viewName = (v: View) => (v.kind === "vault" ? `vault:${v.id}` : v.kind === "tag" ? null : v.kind);

/** What the app opens to (Settings → General); All Items when that vault isn't there. */
function startView(): View {
  const { openTo, lastView } = accountPrefs();
  const name = openTo === "last" ? lastView : openTo;
  if (name.startsWith("vault:")) {
    const id = name.slice(6);
    return useVault.getState().vaults.some((v) => v.id === id) ? { kind: "vault", id } : { kind: "all" };
  }
  return name === "favorites" || name === "watchtower" || name === "environments" || name === "templates" || name === "archive" || name === "trash" ? { kind: name } : { kind: "all" };
}

function Layout() {
  const searchRef = useRef<HTMLInputElement>(null);
  const route = useRoute();
  const collapsed = usePrefs((p) => p.sidebarCollapsed);
  const listWidth = usePrefs((p) => p.listWidth);
  const mobilePane = useUI((s) => s.mobilePane);
  const query = useUI((s) => s.query);
  const narrow = useNarrow();
  useShortcuts(searchRef);
  useAutoLock();
  useBackgroundSync();
  useTitle();
  useEffect(() => {
    loadZxcvbn();
    if (!window.location.hash) navigate({ view: startView() }, { replace: true });
  }, []);
  useEffect(() => {
    const name = viewName(route.view);
    if (name) setAccountPrefs((p) => (p.lastView === name ? {} : { lastView: name }));
  }, [route.view]);
  const watchtowerHome = route.view.kind === "watchtower" && !route.view.issue && !query;

  return (
    <div className="flex h-dvh flex-col bg-app">
      <TopBar ref={searchRef} />
      <OfflineBanner />
      <RecoveryBanner />
      <DeviceRequests />
      <div className="relative flex min-h-0 flex-1">
        {/* sidebar: docked on desktop, drawer on mobile */}
        <div className={cx("no-print hidden w-[232px] shrink-0 md:block", collapsed && "md:hidden")}>
          <Sidebar />
        </div>
        <Sheet open={mobilePane === "sidebar" && narrow} onOpenChange={(o) => !o && ui.set({ mobilePane: "list" })}>
          <SheetContent side="left" showCloseButton={false} className="w-[82vw] max-w-[300px] gap-0 p-0 data-[side=left]:border-r-0">
            <SheetTitle className="sr-only">{t("Navigation")}</SheetTitle>
            <Sidebar />
          </SheetContent>
        </Sheet>
        <main className="flex min-w-0 flex-1 overflow-hidden border-t border-l border-divider bg-pane md:rounded-tl-lg">
          {watchtowerHome ? (
            <WatchtowerOverview />
          ) : narrow ? (
            <>
              <div className={cx("no-print h-full w-full shrink-0", mobilePane === "detail" && "hidden")}>
                <ItemList />
              </div>
              <div className={cx("h-full min-w-0 flex-1 bg-pane", mobilePane !== "detail" && "hidden")}>
                <ItemDetail />
              </div>
            </>
          ) : (
            <ListDetailPanes listWidth={listWidth} />
          )}
        </main>
      </div>
      <NewItemModal />
      <GeneratorDialog />
      <ShareDialog />
      <ShareHistoryDialog />
      <HistoryDialog />
      <MoveDialog />
      <VaultDialog />
      <SettingsDialog />
      <ShortcutsDialog />
      <StartHereDialog />
      <AddCodeDialog />
      <LargeType />
      <CommandPalette />
    </div>
  );
}

/**
 * The server can't be reached: what's shown is the last synced copy. Item changes are kept on this device and synced
 * later (when this session keeps an offline copy); otherwise changes are paused.
 */
function OfflineBanner() {
  const offline = useVault((s) => s.offline);
  const offlineEdits = useVault((s) => s.offlineEdits);
  const syncing = useVault((s) => s.syncing);
  const lastSyncedAt = useVault((s) => s.lastSyncedAt);
  if (!offline) return null;
  const when = lastSyncedAt ? new Date(lastSyncedAt).toLocaleString(uiLocale(), { dateStyle: "medium", timeStyle: "short" }) : null;
  return (
    <div role="status" className="no-print flex items-center gap-3 border-b border-line bg-warn/15 px-4 py-2.5 text-[13px]">
      <CloudOff size={16} className="shrink-0 text-warn" />
      <span className="min-w-0 flex-1">
        {offlineEdits ? (
          <>
            {rich(when ? t("<b>You're offline.</b> Changes you make are kept on this device and sync when OpenPassword can reach the server (last synced {when}).") : t("<b>You're offline.</b> Changes you make are kept on this device and sync when OpenPassword can reach the server."), { b: (c) => <b>{c}</b> }, { when: when ?? "" })}
            <span className="block text-fg2">{t("Sharing, attachments, moving items to another vault, deleting permanently, and vault and account settings need a connection.")}</span>
          </>
        ) : (
          rich(when ? t("<b>You're offline.</b> You can view and copy items from the copy saved on this device (last synced {when}). Changes are paused until OpenPassword can reach the server.") : t("<b>You're offline.</b> You can view and copy items from the copy saved on this device. Changes are paused until OpenPassword can reach the server."), { b: (c) => <b>{c}</b> }, { when: when ?? "" })
        )}
      </span>
      <Button size="sm" loading={syncing} onClick={() => void sync()}>
        {t("Try again")}
      </Button>
    </div>
  );
}

function DeviceRequests() {
  const pending = useVault((s) => s.pendingDevices);
  const [approving, setApproving] = useState<string | null>(null);
  if (!pending.length) return null;
  const d = pending[0];
  return (
    <div className="no-print flex items-center gap-3 border-b border-line bg-accent/15 px-4 py-2.5 text-[13px]">
      <Laptop size={16} className="text-link" />
      <span className="min-w-0 flex-1">
        {rich(d.ip ? t("<b>New sign-in request</b> from {name} ({ip}) at {time}. Approve it only if you're signing in there yourself.") : t("<b>New sign-in request</b> from {name} at {time}. Approve it only if you're signing in there yourself."), { b: (c) => <b>{c}</b> }, { name: d.name, ip: d.ip ?? "", time: new Date(d.createdAt).toLocaleTimeString(uiLocale(), { hour: "numeric", minute: "2-digit" }) })}
            </span>
      <Button size="sm" variant="primary" onClick={() => setApproving(d.id)}>
        {t("Approve…")}
      </Button>
      {approving === d.id && <DeviceApprovalDialog device={d} approval={() => DeviceApproval.own(d)} onClose={() => (setApproving(null), void sync())} />}
      <Button size="sm" onClick={() => denyDevice(d).then(() => toast(t("Request denied"))).catch(toastError)}>
        {t("Deny")}
      </Button>
    </div>
  );
}

function Gate() {
  const mfaRequired = useVault((s) => s.mfaSetupRequired);
  return mfaRequired ? <MfaRequiredScreen /> : <Layout />;
}

export function VaultApp() {
  return (
    <AuthGate>
      <Gate />
    </AuthGate>
  );
}
