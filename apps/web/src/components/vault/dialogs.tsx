"use client";
import { useEffect, useMemo, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { Copy, Link2, RotateCcw, Trash2, UserPlus, X, LogOut, Plane, UsersRound } from "lucide-react";
import { fromLegacyPermission, getPassword, isEmptyField, passwordHistory, presetMask, vaultCan, vaultPermissions, withHistory, type Item, type MemberInfo, type VaultAttrs, type VaultIcon as VaultIconId, tn } from "@openpassword/core";
import type { GroupAccessEntry, PublicKeyJwk, VaultAccessEntry } from "@openpassword/core";
import { Avatar, Button, IconButton, Input, Kbd, Label, SegmentedControl, SelectMenu, Spinner, Toggle, cx, modKey } from "@/components/ui";
import { Modal, confirmDialog, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { Menu } from "@/components/ui/menu";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VAULT_COLORS, VAULT_ICONS, VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { navigate } from "@/lib/router";
import { createVault, deleteVault, grantVault, grantVaultGroup, moveItems, revokeVault, revokeVaultGroup, saveItem, setVaultTravelSafe, shareItem, updateVault, useVault } from "@/lib/vault";
import { can, canAll } from "@/lib/vault-model";
import { EnforcementLegend, PermissionDialog, PermissionPicker, PermissionSummary, needs } from "./permissions";
import { FieldView, PasswordChars, Markdown } from "./field-view";
import { EnvironmentVariables, isVariableField } from "./environment";
import { ui, useUI } from "./ui-store";
import { KeyFingerprint } from "@/components/vault/key-fingerprint";
import { pinSubject } from "@openpassword/core";
import { msg, t } from "@openpassword/core";
import { counts } from "@/lib/counts";
import { uiLocale } from "@/lib/locale";

// ───────────────────────────── Share ─────────────────────────────

const EXPIRY = [
  { label: msg("1 hour"), ms: 3600e3 },
  { label: msg("1 day"), ms: 864e5 },
  { label: msg("7 days"), ms: 7 * 864e5 },
  { label: msg("14 days"), ms: 14 * 864e5 },
  { label: msg("30 days"), ms: 30 * 864e5 },
];

export function ShareDialog() {
  const id = useUI((s) => s.shareItemId);
  const item = useVault((s) => (id ? s.items[id] : undefined));
  const policies = useVault((s) => s.policies);
  const [expiry, setExpiry] = useState(EXPIRY[2].ms);
  const [who, setWho] = useState<"anyone" | "emails">("anyone");
  const [emails, setEmails] = useState("");
  const [oneTime, setOneTime] = useState(false);
  const [link, setLink] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [lastId, setLastId] = useState(id);
  if (id !== lastId) {
    setLastId(id);
    setLink(null);
    setEmails("");
    setWho("anyone");
    setOneTime(false);
  }
  const close = () => ui.set({ shareItemId: null });
  const allowed = EXPIRY.filter((e) => e.ms <= policies.maxShareDays * 864e5);
  if (!item) return null;
  const create = async () => {
    setBusy(true);
    try {
      const list = who === "emails" ? emails.split(/[\s,;]+/).map((e) => e.trim()).filter(Boolean) : [];
      if (who === "emails" && !list.length) throw new Error(t("Enter at least one email address"));
      setLink(await shareItem(item, { expiresInMs: Math.min(expiry, policies.maxShareDays * 864e5), oneTime, emails: list }));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={!!id} onClose={close} title={t("Share “{title}”", { title: item.title })} width={480}>
      <div className="p-5">
        {!policies.allowItemSharing ? (
          <p className="text-[14px] text-fg2">{t("Your administrator has turned off item sharing for this account.")}</p>
        ) : link ? (
          <>
            <div className="flex items-center gap-3 rounded-xl bg-card p-3 ring-1 ring-line">
              <CategoryIcon category={item.category} size={36} url={item.websites[0]?.url} title={item.title} />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[14px] font-semibold">{item.title}</div>
                <div className="text-[12px] text-fg2">
                  {t("Expires in {time}", { time: t(EXPIRY.find((e) => e.ms === expiry)?.label ?? "—") })} · {oneTime ? t("1 view") : t("multiple views")} · {who === "anyone" ? t("anyone with the link") : t("specific people")}
                </div>
              </div>
            </div>
            <div className="mt-4 flex gap-2">
              <Input readOnly value={link} className="font-mono text-[12px]" onFocus={(e) => e.target.select()} />
              <Button variant="primary" icon={<Copy size={14} />} onClick={() => copyText(link, t("Link copied"))}>
                {t("Copy")}
              </Button>
            </div>
            <p className="mt-3 text-[12.5px] leading-relaxed text-fg2">
              {t("The item is encrypted with a key that only exists in this link. Anyone who opens it sees a copy of the item as it is now — later changes aren't shared.")}
              {who === "emails" && <> {t("Recipients confirm their email address before the item is shown.")}</>}
            </p>
          </>
        ) : (
          <div className="space-y-5 text-[14px]">
            <div>
              <Label>{t("Link expires after")}</Label>
              <SelectMenu label={t("Link expires after")} className="h-9 w-full justify-between text-[14px]" value={expiry} onChange={setExpiry} options={allowed.map((e) => ({ value: e.ms, label: t(e.label) }))} />
            </div>
            <div>
              <Label>{t("Available to")}</Label>
              <SegmentedControl
                value={who}
                onChange={setWho}
                options={[
                  { value: "anyone", label: t("Anyone with the link") },
                  { value: "emails", label: t("Only some people") },
                ]}
              />
              {who === "emails" && <Input className="mt-2" placeholder={t("Email addresses, separated by commas")} value={emails} onChange={(e) => setEmails(e.target.value)} />}
            </div>
            <div className="flex items-center justify-between">
              <div>
                <div>{t("Only allow one view")}</div>
                <div className="text-[12px] text-fg2">{t("The link stops working after it's opened once.")}</div>
              </div>
              <Toggle checked={oneTime} onChange={setOneTime} label={t("Only allow one view")} />
            </div>
            <Button variant="primary" className="w-full" loading={busy} icon={<Link2 size={15} />} onClick={create}>
              {t("Get Link to Share")}
            </Button>
            {!!item.shares?.length && (
              <button type="button" className="mx-auto block text-[13px] text-link hover:underline" onClick={() => ui.set({ shareItemId: null, shareHistoryId: item.id })}>
                {t("Sharing History…")}
              </button>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}

// ───────────────────────────── History ─────────────────────────────

function fmt(ts: number) {
  return new Date(ts).toLocaleString(uiLocale(), { month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit" });
}

export function HistoryDialog() {
  const id = useUI((s) => s.historyItemId);
  const item = useVault((s) => (id ? s.items[id] : undefined));
  const me = useVault((s) => s.me);
  const [sel, setSel] = useState(0);
  const [tab, setTab] = useState<"versions" | "passwords">("versions");
  const [lastId, setLastId] = useState(id);
  if (id !== lastId) {
    setLastId(id);
    setSel(0);
    setTab("versions");
  }
  if (!item) return null;
  const close = () => ui.set({ historyItemId: null });
  if (!can(item.vaultId, "view_item_history")) {
    return (
      <Modal open={!!id} onClose={close} title={t("Item History")} width={460}>
        <p className="p-6 text-[13.5px] text-fg2">{t("Your permissions in this vault don't include viewing item history. Ask someone who manages the vault.")}</p>
      </Modal>
    );
  }
  const canRestore = can(item.vaultId, "edit_items");
  const versions = item.history;
  const v = versions[sel];
  const pwHistory = passwordHistory(item);
  const restore = async () => {
    if (!v || !(await confirmDialog({ title: t("Restore this version?"), message: t("The item will be changed back to how it was on {fmt}. The current version is kept in history.", { fmt: fmt(v.savedAt) }), confirmLabel: t("Restore") })))
      return;
    try {
      await saveItem(withHistory(item, { ...item, ...v.snapshot, id: item.id, vaultId: item.vaultId, version: item.version, history: item.history, shares: item.shares, locations: v.snapshot.locations }, me?.id));
      toast(t("Version restored"));
      close();
    } catch (e) {
      toastError(e);
    }
  };
  return (
    <Modal open={!!id} onClose={close} title={t("Item History")} width={820}>
      <div className={cx("flex justify-center border-b border-line p-3", item.category === "ENVIRONMENT" && "hidden")}>
        <SegmentedControl
          value={tab}
          onChange={setTab}
          options={[
            { value: "versions", label: t("Versions ({count})", { count: versions.length }) },
            { value: "passwords", label: t("Password History ({count})", { count: pwHistory.length }) },
          ]}
        />
      </div>
      {tab === "passwords" ? (
        <div className="divide-y divide-line">
          {pwHistory.length === 0 && <p className="p-8 text-center text-[13px] text-fg2">{t("This item's password hasn't changed.")}</p>}
          {pwHistory.map((p, i) => (
            <div key={i} className="group flex items-center gap-3 px-5 py-3">
              <div className="min-w-0 flex-1">
                <PasswordChars value={p.value} className="text-[14px]" />
                <div className="text-[12px] text-fg2">{t("Used until {fmt}", { fmt: fmt(p.changedAt) })}</div>
              </div>
              <Button size="sm" onClick={() => copyText(p.value, t("Password copied"), { sensitive: true })}>
                {t("Copy")}
              </Button>
            </div>
          ))}
        </div>
      ) : versions.length === 0 ? (
        <p className="p-8 text-center text-[13px] text-fg2">{t("There are no earlier versions of this item.")}</p>
      ) : (
        <div className="flex h-[60vh] min-h-0">
          <ul className="w-56 shrink-0 overflow-y-auto border-r border-line p-2">
            <li className="px-3 py-2 text-[12px] text-fg3">{t("Current — {fmt}", { fmt: fmt(item.updatedAt) })}</li>
            {versions.map((h, i) => (
              <li key={i}>
                <button onClick={() => setSel(i)} className={cx("w-full rounded-md px-3 py-2 text-left text-[13px]", sel === i ? "bg-listsel font-medium" : "hover:bg-hover")}>
                  {fmt(h.savedAt)}
                  <div className="text-[11.5px] text-fg2">{h.savedBy === me?.id ? t("You") : t("Another person")}</div>
                </button>
              </li>
            ))}
          </ul>
          <div className="min-w-0 flex-1 overflow-y-auto p-5">
            {v && (
              <>
                <div className="flex items-center gap-3">
                  <CategoryIcon category={v.snapshot.category} size={40} url={v.snapshot.websites[0]?.url} title={v.snapshot.title} />
                  <div className="min-w-0 flex-1 text-[18px] font-semibold">{v.snapshot.title}</div>
                  <Button variant="primary" icon={<RotateCcw size={14} />} onClick={restore} disabled={!canRestore}>
                    {t("Restore")}
                  </Button>
                </div>
                {v.snapshot.category === "ENVIRONMENT" && <EnvironmentVariables key={sel} item={{ ...item, ...v.snapshot } as Item} readOnly />}
                <div className="mt-4 divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
                  {v.snapshot.sections.flatMap((s) => s.fields.filter((f) => !isEmptyField(f) && !(v.snapshot.category === "ENVIRONMENT" && isVariableField(f)))).map((f) => (
                    <FieldView key={f.id} field={f} item={{ ...item, ...v.snapshot } as Item} />
                  ))}
                  {v.snapshot.websites.filter((w) => w.url).map((w) => (
                    <div key={w.id} className="px-4 py-2.5">
                      <div className="text-[12px] text-fg2">{w.label}</div>
                      <div className="text-[14px] text-link">{w.url}</div>
                    </div>
                  ))}
                  {v.snapshot.notes && (
                    <div className="px-4 py-2.5">
                      <div className="text-[12px] text-fg2">{t("notes")}</div>
                      <Markdown text={v.snapshot.notes} />
                    </div>
                  )}
                </div>
                {getPassword(v.snapshot) !== getPassword(item) && getPassword(v.snapshot) && <p className="mt-3 text-[12px] text-warn">{t("This version has a different password.")}</p>}
              </>
            )}
          </div>
        </div>
      )}
    </Modal>
  );
}

// ───────────────────────────── Move / Copy ─────────────────────────────

export function MoveDialog() {
  const ids = useUI((s) => s.moveIds);
  // Moving or copying into a vault needs Create items there.
  const vaults = useVault(useShallow((s) => s.vaults.filter((v) => vaultCan(v, "create_items"))));
  const items = useVault((s) => s.items);
  const [target, setTarget] = useState<string | null>(null);
  const [busy, setBusy] = useState<"move" | "copy" | null>(null);
  if (!ids) return null;
  const from = new Set(ids.map((id) => items[id]?.vaultId));
  const selected = ids.map((id) => items[id]).filter(Boolean);
  // Moving out needs Delete items in the source vault; copying out needs Copy and share items.
  const canMove = canAll(selected, "delete_items");
  const canCopy = canAll(selected, "copy_and_share_items");
  const close = () => (ui.set({ moveIds: null }), setTarget(null));
  const run = async (mode: "move" | "copy") => {
    if (!target) return;
    setBusy(mode);
    try {
      await moveItems(ids, target, mode);
      {
        const name = vaults.find((v) => v.id === target)?.name ?? "";
        toast(mode === "move" ? tn("Moved {count} item to {name}", "Moved {count} items to {name}", ids.length, { name }) : tn("Copied {count} item to {name}", "Copied {count} items to {name}", ids.length, { name }));
      }
      ui.set({ selection: [] });
      close();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };
  return (
    <Modal
      open
      onClose={close}
      title={tn("Move or copy {count} item", "Move or copy {count} items", ids.length)}
      width={440}
      footer={
        <>
          <Button onClick={close}>{t("Cancel")}</Button>
          <Button disabled={!target || !canCopy} title={canCopy ? undefined : needs("copy_and_share_items")} loading={busy === "copy"} onClick={() => run("copy")}>
            {t("Copy")}
          </Button>
          <Button variant="primary" disabled={!target || from.has(target) || !canMove} title={canMove ? undefined : needs("delete_items")} loading={busy === "move"} onClick={() => run("move")}>
            {t("Move")}
          </Button>
        </>
      }
    >
      <div className="p-3">
        <p className="px-2 pb-2 text-[12.5px] text-fg2">{t("Items are re-encrypted with the destination vault's key, including attachments. Everyone with access to that vault will be able to see them.")}</p>
        {!canMove && !canCopy && <p className="px-2 pb-2 text-[12.5px] text-warn">{t("Your permissions don't allow moving or copying these items out of their vault.")}</p>}
        {vaults.map((v) => (
          <button key={v.id} onClick={() => setTarget(v.id)} className={cx("flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-[14px]", target === v.id ? "bg-listsel" : "hover:bg-hover")}>
            <VaultIcon icon={v.icon} color={v.color} size={24} />
            <span className="flex-1">{v.name}</span>
            {from.has(v.id) && <span className="text-[12px] text-fg3">{t("current")}</span>}
          </button>
        ))}
      </div>
    </Modal>
  );
}

// ───────────────────────────── Vault create / settings / people ─────────────────────────────

function GuestTag() {
  return <span className="ml-1 rounded-full bg-warn/15 px-1.5 py-px text-[10.5px] font-semibold uppercase tracking-wide text-warn">{t("Guest")}</span>;
}

function VaultPeople({ vaultId }: { vaultId: string }) {
  const me = useVault((s) => s.me)!;
  const [access, setAccess] = useState<VaultAccessEntry[] | null>(null);
  const [members, setMembers] = useState<MemberInfo[]>([]);
  const [adding, setAdding] = useState<MemberInfo | null>(null);
  const load = () => api.vaultAccess(vaultId).then(setAccess).catch(toastError);
  useEffect(() => {
    load();
    api.members().then(setMembers).catch(() => setMembers([]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vaultId]);
  if (!access) return <div className="flex justify-center p-8"><Spinner /></div>;
  const others = members.filter((m) => m.state === "active" && !access.some((a) => a.userId === m.id));
  const grant = (m: Pick<MemberInfo, "id" | "publicKey">, mask: number) => grantVault(vaultId, m, mask).then(load);
  return (
    <div>
      <div className="mb-2 flex items-center justify-between">
        <div className="text-[13px] font-semibold">{t("People with access")}</div>
        <Menu
          align="end"
          width={280}
          trigger={(
            <Button size="sm" icon={<UserPlus size={13} />} disabled={!others.length}>
              {t("Add People")}
            </Button>
          )}
          entries={others.map((m) => ({ label: m.role === "guest" ? t("{name} (guest)", { name: m.name }) : m.name, description: m.email, onSelect: () => setAdding(m) }))}
        />
      </div>
      <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
        {access.map((a) => {
          const member = members.find((m) => m.id === a.userId);
          const mask = a.permissions ?? fromLegacyPermission(a.permission);
          return (
            <div key={a.userId} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2.5">
              <Avatar name={a.name} color={a.avatarColor} size={28} />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13.5px] font-medium">
                  {a.name} {a.userId === me.id && <span className="text-fg3">{t("(you)")}</span>}
                  {a.role === "guest" && <GuestTag />}
                </div>
                <div className="truncate text-[12px] text-fg2">{a.email}</div>
              </div>
              <div className="flex items-center gap-2">
                <PermissionPicker
                  label={t("Permission for {name}", { name: a.name })}
                  who={a.name}
                  value={mask}
                  guest={a.role === "guest"}
                  disabled={!member || a.userId === me.id}
                  onChange={(next) => (member ? grant(member, next).catch(toastError) : undefined)}
                />
                {a.userId !== me.id && (
                  <IconButton label={t("Remove {name}", { name: a.name })} size={26} onClick={() => revokeVault(vaultId, a.userId).then(load).catch(toastError)} className="text-fg3 hover:text-danger">
                    <X size={15} />
                  </IconButton>
                )}
              </div>
              {member?.publicKey && a.userId !== me.id && <KeyFingerprint publicKey={member.publicKey} subject={pinSubject.user(member.id)} name={a.name} className="basis-full pl-10" />}
            </div>
          );
        })}
      </div>
      {members.length === 0 && <p className="mt-2 text-[12px] text-fg2">{t("Invite people to your account from the admin console to share vaults with them.")}</p>}
      <VaultGroups vaultId={vaultId} />
      <EnforcementLegend className="mt-4" />
      <PermissionDialog
        open={!!adding}
        title={adding ? t("Give {name} access", { name: adding.name }) : ""}
        initial={adding?.role === "guest" ? presetMask("view") : presetMask("edit")}
        guest={adding?.role === "guest"}
        onClose={() => setAdding(null)}
        onSave={async (mask) => {
          if (!adding) return;
          try {
            await grant(adding, mask);
            toast(t("{name} can now use this vault", { name: adding.name }));
          } catch (e) {
            toastError(e);
            throw e;
          }
        }}
      />
    </div>
  );
}

function VaultGroups({ vaultId }: { vaultId: string }) {
  const [access, setAccess] = useState<GroupAccessEntry[] | null>(null);
  const [groups, setGroups] = useState<{ id: string; name: string; publicKey: PublicKeyJwk; memberCount: number }[]>([]);
  const load = () => api.vaultGroupAccess(vaultId).then(setAccess).catch(() => setAccess([]));
  useEffect(() => {
    load();
    api.shareableGroups().then(setGroups).catch(() => setGroups([]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vaultId]);
  if (!access || (!groups.length && !access.length)) return null;
  const others = groups.filter((g) => !access.some((a) => a.groupId === g.id));
  return (
    <div className="mt-5">
      <div className="mb-2 flex items-center justify-between">
        <div className="text-[13px] font-semibold">{t("Groups with access")}</div>
        <Menu
          align="end"
          width={260}
          trigger={(
            <Button size="sm" icon={<UsersRound size={13} />} disabled={!others.length}>
              {t("Add Group")}
            </Button>
          )}
          entries={others.map((g) => ({
            label: g.name,
            description: counts.member(g.memberCount),
            onSelect: () => grantVaultGroup(vaultId, g, presetMask("edit")).then(load).then(() => toast(t("{name} can now use this vault", { name: g.name }))).catch(toastError),
          }))}
        />
      </div>
      {access.length === 0 ? (
        <p className="text-[12.5px] text-fg2">{t("Give a whole group access, so new members get this vault automatically. Members get the permissions of their own grant and all their groups combined.")}</p>
      ) : (
        <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
          {access.map((a) => {
            const g = groups.find((x) => x.id === a.groupId);
            return (
              <div key={a.groupId} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2.5">
                <span className="flex size-7 items-center justify-center rounded-full bg-sel">
                  <UsersRound size={14} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13.5px] font-medium">{a.name}</div>
                  <div className="text-[12px] text-fg2">{counts.member(a.memberCount)}</div>
                </div>
                <div className="flex items-center gap-2">
                  <PermissionPicker
                    label={t("Permission for {name}", { name: a.name })}
                    who={`the ${a.name} group`}
                    value={a.permissions ?? fromLegacyPermission(a.permission)}
                    disabled={!g}
                    onChange={(mask) => (g ? grantVaultGroup(vaultId, g, mask).then(load).catch(toastError) : undefined)}
                  />
                  <IconButton label={t("Remove {name}", { name: a.name })} size={26} onClick={() => revokeVaultGroup(vaultId, a.groupId).then(load).catch(toastError)} className="text-fg3 hover:text-danger">
                    <X size={15} />
                  </IconButton>
                </div>
                {g && <KeyFingerprint publicKey={g.publicKey} subject={pinSubject.group(g.id)} name={`the ${a.name} group`} className="basis-full pl-10" />}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function VaultDialog() {
  const req = useUI((s) => s.vaultDialog);
  const vault = useVault((s) => (req?.mode === "edit" ? s.vaults.find((v) => v.id === req.id) : undefined));
  const me = useVault((s) => s.me);
  const account = useVault((s) => s.account);
  const itemCount = useVault((s) => (vault ? Object.values(s.items).filter((i) => i.vaultId === vault.id).length : 0));
  const [attrs, setAttrs] = useState<VaultAttrs>({ name: "", description: "", icon: "vault", color: VAULT_COLORS[0] });
  const [tab, setTab] = useState<"details" | "people">("details");
  const [busy, setBusy] = useState(false);
  const key = req ? (req.mode === "edit" ? req.id : "new") : null;
  const [lastKey, setLastKey] = useState(key);
  if (key !== lastKey) {
    setLastKey(key);
    setTab("details");
    setAttrs(vault ? { name: vault.name, description: vault.description, icon: vault.icon, color: vault.color } : { name: "", description: "", icon: "vault", color: VAULT_COLORS[0] });
  }
  if (!req) return null;
  const close = () => ui.set({ vaultDialog: null });
  const canManage = !vault || vaultCan(vault, "manage_vault");
  const shared = vault && vault.type !== "personal";
  const guest = me?.role === "guest";
  const save = async () => {
    if (!attrs.name.trim()) return;
    setBusy(true);
    try {
      if (vault) await updateVault(vault.id, { ...attrs, name: attrs.name.trim() });
      else {
        const id = await createVault({ ...attrs, name: attrs.name.trim() });
        navigate({ view: { kind: "vault", id } });
        if (account?.type !== "individual") {
          ui.set({ vaultDialog: { mode: "edit", id } });
          setTab("people");
          return;
        }
      }
      close();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={close}
      title={vault ? vault.name : t("New Vault")}
      width={tab === "people" ? 600 : 520}
      footer={
        tab === "details" && canManage ? (
          <>
            {shared && (
              <Button
                variant="ghost"
                className="mr-auto text-danger"
                icon={<Trash2 size={14} />}
                onClick={async () => {
                  const typed = await promptDialog({ title: t("Delete “{name}”?", { name: vault!.name }), message: tn("This permanently deletes the vault and its {count} item for everyone. Type the vault name to confirm.", "This permanently deletes the vault and its {count} items for everyone. Type the vault name to confirm.", itemCount), confirmLabel: t("Delete Vault"), danger: true });
                  if (typed?.trim() !== vault!.name) {
                    if (typed !== null) toast(t("The name didn't match"), { icon: "error" });
                    return;
                  }
                  await deleteVault(vault!.id).then(() => (close(), navigate({ view: { kind: "all" } }), toast(t("Vault deleted")))).catch(toastError);
                }}
              >
                {t("Delete Vault")}
              </Button>
            )}
            <Button onClick={close}>{t("Cancel")}</Button>
            <Button variant="primary" onClick={save} loading={busy} disabled={!attrs.name.trim()}>
              {vault ? t("Save") : t("Create Vault")}
            </Button>
          </>
        ) : undefined
      }
    >
      {shared && (
        <div className="flex justify-center border-b border-line p-3">
          <SegmentedControl value={tab} onChange={setTab} options={[{ value: "details", label: t("Details") }, { value: "people", label: guest ? t("Access") : t("People ({memberCount})", { memberCount: vault!.memberCount }) }]} />
        </div>
      )}
      <div className="p-5">
        {tab === "people" && vault ? (
          canManage ? (
            <VaultPeople vaultId={vault.id} />
          ) : (
            <div className="space-y-4 text-[13.5px] text-fg2">
              <p>{guest ? t("You're a guest in this vault. These are your permissions here:") : t("You can use this vault but not manage who has access. These are your permissions here:")}</p>
              <PermissionSummary value={vaultPermissions(vault)} />
              <EnforcementLegend />
              <Button
                icon={<LogOut size={14} />}
                onClick={async () => {
                  if (await confirmDialog({ title: t("Leave “{name}”?", { name: vault.name }), message: t("You'll lose access to its items until someone adds you again."), confirmLabel: t("Leave"), danger: true }))
                    revokeVault(vault.id, me!.id).then(close).catch(toastError);
                }}
              >
                {t("Leave Vault")}
              </Button>
            </div>
          )
        ) : (
          <div className="space-y-4">
            <div className="flex items-center gap-4">
              <VaultIcon icon={attrs.icon} color={attrs.color} size={56} />
              <div className="flex-1">
                <Label>{t("Name")}</Label>
                <Input autoFocus disabled={!canManage} value={attrs.name} placeholder={t("Vault name")} onChange={(e) => setAttrs({ ...attrs, name: e.target.value })} onKeyDown={(e) => e.key === "Enter" && save()} />
              </div>
            </div>
            <div>
              <Label>{t("Description")}</Label>
              <Input disabled={!canManage} value={attrs.description} placeholder={t("Optional")} onChange={(e) => setAttrs({ ...attrs, description: e.target.value })} />
            </div>
            <div>
              <Label>{t("Icon")}</Label>
              <div className="grid grid-cols-8 gap-1.5">
                {(Object.keys(VAULT_ICONS) as VaultIconId[]).map((ic) => {
                  const I = VAULT_ICONS[ic];
                  return (
                    <button key={ic} aria-label={ic} disabled={!canManage} onClick={() => setAttrs({ ...attrs, icon: ic })} className={cx("flex aspect-square items-center justify-center rounded-lg ring-1", attrs.icon === ic ? "bg-listsel ring-accent" : "ring-line hover:bg-hover")}>
                      <I size={17} />
                    </button>
                  );
                })}
              </div>
            </div>
            <div>
              <Label>{t("Color")}</Label>
              <div className="flex flex-wrap gap-2">
                {VAULT_COLORS.map((c) => (
                  <button key={c} aria-label={c} disabled={!canManage} onClick={() => setAttrs({ ...attrs, color: c })} className={cx("size-7 rounded-full ring-offset-2 ring-offset-[var(--bg-elev)]", attrs.color === c && "ring-2 ring-accent")} style={{ background: c }} />
                ))}
              </div>
            </div>
            {vault && canManage && (
              <div className="flex items-center justify-between gap-4 rounded-xl bg-card px-4 py-3 ring-1 ring-line">
                <div>
                  <div className="flex items-center gap-1.5 text-[13.5px] font-medium">
                    <Plane size={14} /> {" "}{t("Safe for travel")}
                  </div>
                  <div className="text-[12px] text-fg2">{t("Keep this vault on devices when Travel Mode is on.")}</div>
                </div>
                <Toggle checked={vault.travelSafe} onChange={(v) => setVaultTravelSafe(vault.id, v).catch(toastError)} label={t("Safe for travel")} />
              </div>
            )}
            {vault && !canManage && <p className="text-[12.5px] text-fg2">{t("Only people who can manage this vault can change its details.")}</p>}
            {!vault && account?.type !== "individual" && <p className="text-[12.5px] text-fg2">{t("After creating the vault you can choose who in {name} can use it, and with which permissions.", { name: account?.name ?? "" })}</p>}
          </div>
        )}
      </div>
    </Modal>
  );
}

// ───────────────────────────── Large type ─────────────────────────────

export function LargeType() {
  const value = useUI((s) => s.largeType);
  useEffect(() => {
    if (!value) return;
    const close = () => ui.set({ largeType: null });
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [value]);
  if (!value) return null;
  return (
    <div className="animate-fade fixed inset-0 z-[80] flex items-center justify-center bg-black/80 p-6" onClick={() => ui.set({ largeType: null })}>
      <div className="flex max-w-[92vw] flex-wrap justify-center gap-1.5 rounded-2xl bg-elev p-5 shadow-pop">
        {[...value].map((c, i) => (
          <div key={i} className={cx("flex w-[52px] flex-col items-center rounded-lg py-2", i % 2 ? "bg-card" : "bg-transparent")}>
            <span className={cx("font-mono text-[40px] leading-none", /[0-9]/.test(c) ? "pw-digit" : /[^A-Za-z0-9]/.test(c) ? "pw-symbol" : "text-fg")}>{c === " " ? "␣" : c}</span>
            <span className="mt-1.5 text-[11px] text-fg3">{i + 1}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ───────────────────────────── Shortcuts ─────────────────────────────

export function ShortcutsDialog() {
  const open = useUI((s) => s.shortcutsOpen);
  const m = modKey();
  const groups = useMemo(
    () => [
      {
        title: t("General"),
        rows: [
          [`${m}K`, t("Command palette")],
          [`${m}F`, t("Search")],
          [`${m}N`, t("New item")],
          [`${m}G`, t("Password generator")],
          [`${m},`, t("Settings")],
          [`${m}⇧L`, t("Lock")],
          [`${m}/`, t("Keyboard shortcuts")],
        ],
      },
      {
        title: t("Items"),
        rows: [
          ["↑ ↓", t("Select previous / next item")],
          [`${m}E`, t("Edit item")],
          [`${m}S`, t("Save item")],
          ["Esc", t("Cancel editing / clear search")],
          [`${m}C`, t("Copy username")],
          [`${m}⇧C`, t("Copy password")],
          [`${m}⌥C`, t("Copy one-time password")],
          [`${m}⇧F`, t("Toggle favorite")],
          [`${m}D`, t("Duplicate item")],
          ["⌫", t("Delete item")],
          [`${m}-click / ⇧-click`, t("Select multiple items")],
        ],
      },
    ],
    [m],
  );
  return (
    <Modal open={open} onClose={() => ui.set({ shortcutsOpen: false })} title={t("Keyboard Shortcuts")} width={560}>
      <div className="grid gap-6 p-5 sm:grid-cols-2">
        {groups.map((g) => (
          <div key={g.title}>
            <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-fg2">{g.title}</h3>
            <div className="space-y-1.5">
              {g.rows.map(([k, label]) => (
                <div key={label} className="flex items-center justify-between gap-3 text-[13px]">
                  <span>{label}</span>
                  <Kbd className="shrink-0">{k}</Kbd>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Modal>
  );
}
