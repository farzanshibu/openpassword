"use client";
import { useCallback, useMemo, useState } from "react";
import { Check, ChevronRight, Info, Lock, Pencil, Plane, Plus, UsersRound, Vault as VaultGlyph, X } from "lucide-react";
import { PERMISSION_PRESETS, describePermissions, fromLegacyPermission, hasPermission, presetMask, vaultPermissions, type GroupAccessEntry, type MemberInfo, type PermissionPresetId, type VaultAttrs, type VaultIcon as VaultIconId, type VaultType, tn } from "@openpassword/core";
import { Avatar, Button, IconButton, Input, Toggle, cx } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { VAULT_COLORS, VAULT_ICONS, VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { createVault, deleteVault, grantVault, grantVaultGroup, revokeVault, revokeVaultGroup, setVaultTravelSafe, sync, updateVault, useVault, wrapVaultKeyFor } from "@/lib/vault";
import { EnforcementLegend, PermissionPicker } from "@/components/vault/permissions";
import {
  VAULT_TYPE_LABEL,
  fmtDate,
  isServiceEmail,
  loadVaultDirectory,
  useLoad,
  useMe,
  useNow,
  relTime,
  fullTime,
  type DirectoryVault,
} from "./data";
import { Badge, Callout, Checkbox, EmptyState, Field, PageHeader, Panel, Pending, SearchInput, Select, SettingRow, Table, Td, Th, Tr, YouBadge, errorMessage } from "./kit";
import { isTeamGroup } from "./keys";
import { KeyFingerprint } from "@/components/vault/key-fingerprint";
import { pinSubject } from "@openpassword/core";
import { t } from "@openpassword/core";
import { counts } from "@/lib/counts";
import { formatNumber, uiLocale } from "@/lib/locale";

/** Presets offered when adding someone (Custom… is available on their row afterwards). */
const PRESET_OPTIONS = PERMISSION_PRESETS;
const presetHint = (id: PermissionPresetId) => t(PERMISSION_PRESETS.find((p) => p.id === id)!.description);
const loadAccountMembers = () => api.members();
const loadShareableGroups = () => api.shareableGroups();

interface VaultRow extends DirectoryVault {
  /** this administrator's permissions (bitmask), or null when they can't open the vault */
  permissions: number | null;
  /** shown to people in Travel Mode (known only for vaults this administrator can open) */
  travelSafe: boolean | null;
}

export function VaultsPage() {
  const dir = useLoad(loadVaultDirectory);
  const myVaults = useVault((s) => s.vaults);
  const now = useNow();
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [form, setForm] = useState<{ mode: "create" } | { mode: "edit"; id: string } | null>(null);

  const rows = useMemo<VaultRow[]>(() => {
    const mine = new Map(myVaults.map((v) => [v.id, v]));
    return (dir.data ?? [])
      .map((d) => {
        const v = mine.get(d.id);
        // Prefer the live, decrypted copy from the vault store (it reflects edits made here).
        const attrs = v ? { name: v.name, description: v.description, icon: v.icon, color: v.color } : d.attrs;
        return { ...d, attrs, permissions: v ? vaultPermissions(v) : null, travelSafe: v ? v.travelSafe : null };
      })
      .sort((a, b) => (!!b.attrs ? 1 : 0) - (!!a.attrs ? 1 : 0) || (a.attrs?.name ?? "").localeCompare(b.attrs?.name ?? "") || a.createdAt - b.createdAt);
  }, [dir.data, myVaults]);

  const needle = q.trim().toLowerCase();
  const shown = rows.filter((r) => !needle || (r.attrs?.name ?? "").toLowerCase().includes(needle) || (r.attrs?.description ?? "").toLowerCase().includes(needle));
  const vault = rows.find((r) => r.id === selected) ?? null;
  const editing = form?.mode === "edit" ? rows.find((r) => r.id === form.id) : undefined;

  return (
    <>
      <PageHeader
        title={t("Vaults")}
        description={t("Shared vaults in your account. Personal vaults are private to each person and aren't listed here.")}
        actions={
          <Button variant="primary" icon={<Plus size={15} />} onClick={() => setForm({ mode: "create" })}>
            {t("New vault")}
          </Button>
        }
      />

      <Panel
        flush
        title={dir.data ? counts.sharedVault(rows.length) : t("Shared vaults")}
        actions={rows.length > 4 ? <SearchInput value={q} onChange={setQ} placeholder={t("Search vaults")} className="w-full sm:w-56" /> : undefined}
      >
        {!dir.data ? (
          <Pending error={dir.error} onRetry={dir.reload} what={t("vaults")} />
        ) : rows.length === 0 ? (
          <EmptyState icon={VaultGlyph} title={t("No shared vaults yet")} action={<Button onClick={() => setForm({ mode: "create" })}>{t("New vault")}</Button>}>
            {t("Create a vault to share items with a team, or one for everyone in the account.")}
          </EmptyState>
        ) : shown.length === 0 ? (
          <EmptyState icon={VaultGlyph} title={t("No matches")}>
            {t("No vault you can see matches “{q}”.", { q })}
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>{t("Vault")}</Th>
                <Th className="hidden sm:table-cell">{t("Type")}</Th>
                <Th align="right">{t("People")}</Th>
                <Th align="right" className="hidden sm:table-cell">
                  {t("Items")}
                </Th>
                <Th className="hidden md:table-cell">{t("Your access")}</Th>
                <Th className="hidden lg:table-cell">{t("Updated")}</Th>
                <Th>
                  <span className="sr-only">{t("Open")}</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <Tr key={r.id} onClick={() => setSelected(r.id)} label={r.attrs?.name ?? t("Vault you don't have access to")}>
                  <Td className="max-w-[340px]">
                    <div className="flex items-center gap-3">
                      <VaultBadge attrs={r.attrs} size={30} />
                      <div className="min-w-0">
                        {r.attrs ? (
                          <>
                            <div className="truncate font-medium">{r.attrs.name}</div>
                            {r.attrs.description && <div className="truncate text-[12px] text-fg2">{r.attrs.description}</div>}
                          </>
                        ) : (
                          <div className="truncate italic text-fg2">{t("Vault you don't have access to")}</div>
                        )}
                      </div>
                    </div>
                  </Td>
                  <Td className="hidden sm:table-cell">
                    <div className="flex flex-wrap gap-1">
                      <TypeBadge type={r.type} />
                      {r.travelSafe && <TravelSafeBadge />}
                    </div>
                  </Td>
                  <Td align="right">{r.memberCount}</Td>
                  <Td align="right" className="hidden sm:table-cell">
                    {r.itemCount.toLocaleString(uiLocale())}
                  </Td>
                  <Td className="hidden md:table-cell">{r.permissions !== null ? <Badge>{describePermissions(r.permissions)}</Badge> : <span className="text-[12.5px] text-fg3">{t("No access")}</span>}</Td>
                  <Td className="hidden whitespace-nowrap text-fg2 lg:table-cell">
                    <span title={fullTime(r.updatedAt)}>{relTime(r.updatedAt, now)}</span>
                  </Td>
                  <Td align="right" className="w-px">
                    <ChevronRight size={16} className="ml-auto text-fg3" aria-hidden />
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>

      {vault && (
        <VaultModal
          key={vault.id}
          vault={vault}
          onClose={() => setSelected(null)}
          onEdit={() => {
            setSelected(null);
            setForm({ mode: "edit", id: vault.id });
          }}
          onAccessChanged={dir.reload}
          onDeleted={() => {
            setSelected(null);
            dir.mutate((l) => l.filter((v) => v.id !== vault.id));
          }}
        />
      )}
      {form && (
        <VaultFormModal
          initial={editing?.attrs ?? undefined}
          vaultId={editing?.id}
          onClose={() => {
            if (form.mode === "edit") setSelected(form.id);
            setForm(null);
          }}
          onSaved={(id) => {
            setForm(null);
            dir.reload();
            setSelected(id);
          }}
        />
      )}
    </>
  );
}

function VaultBadge({ attrs, size }: { attrs: Pick<VaultAttrs, "icon" | "color"> | null; size: number }) {
  return attrs ? (
    <VaultIcon icon={attrs.icon} color={attrs.color} size={size} />
  ) : (
    <span className="flex shrink-0 items-center justify-center rounded-full bg-card text-fg3 ring-1 ring-line" style={{ width: size, height: size }}>
      <Lock size={size * 0.45} />
    </span>
  );
}

function TypeBadge({ type }: { type: VaultType }) {
  return <Badge tone={type === "everyone" ? "accent" : "neutral"}>{type === "everyone" ? t("Everyone") : t(VAULT_TYPE_LABEL[type])}</Badge>;
}

function TravelSafeBadge() {
  return (
    <Badge tone="success">
      <Plane size={11} aria-hidden /> {" "}{t("Safe for travel")}
    </Badge>
  );
}

// ───────────────────────────── vault detail / access ─────────────────────────────

function VaultModal({
  vault,
  onClose,
  onEdit,
  onAccessChanged,
  onDeleted,
}: {
  vault: VaultRow;
  onClose: () => void;
  onEdit: () => void;
  onAccessChanged: () => void;
  onDeleted: () => void;
}) {
  const canManage = vault.permissions !== null && hasPermission(vault.permissions, "manage_vault");
  const [deleting, setDeleting] = useState(false);

  const remove = async () => {
    const ok = await confirmDialog({
      title: t("Delete {name}?", { name: vault.attrs?.name ?? t("this vault") }),
      message: (
        <>
          {tn("{count} item in this vault will be permanently deleted for everyone who has access. This can't be undone.", "{count} items in this vault will be permanently deleted for everyone who has access. This can't be undone.", vault.itemCount)} {tn("{count} person has access.", "{count} people have access.", vault.memberCount)}
        </>
      ),
      confirmLabel: t("Delete vault"),
      danger: true,
    });
    if (!ok) return;
    setDeleting(true);
    try {
      await deleteVault(vault.id);
      toast(t("Deleted {name}", { name: vault.attrs?.name ?? t("vault") }));
      onDeleted();
    } catch (e) {
      toastError(e);
      setDeleting(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={vault.attrs?.name ?? t("Vault")}
      width={600}
      footer={
        <>
          {canManage && (
            <>
              <Button variant="danger" onClick={remove} loading={deleting}>
                {t("Delete vault")}
              </Button>
              <Button icon={<Pencil size={14} />} onClick={onEdit}>
                {t("Edit details")}
              </Button>
            </>
          )}
          <span className="flex-1" />
          <Button onClick={onClose}>{t("Close")}</Button>
        </>
      }
    >
      <div className="space-y-5 p-5">
        <div className="flex items-center gap-4">
          <VaultBadge attrs={vault.attrs} size={48} />
          <div className="min-w-0">
            <h3 className={cx("truncate text-[17px] font-semibold", !vault.attrs && "italic text-fg2")}>{vault.attrs?.name ?? t("Vault you don't have access to")}</h3>
            {vault.attrs?.description && <p className="truncate text-[13px] text-fg2">{vault.attrs.description}</p>}
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              <TypeBadge type={vault.type} />
              {vault.travelSafe && <TravelSafeBadge />}
              <Badge>{counts.item(vault.itemCount)}</Badge>
              <Badge>{t("Created {fmtDate}", { fmtDate: fmtDate(vault.createdAt) })}</Badge>
            </div>
          </div>
        </div>

        {vault.permissions === null ? (
          <Callout tone="neutral" icon={Lock}>
            {vault.memberCount === 1 ? t("You don't have access to this vault. Vaults are end-to-end encrypted, so only people with access can see its name and items or share it with others. Ask someone who manages it (1 person has access) to add you.") : t("You don't have access to this vault. Vaults are end-to-end encrypted, so only people with access can see its name and items or share it with others. Ask someone who manages it ({count} people have access) to add you.", { count: formatNumber(vault.memberCount) })}
          </Callout>
        ) : (
          <>
            {vault.type === "everyone" && (
              <Callout tone="accent" icon={Info}>
                {t("This vault is for everyone in the account. People you confirm in People get access automatically, through Team Members or directly.")}
              </Callout>
            )}
            <VaultAccess vaultId={vault.id} canManage={canManage} onChanged={onAccessChanged} />
            <VaultGroups vaultId={vault.id} canManage={canManage} onChanged={onAccessChanged} />
            {canManage && <TravelSafe vaultId={vault.id} />}
          </>
        )}
      </div>
    </Modal>
  );
}

function VaultAccess({ vaultId, canManage, onChanged }: { vaultId: string; canManage: boolean; onChanged: () => void }) {
  const me = useMe();
  const loadAccess = useCallback(() => api.vaultAccess(vaultId), [vaultId]);
  const access = useLoad(loadAccess);
  const people = useLoad(loadAccountMembers);
  const [addId, setAddId] = useState("");
  const [addPerm, setAddPerm] = useState<PermissionPresetId>("edit");
  const [busy, setBusy] = useState<string | null>(null);

  const byId = useMemo(() => new Map((people.data ?? []).map((m) => [m.id, m])), [people.data]);
  const has = new Set((access.data ?? []).map((a) => a.userId));
  const addable = (people.data ?? []).filter((m) => !has.has(m.id) && m.state === "active" && m.publicKey).sort((a, b) => a.name.localeCompare(b.name));
  const addingGuest = byId.get(addId)?.role === "guest";

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
      onChanged();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };

  const setPermission = (userId: string, permissions: number) =>
    run(userId, async () => {
      const m = byId.get(userId);
      if (!m) throw new Error(t("This person can't be found. Reload the page and try again."));
      await grantVault(vaultId, m, permissions);
      access.mutate((l) => l.map((a) => (a.userId === userId ? { ...a, permissions } : a)));
    });

  const remove = async (userId: string, name: string) => {
    const ok = await confirmDialog({ title: t("Remove {name}?", { name }), message: t("They'll lose access to every item in this vault."), confirmLabel: t("Remove"), danger: true });
    if (!ok) return;
    await run(userId, async () => {
      await revokeVault(vaultId, userId);
      access.mutate((l) => l.filter((a) => a.userId !== userId));
    });
  };

  const add = () =>
    run("add", async () => {
      const m = byId.get(addId);
      if (!m) return;
      // Guests can't manage vaults.
      await grantVault(vaultId, m, m.role === "guest" && addPerm === "manage" ? presetMask("edit") : presetMask(addPerm));
      setAddId("");
      access.reload();
      toast(t("Added {name}", { name: m.name }));
    });

  return (
    <div>
      <div className="mb-2 flex items-baseline justify-between">
        <h4 className="text-[13px] font-semibold">{t("People with access")}</h4>
        {access.data && <span className="text-[12px] text-fg3">{counts.person(access.data.length)}</span>}
      </div>
      <div className="overflow-hidden rounded-lg ring-1 ring-line">
        {!access.data ? (
          <Pending error={access.error} onRetry={access.reload} what={t("vault access")} />
        ) : (
          <ul className="max-h-80 overflow-y-auto">
            {access.data.map((a) => {
              const self = a.userId === me.id;
              const service = isServiceEmail(a.email);
              return (
                <li key={a.userId} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                  <Avatar name={a.name} color={a.avatarColor} size={28} square={service} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 truncate text-[13px] font-medium">
                      <span className="truncate">{a.name}</span>
                      {self && <YouBadge />}
                      {service && <Badge>{t("Service account")}</Badge>}
                      {a.role === "guest" && <Badge tone="warn">{t("Guest")}</Badge>}
                    </div>
                    <div className="truncate text-[11.5px] text-fg2">{a.email}</div>
                    {!self && byId.get(a.userId)?.publicKey && <KeyFingerprint publicKey={byId.get(a.userId)!.publicKey!} subject={pinSubject.user(a.userId)} name={a.name} />}
                  </div>
                  {canManage && !self ? (
                    <>
                      <PermissionPicker
                        label={t("Permission for {name}", { name: a.name })}
                        who={a.name}
                        guest={a.role === "guest"}
                        value={a.permissions ?? fromLegacyPermission(a.permission)}
                        disabled={busy === a.userId || !byId.has(a.userId)}
                        onChange={(mask) => setPermission(a.userId, mask)}
                        className="w-[150px]"
                      />
                      <IconButton label={t("Remove {name}", { name: a.name })} disabled={busy === a.userId} onClick={() => remove(a.userId, a.name)}>
                        <X size={15} />
                      </IconButton>
                    </>
                  ) : (
                    <Badge>{describePermissions(a.permissions ?? fromLegacyPermission(a.permission))}</Badge>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {canManage && access.data && (
        <div className="mt-3">
          {byId.get(addId)?.publicKey && <KeyFingerprint publicKey={byId.get(addId)!.publicKey!} subject={pinSubject.user(addId)} name={byId.get(addId)!.name} className="mb-2" />}
          {people.data && addable.length === 0 ? (
            <p className="text-[12.5px] text-fg3">{t("Everyone who can be added already has access.")}</p>
          ) : (
            <div className="flex flex-col gap-2 sm:flex-row">
              <Select value={addId} onChange={(e) => setAddId(e.target.value)} className="min-w-0 flex-1" aria-label={t("Person to add")} disabled={!people.data}>
                <option value="">{people.data ? t("Add a person or service account…") : t("Loading people…")}</option>
                {addable.map((m: MemberInfo) => (
                  <option key={m.id} value={m.id}>
                    {m.name} — {isServiceEmail(m.email) ? t("service account") : m.role === "guest" ? t("guest, {email}", { email: m.email }) : m.email}
                  </option>
                ))}
              </Select>
              <Select value={addPerm} onChange={(e) => setAddPerm(e.target.value as PermissionPresetId)} aria-label={t("Permission")} className="sm:w-36">
                {PRESET_OPTIONS.filter((p) => !addingGuest || p.id !== "manage").map((p) => (
                  <option key={p.id} value={p.id}>
                    {t(p.label)}
                  </option>
                ))}
              </Select>
              <Button variant="primary" className="h-9" disabled={!addId} loading={busy === "add"} onClick={add}>
                {t("Add")}
              </Button>
            </div>
          )}
          <p className="mt-2 text-[12px] text-fg3">
            {addingGuest ? t("{presetHint}. Choose Custom… on a person afterwards for any of the 12 permissions. Guests can use only one vault. People waiting for confirmation can be added after you confirm them.", { presetHint: presetHint(addPerm) }) : t("{presetHint}. Choose Custom… on a person afterwards for any of the 12 permissions. People waiting for confirmation can be added after you confirm them.", { presetHint: presetHint(addPerm) })}
          </p>
          <EnforcementLegend className="mt-2" />
        </div>
      )}
    </div>
  );
}

function VaultGroups({ vaultId, canManage, onChanged }: { vaultId: string; canManage: boolean; onChanged: () => void }) {
  const loadAccess = useCallback(() => api.vaultGroupAccess(vaultId), [vaultId]);
  const access = useLoad(loadAccess);
  const groups = useLoad(loadShareableGroups);
  const [addId, setAddId] = useState("");
  const [addPerm, setAddPerm] = useState<PermissionPresetId>("edit");
  const [busy, setBusy] = useState<string | null>(null);

  const byId = useMemo(() => new Map((groups.data ?? []).map((g) => [g.id, g])), [groups.data]);
  const has = new Set((access.data ?? []).map((a) => a.groupId));
  const addable = (groups.data ?? []).filter((g) => !has.has(g.id));

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
      onChanged();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };

  const setPermission = (a: GroupAccessEntry, permissions: number) =>
    run(a.groupId, async () => {
      const g = byId.get(a.groupId);
      if (!g) throw new Error(t("This group can't be found. Reload the page and try again."));
      await grantVaultGroup(vaultId, g, permissions);
      access.mutate((l) => l.map((x) => (x.groupId === a.groupId ? { ...x, permissions } : x)));
    });

  const remove = async (a: GroupAccessEntry) => {
    const ok = await confirmDialog({
      title: t("Remove {name}?", { name: a.name }),
      message: t("People in the group lose access to this vault, unless they also have access themselves or through another group."),
      confirmLabel: t("Remove"),
      danger: true,
    });
    if (!ok) return;
    await run(a.groupId, async () => {
      await revokeVaultGroup(vaultId, a.groupId);
      access.mutate((l) => l.filter((x) => x.groupId !== a.groupId));
    });
  };

  const add = () =>
    run("add", async () => {
      const g = byId.get(addId);
      if (!g) return;
      await grantVaultGroup(vaultId, g, presetMask(addPerm));
      setAddId("");
      access.reload();
      toast(t("Gave {name} access", { name: g.name }));
    });

  // Nothing to show to someone who can't manage the vault and no groups have access.
  if (!canManage && access.data?.length === 0) return null;

  return (
    <div>
      <div className="mb-2 flex items-baseline justify-between">
        <h4 className="text-[13px] font-semibold">{t("Groups with access")}</h4>
        {access.data && <span className="text-[12px] text-fg3">{counts.group(access.data.length)}</span>}
      </div>
      <div className="overflow-hidden rounded-lg ring-1 ring-line">
        {!access.data ? (
          <Pending error={access.error} onRetry={access.reload} what={t("group access")} />
        ) : access.data.length === 0 ? (
          <p className="px-4 py-5 text-center text-[13px] text-fg2">{t("No groups have access to this vault.")}</p>
        ) : (
          <ul>
            {access.data.map((a) => (
              <li key={a.groupId} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-card text-fg2 ring-1 ring-line">
                  <UsersRound size={14} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px] font-medium">{a.name}</div>
                  <div className="text-[11.5px] text-fg2">{counts.member(a.memberCount)}</div>
                </div>
                {canManage ? (
                  <>
                    <PermissionPicker
                      label={t("Permission for {name}", { name: a.name })}
                      who={`the ${a.name} group`}
                      value={a.permissions ?? fromLegacyPermission(a.permission)}
                      disabled={busy === a.groupId || !byId.has(a.groupId)}
                      onChange={(mask) => setPermission(a, mask)}
                      className="w-[150px]"
                    />
                    <IconButton label={t("Remove {name}", { name: a.name })} disabled={busy === a.groupId} onClick={() => remove(a)}>
                      <X size={15} />
                    </IconButton>
                  </>
                ) : (
                  <Badge>{describePermissions(a.permissions ?? fromLegacyPermission(a.permission))}</Badge>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
      {canManage && access.data && (
        <div className="mt-3">
          {groups.data && addable.length === 0 ? (
            <p className="text-[12.5px] text-fg3">
              {groups.data.length === 0 ? t("No groups can be given vault access yet. Set one up in Groups.") : t("Every group that can be added already has access.")}
            </p>
          ) : (
            <div className="flex flex-col gap-2 sm:flex-row">
              <Select value={addId} onChange={(e) => setAddId(e.target.value)} className="min-w-0 flex-1" aria-label={t("Group to add")} disabled={!groups.data}>
                <option value="">{groups.data ? t("Add a group…") : t("Loading groups…")}</option>
                {addable.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name} — {counts.member(g.memberCount)}
                  </option>
                ))}
              </Select>
              <Select value={addPerm} onChange={(e) => setAddPerm(e.target.value as PermissionPresetId)} aria-label={t("Group permission")} className="sm:w-36">
                {PRESET_OPTIONS.map((p) => (
                  <option key={p.id} value={p.id}>
                    {t(p.label)}
                  </option>
                ))}
              </Select>
              <Button variant="primary" className="h-9" disabled={!addId} loading={busy === "add"} onClick={add}>
                {t("Add")}
              </Button>
            </div>
          )}
          <p className="mt-2 text-[12px] text-fg3">{t("Everyone in the group can open the vault, including people added to the group later. A person's permissions are those of their own access and all their groups combined.")}</p>
        </div>
      )}
    </div>
  );
}

function TravelSafe({ vaultId }: { vaultId: string }) {
  const on = useVault((s) => s.vaults.find((v) => v.id === vaultId)?.travelSafe ?? false);
  const [busy, setBusy] = useState(false);
  const change = async (v: boolean) => {
    setBusy(true);
    try {
      await setVaultTravelSafe(vaultId, v);
      toast(v ? t("Marked safe for travel") : t("No longer safe for travel"));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="overflow-hidden rounded-lg ring-1 ring-line">
      <SettingRow
        title={
          <span className="flex items-center gap-1.5">
            <Plane size={14} className="text-fg2" aria-hidden /> {" "}{t("Safe for travel")}
          </span>
        }
        description={t("People in Travel Mode only see vaults that are safe for travel. Everything else is removed from their devices until they turn Travel Mode off.")}
      >
        <Toggle checked={on} disabled={busy} onChange={change} label={t("Safe for travel")} />
      </SettingRow>
    </div>
  );
}

// ───────────────────────────── create / edit ─────────────────────────────

const ICON_IDS = Object.keys(VAULT_ICONS) as VaultIconId[];

function VaultFormModal({ initial, vaultId, onClose, onSaved }: { initial?: VaultAttrs; vaultId?: string; onClose: () => void; onSaved: (id: string) => void }) {
  const editing = !!vaultId;
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [icon, setIcon] = useState<VaultIconId>(initial?.icon ?? "vault");
  const [color, setColor] = useState(initial?.color ?? VAULT_COLORS[0]);
  const [everyone, setEveryone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const attrs: VaultAttrs = { name: name.trim(), description: description.trim(), icon, color };
    setBusy(true);
    setError(null);
    try {
      if (vaultId) {
        await updateVault(vaultId, attrs);
        toast(t("Vault updated"));
        onSaved(vaultId);
        return;
      }
      const id = await createVault(attrs, everyone ? "everyone" : "shared");
      let added = 0;
      let failed = 0;
      let viaTeam: { name: string; members: number } | null = null;
      if (everyone) {
        // "Everyone" means the people already in the account, too. With keys, Team Members covers
        // everyone now and later with a single key; otherwise share with each person directly.
        const team = (await api.shareableGroups().catch(() => [])).find((g) => isTeamGroup({ builtin: true, name: g.name }));
        if (team) {
          await grantVaultGroup(id, team, presetMask("edit"));
          viaTeam = { name: team.name, members: team.memberCount };
        } else {
          const me = useVault.getState().me;
          const members = await api.adminMembers();
          for (const m of members) {
            if (m.id === me?.id || m.state !== "active" || !m.publicKey || m.role === "guest") continue; // guests use one vault
            try {
              const encVaultKey = await wrapVaultKeyFor(id, m);
              if (!encVaultKey) throw new Error("no key");
              await api.grantVault(id, { userId: m.id, encVaultKey, permission: "edit", permissions: presetMask("edit") });
              added++;
            } catch {
              failed++;
            }
          }
          await sync();
        }
      }
      toast(
        viaTeam ? t("Created {name} and shared it with {name2}", { name: attrs.name, name2: viaTeam.name }) : everyone ? tn("Created {name} and gave {count} person access", "Created {name} and gave {count} people access", added, { name: attrs.name }) : t("Created {name}", { name: attrs.name }),
      );
      if (failed) toastError(new Error(tn("Couldn't add {count} person to the vault. Add them from the vault's access list.", "Couldn't add {count} people to the vault. Add them from the vault's access list.", failed)));
      onSaved(id);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title={editing ? t("Edit vault") : t("New vault")} width={520}>
      <form onSubmit={submit} className="space-y-4 p-5">
        <div className="flex items-center gap-4 rounded-lg bg-card px-4 py-3 ring-1 ring-line">
          <VaultIcon icon={icon} color={color} size={44} />
          <div className="min-w-0">
            <div className={cx("truncate text-[15px] font-semibold", !name.trim() && "text-fg3")}>{name.trim() || t("Vault name")}</div>
            <div className="truncate text-[12.5px] text-fg2">{description.trim() || (everyone ? t("Everyone in the account") : t("Shared vault"))}</div>
          </div>
        </div>

        <Field label={t("Name")} htmlFor="vault-name">
          <Input id="vault-name" required autoFocus maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder={t("e.g. Engineering")} />
        </Field>
        <Field label={t("Description")} htmlFor="vault-desc">
          <Input id="vault-desc" maxLength={300} value={description} onChange={(e) => setDescription(e.target.value)} placeholder={t("Optional")} />
        </Field>

        <div>
          <div className="mb-1.5 text-[12.5px] font-medium text-fg2">{t("Icon")}</div>
          <div className="grid grid-cols-8 gap-1.5" role="radiogroup" aria-label={t("Icon")}>
            {ICON_IDS.map((id) => {
              const Glyph = VAULT_ICONS[id];
              const on = id === icon;
              return (
                <button
                  key={id}
                  type="button"
                  role="radio"
                  aria-checked={on}
                  aria-label={id}
                  title={id}
                  onClick={() => setIcon(id)}
                  className={cx(
                    "flex aspect-square items-center justify-center rounded-lg transition-colors",
                    on ? "text-white" : "bg-card text-fg2 ring-1 ring-line hover:bg-hover hover:text-fg",
                  )}
                  style={on ? { background: color } : undefined}
                >
                  <Glyph size={17} />
                </button>
              );
            })}
          </div>
        </div>

        <div>
          <div className="mb-1.5 text-[12.5px] font-medium text-fg2">{t("Color")}</div>
          <div className="flex flex-wrap gap-2" role="radiogroup" aria-label={t("Color")}>
            {VAULT_COLORS.map((c) => (
              <button
                key={c}
                type="button"
                role="radio"
                aria-checked={c === color}
                aria-label={c}
                onClick={() => setColor(c)}
                className={cx("flex h-7 w-7 items-center justify-center rounded-full ring-offset-2 ring-offset-elev transition-shadow", c === color && "ring-2 ring-fg2")}
                style={{ background: c }}
              >
                {c === color && <Check size={14} color="#fff" strokeWidth={3} />}
              </button>
            ))}
          </div>
        </div>

        {!editing && (
          <label className="flex items-start gap-3 rounded-lg px-3 py-2.5 ring-1 ring-line hover:bg-hover">
            <span className="pt-0.5">
              <Checkbox checked={everyone} onChange={setEveryone} label={t("Everyone in the account")} />
            </span>
            <span>
              <span className="block text-[13px] font-medium">{t("Everyone in the account")}</span>
              <span className="block text-[12px] leading-relaxed text-fg2">
                {t("Everyone in the account gets “Can edit” access, including people you confirm later.")}
              </span>
            </span>
          </label>
        )}

        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}

        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!name.trim()}>
            {editing ? t("Save") : t("Create vault")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
