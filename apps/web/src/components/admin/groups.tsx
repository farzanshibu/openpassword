"use client";
import { useMemo, useState } from "react";
import { ChevronRight, KeyRound, Lock, Plus, ShieldCheck, TriangleAlert, UserCog, Users, UsersRound, Vault as VaultGlyph } from "lucide-react";
import type { GroupInfo, MemberInfo, VaultAttrs } from "@openpassword/core";
import { Avatar, Button, Input } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { sync, useVault } from "@/lib/vault";
import { keyContext, loadGroups, loadMembers, loadVaultDirectory, useLoad, type DirectoryVault } from "./data";
import { Badge, Callout, Checkbox, EmptyState, Field, LinkButton, PageHeader, Panel, Pending, SearchInput, StateBadge, errorMessage } from "./kit";
import { createGroupWithKeys, isRoleGroup, missingGroupHolders, saveGroupMembers, setUpGroupKeys, shareGroupKey } from "./keys";
import { t, tn } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { counts } from "@/lib/counts";
import { formatList } from "@/lib/locale";

const BUILTIN_ICON: Record<string, typeof Users> = { Owners: ShieldCheck, Administrators: UserCog, "Team Members": Users };

type VaultLook = { name: string; look: Pick<VaultAttrs, "icon" | "color"> | null; known: boolean };
type VaultNames = (id: string) => VaultLook;

/** Vault names this administrator can decrypt (their own vaults first, then the account's vault list). */
function useVaultNames(): VaultNames {
  const myVaults = useVault((s) => s.vaults);
  const dir = useLoad(loadVaultDirectory);
  return useMemo(() => {
    const mine = new Map(myVaults.map((v) => [v.id, v]));
    const all = new Map((dir.data ?? []).map((v: DirectoryVault) => [v.id, v]));
    return (id: string) => {
      const v = mine.get(id);
      if (v) return { name: v.name, look: v, known: true };
      const d = all.get(id);
      if (d?.attrs) return { name: d.attrs.name, look: d.attrs, known: true };
      return { name: t("Vault you can't access"), look: null, known: false };
    };
  }, [myVaults, dir.data]);
}

export function GroupsPage() {
  const groups = useLoad(loadGroups);
  const members = useLoad(loadMembers);
  const vaultNames = useVaultNames();
  const [selected, setSelected] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const people = useMemo(() => new Map((members.data ?? []).map((m) => [m.id, m])), [members.data]);

  const builtin = groups.data?.filter((g) => g.builtin) ?? [];
  const custom = groups.data?.filter((g) => !g.builtin) ?? [];
  const group = groups.data?.find((g) => g.id === selected) ?? null;
  const replace = (g: GroupInfo) => groups.mutate((l) => l.map((x) => (x.id === g.id ? g : x)));

  return (
    <>
      <PageHeader
        title={t("Groups")}
        description={t("Organize people into groups and give groups access to vaults. Everyone in a group can open the vaults shared with it, including people who join later.")}
        actions={
          <Button variant="primary" icon={<Plus size={15} />} onClick={() => setCreating(true)} disabled={!members.data}>
            {t("New group")}
          </Button>
        }
      />

      {!groups.data ? (
        <Panel>
          <Pending error={groups.error} onRetry={groups.reload} what={t("groups")} />
        </Panel>
      ) : (
        <div className="space-y-5">
          <Panel flush title={t("Built-in groups")} description={t("Membership is managed automatically. Team Members is everyone in the account.")}>
            <ul>
              {builtin.map((g) => (
                <GroupRow key={g.id} group={g} people={people} onOpen={() => setSelected(g.id)} />
              ))}
            </ul>
          </Panel>

          <Panel flush title={t("Custom groups")}>
            {custom.length === 0 ? (
              <EmptyState icon={UsersRound} title={t("No custom groups yet")} action={<Button onClick={() => setCreating(true)}>{t("New group")}</Button>}>
                {t("Create groups for teams or departments, like Engineering or Finance, then share vaults with the whole group at once.")}
              </EmptyState>
            ) : (
              <ul>
                {custom.map((g) => (
                  <GroupRow key={g.id} group={g} people={people} onOpen={() => setSelected(g.id)} />
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}

      {creating && members.data && (
        <NewGroupModal
          members={members.data}
          onClose={() => setCreating(false)}
          onCreated={(g) => {
            groups.mutate((l) => [...l, g]);
            setCreating(false);
            setSelected(g.id);
          }}
        />
      )}
      {group && (
        <GroupModal
          key={group.id}
          group={group}
          members={members.data}
          membersError={members.error}
          onRetryMembers={members.reload}
          vaultNames={vaultNames}
          onClose={() => setSelected(null)}
          onChange={replace}
          onDeleted={() => {
            groups.mutate((l) => l.filter((x) => x.id !== group.id));
            setSelected(null);
          }}
        />
      )}
    </>
  );
}

function GroupRow({ group, people, onOpen }: { group: GroupInfo; people: Map<string, MemberInfo>; onOpen: () => void }) {
  const Icon = (group.builtin && BUILTIN_ICON[group.name]) || UsersRound;
  const faces = group.memberIds.map((id) => people.get(id)).filter((m): m is MemberInfo => !!m);
  return (
    <li>
      <button onClick={onOpen} className="flex w-full items-center gap-3 border-b border-line px-4 py-3 text-left transition-colors last:border-b-0 hover:bg-hover">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-card text-fg2 ring-1 ring-line">
          <Icon size={17} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="flex items-center gap-2 text-[13.5px] font-medium">
            <span className="truncate">{group.name}</span>
            {group.builtin && <Badge>{t("Built-in")}</Badge>}
          </span>
          <span className="block truncate text-[12.5px] text-fg2">{group.description || t("No description")}</span>
        </span>
        <span className="hidden -space-x-1.5 sm:flex" aria-hidden>
          {faces.slice(0, 4).map((m) => (
            <span key={m.id} className="rounded-full ring-2 ring-pane">
              <Avatar name={m.name} color={m.avatarColor} size={24} />
            </span>
          ))}
        </span>
        <span className="hidden w-28 shrink-0 justify-end md:flex">
          {isRoleGroup(group) ? null : group.publicKey ? (
            <Badge tone={group.vaultIds.length ? "accent" : "neutral"}>
              <VaultGlyph size={11} aria-hidden /> {counts.vault(group.vaultIds.length)}
            </Badge>
          ) : (
            <Badge tone="warn">{t("No vault access")}</Badge>
          )}
        </span>
        <span className="w-24 shrink-0 text-right text-[12.5px] text-fg2">{counts.member(group.memberIds.length)}</span>
        <ChevronRight size={16} className="shrink-0 text-fg3" aria-hidden />
      </button>
    </li>
  );
}

/** Checkbox list of people. People waiting for confirmation can't get group keys yet. */
function PeoplePicker({ members, picked, onToggle, keyed }: { members: MemberInfo[]; picked: ReadonlySet<string>; onToggle: (id: string, on: boolean) => void; keyed: boolean }) {
  const [q, setQ] = useState("");
  const needle = q.trim().toLowerCase();
  // Guests can't be in groups (a group could give them more than their one vault).
  const candidates = members.filter((m) => m.role !== "guest" && (!needle || m.name.toLowerCase().includes(needle) || m.email.includes(needle)));
  return (
    <div className="overflow-hidden rounded-lg ring-1 ring-line">
      <div className="border-b border-line p-2">
        <SearchInput value={q} onChange={setQ} placeholder={t("Search people")} />
      </div>
      <ul className="max-h-64 overflow-y-auto">
        {candidates.map((m) => {
          const blocked = keyed && m.state === "invited" && !picked.has(m.id);
          return (
            <li key={m.id}>
              <label className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0 hover:bg-hover" title={blocked ? t("Confirm them in People first") : undefined}>
                <Checkbox checked={picked.has(m.id)} disabled={blocked} onChange={(v) => onToggle(m.id, v)} label={m.name} />
                <Avatar name={m.name} color={m.avatarColor} size={24} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[13px] font-medium">{m.name}</span>
                  <span className="block truncate text-[11.5px] text-fg2">{m.email}</span>
                </span>
                {m.state !== "active" && <StateBadge state={m.state} />}
              </label>
            </li>
          );
        })}
        {candidates.length === 0 && <li className="px-4 py-6 text-center text-[13px] text-fg2">{t("No one matches “{q}”.", { q })}</li>}
      </ul>
    </div>
  );
}

function usePicked(initial: string[]) {
  const [picked, setPicked] = useState<ReadonlySet<string>>(() => new Set(initial));
  const toggle = (id: string, on: boolean) =>
    setPicked((s) => {
      const n = new Set(s);
      if (on) n.add(id);
      else n.delete(id);
      return n;
    });
  return [picked, toggle, setPicked] as const;
}

function NewGroupModal({ members, onClose, onCreated }: { members: MemberInfo[]; onClose: () => void; onCreated: (g: GroupInfo) => void }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [picked, toggle] = usePicked([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const g = await createGroupWithKeys(keyContext(), { name: name.trim(), description: description.trim(), memberIds: [...picked] }, members);
      toast(t("Created {name}", { name: g.name }));
      onCreated(g);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} dismissable={!busy} title={t("New group")} width={520}>
      <form onSubmit={submit} className="space-y-4 p-5">
        <Field label={t("Name")} htmlFor="group-name">
          <Input id="group-name" autoFocus required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder={t("e.g. Engineering")} />
        </Field>
        <Field label={t("Description")} htmlFor="group-desc">
          <Input id="group-desc" maxLength={500} value={description} onChange={(e) => setDescription(e.target.value)} placeholder={t("Optional")} />
        </Field>
        <div>
          <div className="mb-1.5 flex items-baseline justify-between text-[12.5px] font-medium text-fg2">
            {rich(tn("Members<span>{count} person selected</span>", "Members<span>{count} people selected</span>", picked.size), { span: (c) => <span className="font-normal text-fg3">{c}</span> })}
          </div>
          <PeoplePicker members={members} picked={picked} onToggle={toggle} keyed />
          <p className="mt-1.5 text-[12px] leading-relaxed text-fg3">
            {t("The group gets its own encryption keys, created in your browser. Owners and administrators can always manage it.")}
          </p>
        </div>
        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" onClick={onClose} disabled={busy}>
            {t("Cancel")}
          </Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!name.trim()}>
            {t("Create group")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function GroupModal({
  group,
  members,
  membersError,
  onRetryMembers,
  vaultNames,
  onClose,
  onChange,
  onDeleted,
}: {
  group: GroupInfo;
  members: MemberInfo[] | undefined;
  membersError: unknown;
  onRetryMembers: () => void;
  vaultNames: VaultNames;
  onClose: () => void;
  onChange: (g: GroupInfo) => void;
  onDeleted: () => void;
}) {
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description);
  const [editingMembers, setEditingMembers] = useState(false);
  const [picked, toggle, setPicked] = usePicked(group.memberIds);
  const [busy, setBusy] = useState<string | null>(null);

  const detailsDirty = (!group.builtin && name.trim() !== group.name) || description.trim() !== group.description;
  const current = (members ?? []).filter((m) => group.memberIds.includes(m.id));
  const membersDirty = picked.size !== group.memberIds.length || group.memberIds.some((id) => !picked.has(id));
  const roleGroup = isRoleGroup(group);
  const missing = members ? missingGroupHolders(group, members) : [];
  const iHold = !!group.myEncGroupKey;

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };

  const saveDetails = () =>
    run("details", async () => {
      const g = await api.updateGroup(group.id, group.builtin ? { description: description.trim() } : { name: name.trim(), description: description.trim() });
      onChange(g);
      setName(g.name);
      setDescription(g.description);
      toast(t("Group updated"));
    });

  const saveMembers = () =>
    run("members", async () => {
      const g = await saveGroupMembers(keyContext(), group, [...picked], members ?? []);
      onChange(g);
      setPicked(new Set(g.memberIds));
      setEditingMembers(false);
      toast(t("Members updated"));
    });

  const setUpKeys = () =>
    run("keys", async () => {
      const g = await setUpGroupKeys(keyContext(), group, members ?? []);
      onChange(g);
      void sync();
      toast(t("{name} can now be given access to vaults", { name: group.name }));
    });

  const shareKey = () =>
    run("share", async () => {
      const g = await shareGroupKey(keyContext(), group, missing);
      onChange(g);
      toast(tn("Gave {count} person access to {name}'s vaults", "Gave {count} people access to {name}'s vaults", missing.length, { name: group.name }));
    });

  const remove = async () => {
    const ok = await confirmDialog({
      title: t("Delete {name}?", { name: group.name }),
      message: group.vaultIds.length ? tn("People in the group lose the access it gave them to {count} vault. The people themselves aren't affected.", "People in the group lose the access it gave them to {count} vaults. The people themselves aren't affected.", group.vaultIds.length) : t("The group will be deleted. The people in it aren't affected."),
      confirmLabel: t("Delete group"),
      danger: true,
    });
    if (!ok) return;
    await run("delete", async () => {
      await api.deleteGroup(group.id);
      toast(t("Deleted {name}", { name: group.name }));
      onDeleted();
    });
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={group.name}
      width={580}
      footer={
        <>
          {!group.builtin && (
            <Button variant="danger" onClick={remove} loading={busy === "delete"} disabled={!!busy}>
              {t("Delete group")}
            </Button>
          )}
          <span className="flex-1" />
          <Button onClick={onClose}>{t("Close")}</Button>
        </>
      }
    >
      <div className="space-y-5 p-5">
        <div className="space-y-3">
          <Field label={t("Name")} htmlFor="group-edit-name" hint={group.builtin ? t("Built-in groups can't be renamed.") : undefined}>
            <Input id="group-edit-name" value={name} maxLength={80} disabled={group.builtin} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t("Description")} htmlFor="group-edit-desc">
            <Input id="group-edit-desc" value={description} maxLength={500} onChange={(e) => setDescription(e.target.value)} placeholder={t("Optional")} />
          </Field>
          {detailsDirty && (
            <div className="flex justify-end gap-2">
              <Button
                size="sm"
                onClick={() => {
                  setName(group.name);
                  setDescription(group.description);
                }}
              >
                {t("Cancel")}
              </Button>
              <Button size="sm" variant="primary" loading={busy === "details"} disabled={!name.trim()} onClick={saveDetails}>
                {t("Save")}
              </Button>
            </div>
          )}
        </div>

        <div>
          <div className="mb-2 flex items-baseline justify-between gap-2">
            <h4 className="text-[13px] font-semibold">{t("Vault access")}</h4>
            {group.publicKey && <span className="text-[12px] text-fg3">{counts.vault(group.vaultIds.length)}</span>}
          </div>
          {roleGroup ? (
            <p className="flex items-start gap-1.5 text-[12.5px] leading-relaxed text-fg2">
              <Lock size={13} className="mt-0.5 shrink-0 text-fg3" />
              {t("{name} only organizes people by role. To share vaults with everyone, use Team Members; for a team, create a custom group.", { name: group.name })}
            </p>
          ) : !group.publicKey ? (
            <Callout
              tone="accent"
              icon={KeyRound}
              action={
                <Button size="sm" variant="primary" loading={busy === "keys"} disabled={!members || !!busy} onClick={setUpKeys}>
                  {t("Set up vault access")}
                </Button>
              }
            >
              {group.builtin ? t("{name} can't be given access to vaults yet. Setting it up creates the group's encryption keys in your browser and shares them with everyone who's been confirmed and every owner and administrator.", { name: group.name }) : t("{name} can't be given access to vaults yet. Setting it up creates the group's encryption keys in your browser and shares them with its members and every owner and administrator.", { name: group.name })}
            </Callout>
          ) : (
            <div className="space-y-2">
              {missing.length > 0 && (
                <Callout
                  tone="warn"
                  icon={TriangleAlert}
                  action={
                    iHold ? (
                      <Button size="sm" variant="primary" loading={busy === "share"} disabled={!!busy} onClick={shareKey}>
                        {t("Give access")}
                      </Button>
                    ) : undefined
                  }
                >
                  {missing.length <= 3
                ? rich(t("<b>{names} can't open this group's vaults yet</b> because they don't hold its key."), { b: (c) => <b>{c}</b> }, { names: formatList(missing.map((m) => m.name)) })
                : rich(tn("<b>{count} person can't open this group's vaults yet</b> because they don't hold its key.", "<b>{count} people can't open this group's vaults yet</b> because they don't hold its key.", missing.length), { b: (c) => <b>{c}</b> })}
              {!iHold && <> {t("Someone who holds it can fix this from here.")}</>}
                </Callout>
              )}
              <div className="overflow-hidden rounded-lg ring-1 ring-line">
                {group.vaultIds.length === 0 ? (
                  <p className="px-4 py-5 text-center text-[13px] text-fg2">{t("This group hasn't been given access to any vaults yet.")}</p>
                ) : (
                  <ul className="max-h-56 overflow-y-auto">
                    {group.vaultIds.map((id) => {
                      const v = vaultNames(id);
                      return (
                        <li key={id} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                          {v.look ? (
                            <VaultIcon icon={v.look.icon} color={v.look.color} size={24} />
                          ) : (
                            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-card text-fg3 ring-1 ring-line">
                              <Lock size={12} />
                            </span>
                          )}
                          <span className={v.known ? "min-w-0 flex-1 truncate text-[13px] font-medium" : "min-w-0 flex-1 truncate text-[13px] italic text-fg2"}>{v.name}</span>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
              <div className="flex items-center justify-between gap-3">
                <p className="text-[12px] text-fg3">{t("Give the group access from a vault's page.")}</p>
                <LinkButton href="/admin/vaults" size="sm">
                  <VaultGlyph size={13} /> {" "}{t("Vaults")}
                </LinkButton>
              </div>
            </div>
          )}
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h4 className="text-[13px] font-semibold">
              {rich(t("Members <span>({count})</span>"), { span: (c) => <span className="font-normal text-fg3">{c}</span> }, { count: group.memberIds.length })}
            </h4>
            {!group.builtin && !editingMembers && members && (
              <Button size="sm" onClick={() => setEditingMembers(true)}>
                {t("Edit members")}
              </Button>
            )}
          </div>

          {group.builtin && (
            <p className="mb-2 flex items-center gap-1.5 text-[12px] text-fg3">
              <Lock size={12} />{" "}
              {group.name === "Team Members" ? t("Everyone in the account is a member. People get its key when you confirm them.") : t("Change someone's role in People to change who's in this group.")}
            </p>
          )}

          {!members ? (
            <div className="overflow-hidden rounded-lg ring-1 ring-line">
              <Pending error={membersError} onRetry={onRetryMembers} what={t("people")} />
            </div>
          ) : editingMembers ? (
            <PeoplePicker members={members} picked={picked} onToggle={toggle} keyed={!!group.publicKey} />
          ) : current.length === 0 ? (
            <p className="rounded-lg px-4 py-6 text-center text-[13px] text-fg2 ring-1 ring-line">{t("Nobody is in this group yet.")}</p>
          ) : (
            <ul className="max-h-72 overflow-y-auto rounded-lg ring-1 ring-line">
              {current.map((m) => (
                <li key={m.id} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                  <Avatar name={m.name} color={m.avatarColor} size={26} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-medium">{m.name}</span>
                    <span className="block truncate text-[11.5px] text-fg2">{m.email}</span>
                  </span>
                  {group.publicKey && !group.keyHolderIds.includes(m.id) && m.state !== "invited" && <Badge tone="warn">{t("No key")}</Badge>}
                  {m.state !== "active" && <StateBadge state={m.state} />}
                </li>
              ))}
            </ul>
          )}

          {editingMembers && (
            <div className="mt-3 flex items-center justify-end gap-2">
              <span className="mr-auto text-[12px] text-fg3">{tn("{count} person selected", "{count} people selected", picked.size)}</span>
              <Button
                size="sm"
                onClick={() => {
                  setPicked(new Set(group.memberIds));
                  setEditingMembers(false);
                }}
              >
                {t("Cancel")}
              </Button>
              <Button size="sm" variant="primary" loading={busy === "members"} disabled={!membersDirty} onClick={saveMembers}>
                {t("Save members")}
              </Button>
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
}
