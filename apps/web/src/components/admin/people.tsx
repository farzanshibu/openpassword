"use client";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronRight, Laptop, LifeBuoy, Lock, MailPlus, RefreshCw, UserCheck, UserX, Users, X } from "lucide-react";
import {
  ApiError,
  PERMISSION_PRESETS,
  describePermissions,
  fromLegacyPermission,
  legacyPermission,
  presetMask,
  vaultCan,
  type DeviceInfo,
  type MemberInfo,
  type PermissionPresetId,
  type UserInfo,
  type UserRole,
  type VaultAttrs,
  type VaultPermission,
  type VaultType,
  tn,
} from "@openpassword/core";
import { PermissionPicker } from "@/components/vault/permissions";
import { Avatar, Button, IconButton, SegmentedControl, Toggle } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { DeviceApproval, grantVault, revokeVault, sync, useVault } from "@/lib/vault";
import { DeviceApprovalDialog } from "@/components/vault/device-approval";
import {
  ROLE_HINT,
  ROLE_LABEL,
  fmtDate,
  fullTime,
  keyContext,
  loadMembers,
  loadRecoveryKeys,
  loadVaultDirectory,
  patchMe,
  relTime,
  useAdminBadges,
  useLoad,
  useMe,
  useNow,
  type DirectoryVault,
} from "./data";
import {
  Badge,
  Callout,
  CopyField,
  EmptyState,
  Field,
  Loading,
  MfaBadge,
  PageHeader,
  Panel,
  Pending,
  RoleBadge,
  SearchInput,
  Select,
  SettingRow,
  SignInBadge,
  StateBadge,
  Table,
  Td,
  Th,
  TravelBadge,
  Tr,
  YouBadge,
  errorMessage,
} from "./kit";
import { InviteModal } from "./invitations";
import { memberAccountKey, completeRecovery, confirmMember, isManagerRole, shareManagerKeys, type RecoveryResult } from "./keys";
import { RecoverySetup } from "./recovery";
import { TravelOffDialog } from "@/components/vault/travel-mode";
import { KeyFingerprint } from "@/components/vault/key-fingerprint";
import { pinSubject } from "@openpassword/core";
import { msg, t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { counts as countText } from "@/lib/counts";
import { formatList, inSentence } from "@/lib/locale";

type Filter = "all" | "active" | "invited" | "suspended" | "recovery" | "guests";

const isRecovering = (m: Pick<UserInfo, "state">) => m.state === "recovery" || m.state === "recovery_pending";

/** Everyone vaults this administrator can share directly (used when Team Members can't be used). */
const everyoneVaultIds = () =>
  useVault
    .getState()
    .vaults.filter((v) => v.type === "everyone" && vaultCan(v, "manage_vault"))
    .map((v) => v.id);

/** "the account recovery key, Engineering" → a sentence fragment. */
const listOf = formatList;

/** Tell the admin about keys they couldn't pass on (they don't hold them). */
function warnSkipped(name: string, skipped: string[]) {
  if (!skipped.length) return;
  toastError(
    new Error(skipped.length === 1 ? t("{name} didn't get {listOf}, because you don't hold it. Someone who does can share it from the Dashboard or Groups.", { name, listOf: listOf(skipped) }) : t("{name} didn't get {listOf}, because you don't hold them. Someone who does can share them from the Dashboard or Groups.", { name, listOf: listOf(skipped) })),
  );
}

export function PeoplePage() {
  const { data: members, error, reload, mutate } = useLoad(loadMembers);
  const recovery = useLoad(loadRecoveryKeys);
  const me = useMe();
  const now = useNow();
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [selected, setSelected] = useState<string | null>(null);
  const [inviting, setInviting] = useState(false);
  const [confirming, setConfirming] = useState<ReadonlySet<string>>(new Set());

  const counts = useMemo(() => {
    const c = { all: 0, active: 0, invited: 0, suspended: 0, recovery: 0, guests: 0 };
    for (const m of members ?? []) {
      c.all++;
      if (m.role === "guest") c.guests++;
      if (m.state === "active" || m.state === "invited" || m.state === "suspended") c[m.state]++;
      else c.recovery++;
    }
    return c;
  }, [members]);

  useEffect(() => {
    if (members) useAdminBadges.setState({ pending: counts.invited });
  }, [members, counts.invited]);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const inFilter = (m: MemberInfo) => filter === "all" || (filter === "recovery" ? isRecovering(m) : filter === "guests" ? m.role === "guest" : m.state === filter);
    return (members ?? []).filter((m) => inFilter(m) && (!needle || m.name.toLowerCase().includes(needle) || m.email.includes(needle)));
  }, [members, q, filter]);

  const applyUser = useCallback((u: UserInfo) => mutate((l) => l.map((x) => (x.id === u.id ? { ...x, ...u } : x))), [mutate]);

  const confirm = async (list: MemberInfo[]) => {
    setConfirming((s) => new Set([...s, ...list.map((m) => m.id)]));
    let ok = 0;
    let shared = 0;
    for (const m of list) {
      try {
        const r = await confirmMember(keyContext(), m, everyoneVaultIds());
        applyUser(r.user);
        ok++;
        shared = Math.max(shared, r.direct + r.viaTeam);
        if (r.manager) warnSkipped(m.name, r.manager.skipped);
      } catch (e) {
        toastError(new Error(t("Couldn't confirm {name}: {errorMessage}", { name: m.name, errorMessage: errorMessage(e) })));
      }
    }
    void sync();
    setConfirming((s) => new Set([...s].filter((id) => !list.some((m) => m.id === id))));
    if (ok) {
      const who = ok === 1 && list.length === 1 ? list[0].name : countText.person(ok);
      toast(shared ? t("Confirmed {who} and gave them access to {vaults}", { who, vaults: countText.sharedVault(shared) }) : t("Confirmed {who}", { who }));
    }
  };

  const pending = (members ?? []).filter((m) => m.state === "invited");
  const ready = (members ?? []).filter((m) => m.state === "recovery_pending");
  const person = members?.find((m) => m.id === selected) ?? null;
  const recoveryOn = !!recovery.data?.publicKey;

  return (
    <>
      <PageHeader
        title={t("People")}
        description={t("Everyone in your account. Select a person to change their role, see their vault access, reset two-factor authentication or recover their account.")}
        actions={
          <Button variant="primary" icon={<MailPlus size={15} />} onClick={() => setInviting(true)}>
            {t("Invite people")}
          </Button>
        }
      />

      <div className="mb-5 space-y-3 empty:hidden">
        {pending.length > 0 && (
          <Callout
            tone="warn"
            icon={UserCheck}
            action={
              pending.length > 1 ? (
                <Button size="sm" variant="primary" loading={pending.some((m) => confirming.has(m.id))} onClick={() => confirm(pending)}>
                  {t("Confirm all")}
                </Button>
              ) : undefined
            }
          >
            {rich(tn("<b>{count} person is waiting for confirmation.</b> Confirming gives them access to the vaults shared with everyone in the account. Until then they can only use their Personal vault.", "<b>{count} people are waiting for confirmation.</b> Confirming gives them access to the vaults shared with everyone in the account. Until then they can only use their Personal vault.", pending.length), { b: (c) => <b>{c}</b> })}
          </Callout>
        )}
        {ready.length > 0 && (
          <Callout
            tone="accent"
            icon={LifeBuoy}
            action={
              <Button size="sm" variant="primary" onClick={() => (ready.length === 1 ? setSelected(ready[0].id) : setFilter("recovery"))}>
                {t("Review")}
              </Button>
            }
          >
            {ready.length === 1 ? rich(t("<b>{name} is ready to complete account recovery.</b> They've chosen a new account password. Complete recovery to give them back access to their vaults."), { b: (c) => <b>{c}</b> }, { name: ready[0].name }) : rich(tn("<b>{count} person is ready to complete account recovery.</b> They've each chosen a new account password. Complete recovery to give them back access to their vaults.", "<b>{count} people are ready to complete account recovery.</b> They've each chosen a new account password. Complete recovery to give them back access to their vaults.", ready.length), { b: (c) => <b>{c}</b> })}
          </Callout>
        )}
        <RecoverySetup compact />
      </div>

      <Panel
        flush
        title={
          <div className="overflow-x-auto">
            <SegmentedControl
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: t("All ({all})", { all: counts.all }) },
                { value: "active", label: t("Active ({active})", { active: counts.active }) },
                { value: "invited", label: t("Pending ({invited})", { invited: counts.invited }) },
                { value: "suspended", label: t("Suspended ({suspended})", { suspended: counts.suspended }) },
                ...(counts.recovery || filter === "recovery" ? [{ value: "recovery" as const, label: t("Recovery ({recovery})", { recovery: counts.recovery }) }] : []),
                ...(counts.guests || filter === "guests" ? [{ value: "guests" as const, label: t("Guests ({guests})", { guests: counts.guests }) }] : []),
              ]}
            />
          </div>
        }
        actions={
          <>
            <IconButton label={t("Refresh")} onClick={reload}>
              <RefreshCw size={14} />
            </IconButton>
            <SearchInput value={q} onChange={setQ} placeholder={t("Search people")} className="w-full sm:w-56" />
          </>
        }
      >
        {!members ? (
          <Pending error={error} onRetry={reload} what={t("people")} />
        ) : shown.length === 0 ? (
          <EmptyState icon={Users} title={q ? t("No matches") : t("Nobody here")}>
            {q ? t("No one matches “{q}”.", { q }) : t("No people in this list.")}
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>{t("Name")}</Th>
                <Th className="hidden sm:table-cell">{t("Role")}</Th>
                <Th className="hidden lg:table-cell">{t("Sign-in")}</Th>
                <Th>{t("Status")}</Th>
                <Th className="hidden md:table-cell">{t("Last sign-in")}</Th>
                <Th align="right">
                  <span className="sr-only">{t("Actions")}</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {shown.map((m) => (
                <Tr key={m.id} onClick={() => setSelected(m.id)} label={`${m.name}, ${m.email}`}>
                  <Td className="max-w-[320px]">
                    <div className="flex items-center gap-3">
                      <Avatar name={m.name} color={m.avatarColor} size={30} />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 truncate font-medium">
                          <span className="truncate">{m.name}</span>
                          {m.id === me.id && <YouBadge />}
                        </div>
                        <div className="truncate text-[12px] text-fg2">{m.email}</div>
                      </div>
                    </div>
                  </Td>
                  <Td className="hidden sm:table-cell">
                    <RoleBadge role={m.role} />
                  </Td>
                  <Td className="hidden lg:table-cell">
                    <div className="flex flex-wrap gap-1">
                      <SignInBadge method={m.authMethod} />
                      {m.authMethod === "password" && <MfaBadge on={m.mfaEnabled} />}
                    </div>
                  </Td>
                  <Td>
                    <div className="flex flex-wrap gap-1">
                      <StateBadge state={m.state} />
                      {m.travelMode && <TravelBadge />}
                    </div>
                  </Td>
                  <Td className="hidden whitespace-nowrap text-fg2 md:table-cell">
                    <span title={m.lastAuthAt ? fullTime(m.lastAuthAt) : undefined}>{relTime(m.lastAuthAt, now)}</span>
                  </Td>
                  <Td align="right" className="w-px whitespace-nowrap">
                    {m.state === "invited" ? (
                      <Button
                        size="sm"
                        variant="primary"
                        loading={confirming.has(m.id)}
                        onClick={(e) => {
                          e.stopPropagation();
                          void confirm([m]);
                        }}
                      >
                        {t("Confirm")}
                      </Button>
                    ) : m.state === "recovery_pending" ? (
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelected(m.id);
                        }}
                      >
                        {t("Review")}
                      </Button>
                    ) : (
                      <ChevronRight size={16} className="ml-auto text-fg3" aria-hidden />
                    )}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>

      {person && (
        <PersonModal
          key={person.id}
          person={person}
          recoveryOn={recoveryOn}
          confirming={confirming.has(person.id)}
          onClose={() => setSelected(null)}
          onChange={applyUser}
          onReload={reload}
          onConfirm={() => confirm([person])}
          onRemoved={() => {
            mutate((l) => l.filter((x) => x.id !== person.id));
            setSelected(null);
          }}
        />
      )}
      {inviting && <InviteModal onClose={() => setInviting(false)} />}
    </>
  );
}

// ───────────────────────────── person detail ─────────────────────────────

interface AccessRow {
  vaultId: string;
  permission: VaultPermission;
  /** bitmask (missing from older servers) */
  permissions?: number;
}

interface CompletedRecovery extends RecoveryResult {
  failedVaultNames: string[];
}

function vaultName(id: string, mine: Map<string, { name: string }>, dir: Map<string, DirectoryVault>): string {
  const d = dir.get(id);
  return mine.get(id)?.name ?? d?.attrs?.name ?? (d ? t("a vault you can't open") : t("their Personal vault"));
}

function PersonModal({
  person,
  recoveryOn,
  confirming,
  onClose,
  onChange,
  onReload,
  onConfirm,
  onRemoved,
}: {
  person: MemberInfo;
  recoveryOn: boolean;
  confirming: boolean;
  onClose: () => void;
  onChange: (u: UserInfo) => void;
  onReload: () => void;
  onConfirm: () => void;
  onRemoved: () => void;
}) {
  const me = useMe();
  const now = useNow();
  const account = useVault((s) => s.account)!;
  const policies = useVault((s) => s.policies);
  const isMe = person.id === me.id;
  const [busy, setBusy] = useState<string | null>(null);
  const [link, setLink] = useState<{ link: string; emailed: boolean } | null>(null);
  const [completed, setCompleted] = useState<CompletedRecovery | null>(null);
  const [vaultsVersion, setVaultsVersion] = useState(0);

  const ownerLocked = person.role === "owner" && me.role !== "owner";
  // Guests stay guests (no Personal vault, one shared vault); members can't become guests.
  const roles: UserRole[] =
    person.role === "guest" ? ["guest"] : me.role === "owner" || person.role === "owner" ? ["owner", "admin", "member"] : ["admin", "member"];
  const sso = person.authMethod === "sso";
  const teamAccount = account.type !== "individual";
  const first = person.name.split(/\s+/)[0] || person.name;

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

  const changeRole = async (role: UserRole) => {
    if (role === person.role) return;
    if (isMe && (role === "member" || role === "guest")) {
      const ok = await confirmDialog({
        title: t("Remove your own admin access?"),
        message: t("You'll lose access to the admin console as soon as you change your role. Another owner or administrator will have to restore it."),
        confirmLabel: t("Change role"),
        danger: true,
      });
      if (!ok) return;
    }
    await run("role", async () => {
      const u = await api.updateMember(person.id, { role });
      onChange(u);
      patchMe(u);
      let extra = "";
      // New owners and administrators hold the recovery key and every group key, so they can confirm and recover people.
      if (isManagerRole(role) && !isManagerRole(person.role) && person.state !== "invited" && person.publicKey) {
        try {
          const r = await shareManagerKeys(keyContext(), { ...person, ...u });
          const parts = [r.recovery ? t("the recovery key") : "", r.groups ? countText.groupKey(r.groups) : ""].filter(Boolean);
          if (parts.length) extra = t(" and shared {list} with them", { list: listOf(parts) });
          warnSkipped(person.name, r.skipped);
        } catch (e) {
          toastError(new Error(t("Couldn't share the account's keys with {name}: {errorMessage}", { name: person.name, errorMessage: errorMessage(e) })));
        }
      }
      toast(extra ? t("Changed {name}'s role to {role}{extra}", { name: person.name, role: inSentence(t(ROLE_LABEL[u.role])), extra }) : t("Changed {name}'s role to {role}", { name: person.name, role: inSentence(t(ROLE_LABEL[u.role])) }));
    });
  };

  const setSuspended = async (suspend: boolean) => {
    if (suspend) {
      const ok = await confirmDialog({
        title: t("Suspend {name}?", { name: person.name }),
        message: t("They'll be signed out on every device and can't sign in until you reactivate them. Their vault access and Personal vault are kept."),
        confirmLabel: t("Suspend"),
        danger: true,
      });
      if (!ok) return;
    }
    await run("state", async () => {
      const u = await api.updateMember(person.id, { state: suspend ? "suspended" : "active" });
      onChange(u);
      toast(suspend ? t("{name} has been suspended", { name: person.name }) : t("{name} has been reactivated", { name: person.name }));
    });
  };

  const remove = async () => {
    const ok = await confirmDialog({
      title: t("Remove {name}?", { name: person.name }),
      message: (
        <>
          {rich(t("<b>{email}</b> will be removed from the account and their Personal vault, including everything in it, will be permanently deleted. Items they created in shared vaults stay. This can't be undone."), { b: (c) => <b className="text-fg">{c}</b> }, { email: person.email })}
        </>
      ),
      confirmLabel: t("Remove person"),
      danger: true,
    });
    if (!ok) return;
    await run("remove", async () => {
      await api.removeMember(person.id);
      toast(t("{name} was removed", { name: person.name }));
      onRemoved();
    });
  };

  const resetMfa = async () => {
    const ok = await confirmDialog({
      title: t("Reset {name}'s two-factor authentication?", { name: person.name }),
      message: policies.requireTwoFactor ? t("Two-factor authentication will be turned off and {first} will be signed out on every device. They can sign in with their account password and Secret Key, then turn it on again — your policy requires them to before they can use their vaults. Only do this if you're sure it's really them asking.", { first }) : t("Two-factor authentication will be turned off and {first} will be signed out on every device. They can sign in with their account password and Secret Key, then turn it on again. Only do this if you're sure it's really them asking.", { first }),
      confirmLabel: t("Reset two-factor"),
      danger: true,
    });
    if (!ok) return;
    await run("mfa", async () => {
      await api.resetMemberMfa(person.id);
      onChange({ ...person, mfaEnabled: false });
      toast(t("Two-factor authentication was reset for {name}", { name: person.name }));
    });
  };

  const [travelOff, setTravelOff] = useState(false);
  const setTravel = (on: boolean, managed?: boolean) => {
    // Your own Travel Mode goes off only after a fresh sign-in, as in Settings → Security.
    if (isMe && !on) return setTravelOff(true);
    return run("travel", async () => {
      const u = await api.updateMember(person.id, { travelMode: on, ...(managed === undefined ? {} : { travelManaged: managed }) });
      onChange(u);
      patchMe(u);
      if (isMe) void sync(true);
      if (managed !== undefined && on === person.travelMode) toast(managed ? t("Only an administrator can turn off {name}'s Travel Mode", { name: person.name }) : t("{name} can turn off Travel Mode", { name: person.name }));
      else toast(on ? t("Travel Mode is on for {name}", { name: person.name }) : t("Travel Mode is off for {name}", { name: person.name }));
    });
  };

  const startRecovery = async (again = false) => {
    const ok = await confirmDialog({
      title: again ? t("Create a new recovery link?") : t("Recover {name}'s account?", { name: person.name }),
      message: again ? t("The previous link stops working.") : t("{first} will be signed out on every device and get a link to choose a new account password and Secret Key. Their current password and Secret Key stop working once they do. Afterwards, you complete recovery here to give them back access to their vaults.", { first }),
      confirmLabel: again ? t("Create link") : t("Start recovery"),
      danger: !again,
    });
    if (!ok) return;
    await run("recover", async () => {
      let r;
      try {
        r = await api.startMemberRecovery(person.id);
      } catch (e) {
        // The person cancelled the last recovery by signing in: a new one waits for a cooldown (409 recovery_cooldown).
        if (e instanceof ApiError && e.code === "recovery_cooldown") {
          await confirmDialog({ title: t("Recovery can't start yet"), message: e.message, confirmLabel: "OK" });
          return;
        }
        throw e;
      }
      setLink(r);
      onChange({ ...person, state: "recovery" });
      toast(r.emailed ? t("Emailed a recovery link to {email}", { email: person.email }) : t("Recovery started. Send them the link."));
    });
  };

  const cancelRecovery = async () => {
    const ok = await confirmDialog({
      title: t("Cancel account recovery?"),
      message: t("The recovery link stops working. {first} can keep signing in with their current account password and Secret Key.", { first }),
      confirmLabel: t("Cancel recovery"),
    });
    if (!ok) return;
    await run("cancel", async () => {
      await api.cancelMemberRecovery(person.id);
      setLink(null);
      onChange({ ...person, state: "active" });
      toast(t("Account recovery cancelled"));
    });
  };

  const complete = () =>
    run("complete", async () => {
      const r = await completeRecovery(keyContext(), person.id);
      let failedVaultNames: string[] = [];
      if (r.failedVaults.length) {
        const dir = new Map((await loadVaultDirectory().catch(() => [] as DirectoryVault[])).map((v) => [v.id, v]));
        const mine = new Map(useVault.getState().vaults.map((v) => [v.id, v]));
        failedVaultNames = r.failedVaults.map((id) => vaultName(id, mine, dir));
      }
      setCompleted({ ...r, failedVaultNames });
      setVaultsVersion((v) => v + 1);
      onChange(r.user);
      toast(t("Recovered {name}'s account", { name: person.name }));
    });

  return (
    <Modal
      open
      onClose={onClose}
      title={t("Person details")}
      width={620}
      footer={
        <>
          {!isMe && (person.state === "active" || person.state === "suspended") && (
            <Button
              variant="secondary"
              icon={person.state === "suspended" ? <UserCheck size={14} /> : <UserX size={14} />}
              loading={busy === "state"}
              disabled={ownerLocked || !!busy}
              onClick={() => setSuspended(person.state !== "suspended")}
            >
              {person.state === "suspended" ? t("Reactivate") : t("Suspend")}
            </Button>
          )}
          {!isMe && (
            <Button variant="danger" loading={busy === "remove"} disabled={ownerLocked || !!busy} onClick={remove}>
              {t("Remove")}
            </Button>
          )}
          <span className="flex-1" />
          <Button onClick={onClose}>{t("Close")}</Button>
        </>
      }
    >
      <div className="space-y-5 p-5">
        <div className="flex items-center gap-4">
          <Avatar name={person.name} color={person.avatarColor} size={56} />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="truncate text-[17px] font-semibold">{person.name}</h3>
              {isMe && <YouBadge />}
            </div>
            <div className="truncate text-[13px] text-fg2">{person.email}</div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              <RoleBadge role={person.role} />
              <StateBadge state={person.state} />
              <SignInBadge method={person.authMethod} />
              {!sso && <MfaBadge on={person.mfaEnabled} />}
              {person.travelMode && <TravelBadge />}
            </div>
          </div>
        </div>

        {person.publicKey && (
          <KeyFingerprint publicKey={person.publicKey} subject={isMe ? undefined : pinSubject.user(person.id)} name={person.name} />
        )}

        {person.state === "invited" && (
          <Callout
            tone="warn"
            icon={UserCheck}
            action={
              <Button size="sm" variant="primary" loading={confirming} onClick={onConfirm}>
                {t("Confirm")}
              </Button>
            }
          >
            {t("{name} accepted the invitation and is waiting for you to confirm them.", { name: person.name })}
          </Callout>
        )}

        {person.state === "recovery" && (
          <div className="space-y-2">
            <Callout
              tone="warn"
              icon={LifeBuoy}
              action={
                <div className="flex gap-2">
                  <Button size="sm" icon={<RefreshCw size={13} />} onClick={onReload}>
                    {t("Check status")}
                  </Button>
                  <Button size="sm" loading={busy === "cancel"} disabled={!!busy} onClick={cancelRecovery}>
                    {t("Cancel recovery")}
                  </Button>
                </div>
              }
            >
              {rich(t("<b>Recovery started.</b> {first} needs to open the recovery link and choose a new account password. The link expires after 7 days."), { b: (c) => <b>{c}</b> }, { first })}
            </Callout>
            {link ? (
              <div className="rounded-lg bg-card p-3 ring-1 ring-line">
                <div className="mb-1.5 text-[12.5px] font-medium text-fg2">{t("Recovery link")}</div>
                <CopyField value={link.link} label={t("recovery link")} sensitive />
                <p className="mt-1.5 text-[12px] text-fg3">
                  {link.emailed
              ? t("We emailed this link to {email}. Anyone with the link can take over this account until it's used.", { email: person.email })
              : t("Email isn't set up on this server, so send the link yourself — in person or over a channel you trust. Anyone with the link can take over this account until it's used.")}
                </p>
              </div>
            ) : (
              <p className="text-[12.5px] text-fg3">
                {t("Lost the link?")}{" "}
                <Button variant="link" className="text-[12.5px]" disabled={!!busy} onClick={() => startRecovery(true)}>
                  {t("Create a new one")}
                </Button>
              </p>
            )}
          </div>
        )}

        {person.state === "recovery_pending" && (
          <Callout
            tone="accent"
            icon={LifeBuoy}
            action={
              <Button size="sm" variant="primary" loading={busy === "complete"} disabled={!!busy} onClick={complete}>
                {t("Complete recovery")}
              </Button>
            }
          >
            {rich(t("<b>{first} chose a new account password.</b> Complete recovery to give them back access to their vaults and groups. This uses the account recovery key, which your browser unlocks with your own keys."), { b: (c) => <b>{c}</b> }, { first })}
          </Callout>
        )}

        {completed && (
          <div className="space-y-2">
            <Callout tone="success" icon={LifeBuoy}>
              {rich(t("<b>Recovery complete.</b> {first} can sign in with their new account password and Secret Key. Restored access to {list}."), { b: (c) => <b>{c}</b> }, { first, list: listOf([countText.vault(completed.vaults), ...(completed.groups ? [countText.group(completed.groups)] : []), ...(completed.recoveryKey ? [t("the recovery key")] : [])]) })}
            </Callout>
            {(completed.failedVaultNames.length > 0 || completed.failedGroups.length > 0) && (
              <Callout tone="warn" icon={LifeBuoy}>
                {completed.failedVaultNames.length + completed.failedGroups.length === 1 ? t("Couldn't restore {listOf}: neither the recovery key nor you could open it. Someone with access needs to share it with {first} again.", { listOf: listOf([...completed.failedVaultNames, ...completed.failedGroups.map((g) => t("the {name} group", { name: g }))]), first }) : t("Couldn't restore {listOf}: neither the recovery key nor you could open them. Someone with access needs to share them with {first} again.", { listOf: listOf([...completed.failedVaultNames, ...completed.failedGroups.map((g) => t("the {name} group", { name: g }))]), first })}
              </Callout>
            )}
          </div>
        )}

        <dl className="grid grid-cols-2 gap-x-6 gap-y-3 rounded-lg bg-card px-4 py-3 text-[13px] ring-1 ring-line">
          <div>
            <dt className="text-[12px] text-fg3">{t("Joined")}</dt>
            <dd title={fullTime(person.createdAt)}>{fmtDate(person.createdAt)}</dd>
          </div>
          <div>
            <dt className="text-[12px] text-fg3">{t("Last sign-in")}</dt>
            <dd title={person.lastAuthAt ? fullTime(person.lastAuthAt) : undefined}>{relTime(person.lastAuthAt, now)}</dd>
          </div>
        </dl>

        <Field label={t("Role")} htmlFor="person-role" hint={ownerLocked ? t("Only owners can change an owner's role.") : t(ROLE_HINT[person.role])}>
          <Select
            id="person-role"
            value={person.role}
            disabled={ownerLocked || busy === "role"}
            onChange={(e) => void changeRole(e.target.value as UserRole)}
            className="w-full sm:w-64"
          >
            {roles.map((r) => (
              <option key={r} value={r} disabled={r === "owner" && me.role !== "owner"}>
                {t(ROLE_LABEL[r])}
              </option>
            ))}
          </Select>
        </Field>

        {person.state !== "invited" && (
          <div>
            <h4 className="mb-2 text-[13px] font-semibold">{t("Sign-in and security")}</h4>
            <div className="overflow-hidden rounded-lg ring-1 ring-line">
              {sso ? (
                <SettingRow title={t("Single sign-on")} description={t("{first} signs in with your identity provider, which handles their password and two-factor authentication.", { first })}>
                  <SignInBadge method="sso" />
                </SettingRow>
              ) : (
                <SettingRow
                  title={t("Two-factor authentication")}
                  description={
                    person.mfaEnabled ? t("On. If {first} lost their authenticator app and recovery codes, reset it so they can sign in and set it up again.", { first }) : policies.requireTwoFactor ? t("Off. Your policy requires it, so {first} has to turn it on before they can use their vaults.", { first }) : t("Off. {first} can turn it on in their OpenPassword settings.", { first })
                  }
                >
                  {person.mfaEnabled ? (
                    <Button size="sm" loading={busy === "mfa"} disabled={!!busy || ownerLocked} onClick={resetMfa} title={ownerLocked ? t("Only owners can reset an owner's two-factor authentication") : undefined}>
                      {t("Reset two-factor")}
                    </Button>
                  ) : (
                    <Badge>{t("Off")}</Badge>
                  )}
                </SettingRow>
              )}
              <SettingRow
                title={t("Travel Mode")}
                description={
                  isMe && person.travelManaged ? t("Another owner or administrator turned it on for you and has to turn it off.") : t("While it's on, only vaults marked safe for travel appear on their devices. Everything else is removed until it's turned off.")
                }
              >
                <Toggle
                  checked={person.travelMode}
                  disabled={!!busy || isRecovering(person) || ownerLocked || (isMe && !!person.travelManaged)}
                  onChange={(on) => setTravel(on)}
                  label={t("Travel Mode")}
                />
              </SettingRow>
              {person.travelMode && !isMe && (
                <SettingRow title={t("Only administrators can turn it off")} description={t("{first} can't turn off Travel Mode themselves, even as an owner or administrator. Another owner or administrator has to.", { first })}>
                  <Toggle checked={!!person.travelManaged} disabled={!!busy || ownerLocked} onChange={(v) => setTravel(true, v)} label={t("Only administrators can turn off Travel Mode")} />
                </SettingRow>
              )}
              {isMe && <TravelOffDialog open={travelOff} onClose={() => setTravelOff(false)} onDone={() => onChange({ ...person, travelMode: false, travelManaged: false })} />}
              {teamAccount && !isMe && person.state === "active" && (
                <SettingRow
                  title={t("Account recovery")}
                  description={
                    !recoveryOn ? t("Set up account recovery on the Dashboard first.") : ownerLocked ? t("Only owners can recover an owner's account.") : sso ? t("If {first} can't use any of their devices, send them a link to choose an account password and Secret Key instead of single sign-on.", { first }) : t("If {first} forgot their account password or lost their Secret Key, send them a link to choose new ones.", { first })
                  }
                >
                  <Button size="sm" icon={<LifeBuoy size={13} />} loading={busy === "recover"} disabled={!recoveryOn || ownerLocked || !!busy} onClick={() => startRecovery()}>
                    {t("Recover account")}
                  </Button>
                </SettingRow>
              )}
            </div>
          </div>
        )}

        {sso && person.state === "active" && <PersonDevices person={person} recoveryOn={recoveryOn} />}

        <PersonVaults key={vaultsVersion} person={person} />
      </div>
    </Modal>
  );
}

// ───────────────────────────── SSO devices ─────────────────────────────

const DEVICE_STATE: Record<DeviceInfo["state"], { label: string; tone: "success" | "warn" | "accent" }> = {
  trusted: { label: msg("Trusted"), tone: "success" },
  pending: { label: msg("Waiting for approval"), tone: "warn" },
  approved: { label: msg("Approved"), tone: "accent" },
};

function PersonDevices({ person, recoveryOn }: { person: MemberInfo; recoveryOn: boolean }) {
  const now = useNow();
  const load = useCallback(() => api.memberDevices(person.id), [person.id]);
  const devices = useLoad(load);
  const [busy, setBusy] = useState<string | null>(null);
  const [approving, setApproving] = useState<NonNullable<typeof devices.data>[number] | null>(null);
  const first = person.name.split(/\s+/)[0] || person.name;

  // Code-checked: the admin reads a code to the person, who types it on the new device (see device-approval.tsx).
  const approve = async (d: NonNullable<typeof devices.data>[number]) => {
    const ok = await confirmDialog({
      title: t("Approve {name}?", { name: d.name }),
      message: t("This device will be able to unlock {name}'s account. Only approve it if {first} asked you to — you'll read them a code to enter on the device, so be on a call or with them.", { name: person.name, first }),
      confirmLabel: t("Show Code"),
    });
    if (ok) setApproving(d);
  };
  const approval = (d: NonNullable<typeof devices.data>[number]) =>
    new DeviceApproval({ userId: person.id, deviceId: d.id }, () => memberAccountKey(keyContext(), d), {
      start: (a) => api.adminLinkStart(person.id, d.id, a),
      status: () => api.adminLinkStatus(person.id, d.id),
      confirm: (round, f) => api.adminLinkConfirm(person.id, d.id, round, f),
      fail: (round) => api.adminLinkFail(person.id, d.id, round),
      abandon: () => api.adminLinkAbandon(person.id, d.id),
    });

  return (
    <div>
      <div className="mb-2 flex items-baseline justify-between">
        <h4 className="text-[13px] font-semibold">{t("Devices")}</h4>
        {devices.data && <span className="text-[12px] text-fg3">{countText.device(devices.data.length)}</span>}
      </div>
      <div className="overflow-hidden rounded-lg ring-1 ring-line">
        {!devices.data ? (
          <Pending error={devices.error} onRetry={devices.reload} what={t("devices")} />
        ) : devices.data.length === 0 ? (
          <p className="px-4 py-6 text-center text-[13px] text-fg2">{t("{first} hasn't set up any devices yet.", { first })}</p>
        ) : (
          <ul>
            {devices.data.map((d) => {
              const st = DEVICE_STATE[d.state];
              return (
                <li key={d.id} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                  <span className="flex h-[26px] w-[26px] shrink-0 items-center justify-center rounded-full bg-card text-fg2 ring-1 ring-line">
                    <Laptop size={13} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-medium">{d.name}</div>
                    <div className="text-[11.5px] text-fg3">
                      {t("Added {date} · Last used {when}", { date: fmtDate(d.createdAt, now), when: inSentence(relTime(d.lastUsedAt, now)) })}
                    </div>
                  </div>
                  <Badge tone={st.tone}>{t(st.label)}</Badge>
                  {d.state === "pending" && (
                    <Button
                      size="sm"
                      variant="primary"
                      loading={busy === d.id}
                      disabled={!!busy || !recoveryOn || !d.recoveryEncSymKey}
                      title={!recoveryOn ? t("Set up account recovery first") : !d.recoveryEncSymKey ? t("This account's key isn't available to account recovery") : undefined}
                      onClick={() => approve(d)}
                    >
                      {t("Approve…")}
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
      {approving && (
        <DeviceApprovalDialog
          device={approving}
          admin={{ name: person.name }}
          approval={() => approval(approving)}
          onClose={(ok) => {
            setApproving(null);
            setBusy(null);
            if (ok) devices.mutate((l) => l.map((x) => (x.id === approving.id ? { ...x, state: "approved" } : x)));
            else devices.reload();
          }}
        />
      )}
      <p className="mt-2 text-[12px] leading-relaxed text-fg3">
        {t("People who sign in with SSO approve new devices from one they already use. If they can't, you can approve it here with the account recovery key.")}
      </p>
    </div>
  );
}

// ───────────────────────────── vault access ─────────────────────────────

function PersonVaults({ person }: { person: MemberInfo }) {
  const me = useMe();
  const myVaults = useVault((s) => s.vaults);
  const loadAccess = useCallback(() => api.memberVaults(person.id) as Promise<AccessRow[]>, [person.id]);
  const access = useLoad(loadAccess);
  const directory = useLoad(loadVaultDirectory);
  const [addVault, setAddVault] = useState("");
  const [addPerm, setAddPerm] = useState<PermissionPresetId>(person.role === "guest" ? "view" : "edit");
  const [busy, setBusy] = useState<string | null>(null);

  const isMe = person.id === me.id;
  const guest = person.role === "guest";
  // Guests use exactly one vault.
  const canChange = !isMe && person.state === "active" && !!person.publicKey && !(guest && (access.data?.length ?? 0) >= 1);
  const canEditRows = !isMe && person.state === "active" && !!person.publicKey;
  const dir = useMemo(() => new Map((directory.data ?? []).map((v) => [v.id, v])), [directory.data]);
  const mine = useMemo(() => new Map(myVaults.map((v) => [v.id, v])), [myVaults]);
  const has = new Set((access.data ?? []).map((a) => a.vaultId));
  const addable = myVaults.filter((v) => v.type !== "personal" && vaultCan(v, "manage_vault") && !has.has(v.id));

  const describe = (vaultId: string): { name: string; look: Pick<VaultAttrs, "icon" | "color"> | null; type: VaultType; known: boolean } => {
    const v = mine.get(vaultId);
    const d = dir.get(vaultId);
    if (v) return { name: v.name, look: v, type: v.type, known: true };
    if (d?.attrs) return { name: d.attrs.name, look: d.attrs, type: d.type, known: true };
    if (d) return { name: t("Vault you can't access"), look: null, type: d.type, known: false };
    // Not in the account's shared vault list: it's this person's own Personal vault, which stays private.
    return { name: t("Personal vault"), look: null, type: "personal", known: false };
  };

  const add = async () => {
    if (!addVault) return;
    setBusy("add");
    try {
      const mask = presetMask(addPerm);
      await grantVault(addVault, person, mask);
      access.mutate((l) => [...l, { vaultId: addVault, permission: legacyPermission(mask), permissions: mask }]);
      setAddVault("");
      toast(t("Added {name} to {vault}", { name: person.name, vault: mine.get(addVault)?.name ?? t("the vault") }));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (vaultId: string) => {
    const name = mine.get(vaultId)?.name ?? t("this vault");
    const ok = await confirmDialog({ title: t("Remove {name} from {name2}?", { name: person.name, name2: name }), message: t("They'll lose access to every item in the vault."), confirmLabel: t("Remove"), danger: true });
    if (!ok) return;
    setBusy(vaultId);
    try {
      await revokeVault(vaultId, person.id);
      access.mutate((l) => l.filter((a) => a.vaultId !== vaultId));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div>
      <div className="mb-2 flex items-baseline justify-between">
        <h4 className="text-[13px] font-semibold">{t("Vault access")}</h4>
        {access.data && <span className="text-[12px] text-fg3">{countText.vault(access.data.length)}</span>}
      </div>
      <div className="overflow-hidden rounded-lg ring-1 ring-line">
        {!access.data ? (
          <Pending error={access.error} onRetry={access.reload} what={t("vault access")} />
        ) : !directory.data && !directory.error ? (
          <Loading />
        ) : access.data.length === 0 ? (
          <p className="px-4 py-6 text-center text-[13px] text-fg2">{t("{name} doesn't have direct access to any vaults yet.", { name: person.name })}</p>
        ) : (
          <ul>
            {access.data.map((a) => {
              const v = describe(a.vaultId);
              const manageable = canEditRows && vaultCan(mine.get(a.vaultId), "manage_vault") && v.type !== "personal";
              const mask = a.permissions ?? fromLegacyPermission(a.permission);
              return (
                <li key={a.vaultId} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                  {v.look ? (
                    <VaultIcon icon={v.look.icon} color={v.look.color} size={26} />
                  ) : (
                    <span className="flex h-[26px] w-[26px] shrink-0 items-center justify-center rounded-full bg-card text-fg3 ring-1 ring-line">
                      <Lock size={13} />
                    </span>
                  )}
                  <div className="min-w-0 flex-1">
                    <div className={v.known ? "truncate text-[13px] font-medium" : "truncate text-[13px] italic text-fg2"}>{v.name}</div>
                    <div className="text-[11.5px] text-fg3">{v.type === "personal" ? t("Private to them") : v.type === "everyone" ? t("Everyone vault") : t("Shared vault")}</div>
                  </div>
                  {manageable ? (
                    <PermissionPicker
                      label={t("{name}'s permissions in {name2}", { name: person.name, name2: v.name })}
                      who={`${person.name} in ${v.name}`}
                      guest={guest}
                      value={mask}
                      disabled={busy === a.vaultId}
                      className="w-[150px]"
                      onChange={async (next) => {
                        setBusy(a.vaultId);
                        try {
                          await grantVault(a.vaultId, person, next);
                          access.mutate((l) => l.map((x) => (x.vaultId === a.vaultId ? { ...x, permissions: next, permission: legacyPermission(next) } : x)));
                        } catch (e) {
                          toastError(e);
                        } finally {
                          setBusy(null);
                        }
                      }}
                    />
                  ) : (
                    <Badge>{describePermissions(mask)}</Badge>
                  )}
                  {manageable && (
                    <IconButton label={t("Remove from {name}", { name: v.name })} disabled={busy === a.vaultId} onClick={() => remove(a.vaultId)}>
                      <X size={15} />
                    </IconButton>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
      {canChange && access.data && addable.length > 0 && (
        <div className="mt-3 flex flex-col gap-2 sm:flex-row">
          <Select value={addVault} onChange={(e) => setAddVault(e.target.value)} className="min-w-0 flex-1" aria-label={t("Vault to add them to")}>
            <option value="">{t("Add to a vault…")}</option>
            {addable.map((v) => (
              <option key={v.id} value={v.id}>
                {v.name}
              </option>
            ))}
          </Select>
          <Select value={addPerm} onChange={(e) => setAddPerm(e.target.value as PermissionPresetId)} aria-label={t("Permission")} className="sm:w-36">
            {PERMISSION_PRESETS.filter((p) => !guest || p.id !== "manage").map((p) => (
              <option key={p.id} value={p.id}>
                {t(p.label)}
              </option>
            ))}
          </Select>
          <Button variant="primary" className="h-9" disabled={!addVault} loading={busy === "add"} onClick={add}>
            {t("Add")}
          </Button>
        </div>
      )}
      <p className="mt-2 text-[12px] text-fg3">
        {guest ? t("Guests can use one shared vault, with no Personal vault, and can't see other people or vaults.") : person.state === "invited" ? t("You can add them to more vaults after confirming them.") : ""}
        {" "}
          {!guest && <>{t("Vaults shared with their groups are listed in Groups.")} </>}{t("Their permissions are those of their own access and their groups combined.")}
      </p>
    </div>
  );
}
