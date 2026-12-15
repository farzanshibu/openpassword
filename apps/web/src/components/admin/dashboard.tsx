"use client";
import { useEffect, useState } from "react";
import { ArrowRight, Building2, KeyRound, LifeBuoy, Link2, MailPlus, Pencil, ScrollText, ShieldAlert, User, UserCheck, UsersRound, Vault } from "lucide-react";
import type { AccountType } from "@openpassword/core";
import { Button, IconButton } from "@/components/ui";
import { promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { useVault } from "@/lib/vault";
import { fmtDate, loadOverview, loadPeopleIndex, useAdminBadges, useLoad } from "./data";
import { Callout, EmptyState, LinkButton, PageHeader, Panel, Pending, StatTile } from "./kit";
import { ActivityLine, useActivityContext } from "./activity-text";
import { InviteModal } from "./invitations";
import { RecoverySetup } from "./recovery";
import { t, tn, msg } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";


export function Dashboard() {
  const overview = useLoad(loadOverview);
  const index = useLoad(loadPeopleIndex);
  const account = useVault((s) => s.account)!;
  const vaults = useVault((s) => s.vaults);
  const [inviting, setInviting] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const data = overview.data;

  useEffect(() => {
    if (data) useAdminBadges.setState({ pending: data.counts.pending });
  }, [data]);

  const ctx = useActivityContext(index.data, vaults);
  const recovering = (index.data?.members ?? []).filter((m) => m.state === "recovery_pending");

  const rename = async () => {
    const name = await promptDialog({ title: t("Rename account"), message: t("Everyone in the account sees this name."), initial: account.name, confirmLabel: t("Rename"), placeholder: t("Account name") });
    if (!name?.trim() || name.trim() === account.name) return;
    setRenaming(true);
    try {
      const next = await api.updateAccount({ name: name.trim() });
      useVault.setState({ account: next });
      overview.mutate((o) => ({ ...o, account: next }));
      toast(t("Account renamed"));
    } catch (e) {
      toastError(e);
    } finally {
      setRenaming(false);
    }
  };

  return (
    <>
      <PageHeader
        title={t("Dashboard")}
        description={t("An overview of your account and what's been happening in it.")}
        actions={
          <>
            <LinkButton href="/admin/vaults">
              <Vault size={15} /> {" "}{t("New vault")}
            </LinkButton>
            <Button variant="primary" icon={<MailPlus size={15} />} onClick={() => setInviting(true)}>
              {t("Invite people")}
            </Button>
          </>
        }
      />

      <section className="mb-5 flex flex-col gap-4 rounded-xl bg-pane p-5 ring-1 ring-line sm:flex-row sm:items-center">
        <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent/12 text-link dark:bg-accent/25">
          <Building2 size={24} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <h2 className="truncate text-[19px] font-semibold tracking-tight">{account.name}</h2>
            <IconButton label={t("Rename account")} onClick={rename} disabled={renaming}>
              <Pencil size={14} />
            </IconButton>
          </div>
          <p className="mt-0.5 text-[13px] text-fg2">
            {account.type === "individual" ? t("Individual account · Created {date}", { date: fmtDate(account.createdAt) }) : account.type === "family" ? t("Family account · Created {date}", { date: fmtDate(account.createdAt) }) : t("Business account · Created {date}", { date: fmtDate(account.createdAt) })}
          </p>
        </div>
      </section>

      {!data ? (
        <Panel>
          <Pending error={overview.error} onRetry={overview.reload} what={t("the dashboard")} />
        </Panel>
      ) : (
        <>
          {data.counts.pending > 0 && (
            <div className="mb-5">
              <Callout
                tone="warn"
                icon={UserCheck}
                action={
                  <LinkButton href="/admin/people" variant="primary" size="sm">
                    {t("Review")}{" "} <ArrowRight size={14} />
                  </LinkButton>
                }
              >
                {rich(tn("<b>{count} person is waiting for confirmation.</b> They've accepted their invitation but can't use shared vaults until you confirm them.", "<b>{count} people are waiting for confirmation.</b> They've accepted their invitation but can't use shared vaults until you confirm them.", data.counts.pending), { b: (c) => <b>{c}</b> })}
              </Callout>
            </div>
          )}

          {recovering.length > 0 && (
            <div className="mb-5">
              <Callout
                tone="accent"
                icon={LifeBuoy}
                action={
                  <LinkButton href="/admin/people" variant="primary" size="sm">
                    {t("Review")}{" "} <ArrowRight size={14} />
                  </LinkButton>
                }
              >
                {recovering.length === 1 ? rich(t("<b>{name} is ready to complete account recovery.</b> Complete it in People to give them back access to their vaults."), { b: (c) => <b>{c}</b> }, { name: recovering[0].name }) : rich(tn("<b>{count} person is ready to complete account recovery.</b> Complete it in People to give them back access to their vaults.", "<b>{count} people are ready to complete account recovery.</b> Complete it in People to give them back access to their vaults.", recovering.length), { b: (c) => <b>{c}</b> })}
              </Callout>
            </div>
          )}

          <div className="stagger mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatTile
              label={t("People")}
              value={data.counts.members}
              sub={data.counts.guests ? tn("Active, including {count} guest", "Active, including {count} guests", data.counts.guests) : t("Active members")}
              icon={User}
              href="/admin/people"
            />
            {account.type !== "individual" && (
              <>
            <StatTile
              label={t("Pending")}
              value={data.counts.pending}
              sub={t("Waiting for confirmation")}
              icon={UserCheck}
              tone={data.counts.pending ? "warn" : undefined}
              href="/admin/people"
            />
            <StatTile label={t("Invitations")} value={data.counts.invited} sub={t("Not accepted yet")} icon={MailPlus} href="/admin/invitations" />
            <StatTile label={t("Suspended")} value={data.counts.suspended} sub={t("Can't sign in")} icon={ShieldAlert} href="/admin/people" />
              </>
            )}
            <StatTile label={t("Vaults")} value={data.counts.vaults} sub={t("Including Personal vaults")} icon={Vault} href="/admin/vaults" />
            <StatTile label={t("Items")} value={data.counts.items} sub={t("Across all vaults")} icon={KeyRound} />
            {account.type !== "individual" && (
              <>
            <StatTile label={t("Groups")} value={data.counts.groups} sub={t("Built-in and custom")} icon={UsersRound} href="/admin/groups" />
            <StatTile label={t("Shared links")} value={data.counts.shares} sub={t("Active right now")} icon={Link2} href="/admin/reports" />
              </>
            )}
          </div>

          {account.type !== "individual" && (
            <div className="mb-6">
              <RecoverySetup />
            </div>
          )}

          <Panel
            flush
            title={t("Recent activity")}
            actions={
              <LinkButton href="/admin/activity" size="sm">
                {t("View all")}
              </LinkButton>
            }
          >
            {data.recentActivity.length === 0 ? (
              <EmptyState icon={ScrollText} title={t("No activity yet")}>
                {t("Sign-ins, changes to items and vaults, and admin actions will show up here.")}
              </EmptyState>
            ) : (
              <ul>
                {data.recentActivity.map((e) => (
                  <ActivityLine key={e.id} entry={e} ctx={ctx} />
                ))}
              </ul>
            )}
          </Panel>
        </>
      )}

      {inviting && <InviteModal onClose={() => setInviting(false)} onInvited={() => overview.reload()} />}
    </>
  );
}
