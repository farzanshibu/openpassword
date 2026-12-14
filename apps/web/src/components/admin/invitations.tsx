"use client";
import { useMemo, useState } from "react";
import { Check, Copy, Info, MailPlus, Send } from "lucide-react";
import type { InvitationInfo, UserRole } from "@openpassword/core";
import { Button, Input, SegmentedControl } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { ROLE_HINT, ROLE_LABEL, fullTime, relTime, useLoad, useMe, useNow } from "./data";
import { Callout, EmptyState, Field, LinkButton, PageHeader, Panel, Pending, RoleBadge, Select, Table, Td, Th, Tr, errorMessage } from "./kit";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { inSentence } from "@/lib/locale";

const loadInvitations = () => api.invitations();

export function InvitationsPage() {
  const { data, error, reload, mutate } = useLoad(loadInvitations);
  const [tab, setTab] = useState<"pending" | "accepted">("pending");
  const [inviting, setInviting] = useState(false);
  const now = useNow();

  const pending = useMemo(() => data?.filter((i) => !i.acceptedAt) ?? [], [data]);
  const accepted = useMemo(() => data?.filter((i) => i.acceptedAt) ?? [], [data]);
  const list = tab === "pending" ? pending : accepted;

  const revoke = async (inv: InvitationInfo) => {
    const ok = await confirmDialog({
      title: t("Revoke invitation?"),
      message: (
        <>
          {rich(t("The invitation link for <b>{email}</b> will stop working. You can invite them again later."), { b: (c) => <b className="text-fg">{c}</b> }, { email: inv.email })}
        </>
      ),
      confirmLabel: t("Revoke"),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.revokeInvitation(inv.id);
      mutate((l) => l.filter((x) => x.id !== inv.id));
      toast(t("Invitation revoked"));
    } catch (e) {
      toastError(e);
    }
  };

  return (
    <>
      <PageHeader
        title={t("Invitations")}
        description={t("Invite people to join your account. They'll appear in People once they accept, waiting for you to confirm them.")}
        actions={
          <Button variant="primary" icon={<MailPlus size={15} />} onClick={() => setInviting(true)}>
            {t("Invite people")}
          </Button>
        }
      />

      <div className="mb-5">
        <Callout tone="neutral" icon={Info}>
          {rich(t("OpenPassword doesn't send email. Each invitation creates a one-time sign-up link that you send to the person yourself — by email, chat or any other way. After they create their account, <b>confirm them in People</b> so they get access to shared vaults."), { b: (c) => <b>{c}</b> })}
        </Callout>
      </div>

      <Panel
        flush
        title={<SegmentedControl value={tab} onChange={setTab} options={[{ value: "pending", label: t("Pending ({count})", { count: pending.length }) }, { value: "accepted", label: t("Accepted ({count})", { count: accepted.length }) }]} />}
      >
        {!data ? (
          <Pending error={error} onRetry={reload} what={t("invitations")} />
        ) : list.length === 0 ? (
          tab === "pending" ? (
            <EmptyState icon={MailPlus} title={t("No pending invitations")} action={<Button onClick={() => setInviting(true)}>{t("Invite people")}</Button>}>
              {t("Invitations that haven't been accepted yet will show up here.")}
            </EmptyState>
          ) : (
            <EmptyState icon={Check} title={t("No accepted invitations yet")}>
              {t("When someone uses their invitation link, it moves here.")}
            </EmptyState>
          )
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>{t("Email")}</Th>
                <Th>{t("Role")}</Th>
                <Th className="hidden sm:table-cell">{t("Invited by")}</Th>
                <Th>{tab === "pending" ? t("Sent") : t("Accepted")}</Th>
                <Th align="right">
                  <span className="sr-only">{t("Actions")}</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {list.map((inv) => (
                <Tr key={inv.id}>
                  <Td className="max-w-[260px]">
                    <div className="truncate font-medium">{inv.email}</div>
                  </Td>
                  <Td>
                    <RoleBadge role={inv.role} />
                  </Td>
                  <Td className="hidden text-fg2 sm:table-cell">{inv.invitedBy || "—"}</Td>
                  <Td className="whitespace-nowrap text-fg2">
                    <span title={fullTime(inv.acceptedAt ?? inv.createdAt)}>{relTime(inv.acceptedAt ?? inv.createdAt, now)}</span>
                  </Td>
                  <Td align="right">
                    {inv.acceptedAt ? (
                      <LinkButton href="/admin/people" size="sm">
                        {t("View in People")}
                      </LinkButton>
                    ) : (
                      <Button size="sm" variant="ghost" className="text-danger" onClick={() => revoke(inv)}>
                        {t("Revoke")}
                      </Button>
                    )}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>

      {inviting && (
        <InviteModal
          onClose={() => setInviting(false)}
          onInvited={(inv) => {
            mutate((l) => [inv, ...l]);
            setTab("pending");
          }}
        />
      )}
    </>
  );
}

/** Create an invitation and show its one-time link. Mount it only while open. */
export function InviteModal({ onClose, onInvited }: { onClose: () => void; onInvited?: (inv: InvitationInfo) => void }) {
  const me = useMe();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<UserRole>("member");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ email: string; role: UserRole; link: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const roles: UserRole[] = me.role === "owner" ? ["member", "admin", "guest", "owner"] : ["member", "admin", "guest"];

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const inv = await api.invite({ email: email.trim(), role });
      const { token, ...info } = inv;
      setResult({ email: inv.email, role: inv.role, link: `${window.location.origin}/signup?invite=${encodeURIComponent(token)}` });
      setCopied(false);
      onInvited?.(info);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    if (!result) return;
    await copyText(result.link, t("Invitation link copied"));
    setCopied(true);
  };

  const close = async () => {
    if (result && !copied) {
      const ok = await confirmDialog({
        title: t("Close without copying the link?"),
        message: t("The invitation link is only shown once. If you lose it, revoke the invitation and send a new one."),
        confirmLabel: t("Close"),
      });
      if (!ok) return;
    }
    onClose();
  };

  const again = () => {
    setResult(null);
    setEmail("");
    setCopied(false);
  };

  if (result) {
    return (
      <Modal
        open
        onClose={close}
        title={t("Invitation created")}
        width={520}
        footer={
          <>
            <Button onClick={again}>{t("Invite another")}</Button>
            <Button variant="primary" onClick={close}>
              {t("Done")}
            </Button>
          </>
        }
      >
        <div className="space-y-4 p-5">
          <p className="text-[13.5px] leading-relaxed text-fg2">
            {rich(t("Send this link to <b>{email}</b>. They'll join as {role} after creating their account with it."), { b: (c) => <b className="text-fg">{c}</b> }, { email: result.email, role: inSentence(t(ROLE_LABEL[result.role])) })}
          </p>
          <div className="flex gap-2">
            <Input readOnly value={result.link} onFocus={(e) => e.currentTarget.select()} className="font-mono text-[12.5px]" aria-label={t("Invitation link")} />
            <Button variant="primary" className="h-9 shrink-0" icon={copied ? <Check size={14} /> : <Copy size={14} />} onClick={copy}>
              {copied ? t("Copied") : t("Copy")}
            </Button>
          </div>
          <Callout tone="warn" icon={Send}>
            {rich(t("<b>No email is sent.</b> This link is shown only once and works for one sign-up. Anyone with it can join as {email}, so send it privately."), { b: (c) => <b>{c}</b> }, { email: result.email })}
          </Callout>
        </div>
      </Modal>
    );
  }

  return (
    <Modal open onClose={onClose} title={t("Invite people")} width={480}>
      <form onSubmit={submit} className="space-y-4 p-5">
        <Field label={t("Email address")} htmlFor="invite-email">
          <Input id="invite-email" type="email" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} placeholder="name@example.com" autoComplete="off" />
        </Field>
        <Field label={t("Role")} htmlFor="invite-role" hint={t(ROLE_HINT[role])}>
          <Select id="invite-role" value={role} onChange={(e) => setRole(e.target.value as UserRole)} className="w-full">
            {roles.map((r) => (
              <option key={r} value={r}>
                {t(ROLE_LABEL[r])}
              </option>
            ))}
          </Select>
        </Field>
        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
        <p className="text-[12.5px] leading-relaxed text-fg3">{t("You'll get a sign-up link to send yourself — OpenPassword doesn't send email.")}</p>
        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!email.trim()}>
            {t("Create invitation")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
