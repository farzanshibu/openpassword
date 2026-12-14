"use client";
import type { FileRef } from "@openpassword/core";
import { useCallback, useEffect, useState } from "react";
import { Eye, EyeOff, Copy, Download } from "lucide-react";
import { Button, Input, Label, SelectMenu } from "@/components/ui";
import { Badge } from "@/components/ui/badge";
import { Modal, confirmDialog, promptDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { downloadEmergencyKit, printEmergencyKit } from "@/components/auth/emergency-kit";
import { copyText } from "@/lib/clipboard";
import {
  approveRequest,
  confirmContact,
  downloadEmergencyFile,
  grantAction,
  inviteContact,
  keyCode,
  listEmergency,
  myKeyCode,
  openEmergency,
  removeGrant,
  takeOver,
  type OpenedEmergency,
} from "@/lib/recovery-api";
import { DEFAULT_WAIT_HOURS, WAIT_CHOICES, type EmergencyAccess, type EmergencyGrantInfo, type EmergencyList } from "@/lib/recovery-types";
import { useVault } from "@/lib/vault";
import { refreshRecovery } from "./recovery-store";
import { t, msg } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";
import { counts } from "@/lib/counts";

const when = (t_: number) => new Date(t_).toLocaleString(uiLocale(), { dateStyle: "medium", timeStyle: "short" });
const waitLabel = (h: number) => {
  const found = WAIT_CHOICES.find((w) => w.hours === h)?.label;
  return found ? t(found) : counts.hour(h);
};
const accessLabel: Record<EmergencyAccess, string> = { view: msg("Can view"), takeover: msg("Can take over") };

function KeyCode({ grant }: { grant: EmergencyGrantInfo }) {
  const [code, setCode] = useState("");
  useEffect(() => {
    if (grant.publicKey) void keyCode(grant.publicKey).then(setCode);
  }, [grant.publicKey]);
  return <code className="block rounded-lg bg-card px-3 py-2 text-center font-mono text-[16px] tracking-wider ring-1 ring-line">{code || "…"}</code>;
}

/** The grantor checks the contact's code with them, then hands over the wrapped key. */
function ConfirmDialog({ grant, onDone }: { grant: EmergencyGrantInfo; onDone: (confirmed: boolean) => void }) {
  const sso = useVault((s) => s.me?.authMethod === "sso");
  const [password, setPassword] = useState("");
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState(false);
  const name = grant.person.name ?? grant.person.email;
  return (
    <Modal open onClose={() => onDone(false)} title={t("Confirm {name}", { name })} width={460}>
      <form
        className="space-y-4 p-5"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            await confirmContact(grant, password);
            toast(t("{name} is now your emergency contact", { name }));
            onDone(true);
          } catch (err) {
            toastError(err);
            setBusy(false);
          }
        }}
      >
        <p className="text-[13px] leading-relaxed text-fg2">
          {t("Ask {name} (in person or by phone) to open Settings → Recovery and read you their code. It must match this one. That proves you're giving access to them and not to someone posing as them.", { name })}
        </p>
        <KeyCode grant={grant} />
        <label className="flex cursor-pointer items-start gap-2.5 text-[13px]">
          <input type="checkbox" className="mt-0.5 size-4 accent-[var(--accent)]" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
          {t("The code matches what {name} told me", { name })}
        </label>
        <p className="text-[13px] leading-relaxed text-fg2">
          {grant.access === "takeover" ? t("After {waitLabel} without your rejection, they can set a new password for your account and take it over: everything in it becomes theirs to read and change.", { waitLabel: waitLabel(grant.waitHours) }) : t("After {waitLabel} without your rejection, they can read and copy your items. Once they have, you can't take that back.", { waitLabel: waitLabel(grant.waitHours) })}
        </p>
        {!sso && (
          <div>
            <Label>{t("Your account password")}</Label>
            <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
        )}
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!checked || (!sso && !password)}>
          {t("Confirm Contact")}
        </Button>
      </form>
    </Modal>
  );
}

function Secret({ label, value, concealed }: { label: string; value: string; concealed: boolean }) {
  const [shown, setShown] = useState(!concealed);
  return (
    <div className="flex items-start gap-2 py-1 text-[13px]">
      <span className="w-32 shrink-0 text-fg3">{label}</span>
      <span className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono">{shown ? value : "••••••••••"}</span>
      {concealed && (
        <button type="button" aria-label={shown ? t("Hide {label}", { label }) : t("Reveal {label}", { label })} className="text-fg3 hover:text-fg" onClick={() => setShown(!shown)}>
          {shown ? <EyeOff size={14} /> : <Eye size={14} />}
        </button>
      )}
      <button type="button" aria-label={t("Copy {label}", { label })} className="text-fg3 hover:text-fg" onClick={() => copyText(value, t("{label} copied", { label }), { sensitive: concealed })}>
        <Copy size={14} />
      </button>
    </div>
  );
}

const CONCEALED = new Set(["concealed", "otp", "creditCardNumber", "sshKey"]);

/** Read-only view of what emergency access released, and the take-over. */
function EmergencyViewer({ opened, onClose }: { opened: OpenedEmergency; onClose: (changed: boolean) => void }) {
  const [filter, setFilter] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);
  const [takeover, setTakeover] = useState(false);
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [kit, setKit] = useState<string | null>(null);
  const min = useVault((s) => s.policies.minPasswordLength);
  const { grantor, access, travelMode } = opened.data;
  const items = opened.items.filter((i) => i.title.toLowerCase().includes(filter.toLowerCase()));

  const save = async (vaultId: string, ref: FileRef) => {
    try {
      const bytes = await downloadEmergencyFile(opened, vaultId, ref);
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([bytes]));
      a.download = ref.name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
    } catch (e) {
      toastError(e);
    }
  };

  if (kit) {
    const k = { name: grantor.name, email: grantor.email, secretKey: kit, accountName: grantor.name };
    return (
      <Modal open onClose={() => onClose(true)} title={t("Account taken over")} width={520} dismissable={false}>
        <div className="space-y-3 p-5 text-[13px] leading-relaxed">
          <p>
            {rich(t("{name}'s account now has your new password and this Secret Key. Save the Emergency Kit, then sign in to it with <b>{email}</b>. It won't be shown again."), { b: (c) => <b>{c}</b> }, { name: grantor.name, email: grantor.email })}
          </p>
          <code className="block break-all rounded-lg bg-card px-3 py-2 font-mono ring-1 ring-line" data-testid="takeover-secret-key">{kit}</code>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={() => downloadEmergencyKit(k)}>{t("Download Emergency Kit")}</Button>
            <Button onClick={() => printEmergencyKit(k)}>{t("Print")}</Button>
            <Button onClick={() => onClose(true)}>{t("I saved it")}</Button>
          </div>
        </div>
      </Modal>
    );
  }

  return (
    <Modal open onClose={() => onClose(false)} title={t("{name}'s items", { name: grantor.name })} width={640}>
      <div className="max-h-[70vh] space-y-3 overflow-y-auto p-5">
        {travelMode && <p className="rounded-md bg-warn/15 px-3 py-2 text-[12.5px]">{t("{name} is in Travel Mode, so only their travel-safe vaults are here.", { name: grantor.name })}</p>}
        <Input placeholder={t("Search")} value={filter} onChange={(e) => setFilter(e.target.value)} />
        <ul className="space-y-1.5" data-testid="emergency-items">
          {items.map((i) => (
            <li key={i.id} className="rounded-lg ring-1 ring-line">
              <button type="button" className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-[13.5px] hover:bg-hover" onClick={() => setOpenId(openId === i.id ? null : i.id)}>
                <span className="min-w-0 truncate font-medium">{i.title}</span>
                <span className="shrink-0 text-[12px] text-fg3">{opened.vaults.find((v) => v.id === i.vaultId)?.attrs.name}</span>
              </button>
              {openId === i.id && (
                <div className="border-t border-line px-3 py-2">
                  {i.websites.map((w) => (w.url ? <Secret key={w.id} label={t("Website")} value={w.url} concealed={false} /> : null))}
                  {i.sections.flatMap((s) => s.fields).map((f) =>
                    f.file ? (
                      <div key={f.id} className="flex items-center gap-2 py-1 text-[13px]">
                        <span className="w-32 shrink-0 text-fg3">{f.label || t("File")}</span>
                        <span className="min-w-0 flex-1 truncate">{f.file.name}</span>
                        <button type="button" aria-label={t("Download {name}", { name: f.file.name })} className="text-fg3 hover:text-fg" onClick={() => save(i.vaultId, f.file!)}>
                          <Download size={14} />
                        </button>
                      </div>
                    ) : f.value && f.type !== "passkey" && f.type !== "reference" ? (
                      <Secret key={f.id} label={f.label || t("Field")} value={f.value} concealed={CONCEALED.has(f.type)} />
                    ) : null,
                  )}
                  {i.notes && <Secret label={t("Notes")} value={i.notes} concealed={false} />}
                </div>
              )}
            </li>
          ))}
          {!items.length && <li className="py-6 text-center text-[13px] text-fg3">{t("No items")}</li>}
        </ul>
        {access === "takeover" &&
          (takeover ? (
            <form
              className="space-y-3 rounded-xl bg-card p-4 ring-1 ring-line"
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  setKit(await takeOver(opened, pw));
                } catch (err) {
                  toastError(err);
                } finally {
                  setBusy(false);
                }
              }}
            >
              <p className="text-[13px] leading-relaxed text-fg2">
                {rich(t("Set a new password for <b>{email}</b>. {name}'s password, Secret Key, two-factor authentication, passkeys and recovery code stop working, and they're signed out everywhere."), { b: (c) => <b>{c}</b> }, { email: grantor.email, name: grantor.name })}
              </p>
              <Input type="password" autoComplete="new-password" placeholder={t("New account password")} value={pw} onChange={(e) => setPw(e.target.value)} />
              <Input type="password" autoComplete="new-password" placeholder={t("Confirm password")} value={pw2} onChange={(e) => setPw2(e.target.value)} />
              <Button type="submit" variant="danger" className="w-full" loading={busy} disabled={pw.length < min || pw !== pw2}>
                {t("Take Over Account")}
              </Button>
            </form>
          ) : (
            <Button onClick={() => setTakeover(true)}>{t("Take over this account…")}</Button>
          ))}
      </div>
    </Modal>
  );
}

/** Settings → Recovery: my emergency contacts, and the people who chose me. */
export function EmergencyContacts() {
  const me = useVault((s) => s.me)!;
  const [list, setList] = useState<EmergencyList | null>(null);
  const [email, setEmail] = useState("");
  const [access, setAccess] = useState<EmergencyAccess>("view");
  const [wait, setWait] = useState(DEFAULT_WAIT_HOURS);
  const [adding, setAdding] = useState(false);
  const [confirming, setConfirming] = useState<EmergencyGrantInfo | null>(null);
  const [opened, setOpened] = useState<OpenedEmergency | null>(null);
  const [mine, setMine] = useState("");

  const load = useCallback(() => listEmergency().then(setList).catch(toastError), []);
  useEffect(() => {
    void load();
  }, [load]);
  const hasGrantors = !!list?.grantors.length;
  useEffect(() => {
    if (hasGrantors) void myKeyCode().then(setMine).catch(toastError);
  }, [hasGrantors]);

  const act = async (fn: () => Promise<unknown>, done?: string) => {
    try {
      await fn();
      if (done) toast(done);
    } catch (e) {
      toastError(e);
    }
    await load();
    await refreshRecovery();
  };
  const remove = async (g: EmergencyGrantInfo, title: string, label: string) => {
    if (await confirmDialog({ title, message: t("Emergency access between you ends. Anything already seen or saved stays seen."), confirmLabel: label, danger: true })) await act(() => removeGrant(g.id));
  };
  const approve = async (g: EmergencyGrantInfo) => {
    const name = g.person.name ?? g.person.email;
    const password = me.authMethod === "sso" ? "" : await promptDialog({ title: t("Let {name} in now?", { name }), message: t("They get access right away instead of after the waiting period. Enter your account password."), inputType: "password", confirmLabel: t("Approve"), danger: true });
    if (password === null) return;
    await act(() => approveRequest(g.id, password), t("Approved"));
  };

  if (!list) return null;
  const canOutside = list.maxAccess.outside;
  return (
    <div className="space-y-3" data-testid="emergency-contacts">
      <p className="text-[12.5px] leading-relaxed text-fg2">
        {t("Someone you trust, with an account on this server, can ask to get into your account. You're emailed, and if you don't reject the request within the waiting period, they get in.")}
        {canOutside === null && <> {t("In a team account they must be in your team, and can only view your Personal vault.")}</>}
        {canOutside === "view" && <> {t("Only people in your account can be allowed to take it over; others can view.")}</>}
      </p>
      {!list.enabled && <p className="rounded-md bg-warn/15 px-3 py-2 text-[12.5px]">{t("Emergency access is turned off for this account.")}</p>}

      {list.contacts.map((g) => (
        <div key={g.id} className="rounded-lg p-3 ring-1 ring-line" data-testid="emergency-contact">
          <div className="flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="truncate text-[13.5px] font-medium">{g.person.name ?? g.person.email}</div>
              <div className="text-[12px] text-fg3">
                {g.person.name ? `${g.person.email} · ` : ""}
                {t(accessLabel[g.access])} · {t("{label} wait", { label: waitLabel(g.waitHours) })}
              </div>
            </div>
            {g.state === "invited" ? (
              <Badge variant="warning">{t("Waiting for them to accept")}</Badge>
            ) : g.state === "accepted" || g.stale ? (
              <Badge variant="warning">{g.stale ? t("Confirm again") : t("Needs your confirmation")}</Badge>
            ) : g.state === "active" ? (
              <Badge variant="success">{t("Ready")}</Badge>
            ) : (
              <Badge variant="warning">{g.available ? t("Has access") : t("Requested · {when}", { when: when(g.availableAt!) })}</Badge>
            )}
          </div>
          {g.blocked && <p className="mt-1 text-[12px] text-danger">{g.blocked}</p>}
          <div className="mt-2 flex flex-wrap gap-2">
            {(g.state === "accepted" || (g.stale && !g.blocked)) && (
              <Button size="sm" variant="primary" onClick={() => setConfirming(g)}>
                {t("Confirm…")}
              </Button>
            )}
            {(g.state === "requested" || g.state === "approved") && (
              <>
                <Button size="sm" variant="primary" onClick={() => act(() => grantAction(g.id, "reject"), t("Request rejected"))}>
                  {t("Reject")}
                </Button>
                {!g.available && (
                  <Button size="sm" onClick={() => approve(g)}>
                    {t("Approve now…")}
                  </Button>
                )}
              </>
            )}
            <Button size="sm" variant="ghost" onClick={() => remove(g, t("Remove this emergency contact?"), t("Remove"))}>
              {t("Remove")}
            </Button>
          </div>
        </div>
      ))}

      {list.enabled &&
        (adding ? (
          <form
            className="space-y-3 rounded-lg bg-card p-3 ring-1 ring-line"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await inviteContact(email, access, wait);
                toast(t("Invitation sent"));
                setAdding(false);
                setEmail("");
                await load();
              } catch (err) {
                toastError(err);
              }
            }}
          >
            <div>
              <Label>{t("Their email address")}</Label>
              <Input autoFocus type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <SelectMenu
                label={t("Access")}
                value={access}
                options={[{ value: "view" as EmergencyAccess, label: t("Can view my items") }, ...(list.maxAccess.inside === "takeover" ? [{ value: "takeover" as EmergencyAccess, label: t("Can take over my account") }] : [])]}
                onChange={setAccess}
              />
              <SelectMenu label={t("Waiting period")} value={wait} options={WAIT_CHOICES.map((w) => ({ value: w.hours, label: t("{label} wait", { label: t(w.label) }) }))} onChange={setWait} />
            </div>
            <div className="flex gap-2">
              <Button type="submit" size="sm" variant="primary" disabled={!email.includes("@")}>
                {t("Send Invitation")}
              </Button>
              <Button type="button" size="sm" onClick={() => setAdding(false)}>
                {t("Cancel")}
              </Button>
            </div>
          </form>
        ) : (
          <Button size="sm" onClick={() => setAdding(true)}>
            {t("Add Emergency Contact…")}
          </Button>
        ))}

      {hasGrantors && (
        <div className="space-y-2 pt-2">
          <div className="text-[13px] font-semibold">{t("People who chose you")}</div>
          <p className="text-[12.5px] text-fg2">
            {rich(t("Your code, to read to them when they confirm you: <code>{mine}</code>"), { code: (c) => <code className="font-mono font-medium text-fg" data-testid="my-key-code">{c}</code> }, { mine })}
          </p>
          {list.grantors.map((g) => (
            <div key={g.id} className="rounded-lg p-3 ring-1 ring-line" data-testid="emergency-grantor">
              <div className="text-[13.5px] font-medium">{g.person.name ?? g.person.email}</div>
              <div className="text-[12px] text-fg3">
                {g.person.email} · {t(accessLabel[g.access])} · {t("{label} wait", { label: waitLabel(g.waitHours) })} · {g.state === "invited" ? t("invited you") : g.state === "accepted" ? t("waiting for them to confirm") : g.available ? t("access available") : g.state === "requested" ? t("available {when}", { when: when(g.availableAt!) }) : t("ready if needed")}
              </div>
              {g.blocked && <p className="mt-1 text-[12px] text-danger">{g.blocked}</p>}
              {g.stale && <p className="mt-1 text-[12px] text-danger">{t("Keys changed: they need to confirm you again.")}</p>}
              <div className="mt-2 flex flex-wrap gap-2">
                {g.state === "invited" && !g.blocked && (
                  <Button size="sm" variant="primary" onClick={() => act(() => grantAction(g.id, "accept"), t("Accepted"))}>
                    {t("Accept")}
                  </Button>
                )}
                {g.state === "active" && !g.blocked && !g.stale && (
                  <Button
                    size="sm"
                    onClick={async () => {
                      const ok = await confirmDialog({ title: t("Ask for emergency access?"), message: t("{name} is told by email right away and can reject the request for {waitLabel}.", { name: g.person.name ?? "", waitLabel: waitLabel(g.waitHours) }), confirmLabel: t("Request Access") });
                      if (ok) await act(() => grantAction(g.id, "request"), t("Request sent"));
                    }}
                  >
                    {t("Request Access…")}
                  </Button>
                )}
                {g.available && !g.blocked && !g.stale && (
                  <Button size="sm" variant="primary" onClick={() => openEmergency(g.id).then(setOpened).catch(toastError)}>
                    {t("Open")}
                  </Button>
                )}
                {(g.state === "requested" || g.state === "approved") && (
                  <Button size="sm" onClick={() => act(() => grantAction(g.id, "withdraw"), t("Request cancelled"))}>
                    {t("Cancel Request")}
                  </Button>
                )}
                <Button size="sm" variant="ghost" onClick={() => remove(g, t("Stop being their emergency contact?"), g.state === "invited" ? t("Decline") : t("Step Down"))}>
                  {g.state === "invited" ? t("Decline") : t("Step Down")}
                </Button>
              </div>
            </div>
          ))}
        </div>
      )}

      {confirming && (
        <ConfirmDialog
          grant={confirming}
          onDone={() => {
            setConfirming(null);
            void load().then(refreshRecovery);
          }}
        />
      )}
      {opened && (
        <EmergencyViewer
          opened={opened}
          onClose={() => {
            setOpened(null);
            void load();
          }}
        />
      )}
    </div>
  );
}
