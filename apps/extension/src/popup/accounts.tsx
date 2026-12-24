/** Several accounts in the popup: switching, unlocking and signing out of one, and the settings about them and the desktop app. */
import { useEffect, useState } from "react";
import { send, type AccountSummary, type PublicState, type Settings } from "../shared/messages.ts";
import { Icon, Switch, toast } from "./ui.tsx";
import { t, tn } from "@openpassword/core/i18n/index";

const errorText = (e: unknown) => (e instanceof Error ? e.message : t("Something went wrong. Try again."));

export const accountTitle = (a: AccountSummary) => a.accountName || a.userName || a.email || "OpenPassword";
const host = (a: AccountSummary) => a.serverUrl.replace(/^https?:\/\//, "");
const accountDetail = (a: AccountSummary) => `${a.email ?? ""} · ${host(a)}`;
const phaseText = (a: AccountSummary) => (a.phase === "locked" ? t("Locked") : a.phase === "setup" ? t("Sign in again") : a.offline ? t("Offline") : "");

/** The ⋯ menu's account part: which accounts' items to show, unlocking one that's locked, adding one. */
export function AccountMenu({ state, only, onOnly, onUnlock, onAdd }: { state: PublicState; only: string | null; onOnly: (id: string | null) => void; onUnlock: (a: AccountSummary) => void; onAdd: () => void }) {
  const { accounts } = state;
  const open = accounts.filter((a) => a.phase === "unlocked");
  return (
    <>
      {accounts.length > 1 && open.length > 1 && (
        <button role="menuitemradio" aria-checked={!only} onClick={() => onOnly(null)}>
          <Icon name={only ? "vault" : "check"} size={14} /> {t("All accounts")}
        </button>
      )}
      {accounts.length > 1 &&
        accounts.map((a) => (
          <button
            key={a.id}
            data-account={a.id}
            title={accountDetail(a)}
            role={a.phase === "unlocked" ? "menuitemradio" : undefined}
            aria-checked={a.phase === "unlocked" ? only === a.id : undefined}
            onClick={() => (a.phase === "unlocked" ? onOnly(a.id) : onUnlock(a))}
          >
            <Icon name={a.phase !== "unlocked" ? "lock" : only === a.id ? "check" : "vault"} size={14} /> {accountTitle(a)}
            {phaseText(a) && <span className="note"> · {phaseText(a)}</span>}
          </button>
        ))}
      <button id="add-account" onClick={onAdd}>
        <Icon name="plus" size={14} /> {t("Add account")}
      </button>
      <hr />
    </>
  );
}

/** On the lock screen, when more than one account is signed in: which one to unlock. */
export function AccountPicker({ state, onPick }: { state: PublicState; onPick: (a: AccountSummary) => void }) {
  if (state.accounts.length < 2) return null;
  return (
    <select className="select block" id="account" value={state.accountId ?? ""} aria-label={t("Account")} style={{ width: "100%", marginBottom: 10 }} onChange={(e) => onPick(state.accounts.find((a) => a.id === e.target.value)!)}>
      {state.accounts.map((a) => (
        <option key={a.id} value={a.id}>
          {accountTitle(a)} · {accountDetail(a)}
          {a.phase === "unlocked" ? ` (${t("Unlocked")})` : ""}
        </option>
      ))}
    </select>
  );
}

type Save = (patch: Partial<Settings>) => Promise<void>;

/** Settings → Accounts, when there are several: each one's state, and which one new items are saved to. */
export function AccountSettings({ state, save, onState, onUnlock, onAdd }: { state: PublicState; save: Save; onState: () => Promise<void>; onUnlock: (a: AccountSummary) => void; onAdd: () => void }) {
  const { accounts } = state;
  const act = async (run: () => Promise<unknown>) => {
    try {
      await run();
      await onState();
    } catch (e) {
      toast(errorText(e));
    }
  };
  return (
    <>
      <div className="section-label">{t("Accounts")}</div>
      <div className="group" id="accounts">
        {accounts.length > 1 &&
          accounts.map((a) => (
            <div className="opt" key={a.id} data-account={a.id}>
              <div style={{ minWidth: 0 }}>
                <div className="lab">
                  {accountTitle(a)}
                  {phaseText(a) && <span className="note"> · {phaseText(a)}</span>}
                </div>
                <div className="desc" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                  {accountDetail(a)}
                </div>
                {!!a.policyAutoLockMinutes && <div className="desc">{tn("Locks after at most {count} minute of inactivity.", "Locks after at most {count} minutes of inactivity.", a.policyAutoLockMinutes)}</div>}
                {a.syncError && <div className="desc">{a.syncError}</div>}
              </div>
              <div style={{ display: "flex", gap: 10, flex: "none" }}>
                {a.phase === "unlocked" ? (
                  <button className="linkbtn" onClick={() => void act(() => send("lock", { accountId: a.id }))}>
                    {t("Lock")}
                  </button>
                ) : (
                  <button className="linkbtn" onClick={() => onUnlock(a)}>
                    {a.phase === "setup" ? t("Sign in") : t("Unlock")}
                  </button>
                )}
                <button className="linkbtn" onClick={() => void act(() => send("signOut", { accountId: a.id }))}>
                  {t("Sign out")}
                </button>
              </div>
            </div>
          ))}
        {accounts.length > 1 && (
          <div className="opt">
            <div>
              <div className="lab">{t("Save new items to")}</div>
              <div className="desc">{t("Changes to an item always go to its own account")}</div>
            </div>
            <select className="select" id="default-account" value={accounts.find((a) => a.isDefault)?.id ?? ""} onChange={(e) => void save({ defaultAccount: e.target.value, defaultVaultId: "" }).then(onState)} aria-label={t("Save new items to")}>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {accountTitle(a)}
                </option>
              ))}
            </select>
          </div>
        )}
        <div className="opt">
          <div>
            <div className="lab">{t("Add account")}</div>
            <div className="desc">{t("Use another account, on this or another server, at the same time")}</div>
          </div>
          <button className="linkbtn" id="settings-add-account" onClick={onAdd}>
            {t("Add")}
          </button>
        </div>
      </div>
    </>
  );
}

/** Settings → Autofill: when to ask first, and the browser's own sign-in window. */
export function AskSettings({ s, save }: { s: Settings; save: Save }) {
  const rows: [key: "askLogins" | "askCards" | "askIdentities" | "basicAuth", label: string, desc: string][] = [
    ["askLogins", t("Ask before filling logins"), t("Confirm in an OpenPassword window first. Fill in this popup doesn't ask again")],
    ["askCards", t("Ask before filling cards"), t("Confirm in an OpenPassword window first")],
    ["askIdentities", t("Ask before filling addresses"), t("Confirm in an OpenPassword window first")],
    ["basicAuth", t("Browser sign-in windows"), t("Offer saved logins when a site asks in your browser's own sign-in window")],
  ];
  return (
    <>
      {rows
        .filter(([key]) => key !== "basicAuth" || typeof chrome.webRequest?.onAuthRequired !== "undefined")
        .map(([key, label, desc]) => (
          <div className="opt" key={key}>
            <div>
              <div className="lab">{label}</div>
              <div className="desc">{desc}</div>
            </div>
            <Switch label={label} checked={!!s[key]} onChange={(v) => void save({ [key]: v })} />
          </div>
        ))}
    </>
  );
}

/** Settings → Security: unlocking with the desktop app. */
export function DesktopSetting({ state, onState }: { state: PublicState; onState: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [id, setId] = useState(false);
  useEffect(() => setId(chrome.runtime.getURL("").startsWith("chrome-extension:")), []);
  if (!state.desktop.supported) return null;
  const connect = async () => {
    setBusy(true);
    try {
      // the browser asks the person (only now: most people never need it)
      if (!(await chrome.permissions.request({ permissions: ["nativeMessaging"] }))) return;
      await send("desktopConnect");
      window.close();
    } catch (e) {
      toast(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="opt" id="desktop-app">
      <div style={{ minWidth: 0 }}>
        <div className="lab">{t("Unlock with the desktop app")}</div>
        <div className="desc">
          {state.desktop.connected ? t("Connected. This browser locks when the desktop app locks.") : t("With Touch ID, or a question in the app. First turn on “Unlock browsers with OpenPassword” in its Desktop Settings.")}
        </div>
        {id && !state.desktop.connected && (
          <div className="desc">
            {t("This extension's ID, for Desktop Settings:")} <code id="extension-id" style={{ userSelect: "all", wordBreak: "break-all" }}>{chrome.runtime.id}</code>
          </div>
        )}
      </div>
      {state.desktop.connected ? (
        <button className="linkbtn" onClick={() => void send("desktopDisconnect").then(onState, (e) => toast(errorText(e)))}>
          {t("Disconnect")}
        </button>
      ) : (
        <button className="linkbtn" id="desktop-connect" disabled={busy} onClick={() => void connect()}>
          {t("Connect…")}
        </button>
      )}
    </div>
  );
}
