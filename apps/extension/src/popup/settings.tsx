import { vaultCan } from "@openpassword/core";
import { send, type AccountSummary, type PublicState, type Settings as SettingsT, type VaultSummary } from "../shared/messages.ts";
import { platform } from "../shared/platform.ts";
import { useEffect, useState } from "react";
import { vaultLabel } from "./editor.tsx";
import { AccountSettings, AskSettings, DesktopSetting } from "./accounts.tsx";
import { Icon, Switch, whenText } from "./ui.tsx";
import { LOCALES, t, tn, type LocaleSetting } from "@openpassword/core/i18n/index";
import { dateLocale, initI18n } from "../shared/i18n.ts";

const LOCK_OPTIONS = [1, 2, 5, 10, 15, 30, 60, 240, 480, 0];
const lockLabel = (m: number) => (m === 0 ? t("Never") : m < 60 ? tn("{count} minute", "{count} minutes", m) : tn("{count} hour", "{count} hours", m / 60));

export function Settings({ state, vaults, onState, onSignOut, onShortcuts, onUnlock, onAdd, onReload }: { onUnlock: (a: AccountSummary) => void; onAdd: () => void; onReload: () => Promise<void>; state: PublicState; vaults: VaultSummary[]; onState: (s: PublicState) => void; onSignOut: () => void; onShortcuts: () => void }) {
  const save = async (patch: Partial<SettingsT>) => {
    const next = await send("saveSettings", { settings: patch });
    if (patch.language) await initI18n(patch.language);
    onState(next);
  };
  const s = state.settings;
  /** sites OpenPassword is hidden on (only their number is known: they're stored as hashes) */
  const [hidden, setHidden] = useState(0);
  useEffect(() => void send("hiddenSites", {}).then((r) => setHidden(r.count), () => {}), []);
  // with several accounts, each one's policy only caps its own (shown in the list below)
  const policy = state.accounts.length > 1 ? null : state.policyAutoLockMinutes;
  const mayAdd = vaults.filter((v) => vaultCan(v, "create_items"));
  const shortcut = /Mac/i.test(navigator.platform) ? "⌘⇧X" : "Ctrl+Shift+X";
  return (
    <div className="settings">
      <div className="section-label">{t("Security")}</div>
      <div className="group">
        <div className="opt">
          <div>
            <div className="lab">{t("Auto-lock")}</div>
            <div className="desc">{policy ? t("Your account locks after at most {time} of inactivity.", { time: lockLabel(policy) }) : t("Lock after your computer is idle for")}</div>
          </div>
          <select className="select" value={s.autoLockMinutes} onChange={(e) => save({ autoLockMinutes: Number(e.target.value) })} aria-label={t("Auto-lock")}>
            {LOCK_OPTIONS.filter((m) => !policy || (m !== 0 && m <= policy)).map((m) => (
              <option key={m} value={m}>
                {lockLabel(m)}
              </option>
            ))}
          </select>
        </div>
        <DesktopSetting state={state} onState={onReload} />
        <div className="opt">
          <div>
            <div className="lab">{t("Warn about pasted passwords")}</div>
            <div className="desc">{t("Ask first when a password saved for one website is pasted into another")}</div>
          </div>
          <Switch label={t("Warn about pasted passwords")} checked={s.pasteWarning} onChange={(v) => save({ pasteWarning: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Hide suggested passwords")}</div>
            <div className="desc">{t("Show new passwords as dots in the menu and the generator")}</div>
          </div>
          <Switch label={t("Hide suggested passwords")} checked={s.hideGenerated} onChange={(v) => save({ hideGenerated: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Check for data breaches")}</div>
            <div className="desc">{t("When you open an item, look up its password at Have I Been Pwned and its websites in the list from your server. Only the first 5 characters of the password's hash are sent, never the password.")}</div>
          </div>
          <Switch label={t("Check for data breaches")} checked={s.breachChecks} onChange={(v) => save({ breachChecks: v })} />
        </div>
      </div>
      {mayAdd.length > 1 && (
        <>
          <div className="section-label">{t("Saving")}</div>
          <div className="group">
            <div className="opt">
              <div>
                <div className="lab">{t("Default vault for new items")}</div>
                <div className="desc">{t("Also for what you save from websites")}</div>
              </div>
              <select className="select" id="default-vault" value={mayAdd.some((v) => v.id === s.defaultVaultId) ? s.defaultVaultId : ""} onChange={(e) => save({ defaultVaultId: e.target.value })} aria-label={t("Default vault for new items")}>
                <option value="">{t("Automatic ({vault})", { vault: vaultLabel(mayAdd[0], vaults) })}</option>
                {mayAdd.map((v) => (
                  <option key={v.id} value={v.id}>
                    {vaultLabel(v, vaults)}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </>
      )}
      <div className="section-label">{t("Autofill")}</div>
      <div className="group">
        <div className="opt">
          <div>
            <div className="lab">{t("Show OpenPassword in fields")}</div>
            <div className="desc">{t("Inline menu in login, one-time code, card and address fields")}</div>
          </div>
          <Switch label={t("Show OpenPassword in fields")} checked={s.inlineMenu} onChange={(v) => save({ inlineMenu: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Suggest credit cards")}</div>
            <div className="desc">{t("In card fields")}</div>
          </div>
          <Switch label={t("Suggest credit cards")} checked={s.suggestCards} onChange={(v) => save({ suggestCards: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Suggest addresses")}</div>
            <div className="desc">{t("In address and name fields")}</div>
          </div>
          <Switch label={t("Suggest addresses")} checked={s.suggestIdentities} onChange={(v) => save({ suggestIdentities: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Suggest emails and usernames")}</div>
            <div className="desc">{t("In sign-up forms, and email fields that aren't for signing in")}</div>
          </div>
          <Switch label={t("Suggest emails and usernames")} checked={s.suggestUsernames !== false} onChange={(v) => save({ suggestUsernames: v })} />
        </div>
        <AskSettings s={s} save={save} />
        <div className="opt">
          <div>
            <div className="lab">{t("Save and use passkeys")}</div>
            <div className="desc">{t("When off, your browser handles passkeys")}</div>
          </div>
          <Switch label={t("Save and use passkeys")} checked={s.passkeys} onChange={(v) => save({ passkeys: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Sign in automatically")}</div>
            <div className="desc">{t("Press the sign-in button after filling a login you chose")}</div>
          </div>
          <Switch label={t("Sign in automatically")} checked={s.autoSignIn} onChange={(v) => save({ autoSignIn: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Show the sign-in bar")}</div>
            <div className="desc">{t("A bar at the top of login pages to sign in with one click, and to finish two-step sign-ins")}</div>
          </div>
          <Switch label={t("Show the sign-in bar")} checked={s.signInBar !== false} onChange={(v) => save({ signInBar: v })} />
        </div>
        {s.signInBar !== false && (
          <div className="opt">
            <div>
              <div className="lab">{t("Sign-in bar position")}</div>
            </div>
            <select className="select" value={s.barPosition} onChange={(e) => save({ barPosition: e.target.value as SettingsT["barPosition"] })} aria-label={t("Sign-in bar position")}>
              <option value="top">{t("Top")}</option>
              <option value="bottom">{t("Bottom")}</option>
            </select>
          </div>
        )}
        <div className="opt">
          <div>
            <div className="lab">{t("Offer to save logins")}</div>
            <div className="desc">{t("Ask to save new logins and updated passwords")}</div>
          </div>
          <Switch label={t("Offer to save logins")} checked={s.offerToSave} onChange={(v) => save({ offerToSave: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Offer to save cards and addresses")}</div>
            <div className="desc">{t("Ask to save new cards and addresses you type into checkout forms")}</div>
          </div>
          <Switch label={t("Offer to save cards and addresses")} checked={s.offerToSaveForms ?? true} onChange={(v) => save({ offerToSaveForms: v })} />
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Offer to save API keys")}</div>
            <div className="desc">{t("When GitHub, OpenAI, Stripe, AWS and others show you a new one")}</div>
          </div>
          <Switch label={t("Offer to save API keys")} checked={s.offerToSaveApiKeys !== false} onChange={(v) => save({ offerToSaveApiKeys: v })} />
        </div>
        {hidden > 0 && (
          <div className="opt">
            <div>
              <div className="lab">{t("Hidden on websites")}</div>
              <div className="desc">{tn("OpenPassword is hidden on {count} website", "OpenPassword is hidden on {count} websites", hidden)}</div>
            </div>
            <button className="linkbtn" id="show-everywhere" onClick={() => void send("hiddenSites", { clear: true }).then((r) => setHidden(r.count))}>
              {t("Show on all")}
            </button>
          </div>
        )}
        <div className="opt">
          <div>
            <div className="lab">{t("Keyboard shortcut")}</div>
            <div className="desc">
              {t("{shortcut} fills the focused login, card or address field", { shortcut })}
              {platform() === "firefox" ? ` ${t("(change it under Add-ons → ⚙ → Manage Extension Shortcuts)")}` : ""}
            </div>
          </div>
          {platform() === "chrome" && (
            <button className="linkbtn" onClick={() => chrome.tabs.create({ url: "chrome://extensions/shortcuts" })}>
              {t("Change")}
            </button>
          )}
          {platform() === "firefox" && typeof (chrome.commands as { openShortcutSettings?: () => Promise<void> }).openShortcutSettings === "function" && (
            <button className="linkbtn" onClick={() => void (chrome.commands as unknown as { openShortcutSettings: () => Promise<void> }).openShortcutSettings()}>
              {t("Change")}
            </button>
          )}
        </div>
      </div>
      <div className="group">
        <div className="opt">
          <div>
            <div className="lab">{t("Shortcuts in this window")}</div>
            <div className="desc">{t("New item, edit, generator and more")}</div>
          </div>
          <button className="linkbtn" onClick={onShortcuts}>
            {t("Show")}
          </button>
        </div>
      </div>
      <div className="section-label">{t("Language")}</div>
      <div className="group">
        <div className="opt">
          <div>
            <div className="lab">{t("Language")}</div>
          </div>
          <select className="select" id="language" value={s.language ?? "system"} onChange={(e) => save({ language: e.target.value as LocaleSetting })} aria-label={t("Language")}>
            <option value="system">{t("Browser language")}</option>
            {LOCALES.map((l) => (
              <option key={l.code} value={l.code} lang={l.code}>
                {l.name}
              </option>
            ))}
          </select>
        </div>
      </div>
      <AccountSettings state={state} save={save} onState={onReload} onUnlock={onUnlock} onAdd={onAdd} />
      <div className="section-label">{t("Account")}</div>
      <div className="group">
        <div className="opt">
          <div style={{ minWidth: 0 }}>
            <div className="lab">{state.accountName || state.userName}</div>
            <div className="desc" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
              {state.email} · {state.serverUrl.replace(/^https?:\/\//, "")}
            </div>
          </div>
          <button className="iconbtn" title={t("Open the web app")} onClick={() => chrome.tabs.create({ url: `${state.serverUrl}/app` })}>
            <Icon name="external" />
          </button>
        </div>
        <div className="opt">
          <div>
            <div className="lab">{t("Sync")}</div>
            <div className="desc">
              {state.offline
                ? `${state.reconnect ? t("Offline (unlock again to reconnect)") : t("Offline")}${state.lastSyncedAt ? ` · ${t("last synced {when}", { when: whenText(state.lastSyncedAt) })}` : ""}`
                : state.syncError
                  ? state.syncError
                  : state.lastSyncedAt
                    ? t("Last synced {when}", { when: new Date(state.lastSyncedAt).toLocaleTimeString(dateLocale()) })
                    : t("Not synced yet")}
            </div>
          </div>
          <button className="iconbtn" title={t("Sync now")} onClick={async () => onState(await send("sync"))}>
            <Icon name="refresh" />
          </button>
        </div>
      </div>
      <div style={{ padding: "8px 12px 16px" }}>
        <button className="btn danger block" onClick={onSignOut}>
          <Icon name="logout" size={14} />
          {t("Sign out of OpenPassword")}
        </button>
        <p className="note" style={{ textAlign: "center", marginTop: 8 }}>
          {t("Signing out removes your email, Secret Key and the offline copy of your vault from this browser.")}
        </p>
      </div>
    </div>
  );
}
