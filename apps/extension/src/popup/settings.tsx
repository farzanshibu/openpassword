import { send, type PublicState, type Settings as SettingsT } from "../shared/messages.ts";
import { platform } from "../shared/platform.ts";
import { Icon, Switch, whenText } from "./ui.tsx";
import { LOCALES, t, tn, type LocaleSetting } from "@openpassword/core/i18n/index";
import { dateLocale, initI18n } from "../shared/i18n.ts";

const LOCK_OPTIONS = [1, 2, 5, 10, 15, 30, 60, 240, 480, 0];
const lockLabel = (m: number) => (m === 0 ? t("Never") : m < 60 ? tn("{count} minute", "{count} minutes", m) : tn("{count} hour", "{count} hours", m / 60));

export function Settings({ state, onState, onSignOut }: { state: PublicState; onState: (s: PublicState) => void; onSignOut: () => void }) {
  const save = async (patch: Partial<SettingsT>) => {
    const next = await send("saveSettings", { settings: patch });
    if (patch.language) await initI18n(patch.language);
    onState(next);
  };
  const s = state.settings;
  const policy = state.policyAutoLockMinutes;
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
      </div>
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
            <div className="lab">{t("Show the sign-in bar")}</div>
            <div className="desc">{t("A bar at the top of login pages to sign in with one click, and to finish two-step sign-ins")}</div>
          </div>
          <Switch label={t("Show the sign-in bar")} checked={s.signInBar !== false} onChange={(v) => save({ signInBar: v })} />
        </div>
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
