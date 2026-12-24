import { formatSecretKey, parseSetupCode } from "@openpassword/core";
import { useRef, useState, type ClipboardEvent, type FormEvent } from "react";
import { DEFAULT_SERVER_URL, ExtError, send, type AccountSummary, type PublicState } from "../shared/messages.ts";
import { AccountPicker } from "./accounts.tsx";
import { Logo, Spinner } from "./ui.tsx";
import { t } from "@openpassword/core/i18n/index";

const message = (e: unknown) => (e instanceof Error ? e.message : t("Something went wrong. Try again."));

function useSubmit(fn: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [code, setCode] = useState<string | undefined>();
  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(message(err));
      setCode(err instanceof ExtError ? err.code : undefined);
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, code, submit };
}

/** Opens the identity provider in a tab; the popup closes, and `onStarted` lets an open page follow along. */
function useSso(input: { serverUrl?: string; email?: string; accountId?: string }, onStarted: () => void) {
  const { busy, error, submit } = useSubmit(async () => {
    await send("ssoStart", input);
    onStarted();
  });
  return { busy, error, start: () => void submit() };
}

/** `onCancel`: adding another account, so there's something to go back to */
export function SignIn({ state, onDone, onSso, onCancel }: { state: PublicState; onDone: (mfa: boolean) => void; onSso: () => void; onCancel?: () => void }) {
  const [serverUrl, setServerUrl] = useState(state.serverUrl || DEFAULT_SERVER_URL);
  const [email, setEmail] = useState(state.email ?? "");
  const [secretKey, setSecretKey] = useState("");
  const [password, setPassword] = useState("");
  const [setupOpen, setSetupOpen] = useState(false);
  const [setupNote, setSetupNote] = useState<{ ok: boolean; text: string } | null>(null);
  const pwRef = useRef<HTMLInputElement>(null);
  const sso = useSso({ serverUrl, email }, onSso);
  const { busy, error, code, submit } = useSubmit(async () => {
    const r = await send("signIn", { serverUrl, email, secretKey, password });
    onDone(r.mfa);
  });
  /** a setup code (openpassword://setup?…, from Settings → Devices → Set up another device) fills server, email and Secret Key */
  const applySetup = (text: string): boolean => {
    const c = parseSetupCode(text);
    if (!c) {
      setSetupNote({ ok: false, text: t("That isn't a valid setup code. Copy it again from Settings → Devices → Set up another device.") });
      return false;
    }
    setServerUrl(c.server);
    setEmail(c.email);
    setSecretKey(c.secretKey);
    setSetupOpen(false);
    setSetupNote({ ok: true, text: t("Setup code added for {email}. Enter your account password to finish.", { email: c.email }) });
    setTimeout(() => pwRef.current?.focus(), 0);
    return true;
  };
  const onPaste = (e: ClipboardEvent<HTMLFormElement>) => {
    const text = e.clipboardData.getData("text");
    if (!/^\s*openpassword:/i.test(text)) return;
    e.preventDefault();
    applySetup(text);
  };
  return (
    <div className="auth">
      <div className="brand">
        <Logo size={48} />
        <div className="name">{onCancel ? t("Add account") : t("Sign in to OpenPassword")}</div>
        <div className="who">{t("Fill logins, one-time codes, passkeys, cards and addresses in your browser.")}</div>
      </div>
      {/* why this device signed out (a new Secret Key, the device removed…) */}
      {state.lockReason && (
        <div className="banner" id="signin-notice">
          {state.lockReason}
        </div>
      )}
      <form onSubmit={submit} onPaste={onPaste} autoComplete="off">
        {setupOpen ? (
          <>
            <label className="lbl" htmlFor="setup">
              {t("Setup code")}
            </label>
            <input
              id="setup"
              className="input mono"
              placeholder="openpassword://setup?…"
              autoFocus
              spellCheck={false}
              onChange={(e) => parseSetupCode(e.target.value) && applySetup(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && (e.preventDefault(), applySetup(e.currentTarget.value))}
            />
            <p className="note" style={{ marginTop: 6 }}>
              {t("In OpenPassword on a signed-in device: Settings → Devices → Set up another device → copy the setup code.")}
            </p>
          </>
        ) : (
          <button type="button" className="linkbtn" id="use-setup" style={{ marginBottom: 4 }} onClick={() => (setSetupOpen(true), setSetupNote(null))}>
            {t("Paste a setup code")}
          </button>
        )}
        {setupNote && <div className={setupNote.ok ? "note setup-ok" : "error"}>{setupNote.text}</div>}
        <label className="lbl" htmlFor="server">
          {t("Server")}
        </label>
        <input id="server" className="input" value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} placeholder="https://vault.example.com" spellCheck={false} />
        <label className="lbl" htmlFor="email">
          {t("Email")}
        </label>
        <input id="email" className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder={t("you@example.com")} autoFocus spellCheck={false} />
        <label className="lbl" htmlFor="sk">
          {t("Secret Key")}
        </label>
        <input
          id="sk"
          className="input mono"
          value={secretKey}
          onChange={(e) => setSecretKey(e.target.value)}
          onBlur={() => secretKey && setSecretKey(formatSecretKey(secretKey))}
          placeholder="K2-XXXXXX-XXXXXX-XXXXX-…"
          spellCheck={false}
        />
        <label className="lbl" htmlFor="pw">
          {t("Account password")}
        </label>
        <input id="pw" ref={pwRef} className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {(error ?? sso.error ?? state.ssoError) && <div className="error">{error ?? sso.error ?? state.ssoError}</div>}
        <button className="btn primary block" id="signin" style={{ marginTop: 16 }} disabled={busy}>
          {busy ? <Spinner /> : null}
          {busy ? t("Signing in…") : t("Sign in")}
        </button>
        {/* single sign-on needs only the server and email; an SSO account's password sign-in points here */}
        <button type="button" className={code === "sso" ? "btn primary block" : "btn block"} id="sso" style={{ marginTop: 8 }} disabled={sso.busy || !email} onClick={sso.start}>
          {t("Sign in with SSO")}
        </button>
        <p className="note" style={{ marginTop: 12, textAlign: "center" }}>
          {t("Your Secret Key is in your Emergency Kit and in the web app under Settings.")}
        </p>
        {onCancel && (
          <button type="button" className="linkbtn" id="add-cancel" style={{ display: "block", margin: "10px auto 0" }} onClick={onCancel}>
            {t("Cancel")}
          </button>
        )}
      </form>
    </div>
  );
}

export function TwoFactor({ mfa, onDone, onCancel, onDuo }: { mfa: PublicState["mfa"]; onDone: () => void; onCancel: () => void; onDuo: () => void }) {
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const duo = useSubmit(async () => {
    await send("duoStart");
    onDuo();
  });
  const totp = mfa?.totp ?? true;
  const { busy, error, submit } = useSubmit(async () => {
    await send("mfa", { code });
    onDone();
  });
  return (
    <div className="auth">
      <div className="brand">
        <Logo size={48} />
        <div className="name">{t("Two-factor authentication")}</div>
        <div className="who">{recovery ? t("Enter one of your recovery codes.") : totp ? t("Enter the 6-digit code from your authenticator app.") : t("Approve the sign-in with Duo.")}</div>
      </div>
      {mfa?.duo && (
        <div style={{ marginBottom: 14 }}>
          {mfa.duoWaiting ? (
            <p className="note" role="status" style={{ textAlign: "center" }}>
              <Spinner size={13} /> {t("Finish signing in on the Duo page…")}
            </p>
          ) : (
            <button type="button" id="duo" className={totp ? "btn block" : "btn primary block"} disabled={duo.busy} onClick={() => void duo.submit()}>
              {t("Verify with Duo")}
            </button>
          )}
          {(duo.error ?? mfa.duoError) && <div className="error">{duo.error ?? mfa.duoError}</div>}
        </div>
      )}
      <form onSubmit={submit} autoComplete="off">
        {(totp || recovery) && (
          <>
        <input
          className={`input${recovery ? " mono" : " code mono"}`}
          value={code}
          onChange={(e) => setCode(recovery ? e.target.value : e.target.value.replace(/[^\d]/g, "").slice(0, 6))}
          inputMode={recovery ? "text" : "numeric"}
          autoComplete="one-time-code"
          placeholder={recovery ? "XXXXX-XXXXX" : "000000"}
          aria-label={recovery ? t("Recovery code") : t("Authentication code")}
          autoFocus
        />
        {error && <div className="error">{error}</div>}
        <button className="btn primary block" style={{ marginTop: 16 }} disabled={busy || (!recovery && code.length !== 6) || !code}>
          {busy ? <Spinner /> : null}
          {t("Verify")}
        </button>
          </>
        )}
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: 14 }}>
          {totp ? (
            <button type="button" className="linkbtn" onClick={() => (setRecovery(!recovery), setCode(""))}>
              {recovery ? t("Use authenticator code") : t("Use a recovery code")}
            </button>
          ) : (
            <span />
          )}
          <button type="button" className="linkbtn" onClick={onCancel}>
            {t("Cancel")}
          </button>
        </div>
      </form>
    </div>
  );
}

export function Unlock({ state, onDone, onSso, onPick, onAdd, onBack }: { state: PublicState; onDone: (mfa: boolean) => void; onSso: () => void; onPick: (a: AccountSummary) => void; onAdd: () => void; onBack?: () => void }) {
  const accountId = state.accountId ?? undefined;
  const [password, setPassword] = useState("");
  const sso = useSso({ serverUrl: state.serverUrl, email: state.email ?? "", accountId }, onSso);
  const app = useSubmit(async () => {
    await send("desktopUnlock", { accountId });
    onDone(false);
  });
  const { busy, error, code, submit } = useSubmit(async () => {
    try {
      const r = await send("unlock", { password, accountId });
      onDone(r.mfa);
    } catch (e) {
      // the Secret Key was replaced elsewhere or this device was removed: OpenPassword forgot it, so show sign-in
      if (e instanceof ExtError && e.code === "credentials_changed") return onDone(false);
      throw e;
    }
  });
  const signOut = async () => {
    await send("signOut", { accountId });
    onDone(false);
  };
  return (
    <div className="auth">
      <div className="brand" style={{ marginTop: 28 }}>
        <Logo size={56} />
        <div className="name">{t("OpenPassword is locked")}</div>
      </div>
      <AccountPicker state={state} onPick={onPick} />
      <div className="account-chip">
        <div className="avatar">{(state.userName || state.email || "?")[0].toUpperCase()}</div>
        <div style={{ minWidth: 0 }}>
          <div style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis" }}>{state.accountName || state.userName || "OpenPassword"}</div>
          <div className="note" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
            {state.email}
          </div>
        </div>
      </div>
      {state.lockReason && <div className="banner">{state.lockReason}</div>}
      {state.sso ? (
        <>
          {(sso.error ?? state.ssoError) && <div className="error">{sso.error ?? state.ssoError}</div>}
          <button className="btn primary block" id="sso" style={{ marginTop: 14 }} disabled={sso.busy} onClick={sso.start}>
            {t("Unlock with SSO")}
          </button>
        </>
      ) : (
      <form onSubmit={submit}>
        {state.desktop.connected && (
          <>
            <button type="button" className="btn block" id="desktop-unlock" style={{ marginTop: 14 }} disabled={app.busy} onClick={() => void app.submit()}>
              {app.busy ? <Spinner /> : null}
              {app.busy ? t("Waiting for the desktop app…") : t("Unlock with the desktop app")}
            </button>
            {app.error && <div className="error">{app.error}</div>}
          </>
        )}
        <label className="lbl" htmlFor="pw">
          {t("Account password")}
        </label>
        <input id="pw" className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        {error && <div className="error">{error}</div>}
        {code === "sso" && (
          <button type="button" className="btn block" id="sso" style={{ marginTop: 8 }} onClick={sso.start}>
            {t("Sign in with SSO")}
          </button>
        )}
        <button className="btn primary block" style={{ marginTop: 14 }} disabled={busy || !password}>
          {busy ? <Spinner /> : null}
          {busy ? t("Unlocking…") : t("Unlock")}
        </button>
      </form>
      )}
      <div className="spacer" />
      <div style={{ textAlign: "center", marginTop: 18 }}>
        <button className="linkbtn" id="other-account" onClick={onAdd}>
          {t("Add account")}
        </button>
        <span className="note"> · </span>
        <button className="linkbtn" id="sign-out" onClick={signOut}>
          {t("Sign out")}
        </button>
        {onBack && (
          <>
            <span className="note"> · </span>
            <button className="linkbtn" id="unlock-back" onClick={onBack}>
              {t("Back")}
            </button>
          </>
        )}
      </div>
    </div>
  );
}
