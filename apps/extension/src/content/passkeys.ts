/**
 * Isolated-world side of the passkey bridge (top frame only): receives WebAuthn requests from the MAIN
 * world script, asks the person, talks to the background and replies with a credential or "fallback"
 * (use the browser's own implementation).
 */
import { ExtError, send, type CreateOptionsJSON, type GetOptionsJSON, type PasskeyCandidate } from "../shared/messages.ts";
import type { Ui } from "./ui.ts";
import { t } from "@openpassword/core/i18n/index";

type Req =
  | { id: string; op: "create"; options: CreateOptionsJSON }
  | { id: string; op: "get"; options: GetOptionsJSON; conditional: boolean }
  | { id: string; op: "abort" };

interface Active {
  aborted: boolean;
  requestId?: string;
}

export interface Conditional {
  id: string;
  options: GetOptionsJSON;
  requestId: string | null;
  candidates: PasskeyCandidate[];
  /** vault locked, but it has passkeys for this site */
  locked: boolean;
}

const host = () => location.hostname.replace(/^www\./, "");
const errorName = (e: unknown) => (e instanceof ExtError && e.code && /Error$/.test(e.code) ? e.code : "NotAllowedError");

export class PasskeyBridge {
  conditional: Conditional | null = null;
  onConditionalChange: (() => void) | null = null;
  private active = new Map<string, Active>();
  private ui: Ui;

  /** resolves once the language is loaded, before any dialog is built */
  private ready: () => Promise<unknown>;

  constructor(ui: Ui, alive: () => boolean, ready: () => Promise<unknown>) {
    this.ui = ui;
    this.ready = ready;
    // an orphaned copy (extension updated) stays silent so the current one answers
    document.addEventListener("opw:req", (e) => alive() && this.onRequest((e as CustomEvent<string>).detail));
  }

  private reply(id: string, data: Record<string, unknown>) {
    document.dispatchEvent(new CustomEvent("opw:res", { detail: JSON.stringify({ ...data, id }) }));
  }

  private onRequest(detail: string) {
    let r: Req;
    try {
      r = JSON.parse(detail);
    } catch {
      return;
    }
    if (!r?.id || typeof r.id !== "string") return;
    if (r.op === "abort") return this.abort(r.id);
    this.reply(r.id, { action: "ack" });
    const st: Active = { aborted: false };
    this.active.set(r.id, st);
    const req = r;
    this.ready()
      .then(() => (req.op === "create" ? this.create(req.id, req.options, st) : req.conditional ? this.startConditional(req.id, req.options) : this.get(req.id, req.options, st)))
      .catch((e) => {
        if (st.aborted) return;
        // before the person confirmed anything, let the browser handle it; afterwards report the failure
        if (st.requestId) this.reply(r.id, { action: "error", name: errorName(e), message: e instanceof Error ? e.message : "Passkey request failed" });
        else this.reply(r.id, { action: "fallback" });
        if (st.requestId) this.ui.toast(e instanceof Error ? e.message : t("Passkey request failed"));
      })
      .finally(() => this.active.delete(r.id));
  }

  private abort(id: string) {
    const st = this.active.get(id);
    if (st) {
      st.aborted = true;
      this.ui.closeCard();
      if (st.requestId) void send("pk:cancel", { requestId: st.requestId }).catch(() => {});
    }
    if (this.conditional?.id === id) {
      if (this.conditional.requestId) void send("pk:cancel", { requestId: this.conditional.requestId }).catch(() => {});
      this.conditional = null;
      this.onConditionalChange?.();
    }
  }

  /** polls until the vault is unlocked (the popup is open), or the dialog closes */
  private async waitUnlocked(isOpen: () => boolean, st: Active): Promise<boolean> {
    // with several accounts, the one that has the passkey may be locked while another is open: wait for one to unlock
    const before = (await send("cs:state").catch(() => null))?.lockedAccounts ?? Infinity;
    while (isOpen() && !st.aborted) {
      await new Promise((r) => setTimeout(r, 800));
      try {
        const now = await send("cs:state");
        if (now.phase === "unlocked" && now.lockedAccounts < before) return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  private unlockPrompt(purpose: "save" | "use", st: Active) {
    return this.ui.askUnlock({
      host: host(),
      purpose,
      onUnlock: () => void send("cs:openPopup").catch(() => {}),
      waitUnlocked: (isOpen) => this.waitUnlocked(isOpen, st),
    });
  }

  // ───────────── registration ─────────────

  private async create(id: string, options: CreateOptionsJSON, st: Active) {
    let r = await send("pk:create", { options });
    while (r.status === "locked") {
      const c = await this.unlockPrompt("save", st);
      if (st.aborted) return;
      if (c !== "unlocked") return this.reply(id, { action: "fallback" });
      r = await send("pk:create", { options });
    }
    if (st.aborted) return;
    if (r.status === "fallback") return this.reply(id, { action: "fallback" });
    if (r.status === "error") return this.reply(id, { action: "error", name: r.name, message: r.message });
    if (r.status === "offline") {
      // nothing is saved or queued: the person can use another device, or try again once OpenPassword is back online
      const c = await this.ui.passkeyOffline({ host: r.rpId, reconnect: r.reconnect });
      if (st.aborted) return;
      if (c === "fallback") return this.reply(id, { action: "fallback" });
      return this.reply(id, { action: "error", name: "NotAllowedError", message: "OpenPassword is offline, so the passkey wasn't saved." });
    }
    if (r.excluded) {
      await this.ui.notice(t("Passkey already saved"), t("OpenPassword already has a passkey for this account on {site}.", { site: r.rpId }));
      if (!st.aborted) this.reply(id, { action: "error", name: "InvalidStateError", message: "The authenticator already contains one of the excluded credentials." });
      return;
    }
    const choice = await this.ui.askSavePasskey({ host: r.rpId, userName: r.userName, targetTitle: r.targetTitle });
    if (st.aborted) return;
    if (choice !== "save") {
      void send("pk:cancel", { requestId: r.requestId }).catch(() => {});
      return this.reply(id, { action: "fallback" });
    }
    st.requestId = r.requestId;
    const { credential } = await send("pk:createConfirm", { requestId: r.requestId });
    if (st.aborted) return;
    this.ui.passkeyDone(t("Passkey saved in OpenPassword"));
    this.reply(id, { action: "credential", credential });
  }

  // ───────────── sign in (modal) ─────────────

  private async get(id: string, options: GetOptionsJSON, st: Active) {
    let r = await send("pk:get", { options, conditional: false });
    while (r.status === "locked") {
      if (!r.known) return this.reply(id, { action: "fallback" });
      const c = await this.unlockPrompt("use", st);
      if (st.aborted) return;
      if (c !== "unlocked") return this.reply(id, { action: "fallback" });
      r = await send("pk:get", { options, conditional: false });
    }
    if (st.aborted) return;
    if (r.status === "error") return this.reply(id, { action: "error", name: r.name, message: r.message });
    if (r.status !== "ok") return this.reply(id, { action: "fallback" });
    const choice = await this.ui.choosePasskey({ host: r.rpId, candidates: r.candidates });
    if (st.aborted) return;
    if (choice === "fallback" || choice === "cancel") {
      void send("pk:cancel", { requestId: r.requestId }).catch(() => {});
      return this.reply(id, { action: "fallback" });
    }
    st.requestId = r.requestId;
    const { credential } = await send("pk:getConfirm", { requestId: r.requestId, credentialId: choice });
    if (st.aborted) return;
    this.ui.passkeyDone(t("Signed in with your OpenPassword passkey"));
    this.reply(id, { action: "credential", credential });
  }

  // ───────────── conditional mediation (passkeys in the inline menu) ─────────────

  private async startConditional(id: string, options: GetOptionsJSON) {
    const r = await send("pk:get", { options, conditional: true });
    if (this.active.get(id)?.aborted) return;
    if (r.status === "ok" || (r.status === "locked" && r.known)) {
      if (this.conditional?.requestId) void send("pk:cancel", { requestId: this.conditional.requestId }).catch(() => {});
      this.conditional =
        r.status === "ok"
          ? { id, options, requestId: r.requestId, candidates: r.candidates, locked: false }
          : { id, options, requestId: null, candidates: [], locked: true };
      this.reply(id, { action: "pending" });
      this.onConditionalChange?.();
    } else this.reply(id, { action: "fallback" });
  }

  /** after an unlock, load the candidates for a pending conditional request */
  async refreshConditional() {
    const c = this.conditional;
    if (!c?.locked) return;
    const r = await send("pk:get", { options: c.options, conditional: true }).catch(() => null);
    if (this.conditional !== c || r?.status !== "ok") return;
    this.conditional = { ...c, requestId: r.requestId, candidates: r.candidates, locked: false };
    this.onConditionalChange?.();
  }

  /** the person picked a passkey in the inline menu */
  async chooseConditional(credentialId: string) {
    const c = this.conditional;
    if (!c) return;
    this.conditional = null;
    try {
      // a fresh request: the person may have looked at the login page for a while
      if (c.requestId) void send("pk:cancel", { requestId: c.requestId }).catch(() => {});
      const r = await send("pk:get", { options: c.options, conditional: true });
      if (r.status !== "ok") throw new ExtError(t("That passkey is no longer available."), "NotAllowedError");
      const { credential } = await send("pk:getConfirm", { requestId: r.requestId, credentialId });
      this.reply(c.id, { action: "credential", credential });
    } catch (e) {
      this.ui.toast(e instanceof Error ? e.message : t("Couldn't use the passkey"));
      this.reply(c.id, { action: "error", name: errorName(e), message: e instanceof Error ? e.message : "Passkey request failed" });
    }
  }
}
