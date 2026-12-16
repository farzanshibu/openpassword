/**
 * Changes a website password in a browser tab, through the DevTools protocol. Each step, fastest first:
 *
 *  1. Rules (rules.ts): the start pages (/.well-known/change-password, a registry of known sites), signing in when
 *     the site asks (the sign-in tool's own flow, mcp/signin/flow.ts), the change form's fields and submit button,
 *     links that lead to it, and what the page says afterwards.
 *  2. A model (providers.ts), only when the rules don't know the next step: it gets a sanitized outline of the page
 *     (outline.ts), never a value, and answers with one action (actions.ts) that is validated before it is done.
 *  3. The person, for a CAPTCHA, a second factor the login doesn't have, a security question, an email to confirm.
 *     There is no screenshot ("computer use") step: a picture of the page can't be cleaned of names and secrets.
 *
 * Every page is checked against the policy before anything is filled or followed. The new password is saved in the
 * item before it goes into the form, and becomes the item's password only once the site confirms (pending.ts).
 */
import { generatePassword, type GeneratorOptions } from "@openpassword/core";
import { CdpError, type Cdp } from "../mcp/signin/cdp.ts";
import { signInOnTab, sleep, Tab, type Credentials, type Timing } from "../mcp/signin/flow.ts";
import type { PageScan } from "../mcp/signin/page.ts";
import { displayHost } from "../mcp/signin/policy.ts";
import { actionProblem, InvalidAnswer, parseAction, type Action, type Constraints } from "./actions.ts";
import { assertNoSecrets, modelView, redact, sanitizePath, SecretLeakError, type Secrets } from "./outline.ts";
import { CHANGE_PAGE_SCRIPT, type ClickResult, type FillResult, type Outline, type Placeholder, type TargetResult } from "./page.ts";
import type { PendingChange } from "./pending.ts";
import { buildPrompt } from "./prompt.ts";
import type { ModelProvider, Prompt } from "./providers.ts";
import { changeForm, humanNeeded, navigationCandidates, nextRecipe, signature, verdict, type ChangeForm } from "./rules.ts";

export interface ChangeTiming {
  /** how long a page may take to load */
  loadMs: number;
  /** after a page loaded or reacted, before looking at it */
  settleMs: number;
  /** after submitting: how long the page may take to react */
  submitMs: number;
  pollMs: number;
  /** between filling a form and submitting it */
  fillDelayMs: number;
  /** for the sign-in steps */
  signIn?: Partial<Timing>;
}

const DEFAULT_TIMING: ChangeTiming = { loadMs: 20_000, settleMs: 400, submitMs: 15_000, pollMs: 200, fillDelayMs: 250 };

export interface ChangeLimits {
  /** steps of any kind (page looks) */
  steps: number;
  /** questions to the model */
  modelCalls: number;
  /** new passwords tried (the site may refuse some) */
  candidates: number;
}

const DEFAULT_LIMITS: ChangeLimits = { steps: 40, modelCalls: 15, candidates: 3 };

export interface ChangePlan {
  cdp: Cdp;
  /** pages to start from, in order (rules.ts startPages) */
  starts: string[];
  /** the site, for messages */
  site: string;
  /** why a page mustn't be used (filled, followed), or null; asked about every page */
  check: (pageUrl: string) => string | null;
  credentials: Credentials;
  /** the recipe of the first new password */
  recipe: GeneratorOptions;
  generate?: (recipe: GeneratorOptions) => string;
  pending: PendingChange;
  /** null: rules only */
  model: ModelProvider | null;
  /** the person allowed the model to see the username */
  usernameToModel?: boolean;
  signal: AbortSignal;
  /** progress for the person (no values in it) */
  log?: (line: string) => void;
  /** asks the person to do something in the browser; true when they did and the change should go on */
  human?: (reason: string) => Promise<boolean>;
  /** item usage: a field was filled */
  used?: (field: "password" | "otp") => void;
  /** everything sent to a model (tests, audits) */
  onModelRequest?: (p: Prompt) => void;
  limits?: Partial<ChangeLimits>;
  timing?: Partial<ChangeTiming>;
  /** close the tab once the change is confirmed */
  closeTabOnSuccess?: boolean;
}

export type ChangeStatus = "changed" | "failed" | "need_human" | "unconfirmed";

export interface ChangeOutcome {
  /**
   * changed: the site confirmed it, and the item has the new password. unconfirmed: the form was submitted but the
   * site didn't confirm it (or the run was interrupted), so the item keeps both. need_human: the person has to do
   * something first. failed: it couldn't be done.
   */
  status: ChangeStatus;
  site: string;
  message: string;
  /** the site may have received a new password */
  submitted: boolean;
  /** what the vault has now: the item's pending change kept, dropped (nothing submitted), or settled */
  pending: "kept" | "dropped" | "none";
  steps: number;
  rulesSteps: number;
  modelCalls: number;
}

type Stop = { stop: true; status: Exclude<ChangeStatus, "changed" | "unconfirmed"> | "unconfirmed"; message: string } | { stop: true; status: "changed"; message: string };

const isStop = (v: unknown): v is Stop => !!v && typeof v === "object" && (v as Stop).stop === true;

export async function changePassword(plan: ChangePlan): Promise<ChangeOutcome> {
  const t = { ...DEFAULT_TIMING, ...plan.timing };
  const lim = { ...DEFAULT_LIMITS, ...plan.limits };
  const { cdp, signal, site } = plan;
  const log = plan.log ?? (() => {});
  const generate = plan.generate ?? generatePassword;
  const st = {
    steps: 0,
    rules: 0,
    modelCalls: 0,
    refused: 0,
    recipe: plan.recipe,
    candidate: null as string | null,
    newFilled: false,
    phase: "find" as "find" | "submitted",
    history: [] as string[],
    followed: new Set<string>(),
    signIns: 0,
    humanAsked: 0,
    humanCleared: "",
    problem: undefined as string | undefined,
    otps: [] as string[],
    usedPassword: false,
    usedOtp: false,
    startTried: 0,
  };
  const starts = [...plan.starts];
  const secrets = (): Secrets => ({ values: [plan.credentials.password, ...plan.pending.secrets, ...st.otps, ...(plan.usernameToModel ? [] : [plan.credentials.username])] });
  const credentials: Credentials = {
    username: plan.credentials.username,
    password: plan.credentials.password,
    otp: async () => {
      const code = await plan.credentials.otp();
      if (code) st.otps.push(code);
      return code;
    },
  };
  const stop = (status: Stop["status"], message: string): Stop => ({ stop: true, status, message });
  const short = (url: string) => `${displayHost(url)}${sanitizePath(url, secrets())}`;
  const said = (text: string) => redact(text, secrets(), 200);
  const used = (field: "password" | "otp") => {
    if (field === "password" ? st.usedPassword : st.usedOtp) return;
    if (field === "password") st.usedPassword = true;
    else st.usedOtp = true;
    plan.used?.(field);
  };

  const otpAvailable = !!(await plan.credentials.otp().catch(() => null));
  const { targetId } = await cdp.send<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
  const tab = new Tab(cdp, sessionId);
  await tab.send("Page.bringToFront").catch(() => {});

  /** the page's outline, tried again while a navigation replaces the document */
  const look = async (): Promise<Outline> => {
    for (let i = 0; ; i++) {
      try {
        const o = await tab.run<Outline>({ op: "outline" }, CHANGE_PAGE_SCRIPT);
        if (o.ready || i >= 25) return o;
      } catch (e) {
        if (signal.aborted || i >= 25 || cdp.isClosed) throw e;
      }
      await sleep(t.pollMs, signal);
    }
  };
  const settle = async () => {
    const until = Date.now() + t.loadMs;
    while (Date.now() < until) {
      const o = await tab.run<Outline>({ op: "outline" }, CHANGE_PAGE_SCRIPT).catch(() => null);
      if (o?.ready) break;
      await sleep(t.pollMs, signal);
    }
    await sleep(t.settleMs, signal);
  };
  const clear = async () => {
    await tab.run({ op: "clear" }, CHANGE_PAGE_SCRIPT).catch(() => {});
    await tab.run({ op: "clear" }).catch(() => {});
    st.newFilled = false;
  };
  /** did the page react: another document, or something else shown? */
  const waitForChange = async (loaderId: string, before: string, ms: number) => {
    const until = Date.now() + ms;
    while (Date.now() < until) {
      await sleep(t.pollMs, signal);
      const frame = await tab.frame().catch(() => null);
      if (!frame || frame.loaderId !== loaderId) break;
      const o = await tab.run<Outline>({ op: "outline" }, CHANGE_PAGE_SCRIPT).catch(() => null);
      if (o && signature(o) !== before) break;
    }
    await settle();
  };
  const goto = async (url: string, why: string): Promise<string | null> => {
    const problem = plan.check(url);
    if (problem) return problem;
    log(`${why}: ${short(url)}`);
    st.history.push(`${why}: ${sanitizePath(url, secrets())}`);
    const r = await tab.send<{ errorText?: string }>("Page.navigate", { url });
    await settle();
    if (r.errorText) {
      // the browser may have gone elsewhere on its own: Chromium sends /.well-known/change-password to the home
      // page when the site doesn't answer its check for that URL properly (reported as "aborted")
      const now = (await tab.frame()).url;
      if (/^https?:/.test(now) && !plan.check(now) && now !== url) {
        log(`The browser went to ${short(now)} instead`);
        return null;
      }
      return `the page didn't load (${r.errorText.slice(0, 80)})`;
    }
    return null;
  };
  const nextStart = async (): Promise<boolean> => {
    while (starts.length) {
      const url = starts.shift()!;
      st.startTried++;
      const problem = await goto(url, st.startTried === 1 ? "Opening" : "Trying");
      if (!problem) return true;
      log(`Skipped ${short(url)}: ${problem}`);
    }
    return false;
  };

  /** makes the new password (once per try) and saves it in the item before it goes anywhere */
  const ensureCandidate = async () => {
    if (st.candidate) return st.candidate;
    st.candidate = generate(st.recipe);
    await plan.pending.save(st.candidate, st.recipe);
    log("Saved the new password in the item as pending (unconfirmed)");
    return st.candidate;
  };
  const retry = async (reason: string, c: Constraints): Promise<Stop | null> => {
    st.refused++;
    if (st.refused >= lim.candidates) return stop("unconfirmed", `${site} refused ${st.refused} new passwords: "${said(reason)}"`);
    st.recipe = nextRecipe(st.recipe, c, st.refused + 1);
    st.candidate = null;
    await clear();
    st.phase = "find";
    log(`${site} refused the new password ("${said(reason)}"); trying another one`);
    st.history.push(`the site refused new password ${st.refused}; a new one was made`);
    await ensureCandidate();
    return null;
  };
  const needHuman = async (reason: string): Promise<Stop | null> => {
    await clear();
    if (plan.human && st.humanAsked < 3) {
      st.humanAsked++;
      log(`Waiting for you: ${reason}`);
      if (await plan.human(reason)) {
        st.humanCleared = (await tab.frame()).loaderId;
        st.history.push("the user did something in the browser");
        await settle();
        return null;
      }
    }
    return stop("need_human", `${reason[0].toUpperCase()}${reason.slice(1)}. Finish it in the browser window on ${site}, then try again.`);
  };
  const confirmed = async (how: string): Promise<Stop> => {
    await plan.pending.confirm();
    log(`${site} confirmed the change`);
    return stop("changed", `Changed the password on ${site} (${how}). The new password is the item's password now; the old one is in its history.`);
  };
  const resolve = async (kind: Placeholder): Promise<string | null> => {
    switch (kind) {
      case "USERNAME":
        return credentials.username || null;
      case "CURRENT_PASSWORD":
        return credentials.password;
      case "NEW_PASSWORD":
      case "CONFIRM_NEW_PASSWORD":
        return ensureCandidate();
      case "OTP":
        return credentials.otp();
    }
  };
  /**
   * A form that would send a password or code somewhere the policy doesn't allow (another site, or plain http): why,
   * or null. `filling`: asked before a secret goes into one of its fields; otherwise before it is submitted, and only
   * when something OpenPassword filled is in it. A form sent by the page's own script (javascript:, fetch) is the
   * site's to send.
   */
  const sendsElsewhere = async (id: string, origin: string, filling: boolean): Promise<Stop | null> => {
    const r = await tab.run<TargetResult>({ op: "target", origin, id }, CHANGE_PAGE_SCRIPT).catch(() => null);
    if (!r?.ok || !r.url || !(filling || r.secret) || !/^https?:/i.test(r.url)) return null;
    const problem = plan.check(r.url);
    if (!problem) return null;
    st.history.push(`a form that sends to ${displayHost(r.url)} was refused`);
    return stop("failed", `The form on this page sends what is typed into it to ${displayHost(r.url)} (${problem}), so OpenPassword didn't ${filling ? "fill" : "submit"} it`);
  };
  /** clicks (or submits) and waits for the page; a click after the new password was filled submits it */
  const press = async (id: string, origin: string, how: "click" | "submit"): Promise<Stop | "link" | null> => {
    const away = await sendsElsewhere(id, origin, false);
    if (away) return away;
    const frame = await tab.frame();
    const before = signature(await look());
    const submitting = st.newFilled;
    let r: ClickResult;
    try {
      r = await tab.run<ClickResult>({ op: how, origin, id }, CHANGE_PAGE_SCRIPT);
    } catch (e) {
      // the page went away mid-click: it may have been submitted
      if (submitting) plan.pending.markSubmitted();
      throw e;
    }
    if (!r.ok && r.problem === "link" && r.href) {
      const problem = await goto(r.href, "Following");
      return problem ? stop("failed", `Can't follow that link: ${problem}`) : "link";
    }
    if (!r.ok) return stop("failed", `The page changed before OpenPassword could ${how === "submit" ? "submit the form" : "click"} (${r.problem})`);
    if (submitting) {
      plan.pending.markSubmitted();
      st.phase = "submitted";
    }
    await waitForChange(frame.loaderId, before, submitting ? t.submitMs : 5000);
    return null;
  };
  const fill = async (origin: string, fills: { id: string; kind: Placeholder }[]): Promise<Stop | null> => {
    for (const f of fills) {
      if (f.kind === "USERNAME") continue;
      const away = await sendsElsewhere(f.id, origin, true);
      if (away) return away;
    }
    const values: { id: string; kind: Placeholder; value: string }[] = [];
    for (const f of fills) {
      const value = await resolve(f.kind);
      if (!value) return f.kind === "OTP" ? needHuman("the site asks for a one-time code, and this login has none saved") : stop("failed", `This login has no ${f.kind === "USERNAME" ? "username" : "value"} to fill.`);
      values.push({ ...f, value });
    }
    const r = await tab.run<FillResult>({ op: "fill", origin, fills: values }, CHANGE_PAGE_SCRIPT);
    if (!r.ok) return r.problem === "origin" ? null : stop("failed", `The form changed before it could be filled (${r.problem})`);
    if (fills.some((f) => f.kind === "CURRENT_PASSWORD")) used("password");
    if (fills.some((f) => f.kind === "OTP")) used("otp");
    if (fills.some((f) => f.kind === "NEW_PASSWORD" || f.kind === "CONFIRM_NEW_PASSWORD")) st.newFilled = true;
    return null;
  };

  /** the change form, by the rules: fill everything and submit */
  const fillForm = async (f: ChangeForm, origin: string): Promise<Stop | null> => {
    if (f.otp && !otpAvailable) return needHuman("the change form asks for a one-time code, and this login has none saved");
    const fills: { id: string; kind: Placeholder }[] = [
      ...(f.current ? [{ id: f.current, kind: "CURRENT_PASSWORD" as const }] : []),
      { id: f.new, kind: "NEW_PASSWORD" },
      ...(f.confirm ? [{ id: f.confirm, kind: "CONFIRM_NEW_PASSWORD" as const }] : []),
      ...(f.otp ? [{ id: f.otp, kind: "OTP" as const }] : []),
    ];
    const r = await fill(origin, fills);
    if (r) return r;
    log(`Filled the change form (${fills.map((x) => x.kind.toLowerCase().replace(/_/g, " ")).join(", ")})`);
    await sleep(t.fillDelayMs, signal);
    const s = await press(f.submit ?? f.new, origin, f.submit ? "click" : "submit");
    if (isStop(s)) return s;
    log("Submitted the change form");
    st.history.push("rules: filled the change form and submitted it");
    st.rules++;
    return null;
  };

  /** one question to the model, and its answer done */
  const askModel = async (o: Outline, origin: string): Promise<Stop | null> => {
    const model = plan.model!;
    if (st.modelCalls >= lim.modelCalls) return stop(st.phase === "submitted" ? "unconfirmed" : "failed", `Gave up after ${st.modelCalls} questions to ${model.label}`);
    const view = modelView(o, { sameSite: (u) => !plan.check(u), secrets: secrets() });
    const prompt = buildPrompt(view, { site, history: st.history, newPasswordFilled: st.newFilled, submitted: st.phase === "submitted", refused: st.refused, hasOtp: otpAvailable, problem: st.problem });
    assertNoSecrets(prompt.system + prompt.user, secrets());
    st.modelCalls++;
    plan.onModelRequest?.(prompt);
    log(`Asking ${model.label} (question ${st.modelCalls})`);
    let action: Action;
    try {
      action = parseAction(await model.ask(prompt, signal));
    } catch (e) {
      if (signal.aborted) throw e;
      if (e instanceof InvalidAnswer) {
        st.problem = e.message;
        return null;
      }
      return stop(st.phase === "submitted" ? "unconfirmed" : "failed", `${model.label} couldn't be asked: ${(e as Error).message}`);
    }
    const problem = actionProblem(action, view, { newFilled: st.newFilled, submitted: st.phase === "submitted", hasUsername: !!credentials.username, hasOtp: otpAvailable });
    if (problem) {
      st.problem = problem;
      st.history.push(`model asked for ${action.action}${"id" in action ? ` ${action.id}` : ""}: not done (${problem})`);
      return null;
    }
    st.problem = undefined;
    const label = "id" in action ? (o.actions.find((a) => a.id === action.id)?.text ?? o.controls.find((c) => c.id === action.id)?.label ?? "") : "";
    st.history.push(`model: ${action.action}${"id" in action ? ` ${action.id}` : ""}${action.action === "fill" ? ` ${action.value}` : ""}${label ? ` (${said(label).slice(0, 60)})` : ""}`);
    switch (action.action) {
      case "done":
        return action.result === "success" ? confirmed(`${model.label} read the page as confirming it: ${said(action.reason) || "no reason given"}`) : stop(st.phase === "submitted" ? "unconfirmed" : "failed", `${said(action.reason) || "The model gave up"}`);
      case "need_human":
        return needHuman(said(action.reason) || "the page needs you");
      case "new_password_rejected":
        return retry(action.reason || "refused", action.constraints);
      case "fill":
        log(`Filling ${action.value.toLowerCase().replace(/_/g, " ")} (${model.label})`);
        return fill(origin, [{ id: action.id, kind: action.value }]);
      case "navigate": {
        const href = o.actions.find((a) => a.id === action.id)?.href;
        if (!href) return null;
        const p = await goto(href, `Following (${model.label})`);
        if (p) st.problem = `that link can't be followed: ${p}`;
        return null;
      }
      case "click": {
        log(`Clicking "${said(label).slice(0, 40)}" (${model.label})`);
        const s = await press(action.id, origin, "click");
        return isStop(s) ? s : null;
      }
    }
  };

  /** one step: look at the page, decide, act. A Stop ends the run. */
  const step = async (): Promise<Stop | null> => {
    const frame = await tab.frame();
    if (!/^https?:/.test(frame.url)) {
      if (await nextStart()) return null;
      return stop("failed", `Couldn't open a page of ${site}`);
    }
    const problem = plan.check(frame.url);
    if (problem) {
      if (st.phase === "find" && !st.newFilled && starts.length) {
        log(`Left the site (${displayHost(frame.url)}: ${problem}); trying the next start page`);
        await nextStart();
        return null;
      }
      return needHuman(`the site sent the browser to ${displayHost(frame.url)}, where OpenPassword doesn't fill this login (${problem}). If that's where you sign in, do it there yourself`);
    }
    const origin = new URL(frame.url).origin;
    const o = await look();
    const hasOtp = otpAvailable;
    const form = changeForm(o);
    const scan = await tab.run<PageScan>({ op: "scan" }).catch(() => null);
    const loginForm = !!scan && !scan.signup && scan.steps.length > 0 && form === null;
    const ignoreCaptcha = st.humanCleared === frame.loaderId;

    if (st.phase === "submitted") {
      const v = verdict(o);
      if (v?.kind === "success") return confirmed("the site confirmed it");
      if (v?.kind === "current_wrong") return stop("unconfirmed", `${site} says the current password is wrong ("${said(v.text)}")`);
      if (v?.kind === "mismatch") return stop("unconfirmed", `${site} says the passwords don't match ("${said(v.text)}")`);
      if (v?.kind === "policy" && form && typeof form === "object") return retry(v.text, v.constraints);
      const human = humanNeeded(o, { hasOtp, ignoreCaptcha });
      if (o.captcha && !ignoreCaptcha) return needHuman(human ?? "the site wants a CAPTCHA");
      if (scan?.steps.includes("otp") && !scan.steps.includes("password") && hasOtp && st.signIns < 3) {
        st.signIns++;
        log("Entering the one-time code the site asks for");
        const r = await signInOnTab(tab, { check: plan.check, credentials, signal, timing: t.signIn });
        if (r.filled.includes("otp")) used("otp");
        st.rules++;
        return null;
      }
      if (human) return needHuman(human);
      if (plan.model) return askModel(o, origin);
      const after = v?.kind === "error" ? `it showed "${said(v.text)}"` : loginForm ? "it shows a sign-in form (it may have signed you out after the change)" : "it didn't say whether it worked";
      return stop("unconfirmed", `Submitted the new password to ${site}, but ${after}`);
    }

    // looking for the form, or filling it
    if (o.captcha && !ignoreCaptcha) return needHuman(humanNeeded(o, { hasOtp }) ?? "the site wants a CAPTCHA");
    if (form && typeof form === "object") {
      st.rules++;
      return fillForm(form, origin);
    }
    if (loginForm && scan) {
      if (scan.steps.includes("otp") && !scan.steps.includes("password") && !hasOtp) return needHuman("the site asks for a one-time code, and this login has none saved");
      if (st.signIns >= 3) return stop("failed", `${site} keeps asking to sign in`);
      st.signIns++;
      st.rules++;
      log(scan.steps.includes("otp") && !scan.steps.includes("password") ? "Entering the one-time code" : "Signing in");
      const r = await signInOnTab(tab, { check: plan.check, credentials, signal, timing: t.signIn });
      if (r.filled.includes("password")) used("password");
      if (r.filled.includes("otp")) used("otp");
      st.history.push(`rules: signed in (${r.status})`);
      if (r.status === "submitted") {
        const again = await look();
        if (again.captcha) return needHuman("the site wants a CAPTCHA to sign in");
        const human = humanNeeded(again, { hasOtp });
        if (human) return needHuman(human);
        return stop("failed", `Couldn't sign in to ${site}: ${r.detail ?? "the site didn't accept it"}`);
      }
      return null;
    }
    const human = humanNeeded(o, { hasOtp, ignoreCaptcha });
    if (human) return needHuman(human);
    if (form === "ambiguous") {
      if (plan.model) return askModel(o, origin);
      return stop("failed", `There's a password form on ${short(frame.url)}, but the rules can't tell which field is which. Add a model (--model) or change it by hand`);
    }
    // finding the change-password page
    if (o.status >= 400 && starts.length) {
      await nextStart();
      return null;
    }
    const sameSite = navigationCandidates(o).filter((c) => !st.followed.has(c.action.href ?? c.action.id) && (!c.action.href || !plan.check(c.action.href)));
    const follow = async (c: (typeof sameSite)[number]) => {
      st.followed.add(c.action.href ?? c.action.id);
      st.rules++;
      if (c.action.kind === "link" && c.action.href) {
        const p = await goto(c.action.href, "Following");
        return p ? stop("failed", p) : null;
      }
      log(`Clicking "${said(c.action.text).slice(0, 40)}"`);
      st.history.push(`rules: clicked ${c.action.id}`);
      const s = await press(c.action.id, origin, "click");
      return isStop(s) ? s : null;
    };
    if (sameSite.length && sameSite[0].rank >= 4) return follow(sameSite[0]);
    if (plan.model) return askModel(o, origin);
    if (sameSite.length) return follow(sameSite[0]);
    if (starts.length) {
      await nextStart();
      return null;
    }
    return stop("failed", `Couldn't find the change-password page of ${site}. Give its address with --url, or add a model (--model) to look for it`);
  };

  let end: Stop = stop("failed", "Nothing was done");
  try {
    if (!(await nextStart())) end = stop("failed", `None of the start pages can be used for ${site}`);
    else
      for (;;) {
        if (++st.steps > lim.steps) {
          end = stop(st.phase === "submitted" ? "unconfirmed" : "failed", `Gave up after ${lim.steps} steps`);
          break;
        }
        const s = await step();
        if (s) {
          end = s;
          break;
        }
      }
  } catch (e) {
    const reason = signal.aborted ? "the change was interrupted" : e instanceof SecretLeakError || e instanceof CdpError ? e.message : `something went wrong (${(e as Error).message})`;
    end = stop(plan.pending.submitted ? "unconfirmed" : "failed", reason);
  }

  let pending: ChangeOutcome["pending"] = "none";
  let message = end.message.replace(/\.?$/, ".");
  if (end.status !== "changed") {
    await clear().catch(() => {});
    const kept = await plan.pending.fail(end.message);
    if (kept === "unconfirmed") {
      pending = "kept";
      message += " The new password is saved in the item as a pending, unconfirmed change, and the old one is still its password: check which one the site accepts, then keep it with --use-pending or --discard-pending.";
    } else if (kept === "dropped") {
      pending = "dropped";
      message += " The site never received a new password; the item is unchanged.";
    }
  } else if (plan.closeTabOnSuccess) {
    await cdp.send("Target.closeTarget", { targetId }).catch(() => {});
  }
  if (!cdp.isClosed) await tab.detach();
  const status: ChangeStatus = end.status === "changed" ? "changed" : pending === "kept" && end.status === "failed" ? "unconfirmed" : end.status;
  return { status, site, message, submitted: plan.pending.submitted, pending, steps: st.steps, rulesSteps: st.rules, modelCalls: st.modelCalls };
}
