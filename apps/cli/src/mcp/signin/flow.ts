/**
 * Signs in on a browser tab through the DevTools protocol: finds the tab, and for each step the site shows
 * (username, then password, then a one-time code, or all at once) checks the page against the policy, fills in an
 * isolated world and clicks the site's own button. Values go from here to the page and nowhere else; what comes
 * back is which steps were done.
 */
import { randomBytes } from "node:crypto";
import { Cdp, CdpError } from "./cdp.ts";
import { PAGE_SCRIPT, type PageFill, type PageRequest, type PageScan, type Step } from "./page.ts";
import { displayHost } from "./policy.ts";

export interface Credentials {
  username: string;
  password: string;
  /** a code made now, or null when the login has no one-time password */
  otp: () => Promise<string | null>;
}

export interface Timing {
  /** how long the first page may take to show its form */
  firstFieldMs: number;
  /** after a step: how long the next step's fields may take to appear before the sign-in counts as done */
  nextFieldMs: number;
  /** after submitting: how long the page may take to react */
  submitMs: number;
  /** between filling and clicking */
  fillDelayMs: number;
  pollMs: number;
}

const DEFAULT_TIMING: Timing = { firstFieldMs: 5000, nextFieldMs: 5000, submitMs: 15_000, fillDelayMs: 200, pollMs: 200 };

export interface SignInPlan {
  endpoint: URL;
  /** the tab, by the URL the agent sees in it */
  tabUrl: string;
  /** why this page mustn't get the login, or null; asked about every page before anything is filled in it */
  check: (pageUrl: string) => string | null;
  credentials: Credentials;
  signal: AbortSignal;
  timing?: Partial<Timing>;
}

export interface SignInOutcome {
  /**
   * signed_in: the form was submitted and no sign-in form came back.
   * submitted: it was submitted, but the page still shows a form or didn't react (a wrong password, a CAPTCHA, a
   * step this can't do). stopped: the next page wasn't one to fill (another site, a sign-up form, no form at all).
   */
  status: "signed_in" | "submitted" | "stopped";
  /** the host the tab is on at the end */
  host: string;
  /** what was filled, in order */
  filled: Step[];
  /** for submitted and stopped: what happened, for the agent */
  detail?: string;
}

interface TargetInfo {
  targetId: string;
  type: string;
  url: string;
}

const tryUrl = (s: string) => {
  try {
    return new URL(s);
  } catch {
    return null;
  }
};

/** The tab the agent means: the same URL, else the same page without query and fragment, else the only tab of that origin. */
export function findTab(targets: TargetInfo[], tabUrl: string): TargetInfo {
  const want = tryUrl(tabUrl.trim());
  if (!want) throw new CdpError(`"${tabUrl.slice(0, 200)}" isn't a URL.`);
  const pages = targets.filter((t) => t.type === "page" && tryUrl(t.url));
  const tiers = [
    (u: URL) => u.href === want.href,
    (u: URL) => u.origin === want.origin && u.pathname === want.pathname,
    (u: URL) => u.origin === want.origin,
  ];
  for (const [i, same] of tiers.entries()) {
    const hits = pages.filter((t) => same(new URL(t.url)));
    // identical tabs are interchangeable; similar ones are not
    if (hits.length === 1 || (i === 0 && hits.length > 1)) return hits[0];
    if (hits.length > 1) throw new CdpError(`${hits.length} tabs are open on ${want.host}: give the tab's full URL.`);
  }
  throw new CdpError(`No browser tab is open at ${want.origin}${want.pathname === "/" ? "" : want.pathname}. Open the sign-in page first, then call this with its URL.`);
}

/**
 * One tab, attached. Scripts run in an isolated world of the current document, made again after a navigation.
 * Also used by the password changer (changepw/flow.ts), which runs its own script in the same world.
 */
export class Tab {
  private cdp: Cdp;
  private session: string;
  private world = `openpassword-${randomBytes(6).toString("hex")}`;
  private context: { loaderId: string; id: number } | null = null;

  constructor(cdp: Cdp, session: string) {
    this.cdp = cdp;
    this.session = session;
  }

  /** A command to this tab (Page.navigate, Page.bringToFront…). */
  send<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return this.cdp.send<T>(method, params, this.session);
  }

  /** the main frame as the browser sees it (its URL can't be faked by the page) */
  async frame(): Promise<{ id: string; url: string; loaderId: string }> {
    const r = await this.cdp.send<{ frameTree: { frame: { id: string; url: string; urlFragment?: string; loaderId: string } } }>("Page.getFrameTree", {}, this.session);
    const f = r.frameTree.frame;
    return { id: f.id, url: f.url + (f.urlFragment ?? ""), loaderId: f.loaderId };
  }

  /** Runs a standalone page script (the sign-in script by default) with one argument; returns what it returns. */
  async run<T>(req: PageRequest | object, script: string = PAGE_SCRIPT): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      const f = await this.frame();
      if (!this.context || this.context.loaderId !== f.loaderId) {
        const w = await this.cdp.send<{ executionContextId: number }>("Page.createIsolatedWorld", { frameId: f.id, worldName: this.world }, this.session);
        this.context = { loaderId: f.loaderId, id: w.executionContextId };
      }
      let r: { result?: { value?: unknown }; exceptionDetails?: unknown };
      try {
        r = await this.cdp.send("Runtime.callFunctionOn", { functionDeclaration: script, executionContextId: this.context.id, arguments: [{ value: req }], returnByValue: true, awaitPromise: true, silent: true, userGesture: true }, this.session);
      } catch (e) {
        // the document went away in between (a navigation): try once more in the new one
        this.context = null;
        if (attempt < 1 && e instanceof CdpError && /context/i.test(e.message)) continue;
        throw new CdpError("The page changed while signing in.");
      }
      // never pass on the exception's text: it is the page's world we ran in
      if (r.exceptionDetails || !r.result) throw new CdpError("The sign-in script failed on this page.");
      return r.result.value as T;
    }
  }

  detach() {
    return this.cdp.send("Target.detachFromTarget", { sessionId: this.session }).catch(() => {});
  }
}

export const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    if (signal.aborted) return reject(new CdpError("Cancelled."));
    const t = setTimeout(() => {
      signal.removeEventListener("abort", stop);
      resolve();
    }, ms);
    const stop = () => {
      clearTimeout(t);
      reject(new CdpError("Cancelled."));
    };
    signal.addEventListener("abort", stop, { once: true });
  });

const signature = (s: Pick<PageScan, "steps" | "signup" | "anchored">) => `${s.steps.join(",")}|${s.signup}|${s.anchored}`;

export async function signIn(plan: SignInPlan): Promise<SignInOutcome> {
  const cdp = await Cdp.connect(plan.endpoint, plan.signal);
  let tab: Tab | null = null;
  try {
    const { targetInfos } = await cdp.send<{ targetInfos: TargetInfo[] }>("Target.getTargets");
    const target = findTab(targetInfos, plan.tabUrl);
    const { sessionId } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", { targetId: target.targetId, flatten: true });
    tab = new Tab(cdp, sessionId);
    return await signInOnTab(tab, plan);
  } finally {
    await tab?.detach();
    cdp.close();
  }
}

/**
 * The sign-in itself, on a tab that is already attached: each step the site shows, checked against the policy,
 * filled and submitted. The password changer uses it when a site asks to sign in (or to confirm the password)
 * before it shows its change-password form.
 */
export async function signInOnTab(page: Tab, plan: Pick<SignInPlan, "check" | "credentials" | "signal" | "timing">): Promise<SignInOutcome> {
  const t = { ...DEFAULT_TIMING, ...plan.timing };
  const { signal } = plan;
  /** the page's fields once it shows some (null if none within `ms`) */
  const waitForFields = async (ms: number) => {
    const until = Date.now() + ms;
    for (;;) {
      const frame = await page.frame();
      const scan = await page.run<PageScan>({ op: "scan" }).catch(() => null);
      if (scan?.ready && (scan.steps.length || scan.signup)) return { frame, scan };
      if (Date.now() > until) return null;
      await sleep(t.pollMs, signal);
    }
  };
  /** did the page react to the submit: another document, or other fields? */
  const waitForChange = async (loaderId: string, before: string) => {
    const until = Date.now() + t.submitMs;
    while (Date.now() < until) {
      await sleep(t.pollMs, signal);
      const frame = await page.frame().catch(() => null);
      if (!frame || frame.loaderId !== loaderId) return true;
      const scan = await page.run<PageScan>({ op: "scan" }).catch(() => null);
      if (scan && signature(scan) !== before) return true;
    }
    return false;
  };
  const host = async () => displayHost((await page.frame()).url);
  const clear = () => page.run({ op: "clear" }).catch(() => {});

  const filled: Step[] = [];
  const done = new Set<Step>();
  for (let round = 0; round < 4; round++) {
    const found = await waitForFields(round === 0 ? t.firstFieldMs : t.nextFieldMs);
    if (!found) {
      if (round === 0) throw new CdpError(`There's no sign-in form on ${await host()}: it may already be signed in, or the form is in a frame or a popup this can't fill.`);
      return { status: "signed_in", host: await host(), filled };
    }
    const here = displayHost(found.frame.url);
    const problem = plan.check(found.frame.url);
    if (problem) {
      if (round === 0) throw new CdpError(`Can't sign in on ${here}: ${problem}.`);
      return { status: "stopped", host: here, filled, detail: `The sign-in continued on ${here}, where this login isn't filled: ${problem}. The user can finish it.` };
    }
    if (found.scan.signup && !found.scan.steps.length) {
      const detail = `The form on ${here} asks for a new password (sign-up or password change), which this doesn't fill.`;
      if (round === 0) throw new CdpError(detail);
      return { status: "stopped", host: here, filled, detail };
    }
    const step: Step = found.scan.steps.includes("password") ? "password" : found.scan.steps.includes("otp") ? "otp" : "username";
    if (done.has(step)) {
      await clear();
      const detail =
        step === "username" ? `${here} asked for the username again.` : `${here} asked for the ${step === "otp" ? "one-time code" : "password"} again: it may be wrong, or the site wants something else (a CAPTCHA, a confirmation).`;
      return { status: "submitted", host: here, filled, detail: `${detail} Ask the user to check the browser.` };
    }
    const c = plan.credentials;
    const otp = step === "otp" || found.scan.steps.includes("otp") ? await c.otp() : null;
    if (step === "otp" && !otp) return { status: "submitted", host: here, filled, detail: `${here} asks for a one-time code, and this login has none saved. The user can enter it.` };
    if (step === "password" && !c.password) return { status: "stopped", host: here, filled, detail: "This login has no password saved." };
    if (step === "username" && !c.username) return { status: "stopped", host: here, filled, detail: "This login has no username saved." };
    const req: PageRequest = {
      op: "fill",
      step,
      origin: new URL(found.frame.url).origin,
      delay: t.fillDelayMs,
      ...(step !== "otp" && c.username ? { username: c.username } : {}),
      ...(step === "password" ? { password: c.password } : {}),
      ...(otp ? { otp } : {}),
    };
    const r = await page.run<PageFill>(req);
    if (!r.ok) {
      // the page moved on between looking and filling: look again
      if (r.reason === "origin") continue;
      return { status: "stopped", host: here, filled, detail: `The sign-in form on ${here} changed before it could be filled.` };
    }
    for (const s of r.filled) if (!filled.includes(s)) filled.push(s);
    for (const s of r.filled) done.add(s);
    done.add(step);
    if (!r.submitted) {
      await clear();
      return { status: "stopped", host: here, filled, detail: `Filled on ${here}, but found no button to submit with; the fields were cleared again.` };
    }
    // unchanged = the same fields, with the one just filled still there
    if (!(await waitForChange(found.frame.loaderId, signature({ ...found.scan, anchored: true })))) {
      await clear();
      return { status: "submitted", host: here, filled, detail: `${here} didn't react to the sign-in (a wrong password, a CAPTCHA, or a step this can't do); the filled fields were cleared. Ask the user to check the browser.` };
    }
  }
  return { status: "submitted", host: await host(), filled, detail: "The site kept asking for more steps. Ask the user to check the browser." };
}
