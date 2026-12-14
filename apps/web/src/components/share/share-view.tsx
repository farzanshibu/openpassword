"use client";
import { use, useEffect, useState } from "react";
import { browser } from "react-dom";
import { Clock, Eye, Lock, ShieldCheck } from "lucide-react";
import { ApiError, decryptJSON, deriveShareSecret, importShareKey, isEmptyField, type Item, type ItemData, type ShareRecord, templateText } from "@openpassword/core";
import { Button, Input, Spinner } from "@/components/ui";
import { CategoryIcon } from "@/components/icons/category-icon";
import { Logo } from "@/components/icons/logo";
import { AppHosts } from "@/components/auth/auth-gate";
import { FieldShell, FieldView, Markdown } from "@/components/vault/field-view";
import { EnvironmentVariables, isVariableField } from "@/components/vault/environment";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

type Snapshot = Pick<ItemData, "title" | "category" | "sections" | "websites" | "notes">;
type ShareResult = { kind: "ready"; record: ShareRecord; item: Snapshot } | { kind: "email" | "code" | "error"; error: string };

/**
 * What the link's fragment opens. Format 2 (/share#{secret}): the share id, retrieval token and key all derive from
 * the secret. Format 1 (/share/{id}#{key}, older links): the id is in the path and the fragment is the key; such
 * links open without a token until they expire. A format-2 secret also works under /share/{id} for its own id.
 */
async function resolveLink(pathId: string | undefined, fragment: string): Promise<{ id: string; token: string | null; key: CryptoKey }> {
  const s = await deriveShareSecret(fragment).catch(() => null);
  if (s && (!pathId || pathId === s.id)) return { id: s.id, token: s.token, key: s.key };
  if (!pathId) throw new Error("invalid link");
  return { id: pathId, token: null, key: await importShareKey(fragment) };
}

async function fetchShare(pathId: string | undefined, fragment: string, email?: string, code?: string): Promise<ShareResult> {
  try {
    const link = await resolveLink(pathId, fragment);
    const record = await api.openShare(link.id, link.token, email, code);
    const item = await decryptJSON<Snapshot>(link.key, record.enc, `share:${link.id}`);
    return { kind: "ready", record, item };
  } catch (e) {
    if (e instanceof ApiError && e.code === "email_required") return { kind: "email", error: "" };
    if (e instanceof ApiError && e.code === "code_sent") return { kind: "code", error: e.message };
    if (e instanceof ApiError && e.code === "code_invalid") return { kind: "code", error: e.message };
    return { kind: "error", error: e instanceof ApiError ? e.message : t("This link is invalid or the item couldn't be decrypted.") };
  }
}

/** `id`: the id in the path of a format-1 link (/share/{id}); none for format-2 links (/share#{secret}). */
export function ShareView({ id }: { id?: string }) {
  use(browser("The decryption key is in the URL fragment, which only the browser can read."));
  const [fragment] = useState(() => window.location.hash.slice(1));
  const [state, setState] = useState<"loading" | "email" | "code" | "ready" | "error">(fragment ? "loading" : "error");
  const [code, setCode] = useState("");
  const [error, setError] = useState(fragment ? "" : t("This link is incomplete. Ask the person who shared it to send the full link."));
  const [email, setEmail] = useState("");
  const [record, setRecord] = useState<ShareRecord | null>(null);
  const [item, setItem] = useState<Snapshot | null>(null);

  const apply = (r: ShareResult) => {
    if (r.kind === "ready") {
      setRecord(r.record);
      setItem(r.item);
      setState("ready");
    } else {
      setError(r.error);
      setState(r.kind);
    }
  };
  const load = (withEmail?: string, withCode?: string) => fragment && fetchShare(id, fragment, withEmail, withCode).then(apply);
  useEffect(() => {
    let alive = true;
    if (fragment) fetchShare(id, fragment).then((r) => alive && apply(r));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, fragment]);

  const fake = item && record ? ({ ...item, id: record.id, vaultId: "", version: 0, tags: [], favorite: false, createdAt: 0, updatedAt: 0, history: [] } as Item) : null;

  return (
    <div className="flex h-dvh flex-col overflow-y-auto bg-app">
      <header className="flex items-center gap-2 px-6 py-5">
        <Logo size={26} />
        <span className="text-[16px] font-semibold tracking-tight">OpenPassword</span>
      </header>
      <main className="flex flex-1 justify-center px-4 pb-16 pt-4">
        <div className="w-full max-w-[600px]">
          {state === "loading" && (
            <div className="flex justify-center py-20">
              <Spinner size={22} />
            </div>
          )}
          {state === "error" && (
            <div className="rounded-2xl bg-pane p-8 text-center shadow-pop ring-1 ring-line">
              <Clock size={28} className="mx-auto text-fg3" />
              <h1 className="mt-3 text-[20px] font-semibold">{t("This item isn't available")}</h1>
              <p className="mt-2 text-[14px] text-fg2">{error}</p>
            </div>
          )}
          {state === "email" && (
            <form
              className="rounded-2xl bg-pane p-8 shadow-pop ring-1 ring-line"
              onSubmit={(e) => {
                e.preventDefault();
                setError("");
                setState("loading");
                load(email);
              }}
            >
              <Lock size={26} className="text-accent" />
              <h1 className="mt-3 text-[20px] font-semibold">{t("Confirm your email address")}</h1>
              <p className="mt-1.5 text-[14px] text-fg2">{t("This item was shared with specific people. Enter your email address to view it.")}</p>
              <Input autoFocus type="email" required className="mt-5" placeholder="you@example.com" value={email} onChange={(e) => setEmail(e.target.value)} />
              {error && <p className="mt-2 text-[13px] text-danger">{error}</p>}
              <Button type="submit" variant="primary" size="lg" className="mt-4 w-full">
                {t("Continue")}
              </Button>
            </form>
          )}
          {state === "code" && (
            <form
              className="rounded-2xl bg-pane p-8 shadow-pop ring-1 ring-line"
              onSubmit={(e) => {
                e.preventDefault();
                setState("loading");
                load(email, code);
              }}
            >
              <Lock size={26} className="text-accent" />
              <h1 className="mt-3 text-[20px] font-semibold">{t("Check your email")}</h1>
              <p className="mt-1.5 text-[14px] text-fg2">{error || t("We sent a 6-digit code to {email}.", { email })}</p>
              <Input
                autoFocus
                inputMode="numeric"
                autoComplete="one-time-code"
                className="mt-5 h-11 text-center font-mono text-[18px] tracking-[0.3em]"
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              />
              <Button type="submit" variant="primary" size="lg" className="mt-4 w-full" disabled={code.length !== 6}>
                {t("View item")}
              </Button>
              <button
                type="button"
                className="mt-3 w-full text-center text-[13px] text-link hover:underline"
                onClick={() => {
                  setCode("");
                  setState("loading");
                  load(email);
                }}
              >
                {t("Send a new code")}
              </button>
            </form>
          )}
          {state === "ready" && item && fake && record && (
            <>
              <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 px-1 text-[12.5px] text-fg2">
                <span>
                  {rich(t("Shared by <b>{sharedBy}</b>"), { b: (c) => <b className="text-fg">{c}</b> }, { sharedBy: record.sharedBy })}
                </span>
                <span className="flex items-center gap-1">
                  <Clock size={12} /> {" "}{t("Expires {toLocaleString}", { toLocaleString: new Date(record.expiresAt).toLocaleString(uiLocale(), { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) })}
                </span>
                {record.oneTime && (
                  <span className="flex items-center gap-1 text-warn">
                    <Eye size={12} /> {" "}{t("This link can only be viewed once — copy what you need now")}
                  </span>
                )}
              </div>
              <div className="rounded-2xl bg-pane p-6 shadow-pop ring-1 ring-line sm:p-8">
                <div className="flex items-center gap-4">
                  <CategoryIcon category={item.category} size={56} url={item.websites[0]?.url} title={item.title} />
                  <h1 className="min-w-0 break-words text-[24px] font-bold">{item.title}</h1>
                </div>
                {item.category === "ENVIRONMENT" && <EnvironmentVariables item={fake} readOnly />}
                {item.sections.map((s) => {
                  const fields = s.fields.filter((f) => !isEmptyField(f) && !(item.category === "ENVIRONMENT" && isVariableField(f)));
                  if (!fields.length) return null;
                  return (
                    <section key={s.id} className="mt-4">
                      {s.title && <h3 className="mb-1.5 px-1 text-[12px] font-semibold uppercase tracking-wide text-fg2">{templateText(s.title)}</h3>}
                      <div className="divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
                        {fields.map((f) => (
                          <FieldView key={f.id} field={f} item={fake} />
                        ))}
                      </div>
                    </section>
                  );
                })}
                {item.websites.some((w) => w.url) && (
                  <div className="mt-4 divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
                    {item.websites.filter((w) => w.url).map((w) => (
                      <FieldShell key={w.id} label={w.label || "website"} onCopy={() => copyText(w.url, t("Website copied"))}>
                        <a href={w.url} target="_blank" rel="noopener noreferrer" className="break-all text-link hover:underline">
                          {w.url}
                        </a>
                      </FieldShell>
                    ))}
                  </div>
                )}
                {item.notes && (
                  <div className="mt-4 rounded-xl bg-card px-4 py-3 ring-1 ring-line">
                    <div className="text-[12px] text-fg2">{t("notes")}</div>
                    <Markdown text={item.notes} />
                  </div>
                )}
              </div>
              <p className="mt-4 flex items-center justify-center gap-1.5 text-center text-[12.5px] text-fg2">
                <ShieldCheck size={14} className="text-success" /> {" "}{t("End-to-end encrypted. The key to this item is in the link and never reached the server.")}
              </p>
              <p className="mt-2 text-center text-[13px]">
                <a href="/signup" className="text-link hover:underline">
                  {t("Keep your own passwords safe with OpenPassword")}
                </a>
              </p>
            </>
          )}
        </div>
      </main>
      <AppHosts />
    </div>
  );
}
