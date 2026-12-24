"use client";
import { useMemo, useRef, useState } from "react";
import { ChevronRight, Link2, Unlink, UserRound } from "lucide-react";
import {
  SOCIAL_PROVIDERS,
  addSignInMethod,
  findProviderAccountItem,
  getUsername,
  hostname,
  providerIconDomain,
  signInMethods,
  socialProvider,
  type Field,
  type Item,
  type SignInMethod,
  type SocialProvider,
} from "@openpassword/core";
import { cn } from "cn";
import { Button, Input, SelectMenu } from "@/components/ui";
import { Modal } from "@/components/ui/modal";
import { Radio, RadioGroup } from "@ui-sdk/react/radio";
import { CategoryIcon } from "@/components/icons/category-icon";
import { SiteLogo } from "@/components/icons/site-icon";
import { copyText } from "@/lib/clipboard";
import { navigate } from "@/lib/router";
import { useVault } from "@/lib/vault";
import { FieldShell } from "./field-view";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

/** The providers offered first, in the new-Login flow and the picker. */
export const FEATURED_PROVIDERS = ["google", "apple", "microsoft", "github", "facebook"];

/** A provider's logo (from the icon service) on a tile, or its initial on its brand colour. */
export function ProviderLogo({ provider, size = 20, className }: { provider: SocialProvider; size?: number; className?: string }) {
  const fallback = (
    <span
      className={cn("inline-flex shrink-0 select-none items-center justify-center rounded-[22%] font-semibold text-white", className)}
      style={{ width: size, height: size, background: provider.color, fontSize: size * 0.5 }}
      aria-hidden
    >
      {provider.name.charAt(0).toUpperCase()}
    </span>
  );
  return <SiteLogo domain={providerIconDomain(provider)} size={size} fallback={fallback} className={className} />;
}

const isKnown = (p: SocialProvider) => SOCIAL_PROVIDERS.some((x) => x.id === p.id);

/** The provider's display name; a custom provider keeps the spelling it was saved with (the field's value). */
export function providerName(m: SignInMethod, item: Pick<Item, "sections">): string {
  if (isKnown(m.provider)) return m.provider.name;
  const f = item.sections.flatMap((s) => s.fields).find((x) => x.id === m.fieldId);
  return f?.signIn && f.value ? f.value : m.provider.name;
}

/** "Sign in with Google" (+ more), for list rows and summaries. */
export function signInSummary(item: Item, items?: Record<string, Item>): string | null {
  const m = signInMethods(item, items);
  if (!m.length) return null;
  return t("Sign in with {name}", { name: providerName(m[0], item) }) + (m.length > 1 ? ` +${m.length - 1}` : "");
}

/** Text that search matches for an item's sign-in methods (provider names and accounts). */
export function signInSearchText(item: Item): string {
  return signInMethods(item)
    .map((m) => `${m.provider.name} ${m.account ?? ""}`)
    .join(" ")
    .toLowerCase();
}

function methodOf(field: Field, items: Record<string, Item>): SignInMethod | null {
  return signInMethods({ sections: [{ id: "", title: "", fields: [field] }] }, items)[0] ?? null;
}

// ───────────────────────────── item detail ─────────────────────────────

/** A "sign in with" field in the item detail: provider logo, provider and account, and the linked item. */
export function SignInMethodView({ field }: { field: Field }) {
  const items = useVault((s) => s.items);
  const method = methodOf(field, items);
  const linked = field.ref ? items[field.ref] : undefined;
  if (!method) {
    return (
      <FieldShell label={field.label || t("sign in with")}>
        <span className="text-fg3">{t("Item not available")}</span>
      </FieldShell>
    );
  }
  const p = method.provider;
  const name = providerName(method, { sections: [{ id: "", title: "", fields: [field] }] });
  return (
    <FieldShell
      label={field.label || t("sign in with")}
      onCopy={method.account ? () => copyText(method.account!, t("{name} account copied", { name })) : undefined}
      below={
        linked && !linked.trashedAt ? (
          <button
            type="button"
            onClick={() => navigate({ view: { kind: "all" }, itemId: linked.id })}
            className="group/link -ml-1 mt-1.5 inline-flex max-w-full items-center gap-2 rounded-md px-1 py-0.5 text-[12.5px] text-link hover:bg-hover"
          >
            <CategoryIcon category={linked.category} size={18} url={linked.websites[0]?.url} title={linked.title} />
            <span className="truncate">
              {t("Open {name}", { name: linked.title || t("Untitled") })}
              {getUsername(linked) ? <span className="text-fg2"> · {getUsername(linked)}</span> : null}
            </span>
            <ChevronRight size={13} className="shrink-0 opacity-60 transition-transform group-hover/link:translate-x-0.5" />
          </button>
        ) : undefined
      }
    >
      <span className="flex min-w-0 items-center gap-2.5">
        <ProviderLogo provider={p} size={22} />
        <span className="min-w-0 truncate">
          {rich(t("Sign in with <span>{name}</span>"), { span: (c) => <span className="font-medium">{c}</span> }, { name })}
          {method.account && <span className="text-fg2"> · {method.account}</span>}
        </span>
      </span>
    </FieldShell>
  );
}

// ───────────────────────────── editor ─────────────────────────────

/** Logins on the provider's own websites (your Google login…), for linking. */
function providerAccountItems(items: Record<string, Item>, providerId: string, selfId?: string): Item[] {
  const p = socialProvider(providerId);
  if (!p.accountDomains.length) return [];
  return Object.values(items)
    .filter((it) => it.id !== selfId && !it.trashedAt && !it.template && it.category === "LOGIN")
    .filter((it) =>
      it.websites.some((w) => {
        const h = w.url ? hostname(w.url).toLowerCase() : "";
        return !!h && p.accountDomains.some((d) => h === d || h.endsWith(`.${d}`));
      }),
    )
    .sort((a, b) => a.title.localeCompare(b.title));
}

/** Editing a "sign in with" field: provider, account and the linked item, on one row. */
export function SignInMethodInput({ field, onChange, selfId }: { field: Field; onChange: (f: Field) => void; selfId: string }) {
  const items = useVault((s) => s.items);
  const method = methodOf(field, items);
  const providerId = field.signIn?.provider ?? method?.provider.id ?? "google";
  const p = socialProvider(providerId);
  const account = field.signIn?.account ?? method?.account ?? "";
  const known = isKnown(p);
  const candidates = useMemo(() => providerAccountItems(items, p.id, selfId), [items, p.id, selfId]);
  const suggestion = useMemo(() => (field.ref ? null : findProviderAccountItem(Object.values(items).filter((i) => i.id !== selfId), p.id, account || undefined)), [items, p.id, account, field.ref, selfId]);
  const linked = field.ref ? items[field.ref] : undefined;
  const set = (patch: { provider?: string; account?: string; ref?: string | null }) => {
    const provider = socialProvider(patch.provider ?? providerId);
    const acct = (patch.account ?? account).trim();
    const next: Field = { ...field, value: provider.name, signIn: { provider: provider.id, ...(acct ? { account: acct } : {}) } };
    const ref = patch.ref === undefined ? field.ref : patch.ref;
    if (ref) next.ref = ref;
    else delete next.ref;
    onChange(next);
  };
  return (
    <div className="flex flex-col gap-1.5 py-0.5">
      <div className="flex flex-wrap items-center gap-2">
        <SelectMenu
          label={t("Provider")}
          size="sm"
          value={known ? p.id : "custom"}
          onChange={(v) => (v === "custom" ? set({ provider: known ? "" : field.value, ref: null }) : set({ provider: v, ref: null }))}
          options={[
            ...SOCIAL_PROVIDERS.map((x) => ({ value: x.id, label: x.name, icon: <ProviderLogo provider={x} size={16} /> })),
            { value: "custom", label: t("Other…"), icon: <UserRound size={14} className="text-fg2" /> },
          ]}
        />
        {!known && (
          <Input
            aria-label={t("Provider name")}
            className="h-7 w-36 text-[13px]"
            placeholder={t("Provider name")}
            value={field.value === "Another account" ? "" : field.value}
            onChange={(e) => set({ provider: e.target.value })}
          />
        )}
        <Input
          aria-label={t("{name} account", { name: p.name })}
          placeholder={t("{name} account (optional)", { name: p.name })}
          type="email"
          spellCheck={false}
          autoComplete="off"
          className="h-7 min-w-[160px] flex-1 text-[13px]"
          value={account}
          onChange={(e) => set({ account: e.target.value })}
        />
      </div>
      <div className="flex min-h-6 flex-wrap items-center gap-1.5 text-[12.5px]">
        {linked ? (
          <>
            <span className="inline-flex min-w-0 items-center gap-1.5 text-fg2">
              <Link2 size={13} className="shrink-0" />
              {t("Linked to")}
              <CategoryIcon category={linked.category} size={16} url={linked.websites[0]?.url} title={linked.title} />
              <span className="truncate text-fg">{linked.title}</span>
            </span>
            <Button type="button" size="sm" variant="ghost" className="h-6 px-1.5 text-fg2" icon={<Unlink size={12} />} onClick={() => set({ ref: null })}>
              {t("Unlink")}
            </Button>
          </>
        ) : suggestion ? (
          <Button type="button" size="sm" variant="link" className="text-[12.5px]" icon={<Link2 size={13} />} onClick={() => set({ ref: suggestion.id, account: account || getUsername(suggestion) })}>
            {getUsername(suggestion) ? t("Link to your {name} login “{title}” ({username})", { name: p.name, title: suggestion.title, username: getUsername(suggestion) }) : t("Link to your {name} login “{title}”", { name: p.name, title: suggestion.title })}
          </Button>
        ) : candidates.length > 0 ? (
          <SelectMenu
            label={t("Link to a {name} login", { name: p.name })}
            size="sm"
            value=""
            onChange={(id) => id && set({ ref: id, account: account || getUsername(items[id]) })}
            options={[{ value: "", label: t("Link to a {name} login…", { name: p.name }) }, ...candidates.map((c) => ({ value: c.id, label: `${c.title}${getUsername(c) ? ` · ${getUsername(c)}` : ""}` }))]}
          />
        ) : (
          <span className="text-fg3">{known ? t("Save your {name} login in OpenPassword to link it here.", { name: p.name }) : t("You can link this to the login for that account.")}</span>
        )}
      </div>
    </div>
  );
}

// ───────────────────────────── add a sign-in method ─────────────────────────────

/**
 * Picks a provider, the account used there and (optionally) your item for that account. `onAdd` receives the
 * item with the method added (see `addSignInMethod`).
 */
export function AddSignInMethodDialog({
  open,
  item,
  initialProvider,
  onClose,
  onAdd,
}: {
  open: boolean;
  item: Item;
  initialProvider?: string | null;
  onClose: () => void;
  onAdd: (next: Item, providerId: string) => void;
}) {
  const items = useVault((s) => s.items);
  const [provider, setProvider] = useState<string>(initialProvider ?? "google");
  const [custom, setCustom] = useState("");
  const [account, setAccount] = useState("");
  const [ref, setRef] = useState<string | null | undefined>(undefined);
  const [lastOpen, setLastOpen] = useState(false);
  const customRef = useRef<HTMLInputElement>(null);
  if (open !== lastOpen) {
    setLastOpen(open);
    if (open) {
      setProvider(initialProvider ?? "google");
      setCustom("");
      setAccount("");
      setRef(undefined);
    }
  }
  const isCustom = provider === "custom";
  const p = isCustom ? socialProvider(custom.trim() || "Another account") : socialProvider(provider);
  const others = useMemo(() => Object.values(items).filter((i) => i.id !== item.id), [items, item.id]);
  const candidates = useMemo(() => (isCustom ? [] : providerAccountItems(items, p.id, item.id)), [items, p.id, item.id, isCustom]);
  const suggested = useMemo(() => (isCustom ? null : findProviderAccountItem(others, p.id, account.trim() || undefined)), [others, p.id, account, isCustom]);
  const linkId = ref === undefined ? (suggested?.id ?? null) : ref;
  const accountsSeen = [...new Set(candidates.map(getUsername).filter(Boolean))];
  const canAdd = !isCustom || !!custom.trim();
  const add = () => {
    if (!canAdd) return;
    const acct = account.trim() || (linkId ? getUsername(items[linkId]) : "") || undefined;
    onAdd(addSignInMethod(item, isCustom ? custom.trim() : p.id, acct, linkId ?? undefined), p.id);
  };
  return (
    <Modal open={open} onClose={onClose} title={t("Add sign-in method")} width={500} description={t("Choose the account you use to sign in to this website.")}>
      <form
        className="flex flex-col gap-5 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          e.stopPropagation();
          add();
        }}
      >
        <fieldset>
          <legend className="mb-2 text-[12px] font-medium text-fg2">{t("Sign in with")}</legend>
          <RadioGroup
            aria-label={t("Provider")}
            value={provider}
            onValueChange={(v) => {
              if (!v) return;
              setProvider(v);
              setRef(undefined);
              if (v === "custom") setTimeout(() => customRef.current?.focus(), 0);
            }}
            className="grid grid-cols-2 gap-2 sm:grid-cols-3"
          >
            {[...SOCIAL_PROVIDERS.map((x) => x.id), "custom"].map((id) => {
              const x = id === "custom" ? null : socialProvider(id);
              return (
                <Radio
                  key={id}
                  value={id}
                  className="flex h-10 min-w-0 cursor-default items-center gap-2 rounded-lg bg-input px-2.5 text-left text-[13px] ring-1 ring-line-strong/70 transition-colors hover:bg-hover data-checked:bg-accent/10 data-checked:font-medium data-checked:ring-2 data-checked:ring-accent"
                >
                  {x ? <ProviderLogo provider={x} size={20} /> : <UserRound size={16} className="ml-0.5 shrink-0 text-fg2" />}
                  <span className="truncate">{x ? x.name : t("Other…")}</span>
                </Radio>
              );
            })}
          </RadioGroup>
          {isCustom && (
            <Input ref={customRef} className="mt-2" placeholder={t("Provider name, e.g. Okta")} aria-label={t("Provider name")} value={custom} onChange={(e) => setCustom(e.target.value)} />
          )}
        </fieldset>
        <div>
          <label htmlFor="signin-account" className="mb-1.5 block text-[12px] font-medium text-fg2">
            {t("{name} account", { name: t(p.name) })} <span className="font-normal text-fg3">{t("(optional)")}</span>
          </label>
          <Input id="signin-account" type="email" spellCheck={false} autoComplete="off" placeholder="me@example.com" value={account} onChange={(e) => setAccount(e.target.value)} />
          {accountsSeen.length > 0 && !account && (
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[12px] text-fg3">
              {t("Your {name} accounts:", { name: p.name })}
              {accountsSeen.slice(0, 4).map((a) => (
                <button key={a} type="button" onClick={() => setAccount(a)} className="rounded-full bg-input px-2 py-0.5 text-fg2 ring-1 ring-line hover:bg-hover hover:text-fg">
                  {a}
                </button>
              ))}
            </div>
          )}
        </div>
        {!isCustom && (
          <div>
            <div className="mb-1.5 text-[12px] font-medium text-fg2">{t("Link to your {name} login", { name: p.name })}</div>
            {candidates.length ? (
              <RadioGroup
                aria-label={t("Link to your {name} login", { name: p.name })}
                value={linkId ?? "none"}
                onValueChange={(v) => v && setRef(v === "none" ? null : v)}
                className="flex flex-col gap-1"
              >
                {[null, ...candidates].map((c) => (
                  <Radio
                    key={c?.id ?? "none"}
                    value={c?.id ?? "none"}
                    className="flex cursor-default items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] ring-1 ring-transparent hover:bg-hover data-checked:bg-accent/10 data-checked:ring-accent/60"
                  >
                    {c ? <CategoryIcon category={c.category} size={24} url={c.websites[0]?.url} title={c.title} /> : <Unlink size={16} className="mx-1 text-fg3" />}
                    <span className="min-w-0 flex-1 truncate">
                      {c ? c.title : t("Don't link")}
                      {c && getUsername(c) && <span className="text-fg2"> · {getUsername(c)}</span>}
                    </span>
                    {c && c.id === suggested?.id && <span className="text-[11px] font-medium text-link">{t("Suggested")}</span>}
                  </Radio>
                ))}
              </RadioGroup>
            ) : (
              <p className="text-[12.5px] text-fg3">{t("You don't have a {name} login saved yet. Save one to link it here later.", { name: p.name })}</p>
            )}
          </div>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button type="submit" variant="primary" disabled={!canAdd}>
            {t("Add Sign-in Method")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

/** "I sign in with Google / Apple / …" — the new-Login shortcut that replaces the password with a sign-in method. */
export function SignInWithChooser({ onChoose }: { onChoose: (providerId: string | null) => void }) {
  return (
    <div className="mt-3 flex flex-wrap items-center gap-1.5 rounded-xl bg-card px-4 py-2.5 ring-1 ring-line">
      <span className="mr-1 text-[12.5px] text-fg2">{t("No password? I sign in with")}</span>
      {FEATURED_PROVIDERS.map((id) => {
        const p = socialProvider(id);
        return (
          <button
            key={id}
            type="button"
            onClick={() => onChoose(id)}
            className="inline-flex h-7 items-center gap-1.5 rounded-full bg-input pr-2.5 pl-1 text-[12.5px] font-medium ring-1 ring-line-strong/70 transition-colors hover:bg-hover"
          >
            <ProviderLogo provider={p} size={20} className="rounded-full" />
            {p.name}
          </button>
        );
      })}
      <button type="button" onClick={() => onChoose(null)} className="inline-flex h-7 items-center rounded-full px-2 text-[12.5px] font-medium text-link hover:bg-hover">
        {t("More…")}
      </button>
    </div>
  );
}
