import {
  CATEGORY_MAP,
  categoryName,
  formatOtp,
  isConcealedField,
  isEmptyField,
  itemState,
  itemSubtitle,
  matchesQuery,
  normalizeUrl,
  parseOtp,
  primaryUrl,
  providerIconDomain,
  socialProvider,
  sortItems,
  templateText,
  totp,
  vaultCan,
  type Field,
  type Item,
  type ItemUsageField,
} from "@openpassword/core";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { displayHost, itemMatch, matchingLogins } from "../shared/match.ts";
import { send, type FormsFound, type PopupUsage, type SocialEntry, type VaultSummary } from "../shared/messages.ts";
import { ColoredPassword, Icon, ItemAvatar, useCopy } from "./ui.tsx";
import { t, tn } from "@openpassword/core/i18n/index";

export interface ActiveTab {
  id: number;
  url: string;
}

const canFill = (tab: ActiveTab | null) => !!tab && /^https?:/i.test(tab.url);

/** the kind of field for usage reports (never its value) */
const usageField = (f: Field): ItemUsageField =>
  f.purpose === "PASSWORD" ? "password" : f.purpose === "USERNAME" ? "username" : f.type === "otp" ? "otp" : f.type === "creditCardNumber" ? "card" : "other";

type OnUsage = (action: PopupUsage, field?: ItemUsageField) => void;

function ItemRow({ item, selected, onOpen }: { item: Item; selected?: boolean; onOpen: () => void }) {
  return (
    <div className={`row${selected ? " sel" : ""}`} role="option" aria-selected={!!selected} tabIndex={0} onClick={onOpen} onKeyDown={(e) => e.key === "Enter" && onOpen()}>
      <ItemAvatar title={item.title} url={primaryUrl(item) ? normalizeUrl(primaryUrl(item)) : undefined} />
      <div className="txt">
        <div className="t1">{item.title || t("Untitled")}</div>
        <div className="t2">{itemSubtitle(item) || (CATEGORY_MAP[item.category] ? categoryName(CATEGORY_MAP[item.category]) : "")}</div>
      </div>
    </div>
  );
}

/** "Sign in with Google · me@gmail.com" for the current site, with a Sign in button */
function SocialRow({ entry, selected, onSignIn, onOpen }: { entry: SocialEntry; selected?: boolean; onSignIn: () => void; onOpen: () => void }) {
  const p = socialProvider(entry.provider);
  return (
    <div className={`row${selected ? " sel" : ""}`} role="option" aria-selected={!!selected} tabIndex={0} onClick={onOpen} onKeyDown={(e) => e.key === "Enter" && onOpen()}>
      <ItemAvatar title={p.name} domain={providerIconDomain(p)} color={p.color} />
      <div className="txt">
        <div className="t1">{t("Sign in with {provider}", { provider: entry.providerName })}</div>
        <div className="t2">{entry.account ? `${entry.account} · ${entry.itemTitle}` : entry.itemTitle}</div>
      </div>
      <button
        className="fill signin"
        onClick={(e) => {
          e.stopPropagation();
          onSignIn();
        }}
      >
        {t("Sign in")}
      </button>
    </div>
  );
}

/** the items that fit the page in the tab: matching logins, and cards / identities when the page has such a form */
export function useSuggestions(items: Item[], tab: ActiveTab | null, forms?: FormsFound | null) {
  const active = useMemo(() => items.filter((i) => itemState(i) === "active"), [items]);
  const suggestions = useMemo(() => {
    if (!tab || !canFill(tab)) return [];
    const recent = (a: Item, b: Item) => b.updatedAt - a.updatedAt;
    return [
      ...(forms?.card ? active.filter((i) => i.category === "CREDIT_CARD").sort(recent) : []),
      ...(forms?.identity ? active.filter((i) => i.category === "IDENTITY").sort(recent) : []),
      ...matchingLogins(active, tab.url),
    ];
  }, [active, tab, forms]);
  const sorted = useMemo(() => sortItems(active, "title", "asc"), [active]);
  return { active, suggestions, sorted };
}

export type Scope = "suggestions" | "all";

/** "Suggestions ⌃⌄": switches the list between what fits this page and everything */
function ScopeMenu({ scope, onScope }: { scope: Scope; onScope: (s: Scope) => void }) {
  const [open, setOpen] = useState(false);
  const label = scope === "suggestions" ? t("Suggestions") : t("All Items");
  return (
    <div className="scope-wrap" onMouseLeave={() => setOpen(false)}>
      <button className="scope" aria-haspopup="listbox" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon name={scope === "suggestions" ? "wand" : "vault"} size={15} />
        <span className="grow">{label}</span>
        <Icon name="updown" size={14} />
      </button>
      {open && (
        <div className="scope-pop" role="listbox">
          {(["suggestions", "all"] as const).map((s) => (
            <button key={s} role="option" aria-selected={s === scope} className={s === scope ? "on" : ""} onClick={() => (onScope(s), setOpen(false))}>
              {s === "suggestions" ? t("Suggestions") : t("All Items")}
              {s === scope && <Icon name="check" size={14} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function ItemList({
  items,
  query,
  tab,
  forms,
  social,
  selectedId,
  scope,
  onScope,
  onOpen,
  onSocial,
}: {
  items: Item[];
  query: string;
  tab: ActiveTab | null;
  /** card / address forms found in the tab's page */
  forms?: FormsFound | null;
  /** saved "Sign in with …" methods for the tab's site */
  social?: SocialEntry[];
  selectedId?: string | null;
  scope: Scope;
  onScope: (s: Scope) => void;
  onOpen: (id: string) => void;
  onSocial?: (e: SocialEntry) => void;
}) {
  const { active, suggestions, sorted } = useSuggestions(items, tab, forms);
  const results = useMemo(() => (query.trim() ? sorted.filter((i) => matchesQuery(i, query)) : sorted), [sorted, query]);
  const searching = !!query.trim();
  const hasSuggestions = suggestions.length > 0 || !!social?.length;
  const shown: Scope = hasSuggestions ? scope : "all";

  if (!active.length)
    return (
      <div className="scroll">
        <div className="empty">
          <div className="t1">{t("No items yet")}</div>
          {t("Items you save in OpenPassword show up here. Sign in to a website and OpenPassword will offer to save the login.")}
        </div>
      </div>
    );

  return (
    <>
      <div className="list-head">{searching ? <span className="count">{tn("{count} result", "{count} results", results.length)}</span> : hasSuggestions ? <ScopeMenu scope={shown} onScope={onScope} /> : <span className="count">{t("All Items")}</span>}</div>
      <div className="scroll" role="listbox">
        {!searching && shown === "suggestions" && (
          <>
            {!!social?.length && onSocial && social.map((e) => <SocialRow key={`so-${e.itemId}-${e.fieldId}`} entry={e} selected={selectedId === e.itemId && false} onSignIn={() => onSocial(e)} onOpen={() => onOpen(e.itemId)} />)}
            {suggestions.map((i) => (
              <ItemRow key={`s-${i.id}`} item={i} selected={selectedId === i.id} onOpen={() => onOpen(i.id)} />
            ))}
          </>
        )}
        {(searching || shown === "all") && results.map((i) => <ItemRow key={i.id} item={i} selected={selectedId === i.id} onOpen={() => onOpen(i.id)} />)}
        {searching && !results.length && <div className="empty">{t("No items match “{query}”.", { query })}</div>}
      </div>
    </>
  );
}

function TotpValue({ value, onCopy }: { value: string; onCopy?: () => void }) {
  const params = useMemo(() => parseOtp(value), [value]);
  const [code, setCode] = useState<{ code: string; remaining: number } | null>(null);
  const copy = useCopy();
  useEffect(() => {
    if (!params) return;
    let alive = true;
    const tick = () => void totp(params).then((c) => alive && setCode(c));
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [params]);
  if (!params) return <div className="fvalue note">{t("Invalid one-time password secret")}</div>;
  const frac = code ? code.remaining / params.period : 1;
  return (
    <div className="otp">
      <span className="mono" style={{ fontWeight: 600 }}>
        {code ? formatOtp(code.code) : "··· ···"}
      </span>
      <svg className="ring" width="18" height="18" viewBox="0 0 20 20" aria-label={t("{seconds} seconds left", { seconds: code?.remaining ?? "" })}>
        <circle cx="10" cy="10" r="8" fill="none" stroke="var(--line)" strokeWidth="3" />
        <circle
          cx="10"
          cy="10"
          r="8"
          fill="none"
          stroke={code && code.remaining <= 5 ? "var(--danger)" : "var(--accent)"}
          strokeWidth="3"
          strokeDasharray={`${50.3 * frac} 50.3`}
          transform="rotate(-90 10 10)"
          strokeLinecap="round"
        />
      </svg>
      {code && (
        <button
          className="iconbtn small"
          title={t("Copy one-time code")}
          style={{ marginLeft: "auto" }}
          onClick={() => {
            void copy(code.code, t("One-time code copied"));
            onCopy?.();
          }}
        >
          <Icon name="copy" />
        </button>
      )}
    </div>
  );
}

/**
 * `canReveal` false: the vault doesn't give "View and copy passwords", so concealed values (which the popup doesn't
 * even have: see popupItem in the background) are neither shown nor copied; filling them still works.
 */
function FieldRow({ field, canReveal, onSignIn, onUsage }: { field: Field; canReveal: boolean; onSignIn?: (fieldId: string) => void; onUsage: OnUsage }) {
  const [reveal, setReveal] = useState(false);
  const copy = useCopy();
  const label = field.label || field.type;
  if (field.type === "reference" && field.signIn) {
    const p = socialProvider(field.signIn.provider);
    return (
      <div className="field">
        <ItemAvatar title={p.name} domain={providerIconDomain(p)} color={p.color} />
        <div className="fbody" style={{ marginLeft: 10 }}>
          <div className="flabel">{t("sign in with")}</div>
          <div className="fvalue">
            {p.name}
            {field.signIn.account ? ` · ${field.signIn.account}` : ""}
          </div>
        </div>
        {onSignIn && (
          <button className="btn small" onClick={() => onSignIn(field.id)}>
            {t("Sign in")}
          </button>
        )}
      </div>
    );
  }
  if (field.type === "otp") {
    return (
      <div className="field">
        <div className="fbody">
          <div className="flabel">{label === "one-time password" ? templateText(label) : t("{label} (one-time password)", { label: templateText(label) })}</div>
          {canReveal ? (
            <TotpValue value={field.value} onCopy={() => onUsage("copy", "otp")} />
          ) : (
            <div className="fvalue note hidden-value">{t("Hidden · OpenPassword can still fill it")}</div>
          )}
        </div>
      </div>
    );
  }
  if (field.type === "passkey" && field.passkey) {
    const pk = field.passkey;
    return (
      <div className="field">
        <div className="fbody">
          <div className="flabel">{t("passkey")}</div>
          <div className="fvalue" style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span className="passkey-chip">
              <Icon name="key" size={12} />
              {pk.rpId}
            </span>
            <span>{pk.userName || pk.userDisplayName}</span>
          </div>
        </div>
      </div>
    );
  }
  const concealed = field.type === "concealed" || field.type === "creditCardNumber" || field.type === "sshKey";
  // concealed values (and passwords kept in other field types) in a vault without View and copy passwords
  const hidden = !canReveal && isConcealedField(field);
  const value = field.type === "address" && field.address ? Object.values(field.address).filter(Boolean).join(", ") : field.type === "file" ? field.file?.name ?? "" : field.value;
  const shown = templateText(label);
  const what = field.purpose === "PASSWORD" ? t("Password copied") : field.purpose === "USERNAME" ? t("Username copied") : t("{field} copied", { field: `${shown[0]?.toUpperCase() ?? ""}${shown.slice(1)}` });
  return (
    <div className="field">
      <div className="fbody">
        <div className="flabel">{shown}</div>
        <div className={`fvalue${field.type === "multiline" ? " wrap" : ""}`}>
          {hidden ? (
            <span className="mono hidden-value" title={t("You can fill this, but not view or copy it")}>
              ••••••••••
            </span>
          ) : concealed && !reveal ? (
            <span className="mono">••••••••••</span>
          ) : concealed ? (
            <ColoredPassword value={value} />
          ) : field.type === "url" ? (
            <a href={normalizeUrl(value)} target="_blank" rel="noreferrer">
              {value}
            </a>
          ) : (
            value
          )}
        </div>
      </div>
      {concealed && !hidden && (
        <button
          className="iconbtn small"
          title={reveal ? t("Hide") : t("Reveal")}
          onClick={() => {
            if (!reveal) onUsage("reveal", usageField(field));
            setReveal(!reveal);
          }}
        >
          <Icon name={reveal ? "eyeOff" : "eye"} />
        </button>
      )}
      {!hidden && field.type !== "file" && field.type !== "reference" && (
        <button
          className="iconbtn small"
          title={t("Copy {field}", { field: shown })}
          onClick={() => {
            void copy(value, what);
            onUsage("copy", usageField(field));
          }}
        >
          <Icon name="copy" />
        </button>
      )}
    </div>
  );
}

export function ItemDetail({
  item,
  vault,
  tab,
  serverUrl,
  banner,
  onBack,
  onFill,
  onSignIn,
}: {
  item: Item;
  vault: VaultSummary | undefined;
  tab: ActiveTab | null;
  serverUrl: string;
  banner?: ReactNode;
  /** narrow windows show the detail instead of the list: a way back */
  onBack?: () => void;
  onFill: () => void;
  /** "Sign in with …" on the current page (only for items saved for it) */
  onSignIn?: (fieldId: string) => void;
}) {
  const [more, setMore] = useState(false);
  const url = primaryUrl(item);
  const canReveal = vaultCan(vault, "view_and_copy_passwords");
  const onUsage: OnUsage = (action, field) => void send("usage", { itemId: item.id, action, field }).catch(() => {});
  // opening an item counts as using it (reported as ids only)
  useEffect(() => {
    void send("usage", { itemId: item.id, action: "open" }).catch(() => {});
  }, [item.id]);
  const sections = item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !isEmptyField(f) || (f.type === "passkey" && f.passkey)) })).filter((s) => s.fields.length);
  const websites = item.websites.filter((w) => w.url);
  const fillsHere = canFill(tab) && (((item.category === "LOGIN" || item.category === "PASSWORD") && itemMatch(item, tab!.url) > 0) || item.category === "CREDIT_CARD" || item.category === "IDENTITY");
  return (
    <>
      <div className="detail-top">
        {onBack && (
          <button className="iconbtn" onClick={onBack} title={t("Back")} aria-label={t("Back")}>
            <Icon name="back" />
          </button>
        )}
        <div className="vault-chip" title={vault?.name ?? ""}>
          <Icon name="vault" size={14} />
          <span>{vault?.name ?? ""}</span>
        </div>
        <div className="grow" />
        {fillsHere ? (
          <button className="btn outline" onClick={onFill} title={t("Fill on {host}", { host: displayHost(tab!.url) })}>
            {t("Autofill")}
          </button>
        ) : (
          url && (
            <button className="btn outline" onClick={() => chrome.tabs.create({ url: normalizeUrl(url) })}>
              {t("Open website")}
            </button>
          )
        )}
        <div className="more-wrap" onMouseLeave={() => setMore(false)}>
          <button className="iconbtn" title={t("More")} aria-label={t("More")} aria-expanded={more} onClick={() => setMore(!more)}>
            <Icon name="more" />
          </button>
          {more && (
            <div className="menu-pop" style={{ top: 34 }}>
              <button onClick={() => chrome.tabs.create({ url: `${serverUrl}/app#/AllItems?itemId=${encodeURIComponent(item.id)}` })}>
                <Icon name="external" size={14} /> {t("Open in OpenPassword")}
              </button>
            </div>
          )}
        </div>
      </div>
      {banner}
      <div className="scroll">
        <div className="detail-head">
          <ItemAvatar title={item.title} url={url ? normalizeUrl(url) : undefined} large />
          <div style={{ minWidth: 0 }}>
            <div className="title">{item.title || t("Untitled")}</div>
            <div className="sub">{CATEGORY_MAP[item.category] ? categoryName(CATEGORY_MAP[item.category]) : ""}</div>
          </div>
        </div>
        {!canReveal && (
          <div className="note perm-note" id="perm-note" style={{ padding: "0 14px 10px" }}>
            {t("You can fill this item, but you can't view or copy its passwords: “{vault}” doesn't allow it.", { vault: vault?.name ?? t("this vault") })}
          </div>
        )}
        {sections.map((s) => (
          <div key={s.id}>
            {s.title && <div className="section-label">{templateText(s.title)}</div>}
            <div className="card">
              {s.fields.map((f) => (
                <FieldRow key={f.id} field={f} canReveal={canReveal} onUsage={onUsage} onSignIn={canFill(tab) && itemMatch(item, tab!.url) > 0 ? onSignIn : undefined} />
              ))}
            </div>
          </div>
        ))}
        {websites.length > 0 && (
          <div className="card">
            {websites.map((w) => (
              <div className="field" key={w.id}>
                <div className="fbody">
                  <div className="flabel">{templateText(w.label || "website")}</div>
                  <div className="fvalue">
                    <a href={normalizeUrl(w.url)} target="_blank" rel="noreferrer">
                      {w.url}
                    </a>
                    {w.autofill !== "default" && <span className="note"> · {w.autofill === "never" ? t("never fill") : t("exact host only")}</span>}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
        {item.notes && (
          <div className="card">
            <div className="field">
              <div className="fbody">
                <div className="flabel">{t("notes")}</div>
                <div className="fvalue wrap">{item.notes}</div>
              </div>
            </div>
          </div>
        )}
        {item.tags.length > 0 && <div className="note" style={{ padding: "0 14px 14px" }}>{t("Tags: {tags}", { tags: item.tags.join(", ") })}</div>}
      </div>
    </>
  );
}
