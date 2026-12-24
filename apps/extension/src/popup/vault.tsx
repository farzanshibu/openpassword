import {
  CATEGORY_MAP,
  analyzeWatchtower,
  estimateBits,
  expiryStatus,
  getPassword,
  getUsername,
  strengthFromBits,
  categoryName,
  formatOtp,
  isConcealedField,
  isEmptyField,
  itemHasTag,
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
import { useEffect, useMemo, useState, type DragEvent, type ReactNode } from "react";
import { dateLocale } from "../shared/i18n.ts";
import { displayHost, isLoginLike, itemMatch, matchingLogins } from "../shared/match.ts";
import { send, type BreachResult, type FormsFound, type ItemAction, type PopupUsage, type SocialEntry, type VaultSummary } from "../shared/messages.ts";
import { Places, allTags } from "./editor.tsx";
import { LargeTypeButton } from "./overlays.tsx";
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

/** Lets a value that's shown be dragged onto the page (into a field OpenPassword doesn't recognise, say). Never one that's hidden. */
const dragged = (value: string, onDropped?: () => void) => ({
  draggable: true,
  onDragStart: (e: DragEvent) => {
    e.dataTransfer.setData("text/plain", value);
    e.dataTransfer.effectAllowed = "copy";
  },
  onDragEnd: (e: DragEvent) => e.dataTransfer.dropEffect !== "none" && onDropped?.(),
});

function ItemRow({ item, selected, onOpen }: { item: Item; selected?: boolean; onOpen: () => void }) {
  return (
    <div className={`row${selected ? " sel" : ""}`} role="option" aria-selected={!!selected} tabIndex={0} onClick={onOpen} onKeyDown={(e) => e.key === "Enter" && onOpen()}>
      <ItemAvatar title={item.title} url={primaryUrl(item) ? normalizeUrl(primaryUrl(item)) : undefined} />
      <div className="txt">
        <div className="t1">
          {item.title || t("Untitled")}
          {item.favorite && (
            <span className="fav" role="img" aria-label={t("Favorite")}>
              ★
            </span>
          )}
        </div>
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

/** what the list shows: what fits the page, everything, favorites, one vault ("vault:<id>") or one tag with those nested in it ("tag:<path>") */
export type Scope = "suggestions" | "all" | "favorites" | `vault:${string}` | `tag:${string}`;

export const scopeItems = (scope: Scope, suggestions: Item[], sorted: Item[]): Item[] =>
  scope === "suggestions" ? suggestions : scope === "favorites" ? sorted.filter((i) => i.favorite) : scope.startsWith("vault:") ? sorted.filter((i) => i.vaultId === scope.slice(6)) : scope.startsWith("tag:") ? sorted.filter((i) => itemHasTag(i, scope.slice(4))) : sorted;

/** a scope that still has something behind it (no suggestions here, a vault that's gone…), else everything */
export const validScope = (scope: Scope, o: { hasSuggestions: boolean; hasFavorites: boolean; vaults: VaultSummary[]; tags: string[] }): Scope =>
  (scope === "suggestions" && !o.hasSuggestions) || (scope.startsWith("tag:") && !o.tags.includes(scope.slice(4))) || (scope === "favorites" && !o.hasFavorites) || (scope.startsWith("vault:") && !o.vaults.some((v) => v.id === scope.slice(6))) ? "all" : scope;

/** "Suggestions ⌃⌄": switches the list between what fits this page and everything */
function ScopeMenu({ scope, options, vaults, onScope }: { scope: Scope; options: Scope[]; vaults: VaultSummary[]; onScope: (s: Scope) => void }) {
  const [open, setOpen] = useState(false);
  const name = (s: Scope) => (s === "suggestions" ? t("Suggestions") : s === "favorites" ? t("Favorites") : s === "all" ? t("All Items") : s.startsWith("tag:") ? s.slice(4) : (vaults.find((v) => v.id === s.slice(6))?.name ?? ""));
  return (
    <div className="scope-wrap" onMouseLeave={() => setOpen(false)}>
      <button className="scope" aria-haspopup="listbox" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon name={scope === "suggestions" ? "wand" : scope.startsWith("tag:") ? "tag" : "vault"} size={15} />
        <span className="grow">{name(scope)}</span>
        <Icon name="updown" size={14} />
      </button>
      {open && (
        <div className="scope-pop" role="listbox">
          {options.map((s, i) => (
            <button key={s} role="option" data-scope={s} data-first={s.startsWith("tag:") && !options[i - 1]?.startsWith("tag:") ? "" : undefined} aria-selected={s === scope} className={s === scope ? "on" : ""} onClick={() => (onScope(s), setOpen(false))}>
              {s.startsWith("tag:") && <Icon name="tag" size={13} />}
              <span className="grow" title={name(s)}>
                {name(s)}
              </span>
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
  vaults,
  query,
  tab,
  forms,
  social,
  selectedId,
  recents,
  scope,
  onScope,
  onOpen,
  onSocial,
}: {
  items: Item[];
  vaults: VaultSummary[];
  query: string;
  tab: ActiveTab | null;
  /** card / address forms found in the tab's page */
  forms?: FormsFound | null;
  /** saved "Sign in with …" methods for the tab's site */
  social?: SocialEntry[];
  selectedId?: string | null;
  /** items opened last, while the search field is focused and empty */
  recents: Item[];
  scope: Scope;
  onScope: (s: Scope) => void;
  onOpen: (id: string) => void;
  onSocial?: (e: SocialEntry) => void;
}) {
  const { active, suggestions, sorted } = useSuggestions(items, tab, forms);
  const results = useMemo(() => (query.trim() ? sorted.filter((i) => matchesQuery(i, query, (id) => vaults.find((v) => v.id === id)?.name)) : sorted), [sorted, query, vaults]);
  const searching = !!query.trim();
  const hasSuggestions = suggestions.length > 0 || !!social?.length;
  const hasFavorites = active.some((i) => i.favorite);
  const tags = useMemo(() => allTags(active), [active]);
  const shown = validScope(scope, { hasSuggestions, hasFavorites, vaults, tags });
  const options: Scope[] = [...(hasSuggestions ? (["suggestions"] as const) : []), "all", ...(hasFavorites ? (["favorites"] as const) : []), ...(vaults.length > 1 ? vaults.map((v): Scope => `vault:${v.id}`) : []), ...tags.map((tag): Scope => `tag:${tag}`)];

  const recent = !searching && recents.length > 0 && (
    <div data-recents>
      <div className="section-label">{t("Recently opened")}</div>
      {recents.map((i) => (
        <ItemRow key={`r-${i.id}`} item={i} selected={selectedId === i.id && !(shown === "suggestions" && suggestions.includes(i))} onOpen={() => onOpen(i.id)} />
      ))}
    </div>
  );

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
      <div className="list-head">{searching ? <span className="count">{tn("{count} result", "{count} results", results.length)}</span> : options.length > 1 ? <ScopeMenu scope={shown} options={options} vaults={vaults} onScope={onScope} /> : <span className="count">{t("All Items")}</span>}</div>
      <div className="scroll" role="listbox">
        {!searching && shown === "suggestions" && (
          <>
            {!!social?.length && onSocial && social.map((e) => <SocialRow key={`so-${e.itemId}-${e.fieldId}`} entry={e} selected={selectedId === e.itemId && false} onSignIn={() => onSocial(e)} onOpen={() => onOpen(e.itemId)} />)}
            {suggestions.map((i) => (
              <ItemRow key={`s-${i.id}`} item={i} selected={selectedId === i.id} onOpen={() => onOpen(i.id)} />
            ))}
            {recent}
          </>
        )}
        {shown === "all" && recent && (
          <>
            {recent}
            <div className="section-label">{t("All Items")}</div>
          </>
        )}
        {(searching || shown !== "suggestions") && (searching ? results : scopeItems(shown, suggestions, sorted)).map((i) => <ItemRow key={i.id} item={i} selected={selectedId === i.id && (searching || !recents.includes(i))} onOpen={() => onOpen(i.id)} />)}
        {searching && !results.length && <div className="empty">{t("No items match “{query}”.", { query })}</div>}
      </div>
    </>
  );
}

function TotpValue({ value, onCopy, onLarge }: { value: string; onCopy?: () => void; onLarge?: () => void }) {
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
      <span className="mono" style={{ fontWeight: 600 }} {...(code ? dragged(code.code, onCopy) : {})}>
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
      <span className="grow" />
      {code && <LargeTypeButton otp={value} onOpen={onLarge} />}
      {code && (
        <button
          className="iconbtn small"
          title={t("Copy one-time code")}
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
            <TotpValue value={field.value} onCopy={() => onUsage("copy", "otp")} onLarge={() => onUsage("reveal", "otp")} />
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
            <span {...dragged(value, () => onUsage("copy", usageField(field)))}>
              <ColoredPassword value={value} />
            </span>
          ) : field.type === "url" ? (
            <a href={normalizeUrl(value)} target="_blank" rel="noreferrer">
              {value}
            </a>
          ) : field.type === "file" || field.type === "reference" ? (
            value
          ) : (
            <span {...dragged(value, () => onUsage("copy", usageField(field)))}>{value}</span>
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
      {!hidden && field.type !== "file" && field.type !== "reference" && <LargeTypeButton value={value} onOpen={concealed && !reveal ? () => onUsage("reveal", usageField(field)) : undefined} />}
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

export const opensAndFills = (i: Item) => isLoginLike(i) && i.websites.some((w) => w.url && w.autofill !== "never" && /^https?:/i.test(normalizeUrl(w.url)));

type AlertRow = { key: string; title: string; text: string; bad: boolean };

/** Watchtower for one item, from what the popup has (known breaches: see breaches.ts in the background) */
function itemAlerts(item: Item, items: Item[]): AlertRow[] {
  const pw = getPassword(item);
  const r = analyzeWatchtower(pw ? [item, ...items.filter((i) => i.id !== item.id && getPassword(i) === pw)] : [item], { strengthOf: (p) => strengthFromBits(estimateBits(p)) });
  const has = (k: keyof typeof r.alerts) => r.alerts[k].some((i) => i.id === item.id);
  const out: AlertRow[] = [];
  if (has("reused")) out.push({ key: "reused", bad: true, title: t("Reused password"), text: t("Other items use this password too. Change it so one leak doesn't open them all.") });
  if (has("weak")) out.push({ key: "weak", bad: true, title: t("Weak password"), text: t("This password is easy to guess. Change it to a generated one.") });
  if (has("unsecured")) out.push({ key: "unsecured", bad: true, title: t("Unsecured website"), text: t("Its address starts with http://, so what you send isn't encrypted.") });
  if (has("twoFactor")) out.push({ key: "twoFactor", bad: false, title: t("Two-factor authentication available"), text: t("Turn it on in the website's security settings, and OpenPassword offers to save the code.") });
  if (has("expiring")) out.push({ key: "expiring", bad: true, title: expiryStatus(item) === "expired" ? t("Expired") : t("Expires soon"), text: "" });
  return out;
}

/** "2 Jan 2031" */
const dayText = (iso: string) => {
  const d = new Date(`${iso}T12:00:00`);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString(dateLocale(), { dateStyle: "medium" });
};

function breachAlerts(b: BreachResult | null): AlertRow[] {
  const out: AlertRow[] = [];
  if (b?.site) out.push({ key: "compromised", bad: true, title: t("Compromised website"), text: t("{site} reported a breach on {date}, after this password was last changed. Change it now.", { site: b.site.title, date: dayText(b.site.date) }) });
  if (b?.pwned) out.push({ key: "vulnerable", bad: true, title: t("Vulnerable password"), text: tn("This password has appeared {count} time in known data breaches. Change it.", "This password has appeared {count} times in known data breaches. Change it.", b.pwned) });
  return out;
}

function Alerts({ item, items, breaches, accountId }: { item: Item; items: Item[]; breaches: boolean; accountId?: string }) {
  const [found, setFound] = useState<BreachResult | null>(null);
  useEffect(() => {
    setFound(null);
    if (!breaches) return;
    let alive = true;
    send("breachCheck", { itemId: item.id, accountId }).then((r) => alive && setFound(r), () => {});
    return () => {
      alive = false;
    };
  }, [item.id, item.version, breaches, accountId]);
  const alerts = useMemo(() => [...breachAlerts(found), ...itemAlerts(item, items)], [found, item, items]);
  return alerts.map((a) => (
    <div key={a.key} className={a.bad ? "wt bad" : "wt"} role="note" data-alert={a.key}>
      <strong>{a.title}</strong>
      {a.text && <div>{a.text}</div>}
    </div>
  ));
}

/** copies the username or password for a keyboard shortcut; false when there's nothing (or nothing allowed) to copy */
export function copyable(item: Item, vault: VaultSummary | undefined, what: "username" | "password"): string {
  if (what === "username") return getUsername(item);
  return vaultCan(vault, "view_and_copy_passwords") ? getPassword(item) : "";
}

export function ItemDetail({
  item,
  items,
  vault,
  tab,
  serverUrl,
  breaches,
  banner,
  onEdit,
  onAction,
  onBack,
  onFill,
  onOpenFill,
  onSignIn,
}: {
  item: Item;
  items: Item[];
  vault: VaultSummary | undefined;
  tab: ActiveTab | null;
  serverUrl: string;
  /** look the item up in known breaches (Settings) */
  breaches: boolean;
  banner?: ReactNode;
  onEdit: () => void;
  onAction: (action: ItemAction) => void;
  /** narrow windows show the detail instead of the list: a way back */
  onBack?: () => void;
  onFill: () => void;
  /** opens the login's website and fills it there */
  onOpenFill: () => void;
  /** "Sign in with …" on the current page (only for items saved for it) */
  onSignIn?: (fieldId: string) => void;
}) {
  const [more, setMore] = useState(false);
  const act = (action: ItemAction) => {
    setMore(false);
    onAction(action);
  };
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
        {vaultCan(vault, "edit_items") && (
          <button className="iconbtn" id="edit-item" title={t("Edit")} aria-label={t("Edit")} onClick={onEdit}>
            <Icon name="edit" />
          </button>
        )}
        {fillsHere ? (
          <button className="btn outline" onClick={onFill} title={t("Fill on {host}", { host: displayHost(tab!.url) })}>
            {t("Autofill")}
          </button>
        ) : (
          url && (
            <button className="btn outline" id="open-fill" onClick={opensAndFills(item) ? onOpenFill : () => chrome.tabs.create({ url: normalizeUrl(url) })}>
              {opensAndFills(item) ? t("Open and fill") : t("Open website")}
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
              {vaultCan(vault, "edit_items") && (
                <button onClick={() => act(item.favorite ? "unfavorite" : "favorite")}>
                  <Icon name="star" size={14} /> {item.favorite ? t("Remove from Favorites") : t("Add to Favorites")}
                </button>
              )}
              {(vaultCan(vault, "archive_items") || vaultCan(vault, "delete_items")) && <hr />}
              {vaultCan(vault, "archive_items") && (
                <button data-action="archive" onClick={() => act("archive")}>
                  <Icon name="archive" size={14} /> {t("Archive")}
                </button>
              )}
              {vaultCan(vault, "delete_items") && (
                <button data-action="trash" className="danger" onClick={() => act("trash")}>
                  <Icon name="trash" size={14} /> {t("Move to Recently Deleted")}
                </button>
              )}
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
        {canReveal && <Alerts item={item} items={items} breaches={breaches} accountId={vault?.accountId} />}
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
                <LargeTypeButton value={w.url} />
              </div>
            ))}
          </div>
        )}
        {item.notes && (
          <div className="card">
            <div className="field">
              <div className="fbody">
                <div className="flabel">{t("notes")}</div>
                <div className="fvalue wrap" {...dragged(item.notes)}>
                  {item.notes}
                </div>
              </div>
              <LargeTypeButton value={item.notes} />
            </div>
          </div>
        )}
        <Places item={item} />
        {item.tags.length > 0 && <div className="note" style={{ padding: "0 14px 14px" }}>{t("Tags: {tags}", { tags: item.tags.join(", ") })}</div>}
      </div>
    </>
  );
}
