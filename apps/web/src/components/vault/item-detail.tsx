"use client";
import { useEffect, useMemo, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { AlertTriangle, ArrowLeft, Archive, CloudUpload, Copy, ExternalLink, FolderInput, LayoutTemplate, Link2, MoreHorizontal, RotateCcw, Share2, Star, Trash2, X, ShieldAlert } from "lucide-react";
import { CATEGORY_MAP, WATCHTOWER_META, formatSshAddress, getPassword, itemExpiry, parseSshAddress, isEmptyField, normalizeUrl, primaryUrl, type Item, type WatchtowerKind, type Website, tn, categoryName, getLocale, templateText } from "@openpassword/core";
import { Button, IconButton, InfoTip } from "@/components/ui";
import { confirmDialog } from "@/components/ui/modal";
import { Menu } from "@/components/ui/menu";
import { Alert, AlertAction } from "@/components/ui/alert";
import { toast, toastError } from "@/components/ui/toast";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { EmptyVaultArt } from "@/components/icons/empty-vault";
import { navigate, useRoute } from "@/lib/router";
import { copyText } from "@/lib/clipboard";
import { noteUse } from "@/lib/account-prefs";
import { desktopBridge } from "@/lib/desktop";
import { copiesOf, onlyIn, type Difference } from "@/lib/duplicates";
import { archiveItems, canEdit, restoreItems, revokeShare, saveItem, setFavorite, shareUrl, useNeedsServer, useVault } from "@/lib/vault";
import { FieldShell, FieldView, Markdown } from "./field-view";
import { PlacesView } from "./places";
import { RelatedItemsCard, withoutRelatedFields } from "./related-items";
import { can, canAll, canShareLinks, reportUsage } from "@/lib/vault-model";
import { needs } from "./permissions";
import { confirmDeleteForever, confirmTrash, itemMenu } from "./item-list";
import { ItemEditor } from "./item-editor";
import { EnvironmentVariables, isVariableField } from "./environment";
import { ui, useUI } from "./ui-store";
import { useWatchtower } from "./use-watchtower";
import { msg, t } from "@openpassword/core";
import { uiLocale } from "@/lib/locale";

function Card({ title, children }: { title?: string; children: React.ReactNode }) {
  return (
    <section className="mt-4">
      {title && <h3 className="mb-1.5 px-1 text-[12px] font-semibold uppercase tracking-wide text-fg2">{title}</h3>}
      <div className="divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">{children}</div>
    </section>
  );
}

function Banner({ tone, icon, children, actions }: { tone: "warn" | "danger" | "info"; icon: React.ReactNode; children: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <Alert role={undefined} variant={tone === "danger" ? "destructive" : tone === "warn" ? "warning" : "info"} className="mb-4">
      {icon}
      <div className="min-w-0 flex-1">{children}</div>
      {actions && <AlertAction>{actions}</AlertAction>}
    </Alert>
  );
}

function fmt(ts: number) {
  return new Date(ts).toLocaleString(uiLocale(), { weekday: "long", month: "long", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit" });
}

/** Which date, and how long until then (or since when). */
function expiryText(item: Item): string | null {
  const e = itemExpiry(item);
  if (!e) return null;
  const field = templateText(e.label);
  const date = new Date(e.at).toLocaleDateString(uiLocale(), { year: "numeric", month: "long", day: "numeric" });
  if (e.status === "expired") return t("Expired on {date} ({field}).", { date, field });
  const today = new Date();
  today.setHours(23, 59, 59, 0);
  const days = Math.max(0, Math.round((e.at - today.getTime()) / 864e5));
  return days ? tn("Expires in {count} day, on {date} ({field}).", "Expires in {count} days, on {date} ({field}).", days, { date, field }) : t("Expires today ({field}).", { field });
}

const DIFFERENCE: Record<Exclude<Difference["kind"], "field">, string> = { notes: msg("notes"), websites: msg("websites"), tags: msg("tags"), locations: msg("locations"), passkey: msg("passkey") };

/** Duplicates: keep the login that's open and move its copies to Recently Deleted, after saying what only they have. */
function KeepThisOne({ item }: { item: Item }) {
  const items = useVault((s) => s.items);
  const vaults = useVault((s) => s.vaults);
  const copies = useMemo(() => copiesOf(item, Object.values(items)), [item, items]);
  const deletable = copies.filter((c) => can(c.vaultId, "delete_items"));
  const [busy, setBusy] = useState(false);
  if (!copies.length) return null;
  const run = async () => {
    const losing = deletable.map((c) => ({ c, only: onlyIn(c, item) })).filter((x) => x.only.length);
    const ok = await confirmDialog({
      title: tn("Keep this one and delete {count} other?", "Keep this one and delete {count} others?", deletable.length),
      message: (
        <div className="space-y-2 text-[13px] text-fg2">
          <p>{t("The other copies move to Recently Deleted, where you can restore them for 30 days.")}</p>
          {losing.length > 0 && (
            <>
              <p className="font-medium text-warn">{t("The copies aren't identical. Only they have:")}</p>
              <ul className="list-disc space-y-1 pl-5">
                {losing.map(({ c, only }) => (
                  <li key={c.id}>
                    <b className="text-fg">{c.title || t("Untitled")}</b> ({vaults.find((v) => v.id === c.vaultId)?.name}): {only.map((d) => (d.kind === "field" ? templateText(d.label) || t("a field") : t(DIFFERENCE[d.kind]))).join(", ")}
                  </li>
                ))}
              </ul>
            </>
          )}
          {deletable.length < copies.length && <p>{tn("{count} copy stays: you can't delete items in its vault.", "{count} copies stay: you can't delete items in their vaults.", copies.length - deletable.length)}</p>}
        </div>
      ),
      confirmLabel: t("Delete the Others"),
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    await confirmTrash(deletable.map((c) => c.id));
    setBusy(false);
  };
  return (
    <Button size="sm" loading={busy} disabled={!deletable.length} title={deletable.length ? undefined : needs("delete_items")} onClick={run}>
      {t("Keep This One…")}
    </Button>
  );
}

function WatchtowerBanners({ item }: { item: Item }) {
  const report = useWatchtower(true);
  if (!report || item.trashedAt || item.archivedAt) return null;
  const kinds = (Object.keys(report.alerts) as WatchtowerKind[]).filter((k) => report.alerts[k].some((i) => i.id === item.id));
  if (!kinds.length) return null;
  const url = primaryUrl(item);
  return (
    <>
      {kinds.map((k) => {
        const meta = WATCHTOWER_META[k];
        const reusedCount = k === "reused" ? report.alerts.reused.filter((i) => i.id !== item.id && getPassword(i) === getPassword(item)).length : 0;
        let text = t(meta.description);
        if (k === "reused") text = tn("This password is used in {count} other item. Change it to something unique.", "This password is used in {count} other items. Change it to something unique.", reusedCount);
        if (k === "compromised") text = t("{site} reported a breach after you last changed this password.", { site: report.breachOf.get(item.id)?.title ?? t("This website") });
        if (k === "expiring") text = expiryText(item) ?? text;
        if (k === "twoFactor") text = t("This website supports two-factor authentication. Turn it on and save the one-time password here.");
        return (
          <Banner
            key={k}
            tone={meta.severity === "high" ? "danger" : meta.severity === "medium" ? "warn" : "info"}
            icon={<ShieldAlert size={17} />}
            actions={
              <>
                {k === "duplicate" && <KeepThisOne item={item} />}
                {url && (k === "reused" || k === "weak" || k === "vulnerable" || k === "compromised" || k === "twoFactor") && (
                  <Button size="sm" onClick={() => window.open(normalizeUrl(url), "_blank", "noopener,noreferrer")}>
                    {k === "twoFactor" ? t("Set up") : t("Change password")}
                  </Button>
                )}
                {canEdit(item.vaultId) && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => saveItem({ ...item, ignoredAlerts: [...(item.ignoredAlerts ?? []), k] }).then(() => toast(t("Watchtower will ignore this"))).catch(toastError)}
                  >
                    {t("Ignore")}
                  </Button>
                )}
              </>
            }
          >
            <div className="flex items-center gap-1.5 font-semibold">
              {getLocale() === "en" ? meta.title.replace(/s$/, "") : t(meta.title)}
              {text === t(meta.description) && <InfoTip>{text}</InfoTip>}
            </div>
            {text !== t(meta.description) && <div className="text-fg2">{text}</div>}
          </Banner>
        );
      })}
    </>
  );
}

function useNow(ms = 30_000) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t_ = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t_);
  }, [ms]);
  return now;
}

function SharedLinks({ item }: { item: Item }) {
  const now = useNow();
  const noShare = useNeedsServer("share");
  const live = (item.shares ?? []).filter((s) => s.key && s.expiresAt > now);
  if (!item.shares?.length) return null;
  const history = () => ui.set({ shareHistoryId: item.id });
  if (!live.length)
    return (
      <button className="mt-4 px-1 text-[13px] text-link hover:underline" onClick={history}>
        {t("Sharing History…")}
      </button>
    );
  return (
    <Card title={t("Shared links")}>
      {live.map((s) => (
        <div key={s.id} className="flex items-center gap-3 px-4 py-2.5 text-[13px]">
          <Link2 size={15} className="text-fg2" />
          <div className="min-w-0 flex-1">
            <div>
              {s.emails.length ? t("Shared with {names}", { names: s.emails.join(", ") }) : t("Anyone with the link")}
              {s.oneTime ? ` · ${t("one view")}` : ""}
            </div>
            <div className="text-[12px] text-fg2">{t("Expires {toLocaleString}", { toLocaleString: new Date(s.expiresAt).toLocaleString(uiLocale(), { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) })}</div>
          </div>
          <button className="rounded-md px-2 py-1 font-medium text-link hover:bg-hover" onClick={() => copyText(shareUrl(s), t("Link copied"))}>
            {t("Copy")}
          </button>
          <button disabled={!!noShare} title={noShare ?? undefined} className="rounded-md px-2 py-1 font-medium text-danger hover:bg-hover disabled:cursor-not-allowed disabled:opacity-50" onClick={() => revokeShare(item, s.id).then(() => toast(t("Link deleted"))).catch(toastError)}>
            {t("Delete")}
          </button>
        </div>
      ))}
      <button className="w-full px-4 py-2.5 text-left text-[13px] font-medium text-link hover:bg-hover/60" onClick={history}>
        {t("Sharing History…")}
      </button>
    </Card>
  );
}

/** An ssh:// address. The desktop app opens it in a terminal from its own settings window, not from this page. */
function ServerRow({ website: w }: { website: Website }) {
  const a = parseSshAddress(w.url);
  const desktop = desktopBridge();
  const command = a && `ssh ${a.port ? `-p ${a.port} ` : ""}${a.user ? `${a.user}@` : ""}${a.host}`;
  const linkCls = "flex items-center gap-1 rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover";
  return (
    <FieldShell
      label={templateText(w.label || "server")}
      onCopy={() => copyText(command ?? w.url, command ? t("ssh command copied") : t("Copied"))}
      actions={
        a &&
        (desktop?.openDesktopSettings ? (
          <button className={linkCls} onClick={() => desktop.openDesktopSettings?.()}>
            <ExternalLink size={13} /> {t("Desktop Settings")}
          </button>
        ) : (
          !desktop && (
            <a className={linkCls} href={formatSshAddress(a)}>
              <ExternalLink size={13} /> {t("Open")}
            </a>
          )
        ))
      }
    >
      <span className="break-all">{w.url}</span>
    </FieldShell>
  );
}

/** The fields of a template that are still empty, which items don't show. */
function TemplateFields({ item }: { item: Item }) {
  return item.sections.map((s) => {
    const empty = s.fields.filter((f) => isEmptyField(f) && !(item.category === "ENVIRONMENT" && isVariableField(f)));
    if (!empty.length) return null;
    return (
      <Card key={s.id} title={s.title ? templateText(s.title) : undefined}>
        <ul data-template-fields className="flex flex-wrap gap-1.5 px-4 py-3">
          {empty.map((f) => (
            <li key={f.id} className="rounded-md px-2 py-0.5 text-[12.5px] text-fg2 ring-1 ring-line-strong">
              {templateText(f.label) || t("Untitled")}
            </li>
          ))}
        </ul>
      </Card>
    );
  });
}

function ItemView({ item }: { item: Item }) {
  const vault = useVault((s) => s.vaults.find((v) => v.id === item.vaultId));
  const waiting = useVault((s) => !!s.unsynced[item.id]);
  const noDelete = useNeedsServer("deletePermanently");
  const editable = canEdit(item.vaultId);
  const visible = withoutRelatedFields(item.sections); // related items have their own card
  const main = visible[0];
  const mainFields = main?.fields.filter((f) => !isEmptyField(f)) ?? [];
  const websites = item.websites.filter((w) => w.url);
  const sections = visible.slice(1).map((s) => ({ ...s, fields: s.fields.filter((f) => !isEmptyField(f)) })).filter((s) => s.fields.length);
  const canHistory = can(item.vaultId, "view_item_history");
  // an environment's variables have their own view; only what isn't one is left for the cards below
  const environment = item.category === "ENVIRONMENT";
  const others = environment ? visible.flatMap((s) => s.fields.filter((f) => !isVariableField(f) && !isEmptyField(f))) : [];
  useEffect(() => {
    reportUsage(item, "open");
    // "recently opened" on this device: not every item passed while moving through the list
    const timer = setTimeout(() => noteUse(item), 800);
    return () => clearTimeout(timer);
  }, [item.id]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="mx-auto w-full max-w-[680px] px-5 pb-16 pt-4 sm:px-8">
      {item.trashedAt && (
        <Banner
          tone="danger"
          icon={<Trash2 size={17} />}
          actions={
            <>
              <Button size="sm" disabled={!can(item.vaultId, "delete_items")} title={can(item.vaultId, "delete_items") ? undefined : needs("delete_items")} onClick={() => restoreItems([item.id]).then(() => toast(t("Restored"))).catch(toastError)}>
                {t("Restore")}
              </Button>
              <Button size="sm" variant="danger" disabled={!can(item.vaultId, "delete_items") || !!noDelete} title={noDelete ?? undefined} onClick={() => confirmDeleteForever([item.id])}>
                {t("Delete Permanently")}
              </Button>
            </>
          }
        >
          <div className="font-semibold">{t("This item is in Recently Deleted")}</div>
          <div className="text-fg2">{t("It will be permanently deleted {toLocaleDateString}.", { toLocaleDateString: new Date(item.trashedAt + 30 * 864e5).toLocaleDateString(uiLocale(), { month: "long", day: "numeric" }) })}</div>
        </Banner>
      )}
      {item.archivedAt && !item.trashedAt && (
        <Banner tone="info" icon={<Archive size={17} />} actions={<Button size="sm" disabled={!can(item.vaultId, "archive_items")} title={can(item.vaultId, "archive_items") ? undefined : needs("archive_items")} onClick={() => restoreItems([item.id]).then(() => toast(t("Restored"))).catch(toastError)}>{t("Restore")}</Button>}>
          <div className="font-semibold">{t("This item is archived")}</div>
          <div className="text-fg2">{t("Archived items don't appear in All Items or search suggestions.")}</div>
        </Banner>
      )}
      {item.template && !item.trashedAt && (
        <Banner tone="info" icon={<LayoutTemplate size={17} />} actions={<Button size="sm" variant="primary" onClick={() => ui.openFromTemplate(item)}>{t("New Item from Template")}</Button>}>
          <div className="font-semibold">{t("This is a template")}</div>
          <div className="text-fg2">{t("New items made from it start with these fields and anything filled in here.")}</div>
        </Banner>
      )}
      <WatchtowerBanners item={item} />

      <div className="flex items-center gap-4">
        <CategoryIcon category={item.category} size={60} url={primaryUrl(item)} title={item.title} />
        <div className="min-w-0 flex-1">
          <div className="group/title flex items-start gap-1">
            <h1 className="min-w-0 break-words text-[24px] font-bold leading-tight select-text">{item.title || t("Untitled")}</h1>
            {item.title && (
              <IconButton label={t("Copy title")} size={28} className="text-fg3 opacity-0 transition-opacity group-hover/title:opacity-100 focus-visible:opacity-100" onClick={() => copyText(item.title, t("Title copied"))}>
                <Copy size={14} />
              </IconButton>
            )}
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-2">
            {vault && (
              <button
                onClick={() => navigate({ view: { kind: "vault", id: vault.id } })}
                className="inline-flex items-center gap-1.5 rounded-full bg-card px-2 py-0.5 text-[12.5px] text-fg2 ring-1 ring-line hover:text-fg"
              >
                <VaultIcon icon={vault.icon} color={vault.color} size={14} /> {vault.name}
              </button>
            )}
            <span className="text-[12.5px] text-fg3">{categoryName(CATEGORY_MAP[item.category])}</span>
            {waiting && (
              <span title={t("Saved on this device. It syncs when OpenPassword can reach the server.")} className="inline-flex items-center gap-1 text-[12.5px] text-fg3">
                <CloudUpload size={13} aria-hidden /> {t("Waiting to sync")}
              </span>
            )}
          </div>
        </div>
        {!item.template && <IconButton
          label={item.favorite ? t("Remove from Favorites") : t("Add to Favorites")}
          disabled={!editable || !!item.trashedAt}
          onClick={() => setFavorite([item.id], !item.favorite).catch(toastError)}
        >
          <Star key={item.favorite ? "on" : "off"} className={item.favorite ? "animate-star" : undefined} size={18} fill={item.favorite ? "#f76b15" : "none"} color={item.favorite ? "#f76b15" : "currentColor"} />
        </IconButton>}
      </div>

      {environment && <EnvironmentVariables key={item.id} item={item} />}
      {others.length > 0 && (
        <Card>
          {others.map((f) => (
            <FieldView key={f.id} field={f} item={item} />
          ))}
        </Card>
      )}

      {!environment && mainFields.length > 0 && (
        <Card>
          {mainFields.map((f) => (
            <FieldView key={f.id} field={f} item={item} />
          ))}
        </Card>
      )}

      {websites.length > 0 && (
        <Card>
          {websites.map((w) => (/^ssh:/i.test(w.url) ? <ServerRow key={w.id} website={w} /> : (
            <FieldShell
              key={w.id}
              label={templateText(w.label || "website")}
              onCopy={() => copyText(w.url, t("Website copied"))}
              actions={
                <a href={normalizeUrl(w.url)} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover">
                  <ExternalLink size={13} /> {" "}{t("Open")}
                </a>
              }
            >
              <a href={normalizeUrl(w.url)} target="_blank" rel="noopener noreferrer" className="break-all text-link hover:underline">
                {w.url}
              </a>
              {w.autofill !== "default" && <span className="ml-2 text-[11.5px] text-fg3">{w.autofill === "exact" ? t("exact domain only") : t("never autofill")}</span>}
            </FieldShell>
          )))}
        </Card>
      )}

      {!!item.locations?.length && (
        <Card>
          <PlacesView places={item.locations} />
        </Card>
      )}

      {!environment && sections.map((s) => (
        <Card key={s.id} title={s.title ? templateText(s.title) : undefined}>
          {s.fields.map((f) => (
            <FieldView key={f.id} field={f} item={item} />
          ))}
        </Card>
      ))}

      {item.template && <TemplateFields item={item} />}

      {item.notes && (
        <Card>
          <div className="px-4 py-2.5">
            <div className="text-[12px] text-fg2">{t("notes")}</div>
            <div className="mt-1">
              <Markdown text={item.notes} />
            </div>
          </div>
        </Card>
      )}

      {item.tags.length > 0 && (
        <section className="mt-4 px-1">
          <div className="mb-1.5 text-[12px] text-fg2">{t("tags")}</div>
          <div className="flex flex-wrap gap-1.5">
            {item.tags.map((t_) => (
              <button
                key={t_}
                onClick={() => navigate({ view: { kind: "tag", path: t_ } })}
                className="rounded-full bg-card px-2.5 py-0.5 text-[12.5px] ring-1 ring-line hover:bg-hover"
              >
                {t_}
              </button>
            ))}
          </div>
        </section>
      )}

      {!item.template && <RelatedItemsCard item={item} />}

      <SharedLinks item={item} />

      <footer className="mt-8 space-y-0.5 text-center text-[12px] text-fg3">
        <div>
          {t("last edited {date}", { date: fmt(item.updatedAt) })}
        </div>
        <div>{t("created {date}", { date: fmt(item.createdAt) })}</div>
        {item.history.length > 0 && canHistory && (
          <button className="mt-1 text-link hover:underline" onClick={() => ui.set({ historyItemId: item.id })}>
            {t("View Item History ({count})", { count: item.history.length })}
          </button>
        )}
      </footer>
    </div>
  );
}

function MultiSelect({ ids }: { ids: string[] }) {
  const items = useVault(useShallow((s) => ids.map((id) => s.items[id]).filter(Boolean)));
  const noDelete = useNeedsServer("deletePermanently");
  const noMove = useNeedsServer("move");
  if (!items.length) return null;
  const first = items[0];
  const anyTrashed = items.some((i) => i.trashedAt);
  const allFav = items.every((i) => i.favorite);
  const canDelete = canAll(items, "delete_items");
  const canArchive = canAll(items, "archive_items");
  const canFav = canAll(items, "edit_items");
  const canMoveOrCopy = canAll(items, "delete_items") || canAll(items, "copy_and_share_items");
  return (
    <div className="flex h-full flex-col items-center justify-center px-6 text-center">
      <div className="relative mb-6 h-20 w-28">
        {items.slice(0, 3).map((i, n) => (
          <div key={i.id} className="absolute" style={{ left: 24 + n * 14, top: n * 6, transform: `rotate(${(n - 1) * 8}deg)` }}>
            <CategoryIcon category={i.category} size={52} url={primaryUrl(i)} title={i.title} />
          </div>
        ))}
      </div>
      <h2 className="text-[20px] font-semibold">{t("{count} items selected", { count: items.length })}</h2>
      <div className="mt-6 flex flex-wrap justify-center gap-2">
        {anyTrashed ? (
          <>
            <Button icon={<RotateCcw size={14} />} disabled={!canDelete} onClick={() => restoreItems(ids).then(() => ui.set({ selection: [] })).catch(toastError)}>
              {t("Restore")}
            </Button>
            <Button variant="danger" icon={<Trash2 size={14} />} disabled={!canDelete || !!noDelete} title={noDelete ?? undefined} onClick={() => confirmDeleteForever(ids).then(() => ui.set({ selection: [] }))}>
              {t("Delete Permanently")}
            </Button>
          </>
        ) : (
          <>
            <Button icon={<Star size={14} />} disabled={!canFav} onClick={() => setFavorite(ids, !allFav).catch(toastError)}>
              {allFav ? t("Unfavorite") : t("Favorite")}
            </Button>
            <Button icon={<FolderInput size={14} />} disabled={!canMoveOrCopy || !!noMove} title={noMove ?? undefined} onClick={() => ui.set({ moveIds: ids })}>
              {t("Move or Copy…")}
            </Button>
            <Button icon={<Archive size={14} />} disabled={!canArchive} onClick={() => archiveItems(ids).then(() => (ui.set({ selection: [] }), toast(t("Archived {count} items", { count: ids.length })))).catch(toastError)}>
              {t("Archive")}
            </Button>
            <Button variant="danger" icon={<Trash2 size={14} />} disabled={!canDelete} onClick={() => confirmTrash(ids).then(() => ui.set({ selection: [] }))}>
              {t("Delete")}
            </Button>
          </>
        )}
      </div>
      <button className="mt-4 text-[13px] text-link hover:underline" onClick={() => ui.set({ selection: [] })}>
        <X size={12} className="mr-1 inline" />
        {t("Clear selection")}
      </button>
      <span className="sr-only">{first.title}</span>
    </div>
  );
}

export function ItemDetail() {
  const route = useRoute();
  const selection = useUI((s) => s.selection);
  const editingId = useUI((s) => s.editingId);
  const item = useVault((s) => (route.itemId ? s.items[route.itemId] : undefined));
  const editable = item ? canEdit(item.vaultId) : false;
  const toolbar = useMemo(() => {
    if (!item) return null;
    return (
      <div className="no-print flex h-[46px] shrink-0 items-center gap-1.5 px-3">
        <span className="contents md:hidden">
          <IconButton label={t("Back")} onClick={() => ui.set({ mobilePane: "list" })}>
            <ArrowLeft size={18} />
          </IconButton>
        </span>
        <div className="flex-1" />
        {!item.trashedAt && (
          <>
            {canShareLinks(item.vaultId) && !item.template && (
              <IconButton label={t("Share")} onClick={() => ui.set({ shareItemId: item.id })}>
                <Share2 size={17} />
              </IconButton>
            )}
            {editable && !item.archivedAt && (
              <Button onClick={() => ui.set({ editingId: item.id })} className="min-w-[64px]">
                {t("Edit")}
              </Button>
            )}
          </>
        )}
        <Menu
          align="end"
          width={240}
          trigger={(
            <IconButton label={t("More actions")}>
              <MoreHorizontal size={18} />
            </IconButton>
          )}
          entries={() => [
            ...itemMenu(item),
            "separator",
            { label: t("View Item History"), disabled: !item.history.length || !can(item.vaultId, "view_item_history"), onSelect: () => ui.set({ historyItemId: item.id }) },
            {
              label: t("Print"),
              disabled: !can(item.vaultId, "print_items"),
              onSelect: () => {
                reportUsage(item, "print");
                window.print();
              },
            },
          ]}
        />
      </div>
    );
  }, [item, editable]);

  if (selection.length > 1) return <MultiSelect ids={selection} />;
  if (!item) {
    return (
      <div className="flex h-full flex-col items-center justify-center text-fg3 opacity-60">
        {route.itemId ? (
          <div className="flex flex-col items-center gap-2 text-[14px]">
            <AlertTriangle size={22} />
            {t("This item isn't available. It may have been deleted or moved.")}
          </div>
        ) : (
          <EmptyVaultArt size={300} />
        )}
      </div>
    );
  }
  if (editingId === item.id) return <ItemEditor key={item.id} item={item} mode="edit" />;
  return (
    <div className="flex h-full flex-col">
      {toolbar}
      <div className="print-only-detail min-h-0 flex-1 overflow-y-auto">
        <ItemView item={item} />
      </div>
    </div>
  );
}
