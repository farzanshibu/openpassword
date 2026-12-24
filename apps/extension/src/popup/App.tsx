import { activeTemplates, isTemplate, matchesQuery, vaultCan, type CategoryId, type Item } from "@openpassword/core";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { templateDraft, type ItemDraft } from "../shared/itemdraft.ts";
import { send, type AccountSummary, type FormsFound, type ItemAction, type PublicState, type SocialEntry, type VaultSummary } from "../shared/messages.ts";
import { SignIn, TwoFactor, Unlock } from "./auth.tsx";
import { AccountMenu } from "./accounts.tsx";
import { ApproveDevice, DeviceLink, usePendingDevices } from "./sso.tsx";
import { CategoryPicker, DraftBar, ItemEditor, allTags, editDraft, newDraft } from "./editor.tsx";
import { Generator } from "./generator.tsx";
import { saveVaultOf } from "../shared/vaultrules.ts";
import { LargeTypeHost, ShortcutsHelp } from "./overlays.tsx";
import { Settings } from "./settings.tsx";
import { Icon, Logo, OfflineBar, Spinner, Toaster, toast, useCopy } from "./ui.tsx";
import { ItemDetail, ItemList, copyable, opensAndFills, scopeItems, useSuggestions, validScope, type ActiveTab, type Scope } from "./vault.tsx";
import { t } from "@openpassword/core/i18n/index";

const params = new URLSearchParams(location.search);
const standalone = params.has("standalone");
/** the item whose editing goes on in this window, which stays open (the popup doesn't) */
const editorWindow = params.get("editor");
/** how many recently opened items show under the search field */
const RECENTS = 5;

/** The page the popup acts on (the active tab of the browser window behind the popup). */
async function activeTab(): Promise<ActiveTab | null> {
  const forced = Number(params.get("tab"));
  if (forced) {
    const found = await chrome.tabs.get(forced).catch(() => null);
    return found?.id ? { id: found.id, url: found.url ?? "" } : null;
  }
  let tabs: chrome.tabs.Tab[];
  if (standalone) {
    const win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] }).catch(() => null);
    tabs = win?.id ? await chrome.tabs.query({ active: true, windowId: win.id }) : [];
  } else tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const first = tabs[0];
  return first?.id ? { id: first.id, url: first.url ?? "" } : null;
}

type Tab = "items" | "generator" | "settings";

export function App() {
  const [state, setState] = useState<PublicState | null>(null);
  const [mfa, setMfa] = useState(false);
  const [loaded, setData] = useState<{ items: Item[]; vaults: VaultSummary[]; serverUrl: string } | null>(null);
  /** show only this account's items (null: every unlocked account's) */
  const [only, setOnly] = useState<string | null>(null);
  const data = useMemo(() => {
    if (!loaded) return null;
    // templates only show when making a new item: not in lists, search, tags or suggestions
    const all = { ...loaded, items: loaded.items.filter((i) => !isTemplate(i)), templates: activeTemplates(loaded.items) };
    if (!only || !loaded.vaults.some((v) => v.accountId === only)) return all;
    const vaults = loaded.vaults.filter((v) => v.accountId === only);
    const here = (i: Item) => vaults.some((v) => v.id === i.vaultId);
    return { ...all, vaults, items: all.items.filter(here), templates: all.templates.filter(here) };
  }, [loaded, only]);
  /** the sign-in form for another account, or a locked account to unlock while others are open */
  const [adding, setAdding] = useState(false);
  const [unlocking, setUnlocking] = useState<PublicState | null>(null);
  const [tab, setTab] = useState<ActiveTab | null>(null);
  const [view, setView] = useState<Tab>("items");
  const [itemId, setItemId] = useState<string | null>(null);
  const [scope, setScope] = useState<Scope>("suggestions");
  /** a small window (the popup opened as its own window) shows the list or the detail, not both */
  const [narrow, setNarrow] = useState(() => innerWidth < 560);
  useEffect(() => {
    const on = () => setNarrow(innerWidth < 560);
    addEventListener("resize", on);
    return () => removeEventListener("resize", on);
  }, []);
  const [query, setQuery] = useState("");
  const copy = useCopy();
  /** what the keyboard acts on: the item shown on the right, and the list on the left */
  const keys = useRef<{ item?: Item; list: Item[]; fillsHere: boolean }>({ list: [], fillsHere: false });
  const [menu, setMenu] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [forms, setForms] = useState<FormsFound | null>(null);
  const [social, setSocial] = useState<SocialEntry[]>([]);
  /** the inline menu on the tab's site (null: not a website) */
  const [menuHidden, setMenuHidden] = useState<{ host: string | null; hidden: boolean } | null>(null);
  /** Firefox and Safari let people withhold website access: without it nothing can be filled or saved */
  const [siteAccess, setSiteAccess] = useState(true);
  const searchRef = useRef<HTMLInputElement>(null);
  /** a single sign-on or Duo tab is open: a page that stays open follows along */
  const [following, setFollowing] = useState(false);
  const [approving, setApproving] = useState<string | null>(params.get("approve"));
  /** what's being edited (or "pick": choosing the category of a new item), and drafts left behind when the popup closed */
  const [editing, setEditing] = useState<ItemDraft | "pick" | null>(null);
  const [leftDrafts, setLeftDrafts] = useState<ItemDraft[]>([]);
  const [help, setHelp] = useState(false);
  /** ids of items opened last; the list only changes when the search field gets the focus, never under the pointer */
  const recent = useRef<string[]>([]);
  const [recents, setRecents] = useState<string[]>([]);
  const actions = useRef<{ create: () => void; edit: () => void } | null>(null);

  const loadItems = useCallback(async () => setData(await send("items")), []);

  const loadDrafts = useCallback(async () => {
    const { drafts } = await send("drafts", { op: "list" }).catch(() => ({ drafts: [] as ItemDraft[] }));
    setLeftDrafts(drafts);
    return drafts;
  }, []);

  const refresh = useCallback(async () => {
    const s = await send("state");
    setState(s);
    setMfa(s.mfaPending);
    if (s.phase === "unlocked") {
      await loadItems();
      setSyncing(true);
      // pull the latest changes in the background
      send("sync")
        .then(async (s2) => {
          setState(s2);
          if (s2.phase === "unlocked") await loadItems();
          else setData(null);
        })
        .catch(() => {})
        .finally(() => setSyncing(false));
    } else setData(null);
  }, [loadItems]);

  // locked (by the clock, or in another window): what's shown here goes too
  useEffect(() => {
    const on = (m: { target?: string; type?: string; accountId?: string; last?: boolean }) => {
      if (m?.target !== "popup" || m.type !== "locked") return;
      setEditing((e) => (m.last || (e && e !== "pick" && e.accountId === m.accountId) ? null : e));
      setLeftDrafts([]);
      setItemId(null);
      void refresh().catch(() => {});
    };
    chrome.runtime.onMessage.addListener(on);
    return () => chrome.runtime.onMessage.removeListener(on);
  }, [refresh]);

  const isUnlocked = state?.phase === "unlocked" && !!data;
  useEffect(() => {
    if (!isUnlocked) return;
    void loadDrafts().then((drafts) => {
      const mine = drafts.find((d) => d.item.id === editorWindow);
      if (mine) setEditing(mine);
    });
    send("recentItems", {}).then(({ ids }) => {
      recent.current = ids;
      if (document.activeElement === searchRef.current) setRecents(ids);
    }, () => {});
  }, [isUnlocked, loadDrafts]);

  useEffect(() => {
    if (standalone) document.body.classList.add("standalone");
    // the background may still be starting (a stopped service worker / event page): retry a few times
    void (async () => {
      for (let i = 0; i < 6; i++) {
        try {
          return await refresh();
        } catch {
          await new Promise((r) => setTimeout(r, 250 * (i + 1)));
        }
      }
      setState(null);
    })();
    void activeTab().then(setTab);
  }, [refresh]);

  useEffect(() => {
    void chrome.permissions
      ?.contains({ origins: ["<all_urls>"] })
      .then(setSiteAccess)
      .catch(() => {});
  }, []);
  const askSiteAccess = async () => {
    try {
      setSiteAccess(await chrome.permissions.request({ origins: ["<all_urls>"] }));
    } catch {
      toast(t("Allow OpenPassword on websites in your browser's extension settings"));
    }
  };

  const duoWaiting = !!state?.mfa?.duoWaiting;
  useEffect(() => {
    if ((!following && !duoWaiting) || (state?.phase === "unlocked" && !adding && !unlocking)) return;
    const open = (s: PublicState) => s.accounts.filter((a) => a.phase === "unlocked").length;
    const before = state ? open(state) : 0;
    const timer = setInterval(async () => {
      const s = await send("state").catch(() => null);
      if (!s) return;
      if (s.phase === "unlocked" && open(s) > before) {
        setFollowing(false);
        setMfa(false);
        setAdding(false);
        setUnlocking(null);
        await refresh();
      } else {
        setState(s);
        setMfa(s.mfaPending);
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [following, duoWaiting, state?.phase, adding, unlocking, refresh]);

  // card / address forms on the page: their items are suggested with a Fill button
  const unlocked = state?.phase === "unlocked";
  const { suggestions, sorted } = useSuggestions(data?.items ?? [], tab, forms);
  // the wide layout is for the unlocked vault; sign-in screens keep the narrow popup
  useEffect(() => {
    document.body.classList.toggle("wide", !!unlocked && !narrow);
    return () => document.body.classList.remove("wide");
  }, [unlocked, narrow]);
  const pending = usePendingDevices(!!state?.accounts.some((a) => a.sso && a.phase === "unlocked"));
  useEffect(() => {
    if (!unlocked || !tab || !/^https?:/i.test(tab.url)) return;
    send("detectForms", { tabId: tab.id }).then(setForms, () => setForms(null));
    send("socialFor", { tabId: tab.id }).then((r) => setSocial(r.entries), () => setSocial([]));
    send("inlineMenuHidden", { tabId: tab.id }).then(setMenuHidden, () => setMenuHidden(null));
  }, [unlocked, tab, data]);

  const signInWith = async (itemId: string, fieldId: string) => {
    if (!tab) return;
    try {
      const r = await send("socialSignIn", { tabId: tab.id, itemId, fieldId });
      if (r.clicked) window.close();
      else toast(t("Use the site's sign-in button — OpenPassword showed a reminder on the page"));
    } catch (e) {
      toast(e instanceof Error ? e.message : t("Couldn't sign in"));
    }
  };

  const saveLogin = async () => {
    if (!tab) return;
    setMenu(false);
    try {
      const r = await send("saveLoginFromTab", { tabId: tab.id });
      await loadItems();
      setItemId(r.itemId);
      toast(r.updated ? t("Updated “{title}”", { title: r.title }) : t("Saved “{title}”", { title: r.title }));
    } catch (e) {
      toast(e instanceof Error ? e.message : t("Couldn't save"));
    }
  };

  const toggleInlineMenu = async () => {
    if (!tab || !menuHidden?.host) return;
    setMenu(false);
    try {
      const r = await send("setInlineMenuHidden", { tabId: tab.id, hidden: !menuHidden.hidden });
      setMenuHidden(r);
      toast(r.hidden ? t("OpenPassword is hidden on {host}", { host: r.host ?? "" }) : t("OpenPassword is shown on {host}", { host: r.host ?? "" }));
    } catch (e) {
      toast(e instanceof Error ? e.message : t("Couldn't change that"));
    }
  };

  const afterAuth = async (needsMfa: boolean) => {
    if (needsMfa) {
      setState(await send("state")); // which second factors it takes
      return setMfa(true);
    }
    setMfa(false);
    setAdding(false);
    setUnlocking(null);
    if (standalone && !editorWindow && (await send("state")).phase === "unlocked") return window.close();
    await refresh();
  };

  /** the account an item is in */
  const accountOf = (item: Item | undefined) => data?.vaults.find((v) => v.id === item?.vaultId)?.accountId;

  /** the person chose the item: remembered for "Recently opened" */
  const openItem = (id: string) => {
    setItemId(id);
    send("recentItems", { opened: id, accountId: accountOf(data?.items.find((i) => i.id === id)) }).then(({ ids }) => (recent.current = ids), () => {});
  };

  const itemAction = async (item: Item, action: ItemAction) => {
    try {
      await send("itemAction", { itemId: item.id, action, accountId: accountOf(item) });
      await loadItems();
      if (action === "restore") return openItem(item.id);
      const undo = { label: t("Undo"), run: () => void itemAction(item, "restore") };
      if (action === "archive" || action === "trash") setItemId(null);
      if (action === "archive") toast(t("Archived “{title}”", { title: item.title }), undo);
      if (action === "trash") toast(t("Moved “{title}” to Recently Deleted", { title: item.title }), vaultCan(data?.vaults.find((v) => v.id === item.vaultId), "delete_items") ? undo : undefined);
    } catch (e) {
      toast(e instanceof Error ? e.message : t("Couldn't change that"));
    }
  };

  const fill = async (id: string) => {
    if (!tab) return;
    try {
      const r = await send("fillTab", { tabId: tab.id, itemId: id });
      if (r.filled) window.close();
      else {
        const cat = data?.items.find((i) => i.id === id)?.category;
        toast(cat === "CREDIT_CARD" ? t("No card fields found on this page") : cat === "IDENTITY" ? t("No address fields found on this page") : t("No login fields found on this page"));
      }
    } catch (e) {
      toast(e instanceof Error ? e.message : t("Couldn't fill"));
    }
  };

  const openAndFill = async (id: string) => {
    try {
      await send("openAndFill", { itemId: id });
      window.close();
    } catch (e) {
      toast(e instanceof Error ? e.message : t("Couldn't fill"));
    }
  };

  /** in the search field: ↑ ↓ move through the list, Enter fills the item (or opens its website and fills it there) */
  const onSearchKey = (e: React.KeyboardEvent) => {
    const { item: at, list, fillsHere } = keys.current;
    if (e.key === "Escape" && query) {
      e.preventDefault();
      setQuery("");
    } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && list.length) {
      e.preventDefault();
      const i = list.findIndex((x) => x.id === at?.id);
      const n = list.length;
      setItemId(list[i < 0 ? 0 : (i + (e.key === "ArrowDown" ? 1 : n - 1)) % n].id);
    } else if (e.key === "Enter" && at && !narrow && !e.nativeEvent.isComposing) {
      e.preventDefault();
      if (fillsHere) void fill(at.id);
      else if (opensAndFills(at)) void openAndFill(at.id);
    }
  };

  /** ⌘C / Ctrl+C copies the username, with Shift the password (unless text is selected) */
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.key.toLowerCase() !== "c" || view !== "items") return;
      const at = keys.current.item;
      const box = document.activeElement;
      const selected = String(getSelection() ?? "") || (box instanceof HTMLInputElement && box.selectionStart !== box.selectionEnd);
      if (!at || (selected && !e.shiftKey)) return;
      const what = e.shiftKey ? "password" : "username";
      const value = copyable(at, data?.vaults.find((v) => v.id === at.vaultId), what);
      if (!value) return;
      e.preventDefault();
      void copy(value, what === "password" ? t("Password copied") : t("Username copied"));
      void send("usage", { itemId: at.id, action: "copy", field: what }).catch(() => {});
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [view, data, copy]);

  /** ⌘N new item, ⌘E edit, ⌘G generator (Ctrl elsewhere) */
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || !actions.current) return;
      const key = e.key.toLowerCase();
      const run = key === "n" ? actions.current.create : key === "e" ? actions.current.edit : key === "g" ? () => setView("generator") : null;
      if (!run) return;
      e.preventDefault();
      run();
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, []);

  if (!state)
    return (
      <div className="app" style={{ display: "grid", placeItems: "center" }}>
        <Logo size={44} />
      </div>
    );

  if (state.ssoWaiting)
    return (
      <div className="app">
        <DeviceLink
          onDone={async () => {
            if (standalone && (await send("state")).phase === "unlocked") return window.close();
            await refresh();
          }}
        />
      </div>
    );

  if (mfa)
    return (
      <div className="app">
        <TwoFactor
          mfa={state.mfa}
          onDuo={() => void send("state").then(setState)}
          onDone={() => afterAuth(false)}
          onCancel={async () => {
            await send("cancelMfa");
            setMfa(false);
          }}
        />
      </div>
    );

  /** an account that's locked (or needs a new sign-in) was chosen */
  const openAccount = async (a: AccountSummary) => {
    setMenu(false);
    const s = await send("selectAccount", { accountId: a.id });
    if (s.phase === "unlocked") {
      setUnlocking(null);
      return refresh();
    }
    setUnlocking(s);
  };
  const addAccount = () => {
    setMenu(false);
    setAdding(true);
  };
  const back = () => {
    setAdding(false);
    setUnlocking(null);
    void refresh();
  };
  if (adding)
    return (
      <div className="app">
        <SignIn state={{ ...state, email: null, lockReason: null }} onDone={afterAuth} onSso={() => setFollowing(true)} onCancel={back} />
      </div>
    );
  if (unlocking)
    return (
      <div className="app">
        {unlocking.phase === "setup" ? (
          <SignIn state={unlocking} onDone={afterAuth} onSso={() => setFollowing(true)} onCancel={back} />
        ) : (
          <Unlock key={unlocking.accountId} state={unlocking} onDone={afterAuth} onSso={() => setFollowing(true)} onPick={(a) => void openAccount(a)} onAdd={addAccount} onBack={state.phase === "unlocked" ? back : undefined} />
        )}
      </div>
    );

  if (state.phase === "setup")
    return (
      <div className="app">
        <SignIn state={state} onDone={afterAuth} onSso={() => setFollowing(true)} />
      </div>
    );

  if (state.phase === "locked")
    return (
      <div className="app">
        <Unlock state={state} onDone={afterAuth} onSso={() => setFollowing(true)} onPick={(a) => void openAccount(a)} onAdd={addAccount} />
      </div>
    );

  const approvingDevice = pending.devices.find((d) => d.id === approving);
  if (approvingDevice)
    return (
      <div className="app">
        <ApproveDevice device={approvingDevice} onClose={() => (setApproving(null), pending.load())} />
        <Toaster />
      </div>
    );
  /** the popup closes as soon as another window gets focus, so the code is shown in a window of its own */
  const approve = async (id: string) => {
    if (standalone) return setApproving(id);
    await chrome.windows.create({ url: chrome.runtime.getURL(`popup.html?standalone=1&approve=${encodeURIComponent(id)}`), type: "popup", width: 400, height: 620, focused: true });
    window.close();
  };

  // wide: the first suggestion (or the first item, or the first search result) is open on the right, like a person would expect
  const vaultName = (id: string) => data?.vaults.find((v) => v.id === id)?.name;
  const found = query.trim() ? sorted.filter((i) => matchesQuery(i, query, vaultName)) : [];
  const defaultId = narrow ? null : query.trim() ? (found[0]?.id ?? null) : (suggestions[0]?.id ?? sorted[0]?.id ?? null);
  const shownId = view === "items" ? (itemId && (narrow || !query.trim() || found.some((i) => i.id === itemId)) ? itemId : defaultId) : null;
  const item = shownId ? data?.items.find((i) => i.id === shownId) : undefined;
  const vaults = data?.vaults ?? [];
  const scopeNow = validScope(scope, { hasSuggestions: suggestions.length > 0 || social.length > 0, hasFavorites: sorted.some((i) => i.favorite), vaults, tags: allTags(sorted) });
  const scoped = scopeItems(scopeNow, suggestions, sorted);
  const recentItems = scopeNow === "suggestions" || scopeNow === "all" ? recents.map((id) => sorted.find((i) => i.id === id)).filter((i): i is Item => !!i && (scopeNow === "all" || !suggestions.includes(i))).slice(0, RECENTS) : [];
  keys.current = {
    item,
    // in the order they're listed, each once
    list: query.trim() ? found : scopeNow === "all" ? [...recentItems, ...scoped.filter((i) => !recentItems.includes(i))] : [...scoped, ...recentItems],
    fillsHere: !!item && suggestions.some((i) => i.id === item.id),
  };
  const lock = async () => {
    await send("lock");
    setData(null);
    setItemId(null);
    await refresh();
  };
  const reconnect = async () => {
    await send("reconnect");
    setData(null);
    setItemId(null);
    await refresh();
  };
  const offlineBar = (
    <>
      <OfflineBar state={state} onReconnect={reconnect} />
      {pending.devices.map((d) => (
        <div className="offline-bar pending-device" role="status" key={d.id}>
          <Icon name="globe" size={14} />
          <div className="txt">
            <strong>{t("New sign-in request")}</strong> {t("from {device}", { device: d.name })}
            {d.ip ? ` (IP ${d.ip})` : ""}.{" "}
            <button className="linkbtn" onClick={() => void approve(d.id)}>
              {t("Approve…")}
            </button>
          </div>
        </div>
      ))}
      {!siteAccess && (
        <div className="offline-bar" role="status">
          <Icon name="globe" size={14} />
          <div className="txt">
            <strong>{t("OpenPassword can't see websites yet.")}</strong> {t("Allow it on all websites to fill and save logins, cards and addresses.")}{" "}
            <button className="linkbtn" onClick={askSiteAccess}>
              {t("Allow")}
            </button>
          </div>
        </div>
      )}
    </>
  );

  const website = !!tab && /^https?:/i.test(tab.url);
  /** offline nothing can be saved: say so before anything is typed */
  const isOffline = (accountId: string | undefined) => state.accounts.find((a) => a.id === accountId)?.offline ?? state.offline;
  const canChange = (accountId: string | undefined) => {
    const offline = isOffline(accountId);
    if (offline) toast(`${t("You're offline.")} ${t("Changes can't be saved until OpenPassword reconnects.")}`);
    return !offline;
  };
  const addNew = () => {
    const to = saveVaultOf(vaults, state.settings.defaultVaultId);
    if (to && !canChange(to.accountId)) return;
    if (!to) return toast(t("You can't add items to any of your vaults. Ask someone who manages a vault to let you create items in it."));
    setMenu(false);
    setEditing("pick");
  };
  const startNew = (category: CategoryId) => setEditing(newDraft(category, vaults, state.settings.defaultVaultId, tab));
  const startFrom = (template: Item) => {
    // in the template's own vault when that's allowed, like the web app (and so in its account)
    const own = vaults.find((v) => v.id === template.vaultId && vaultCan(v, "create_items") && canChange(accountOf(template)));
    const vault = own ?? saveVaultOf(vaults, state.settings.defaultVaultId);
    setEditing(vault ? templateDraft(template, vault) : null);
  };
  const edit = (it: Item | undefined) => {
    if (it && vaultCan(vaults.find((v) => v.id === it.vaultId), "edit_items") && canChange(accountOf(it))) setEditing(leftDrafts.find((d) => d.item.id === it.id) ?? editDraft(it, accountOf(it)));
  };
  actions.current = editing ? null : { create: addNew, edit: () => edit(item) };
  if (editing === "pick")
    return (
      <div className="app">
        <CategoryPicker
          items={sorted}
          templates={data?.templates ?? []}
          onPick={startNew}
          onTemplate={startFrom}
          onBack={() => setEditing(null)}
          onSaveLogin={
            website
              ? () => {
                  setEditing(null);
                  void saveLogin();
                }
              : undefined
          }
        />
        <Toaster />
      </div>
    );
  if (editing)
    return (
      <div className="app">
        <ItemEditor
          key={editing.item.id}
          draft={editing}
          items={data?.items ?? []}
          vaults={vaults}
          tab={tab}
          state={state}
          offline={isOffline(editing.accountId)}
          ownWindow={standalone}
          onOwnWindow={async (id) => {
            await chrome.windows.create({ url: chrome.runtime.getURL(`popup.html?standalone=1&editor=${encodeURIComponent(id)}${tab ? `&tab=${tab.id}` : ""}`), type: "popup", width: 480, height: 700, focused: true });
            window.close();
          }}
          onSaved={async (id, title) => {
            if (editorWindow) return window.close();
            await loadItems();
            void loadDrafts();
            setEditing(null);
            setQuery("");
            setView("items");
            openItem(id);
            toast(t("Saved “{title}”", { title }));
          }}
          onClose={() => (editorWindow ? window.close() : (void loadDrafts(), setEditing(null)))}
        />
        <LargeTypeHost />
        <Toaster />
      </div>
    );
  const detail = item && (
    <ItemDetail
      item={item}
      items={data?.items ?? []}
      vault={data?.vaults.find((v) => v.id === item.vaultId)}
      tab={tab}
      serverUrl={vaults.find((v) => v.id === item.vaultId)?.serverUrl ?? state.serverUrl}
      breaches={state.settings.breachChecks && !state.offline}
      onEdit={() => edit(item)}
      onAction={(action) => canChange(accountOf(item)) && void itemAction(item, action)}
      onBack={narrow ? () => setItemId(null) : undefined}
      onFill={() => fill(item.id)}
      onOpenFill={() => void openAndFill(item.id)}
      onSignIn={(fieldId) => void signInWith(item.id, fieldId)}
    />
  );
  const showDetailOnly = narrow && view === "items" && !!itemId && !!item;

  return (
    <div className="app">
      {showDetailOnly ? (
        <>
          {offlineBar}
          {detail}
        </>
      ) : (
        <>
          <div className="header" style={{ position: "relative" }}>
            {view === "items" ? (
              <Logo size={24} />
            ) : (
              <button className="iconbtn" title={t("Back")} aria-label={t("Back")} onClick={() => setView("items")}>
                <Icon name="back" />
              </button>
            )}
            {view === "items" ? (
              <label className="search">
                <Icon name="search" size={14} />
                <input
                  ref={searchRef}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onFocus={() => setRecents(recent.current)}
                  // going from here to the list keeps the recent items: the row under the pointer mustn't move
                  onBlur={(e) => e.relatedTarget && !(e.relatedTarget as HTMLElement).closest(".pane-list") && setRecents([])}
                  placeholder={t("Search OpenPassword")}
                  aria-label={t("Search")}
                  autoFocus
                  onKeyDown={onSearchKey}
                />
                {syncing && <Spinner size={12} />}
              </label>
            ) : (
              <div style={{ flex: 1, fontWeight: 600, fontSize: 14 }}>{view === "generator" ? t("Password Generator") : t("Settings")}</div>
            )}
            {view === "items" && (
              <>
                <button className="iconbtn" title={t("Password Generator")} aria-label={t("Password Generator")} onClick={() => setView("generator")}>
                  <Icon name="key" />
                </button>
                <button className="addbtn" id="new-item" title={t("New item")} aria-label={t("New item")} onClick={addNew}>
                  <Icon name="plus" size={16} />
                </button>
              </>
            )}
            <button className="iconbtn" title={t("More")} aria-label={t("More")} onClick={() => setMenu(!menu)}>
              <Icon name="more" />
            </button>
            {menu && (
              <div className="menu-pop" onMouseLeave={() => setMenu(false)}>
                <AccountMenu state={state} only={only} onOnly={(id) => (setMenu(false), setItemId(null), setOnly(id))} onUnlock={(a) => void openAccount(a)} onAdd={addAccount} />
                <button onClick={() => chrome.tabs.create({ url: `${state.serverUrl}/app` })}>
                  <Icon name="external" size={14} /> {t("Open OpenPassword")}
                </button>
                <button
                  onClick={async () => {
                    setMenu(false);
                    setSyncing(true);
                    const s2 = await send("sync");
                    setState(s2);
                    if (s2.phase === "unlocked") await loadItems();
                    setSyncing(false);
                    toast(s2.reconnect ? t("Your server is back: unlock again to reconnect") : s2.offline ? t("Still offline") : s2.syncError ? t("Couldn't sync") : t("Synced"));
                  }}
                >
                  <Icon name="refresh" size={14} /> {t("Sync now")}
                </button>
                {tab && /^https?:/i.test(tab.url) && (
                  <button id="save-login" onClick={saveLogin}>
                    <Icon name="key" size={14} /> {t("Save login for this page")}
                  </button>
                )}
                {menuHidden?.host && (
                  <button id="toggle-inline" onClick={toggleInlineMenu}>
                    <Icon name="eyeOff" size={14} /> {menuHidden.hidden ? t("Show OpenPassword on this page") : t("Hide OpenPassword on this page")}
                  </button>
                )}
                <hr />
                <button onClick={() => (setMenu(false), setView("settings"))}>
                  <Icon name="settings" size={14} /> {t("Settings")}
                </button>
                <button onClick={() => (setMenu(false), setHelp(true))}>
                  <Icon name="keyboard" size={14} /> {t("Keyboard shortcuts")}
                </button>
                <button onClick={lock}>
                  <Icon name="lock" size={14} /> {t("Lock")}
                </button>
              </div>
            )}
          </div>
          {offlineBar}
          {view === "items" && leftDrafts[0] && (
            <DraftBar
              draft={leftDrafts[0]}
              onContinue={() => canChange(leftDrafts[0].accountId) && setEditing(leftDrafts[0])}
              onDiscard={() => void send("drafts", { op: "clear", itemId: leftDrafts[0].item.id }).catch(() => {}).then(loadDrafts)}
            />
          )}
          {view === "items" && (
            <div className={narrow ? "split single" : "split"}>
              <aside className="pane-list">
                <ItemList
                  items={data?.items ?? []}
                  vaults={vaults}
                  query={query}
                  tab={tab}
                  forms={forms}
                  social={social}
                  selectedId={narrow ? null : item?.id}
                  recents={recentItems}
                  scope={scope}
                  onScope={setScope}
                  onOpen={openItem}
                  onSocial={(e) => void signInWith(e.itemId, e.fieldId)}
                />
              </aside>
              {!narrow && (
                <section className="pane-detail">
                  {item ? (
                    <div key={item.id} className="swap">
                      {detail}
                    </div>
                  ) : (
                    <div className="empty">{t("Select an item to see its details.")}</div>
                  )}
                </section>
              )}
            </div>
          )}
          {view === "generator" && (
            <div className="view">
              <Generator tab={tab} hide={state.settings.hideGenerated} />
            </div>
          )}
          {view === "settings" && (
            <div className="view">
              <Settings
                state={state}
                vaults={vaults}
                onState={setState}
                onReload={refresh}
                onUnlock={(a) => void openAccount(a)}
                onAdd={addAccount}
                onShortcuts={() => setHelp(true)}
                onSignOut={async () => {
                  await send("signOut", { accountId: state.accountId ?? undefined });
                  await refresh();
                }}
              />
            </div>
          )}
          {narrow && (
            <nav className="tabs">
              <button className={view === "items" ? "on" : ""} onClick={() => setView("items")}>
                <Icon name="vault" size={18} />
                {t("Items")}
              </button>
              <button className={view === "generator" ? "on" : ""} onClick={() => setView("generator")}>
                <Icon name="wand" size={18} />
                {t("Generator")}
              </button>
              <button className={view === "settings" ? "on" : ""} onClick={() => setView("settings")}>
                <Icon name="settings" size={18} />
                {t("Settings")}
              </button>
            </nav>
          )}
        </>
      )}
      <LargeTypeHost />
      {help && <ShortcutsHelp onClose={() => setHelp(false)} />}
      <Toaster />
    </div>
  );
}
