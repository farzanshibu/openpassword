import {
  DEFAULT_GENERATOR,
  STRENGTH_COLORS,
  allowedCharacters,
  generateForRules,
  generatePassword,
  lengthsForRules,
  recipeEntropy,
  satisfiesRules,
  strengthFromBits,
  type GeneratorOptions,
  type PasswordRules,
  type WordSeparator,
} from "@openpassword/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import { send, type GeneratedEntry } from "../shared/messages.ts";
import { LargeTypeButton } from "./overlays.tsx";
import { ColoredPassword, Icon, Switch, toast, useCopy, whenText } from "./ui.tsx";
import type { ActiveTab } from "./vault.tsx";
import { msg, t } from "@openpassword/core/i18n/index";

const SEPARATORS: [WordSeparator, string][] = [
  ["hyphen", msg("Hyphens")],
  ["space", msg("Spaces")],
  ["period", msg("Periods")],
  ["comma", msg("Commas")],
  ["underscore", msg("Underscores")],
  ["digits", msg("Digits")],
  ["digitsSymbols", msg("Digits and symbols")],
];

/** A password for the recipe that the site takes; for words and PINs, which often can't, the last try either way. */
function make(o: GeneratorOptions, rules: PasswordRules | null): string {
  if (!rules) return generatePassword(o);
  if (o.mode === "random") return generateForRules(rules, o) ?? generatePassword(o);
  let pw = "";
  for (let i = 0; i < 50; i++) if (satisfiesRules((pw = generatePassword(o)), rules)) break;
  return pw;
}

/** Passwords copied or filled lately, for when the site they were for never got saved. */
function GeneratorHistory({ hide, version }: { hide: boolean; version: number }) {
  const [entries, setEntries] = useState<GeneratedEntry[]>([]);
  const [open, setOpen] = useState(false);
  const [shown, setShown] = useState<string | null>(null);
  const copy = useCopy();
  useEffect(() => void send("generatorHistory", { op: "list" }).then((r) => setEntries(r.entries), () => {}), [version]);
  return (
    <div className="gen-history">
      <div className="gen-history-head">
        <button className="linkbtn" aria-expanded={open} id="gen-history" onClick={() => setOpen(!open)}>
          <Icon name="history" size={14} /> {t("Recently used passwords")}
        </button>
        {open && entries.length > 0 && (
          <button className="linkbtn" id="gen-history-clear" onClick={() => void send("generatorHistory", { op: "clear" }).then((r) => setEntries(r.entries), () => {})}>
            {t("Clear")}
          </button>
        )}
      </div>
      {open && !entries.length && <div className="note">{t("Passwords you copy or fill from the generator show up here until OpenPassword locks.")}</div>}
      {open && entries.length > 0 && (
        <div className="card flush">
          {entries.map((e) => (
            <div className="field" key={e.password} data-generated>
              <div className="fbody">
                <div className="fvalue">{hide && shown !== e.password ? <span className="mono">••••••••••••</span> : <ColoredPassword value={e.password} />}</div>
                <div className="note">{e.host ? `${e.host} · ${whenText(e.at)}` : whenText(e.at)}</div>
              </div>
              {hide && (
                <button className="iconbtn small" title={shown === e.password ? t("Hide") : t("Reveal")} aria-label={shown === e.password ? t("Hide") : t("Reveal")} onClick={() => setShown(shown === e.password ? null : e.password)}>
                  <Icon name={shown === e.password ? "eyeOff" : "eye"} />
                </button>
              )}
              <LargeTypeButton value={e.password} />
              <button className="iconbtn small" title={t("Copy")} aria-label={t("Copy")} onClick={() => copy(e.password, t("Password copied"))}>
                <Icon name="copy" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * `url`: the site to follow the rules of, when it isn't the tab's (an item's website). `onUse`: in the item editor,
 * the password goes into the field instead of the clipboard or the page.
 */
export function Generator({ tab, hide, url, onUse }: { tab: ActiveTab | null; hide: boolean; url?: string; onUse?: (password: string, recipe: GeneratorOptions) => void }) {
  const [reveal, setReveal] = useState(false);
  const [opts, setOpts] = useState<GeneratorOptions>(DEFAULT_GENERATOR);
  const [site, setSite] = useState<{ host: string; rules: PasswordRules } | null>(null);
  const [fit, setFit] = useState(true);
  const [value, setValue] = useState(() => generatePassword(DEFAULT_GENERATOR));
  /** counts what went into the history, so its list reloads */
  const [used, setUsed] = useState(0);
  const copy = useCopy();
  const rules = fit ? (site?.rules ?? null) : null;

  useEffect(() => {
    let alive = true;
    void Promise.all([chrome.storage.local.get("generator"), send("siteRules", { url, tabId: tab?.id }).catch(() => null)]).then(([r, s]) => {
      if (!alive) return;
      const o = { ...DEFAULT_GENERATOR, ...((r.generator as GeneratorOptions | undefined) ?? {}) };
      const found = s?.host && s.rules ? { host: s.host, rules: s.rules } : null;
      setOpts(o);
      setSite(found);
      setValue(make(o, found?.rules ?? null));
    });
    return () => {
      alive = false;
    };
  }, [tab?.id, url]);

  const update = (patch: Partial<GeneratorOptions>) => {
    const o = { ...opts, ...patch };
    if (patch.mode === "pin" && opts.mode !== "pin") o.length = 6;
    if (patch.mode === "random" && opts.mode === "pin") o.length = DEFAULT_GENERATOR.length;
    setOpts(o);
    setValue(make(o, rules));
    void chrome.storage.local.set({ generator: o });
  };

  const range = opts.mode === "pin" ? { min: 3, max: 12 } : rules ? lengthsForRules(rules) : { min: 8, max: 64 };
  const length = Math.min(Math.max(opts.length, range.min), range.max);
  const fits = !site || satisfiesRules(value, site.rules);
  const strength = useMemo(() => {
    if (!rules || opts.mode !== "random") return strengthFromBits(recipeEntropy(opts));
    // the site may leave fewer characters to choose from, and another length
    const perChar = Math.min(recipeEntropy(opts) / Math.max(1, opts.length), Math.log2(allowedCharacters(rules).length));
    return strengthFromBits(perChar * value.length);
  }, [opts, rules, value.length]);
  const remember = useCallback(async () => {
    const page = url || tab?.url;
    await send("generatorHistory", { op: "add", password: value, host: page && /^https?:/i.test(page) ? page : undefined }).catch(() => {});
    setUsed((n) => n + 1);
  }, [value, url, tab?.url]);
  const fill = async () => {
    if (!tab) return;
    const r = await send("fillPassword", { tabId: tab.id, password: value }).catch(() => ({ filled: 0 }));
    if (!r.filled) return toast(t("No password field on this page"));
    await remember();
    window.close();
  };

  return (
    <div className="gen">
      <div className="gen-out" aria-live="polite">
        {hide && !reveal ? <span className="mono">••••••••••••</span> : <ColoredPassword value={value} />}
        <span className="grow" />
        {hide && (
          <button className="iconbtn small" title={reveal ? t("Hide") : t("Reveal")} aria-label={reveal ? t("Hide") : t("Reveal")} onClick={() => setReveal(!reveal)}>
            <Icon name={reveal ? "eyeOff" : "eye"} />
          </button>
        )}
        <LargeTypeButton value={value} />
      </div>
      <div>
        <div className="strength">
          <div style={{ width: `${strength.percent}%`, background: STRENGTH_COLORS[strength.label] }} />
        </div>
        <div className="note" style={{ marginTop: 4 }}>
          {t("{strength} · {bits} bits", { strength: t(strength.label), bits: Math.round(strength.bits) })}
        </div>
      </div>
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn" title={t("Generate another")} aria-label={t("Generate another")} onClick={() => setValue(make(opts, rules))}>
          <Icon name="refresh" size={14} />
        </button>
        {onUse ? (
          <button className="btn primary grow" id="gen-use" onClick={() => (void remember(), onUse(value, opts))}>
            {t("Use this password")}
          </button>
        ) : (
          <button className="btn primary grow" onClick={() => (void copy(value, t("Password copied")), void remember())}>
            <Icon name="copy" size={14} />
            {t("Copy")}
          </button>
        )}
        {!onUse && tab && /^https?:/.test(tab.url) && (
          <button className="btn grow" onClick={fill}>
            <Icon name="fill" size={14} />
            {t("Fill")}
          </button>
        )}
      </div>
      {site && (
        <div className="opt site-rules">
          <span className={fits ? "" : "warn"}>{fits ? t("Fits {site}'s rules", { site: site.host }) : t("Doesn't fit {site}'s rules", { site: site.host })}</span>
          <Switch
            label={t("Follow {site}'s password rules", { site: site.host })}
            checked={fit}
            onChange={(v) => {
              setFit(v);
              setValue(make(opts, v ? site.rules : null));
            }}
          />
        </div>
      )}
      <div className="seg" role="tablist">
        {(["random", "memorable", "pin"] as const).map((m) => (
          <button key={m} role="tab" aria-selected={opts.mode === m} className={opts.mode === m ? "on" : ""} onClick={() => update({ mode: m })}>
            {m === "random" ? t("Random") : m === "memorable" ? t("Memorable") : t("PIN")}
          </button>
        ))}
      </div>
      {opts.mode !== "memorable" ? (
        <div className="opt">
          <span>{opts.mode === "pin" ? t("Digits") : t("Characters")}</span>
          <input
            type="range"
            min={range.min}
            max={range.max}
            value={length}
            onChange={(e) => update({ length: Number(e.target.value) })}
            aria-label={t("Length")}
          />
          <span className="val">{length}</span>
        </div>
      ) : (
        <div className="opt">
          <span>{t("Words")}</span>
          <input type="range" min={3} max={15} value={opts.words} onChange={(e) => update({ words: Number(e.target.value) })} aria-label={t("Words")} />
          <span className="val">{opts.words}</span>
        </div>
      )}
      {opts.mode === "random" && (
        <>
          <div className="opt">
            <span>{t("Numbers")}</span>
            <Switch label={t("Numbers")} checked={opts.digits} onChange={(v) => update({ digits: v })} />
          </div>
          <div className="opt">
            <span>{t("Symbols")}</span>
            <Switch label={t("Symbols")} checked={opts.symbols} onChange={(v) => update({ symbols: v })} />
          </div>
        </>
      )}
      {opts.mode === "memorable" && (
        <>
          <div className="opt">
            <span>{t("Separator")}</span>
            <select className="select" value={opts.separator} onChange={(e) => update({ separator: e.target.value as WordSeparator })}>
              {SEPARATORS.map(([v, l]) => (
                <option key={v} value={v}>
                  {t(l)}
                </option>
              ))}
            </select>
          </div>
          <div className="opt">
            <span>{t("Capitalize")}</span>
            <Switch label={t("Capitalize")} checked={opts.capitalize} onChange={(v) => update({ capitalize: v })} />
          </div>
          <div className="opt">
            <span>{t("Full words")}</span>
            <Switch label={t("Full words")} checked={opts.fullWords} onChange={(v) => update({ fullWords: v })} />
          </div>
        </>
      )}
      {!onUse && <GeneratorHistory hide={hide} version={used} />}
    </div>
  );
}
