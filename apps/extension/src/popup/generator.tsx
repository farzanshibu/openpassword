import { DEFAULT_GENERATOR, STRENGTH_COLORS, generatePassword, recipeEntropy, strengthFromBits, type GeneratorOptions, type WordSeparator } from "@openpassword/core";
import { useEffect, useMemo, useState } from "react";
import { send } from "../shared/messages.ts";
import { ColoredPassword, Icon, Switch, toast, useCopy } from "./ui.tsx";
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

export function Generator({ tab, hide }: { tab: ActiveTab | null; hide: boolean }) {
  const [reveal, setReveal] = useState(false);
  const [opts, setOpts] = useState<GeneratorOptions>(DEFAULT_GENERATOR);
  const [value, setValue] = useState(() => generatePassword(DEFAULT_GENERATOR));
  const copy = useCopy();

  useEffect(() => {
    void chrome.storage.local.get("generator").then((r) => {
      if (r.generator) {
        const o = { ...DEFAULT_GENERATOR, ...(r.generator as GeneratorOptions) };
        setOpts(o);
        setValue(generatePassword(o));
      }
    });
  }, []);

  const update = (patch: Partial<GeneratorOptions>) => {
    const o = { ...opts, ...patch };
    if (patch.mode === "pin" && opts.mode !== "pin") o.length = 6;
    if (patch.mode === "random" && opts.mode === "pin") o.length = DEFAULT_GENERATOR.length;
    setOpts(o);
    setValue(generatePassword(o));
    void chrome.storage.local.set({ generator: o });
  };

  const strength = useMemo(() => strengthFromBits(recipeEntropy(opts)), [opts]);
  const fill = async () => {
    if (!tab) return;
    const r = await send("fillPassword", { tabId: tab.id, password: value }).catch(() => ({ filled: 0 }));
    if (r.filled) window.close();
    else toast(t("No password field on this page"));
  };

  return (
    <div className="gen">
      <div className="gen-out" aria-live="polite">
        {hide && !reveal ? <span className="mono">••••••••••••</span> : <ColoredPassword value={value} />}
        {hide && (
          <button className="iconbtn small" title={reveal ? t("Hide") : t("Reveal")} aria-label={reveal ? t("Hide") : t("Reveal")} onClick={() => setReveal(!reveal)}>
            <Icon name={reveal ? "eyeOff" : "eye"} />
          </button>
        )}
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
        <button className="btn" title={t("Generate another")} aria-label={t("Generate another")} onClick={() => setValue(generatePassword(opts))}>
          <Icon name="refresh" size={14} />
        </button>
        <button className="btn primary grow" onClick={() => copy(value, t("Password copied"))}>
          <Icon name="copy" size={14} />
          {t("Copy")}
        </button>
        {tab && /^https?:/.test(tab.url) && (
          <button className="btn grow" onClick={fill}>
            <Icon name="fill" size={14} />
            {t("Fill")}
          </button>
        )}
      </div>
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
            min={opts.mode === "pin" ? 3 : 8}
            max={opts.mode === "pin" ? 12 : 64}
            value={opts.length}
            onChange={(e) => update({ length: Number(e.target.value) })}
            aria-label={t("Length")}
          />
          <span className="val">{opts.length}</span>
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
    </div>
  );
}
