"use client";
import { useState } from "react";
import { Copy, RefreshCw, Save } from "lucide-react";
import { STRENGTH_COLORS, generatePassword, recipeEntropy, strengthFromBits, newItem, type GeneratorOptions, type WordSeparator } from "@openpassword/core";
import { Button, IconButton, SegmentedControl, SelectMenu, Toggle } from "@/components/ui";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Slider } from "@/components/ui/slider";
import { Modal } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { markStartHere, setPrefs, usePrefs } from "@/lib/prefs";
import { copyText } from "@/lib/clipboard";
import { navigate } from "@/lib/router";
import { defaultVault } from "@/lib/account-prefs";
import { saveItem, useVault } from "@/lib/vault";
import { PasswordChars } from "./field-view";
import { ui, useUI } from "./ui-store";
import { msg, t } from "@openpassword/core";

const SEPARATORS: { value: WordSeparator; label: string }[] = [
  { value: "hyphen", label: msg("Hyphens") },
  { value: "space", label: msg("Spaces") },
  { value: "period", label: msg("Periods") },
  { value: "comma", label: msg("Commas") },
  { value: "underscore", label: msg("Underscores") },
  { value: "digits", label: msg("Digits") },
  { value: "digitsSymbols", label: msg("Digits and Symbols") },
];

export function GeneratorPanel({ onUse, useLabel = t("Use Password") }: { onUse?: (pw: string, recipe: GeneratorOptions) => void; useLabel?: string }) {
  const opts = usePrefs((p) => p.generator);
  const [pw, setPw] = useState(() => generatePassword(opts));
  const set = (patch: Partial<GeneratorOptions>) => {
    const next = { ...opts, ...patch };
    setPrefs({ generator: next });
    setPw(generatePassword(next));
  };
  const s = strengthFromBits(recipeEntropy(opts));
  const color = STRENGTH_COLORS[s.label];
  const lengthRange = opts.mode === "pin" ? [3, 12] : [8, 100];
  return (
    <div className="w-full">
      <div className="flex justify-center">
        <SegmentedControl
          label={t("Password type")}
          value={opts.mode}
          onChange={(mode) => set({ mode, length: mode === "pin" ? 6 : opts.mode === "pin" ? 20 : opts.length })}
          options={[
            { value: "random", label: t("Random Password") },
            { value: "memorable", label: t("Memorable Password") },
            { value: "pin", label: t("PIN Code") },
          ]}
        />
      </div>
      <div className="mt-4 flex items-start gap-2 rounded-xl bg-input px-4 py-3.5 ring-1 ring-line">
        <PasswordChars value={pw} className="min-h-[24px] flex-1 text-[17px] leading-relaxed" />
        <IconButton label={t("Generate new password")} onClick={() => setPw(generatePassword(opts))}>
          <RefreshCw size={16} />
        </IconButton>
      </div>
      <div className="mt-2 flex items-center gap-2">
        <div className="h-1 flex-1 overflow-hidden rounded-full bg-line">
          <div className="h-full rounded-full transition-all" style={{ width: `${s.percent}%`, background: color }} />
        </div>
        <span className="text-[12px] font-medium" style={{ color }}>
          {t(s.label)}
        </span>
      </div>

      <div className="mt-4 space-y-3.5 text-[13.5px]">
        {opts.mode !== "memorable" ? (
          <div className="flex items-center gap-3">
            <span className="w-24 text-fg2">{opts.mode === "pin" ? t("Digits") : t("Characters")}</span>
            <Slider
              aria-label={opts.mode === "pin" ? t("Digits") : t("Characters")}
              min={lengthRange[0]}
              max={lengthRange[1]}
              value={[opts.length]}
              onValueChange={(v) => set({ length: Array.isArray(v) ? v[0] : v })}
              className="flex-1"
            />
            <span className="w-8 text-right tabular-nums">{opts.length}</span>
          </div>
        ) : (
          <div className="flex items-center gap-3">
            <span className="w-24 text-fg2">{t("Words")}</span>
            <Slider aria-label={t("Words")} min={3} max={15} value={[opts.words]} onValueChange={(v) => set({ words: Array.isArray(v) ? v[0] : v })} className="flex-1" />
            <span className="w-8 text-right tabular-nums">{opts.words}</span>
          </div>
        )}
        {opts.mode === "random" && (
          <>
            <div className="flex items-center justify-between">
              <span>{t("Numbers")}</span>
              <Toggle checked={opts.digits} onChange={(digits) => set({ digits })} label={t("Numbers")} />
            </div>
            <div className="flex items-center justify-between">
              <span>{t("Symbols")}</span>
              <Toggle checked={opts.symbols} onChange={(symbols) => set({ symbols })} label={t("Symbols")} />
            </div>
          </>
        )}
        {opts.mode === "memorable" && (
          <>
            <div className="flex items-center justify-between gap-3">
              <span>{t("Separator")}</span>
              <SelectMenu label={t("Separator")} value={opts.separator} onChange={(separator) => set({ separator })} options={SEPARATORS.map((o) => ({ ...o, label: t(o.label) }))} />
            </div>
            <div className="flex items-center justify-between">
              <span>{t("Capitalize")}</span>
              <Toggle checked={opts.capitalize} onChange={(capitalize) => set({ capitalize })} label={t("Capitalize")} />
            </div>
            <div className="flex items-center justify-between">
              <span>{t("Use full words")}</span>
              <Toggle checked={opts.fullWords} onChange={(fullWords) => set({ fullWords })} label={t("Use full words")} />
            </div>
          </>
        )}
      </div>

      <div className="mt-5 flex justify-end gap-2">
        <Button icon={<Copy size={14} />} onClick={() => (copyText(pw, t("Password copied"), { sensitive: true }), markStartHere("generator"))}>
          {t("Copy")}
        </Button>
        {onUse && (
          <Button variant="primary" onClick={() => (onUse(pw, opts), markStartHere("generator"))}>
            {useLabel}
          </Button>
        )}
      </div>
    </div>
  );
}

/** The generator in a popover beside a password field in the editor. `trigger` is the button that opens it. */
export function GeneratorPopover({ trigger, onUse }: { trigger: React.ReactElement; onUse: (pw: string, recipe: GeneratorOptions) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger render={trigger} />
      <PopoverContent align="end" side="bottom" sideOffset={6} aria-label={t("Password generator")} className="w-[400px] max-w-[calc(100vw-16px)] gap-0 p-4">
        {open && <GeneratorPanel onUse={(pw, r) => (onUse(pw, r), setOpen(false))} />}
      </PopoverContent>
    </Popover>
  );
}

/** Standalone generator (toolbar button / ⌘G). Can save the result as a new Password item. */
export function GeneratorDialog() {
  const open = useUI((s) => s.generatorOpen);
  const me = useVault((s) => s.me);
  const close = () => ui.set({ generatorOpen: false });
  return (
    <Modal open={open} onClose={close} title={t("Password Generator")} width={460}>
      <div className="p-5">
        <GeneratorPanel
          useLabel={t("Save as Item")}
          onUse={async (pw, recipe) => {
            const vault = defaultVault();
            if (!vault || !me) return;
            const item = newItem("PASSWORD", vault.id, me.id);
            item.title = "Generated Password";
            const f = item.sections[0].fields[0];
            f.value = pw;
            f.recipe = recipe;
            try {
              await saveItem(item);
              close();
              navigate({ view: { kind: "all" }, itemId: item.id });
              toast(t("Saved to {name}", { name: vault.name }), { icon: "success" });
            } catch (e) {
              toastError(e);
            }
          }}
        />
        <p className="mt-4 flex items-center gap-1.5 text-[12px] text-fg3">
          <Save size={12} /> {" "}{t("“Save as Item” stores the password in your {vault} vault.", { vault: defaultVault()?.name ?? t("Personal") })}
        </p>
      </div>
    </Modal>
  );
}
