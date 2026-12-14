/**
 * Password generator recipes, e.g. for `--generate-password=<recipe>` and `opw generate --recipe <recipe>`:
 *
 *   random,24                  24 characters: letters, digits and symbols (the default recipe is random,20)
 *   letters,digits,32          32 characters from only the listed classes (letters are always included)
 *   random,16,no-symbols       turn a class off
 *   memorable,5                five words: "correct-HORSE-battery-staple-river"
 *   memorable,4,space          … with a separator: hyphen, space, period, comma, underscore,
 *                              separator=digits or separator=digits-symbols
 *   memorable,4,lowercase      don't capitalize a word;  syllables: pronounceable made-up words
 *   pin,6                      six digits
 */
import { DEFAULT_GENERATOR, type GeneratorOptions, type WordSeparator } from "@openpassword/core";
import { invalid } from "./errors.ts";

const SEPARATORS: Record<string, WordSeparator> = {
  hyphen: "hyphen",
  dash: "hyphen",
  space: "space",
  period: "period",
  dot: "period",
  comma: "comma",
  underscore: "underscore",
  digits: "digits",
  "digits-symbols": "digitsSymbols",
  digitssymbols: "digitsSymbols",
};

export function parseRecipe(recipe: string | undefined | null): GeneratorOptions {
  const o: GeneratorOptions = { ...DEFAULT_GENERATOR };
  if (!recipe?.trim()) return o;
  let n: number | null = null;
  let classes: Set<string> | null = null;
  for (const raw of recipe.split(",")) {
    const t = raw.trim().toLowerCase();
    if (!t) continue;
    if (/^\d+$/.test(t)) {
      n = Number(t);
      continue;
    }
    const [k, v] = t.includes("=") ? t.split("=", 2) : [t, ""];
    switch (k) {
      case "random":
      case "chars":
      case "characters":
        o.mode = "random";
        break;
      case "memorable":
      case "words":
      case "passphrase":
        o.mode = "memorable";
        break;
      case "pin":
      case "numeric":
        o.mode = "pin";
        break;
      case "letters":
      case "digits":
      case "numbers":
      case "symbols":
        if (o.mode === "memorable" && k === "digits") {
          o.separator = "digits";
          break;
        }
        (classes ??= new Set()).add(k === "numbers" ? "digits" : k);
        break;
      case "no-digits":
      case "nodigits":
        o.digits = false;
        break;
      case "no-symbols":
      case "nosymbols":
        o.symbols = false;
        break;
      case "length":
      case "words-count":
        if (!/^\d+$/.test(v)) throw invalid(`Invalid recipe part "${raw.trim()}"`);
        n = Number(v);
        break;
      case "capitalize":
      case "caps":
        o.capitalize = true;
        break;
      case "lowercase":
      case "no-capitalize":
      case "nocaps":
        o.capitalize = false;
        break;
      case "syllables":
        o.fullWords = false;
        break;
      case "fullwords":
      case "full-words":
        o.fullWords = true;
        break;
      case "separator":
      case "sep":
        if (!SEPARATORS[v]) throw invalid(`Unknown separator "${v}"`, `Use one of: ${Object.keys(SEPARATORS).join(", ")}`);
        o.separator = SEPARATORS[v];
        break;
      default:
        if (SEPARATORS[k] && k !== "digits") {
          o.separator = SEPARATORS[k];
          break;
        }
        throw invalid(`Unknown password recipe part "${raw.trim()}"`, "Examples: random,24  letters,digits,32  memorable,5,space  pin,6");
    }
  }
  if (classes) {
    // listing classes (letters,digits,symbols) means "only these"
    o.mode = o.mode === "pin" ? "pin" : "random";
    o.digits = classes.has("digits");
    o.symbols = classes.has("symbols");
  }
  if (n !== null) {
    if (o.mode === "memorable") {
      if (n < 3 || n > 15) throw invalid("Memorable passwords have 3 to 15 words.");
      o.words = n;
    } else if (o.mode === "pin") {
      if (n < 3 || n > 12) throw invalid("PINs have 3 to 12 digits.");
      o.length = n;
    } else {
      if (n < 8 || n > 100) throw invalid("Random passwords have 8 to 100 characters.");
      o.length = n;
    }
  } else if (o.mode === "pin") o.length = 6;
  return o;
}

export function describeRecipe(o: GeneratorOptions): string {
  if (o.mode === "pin") return `pin,${o.length}`;
  if (o.mode === "memorable") return ["memorable", o.words, `separator=${o.separator === "digitsSymbols" ? "digits-symbols" : o.separator}`, o.capitalize ? "capitalize" : "lowercase", o.fullWords ? "" : "syllables"].filter(Boolean).join(",");
  return ["letters", o.digits ? "digits" : "", o.symbols ? "symbols" : "", o.length].filter(Boolean).join(",");
}
