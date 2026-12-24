/**
 * Decisions about sign-in pages made from text alone (labels, names, attributes), so they're tested without a
 * browser (signin.test.ts): which button signs in, whether a lone email field belongs to a sign-in at all, which
 * "code" fields aren't one-time codes, and whether a pasted text is a Secret Key.
 */

/** "Sign in", "Continue", "Next"… at the start of a button's label, in the languages sites use most */
const GO_RE =
  /^(?:sign[- ]?(?:in|on)|log[- ]?(?:in|on)|continue|next|submit|verify|proceed|anmelden|einloggen|weiter|abschicken|absenden|bestätigen|(?:se )?connect(?:er|ez-vous)|connexion|s['’]identifier|continuer|suivant|valider|iniciar sesi[oó]n|acceder|ingresar|entrar|iniciar sess[aã]o|continuar|siguiente|avançar|pr[oó]xim[oa]|accedi|entra|continua|avanti|inloggen|doorgaan|volgende|logga in|fortsätt|nästa|logg inn|fortsett|neste|log ind|fortsæt|næste|kirjaudu|jatka|zaloguj|dalej|přihlásit|pokračovat|další|prijav|nastavi|bejelentkezés|tovább|giriş|oturum aç|войти|вход|далее|продолжить|увійти|ログイン|サインイン|次へ|続ける|登录|登錄|登入|下一步|继续|繼續|로그인|다음|계속)/i;
/** other ways in, other things to do, and checks that only a person should pass */
const NOT_GO_RE =
  /\bwith\b(?! (?:a |your )?password)|passkey|security key|fingerprint|face ?id|touch ?id|google|apple|facebook|microsoft|github|\bsso\b|single sign|captcha|robot|human|\bqr\b|certificate|send (?:me|a|code|link)|(?:magic|login|sign-?in) (?:link|code)|email me|text me|\bsms\b|another way|other (?:way|option|method)|different|forgot|reset|trouble|help|create|register|cancel|\bback\b|show|hide|reveal|newsletter|subscribe|search|\badmin/i;
const SIGN_UP_RE = /sign[- ]?up|join/i;

export interface ButtonDesc {
  label: string;
  /** type=submit (or type=image) */
  submit: boolean;
}

/** which of a form's buttons signs in: its index, or -1 when none clearly does */
export function pickSubmit(buttons: ButtonDesc[]): number {
  const ok = buttons.map((b) => {
    const label = b.label.trim();
    // "Sign up / Log in" is one button for both
    return !NOT_GO_RE.test(label) && (!SIGN_UP_RE.test(label) || /log[- ]?in|sign[- ]?in/i.test(label));
  });
  const go = buttons.map((b, i) => ok[i] && (GO_RE.test(b.label.trim()) || /log[- ]?in|sign[- ]?in/i.test(b.label)));
  const both = buttons.findIndex((b, i) => go[i] && b.submit);
  if (both >= 0) return both;
  const named = go.indexOf(true);
  if (named >= 0) return named;
  return buttons.findIndex((b, i) => ok[i] && b.submit);
}

const LOGIN_RE = /log[-_ ]?(?:in|on)\b|sign[-_ ]?(?:in|on)\b|\bsso\b|oauth|authenticat|\bauth\b|anmeld|einlogg|connexion|connecter|identifi|iniciar|acceder|entrar|accedi|inlog|logga in|logg inn|log ind|zaloguj|войти|ログイン|サインイン|登录|登錄|登入|로그인/i;
const OTHER_FORM_RE = /newsletter|news-?letter|subscri|\bdigest\b|mailing[-_ ]?list|wait[-_ ]?list|contact|comment|give-?away|sweepstake|free[-_ ]?trial|check-?out|guest|search|track(?:ing)?[-_ ]?(?:my |your )?order|booking|invite|\bdemo\b|notify me|unsubscribe/i;

/**
 * Whether an email / username field without a password field is the first step of a sign-in: "yes" (it says so),
 * "no" (a newsletter, a checkout, a contact form…), or "maybe".
 */
export function signInStep(d: { autocomplete: string; form: string; buttons: string; path: string }): "yes" | "maybe" | "no" {
  if (/\b(?:username|webauthn)\b/i.test(d.autocomplete)) return "yes";
  const near = `${d.form} ${d.buttons}`;
  if (LOGIN_RE.test(near)) return "yes";
  if (OTHER_FORM_RE.test(near)) return "no";
  return LOGIN_RE.test(d.path) ? "yes" : "maybe";
}

/** "code" fields that aren't one-time codes: postcodes, promo codes, card security codes, CAPTCHAs… */
export const NOT_OTP_RE =
  /zip|postal|post[-_ ]?code|promo|coupon|voucher|gift|discount|referr?al|invit|country|area[-_ ]?code|dial|captcha|\bcard|cvc|cvv|\bcsc\b|sort[-_ ]?code|swift|\bbic\b|bank[-_ ]?code|product|\bsku\b|order|language|currency|tax|grace/i;
export const CAPTCHA_RE = /captcha|not a robot|are you human|characters (?:you see|shown|in the image)/i;

/** a Secret Key somewhere in the text ("K2-7KXQ9P-M4TRWZ-…") */
export const hasSecretKey = (text: string): boolean => /\bK\d-[0-9A-Z]{6}-[0-9A-Z]{6}(?:-[0-9A-Z]{5}){4}\b/i.test(text);

/**
 * WebAuthn related origins (Level 3 §5.11): is `origin` in the list a relying party publishes at
 * /.well-known/webauthn? At most five different site names count, as in browsers.
 */
export function relatedOriginListed(list: unknown, origin: string, siteOf: (host: string) => string): boolean {
  if (!Array.isArray(list)) return false;
  const names = new Set<string>();
  for (const o of list.slice(0, 200)) {
    if (typeof o !== "string") continue;
    let u: URL;
    try {
      u = new URL(o);
    } catch {
      continue;
    }
    if (u.protocol !== "https:") continue;
    const name = siteOf(u.hostname).split(".")[0];
    if (!name) continue;
    if (!names.has(name)) {
      if (names.size >= 5) continue;
      names.add(name);
    }
    if (u.origin === origin) return true;
  }
  return false;
}
