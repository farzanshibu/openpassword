/**
 * Decisions about sign-in pages made from text alone (labels, names, attributes), so they're tested without a
 * browser (signin.test.ts): which button signs in, whether a lone email field belongs to a sign-in at all, which
 * "code" fields aren't one-time codes, and whether a pasted text is a Secret Key.
 */

/** "Sign in", "Continue", "Next"… at the start of a button's label, in the languages sites use most */
const GO_RE =
  /^(?:sign[- ]?(?:in|on)|log[- ]?(?:in|on)|continue|next|submit|verify|proceed|anmelden|einloggen|weiter|abschicken|absenden|bestätigen|(?:se )?connect(?:er|ez-vous)|connexion|s['’]identifier|continuer|suivant|valider|iniciar sesi[oó]n|acceder|ingresar|entrar|iniciar sess[aã]o|continuar|siguiente|avançar|pr[oó]xim[oa]|accedi|entra|continua|avanti|inloggen|doorgaan|volgende|logga in|fortsätt|nästa|logg inn|fortsett|neste|log ind|fortsæt|næste|kirjaudu|jatka|zaloguj|dalej|přihlásit|pokračovat|další|prijav|nastavi|bejelentkezés|prosegui|conferma|bekräfta|bekreft|bekræft|bevestig|potwierdź|התחבר|כניסה|היכנס|המשך|הבא|אישור|אימות|送信|確認|認証|進む|tovább|giriş|oturum aç|войти|вход|далее|продолжить|увійти|ログイン|サインイン|次へ|続ける|登录|登錄|登入|下一步|继续|繼續|로그인|다음|계속)/i;
/** other ways in, other things to do, and checks that only a person should pass */
const NOT_GO_RE =
  /\bwith\b(?! (?:a |your )?password)|\bmit\b(?! (?:dem |ihrem )?passwort)|\bavec\b(?! (?:le |votre |un )?mot de passe)|\bcon\b(?! (?:la |tu |su )?(?:password|contraseña))|passkey|security[- ]?(?:key|badge|token)|smart ?card|\bbadge\b|fingerprint|fingerabdruck|huella|empreinte|impronta|指紋|パスキー|face ?id|touch ?id|google|apple|facebook|microsoft|github|\bsso\b|single sign|captcha|robot|human|\bqr\b|certificate|send (?:me|a|code|link)|(?:magic|login|sign-?in) (?:link|code)|email me|text me|\bsms\b|(?:an)?other (?:way|option|method)|andere (?:weise|option|methode|anmelde)|otra (?:forma|manera|opci)|autre (?:méthode|façon|moyen|option)|autrement|altro (?:modo|metodo)|別の方法|different|forgot|reset|trouble|help|create|register|cancel|\bback\b|show|hide|reveal|newsletter|subscribe|abonnieren|s['’]abonner|suscrib|iscriviti|購読|vergessen|oublié|olvid|dimenticat|zurück|abbrechen|annuler|annulla|registrier|s['’]inscrire|registrati|registrar|キャンセル|戻る|忘れ|新規|שכחת|הרשמה|ביטול|חזרה|search|\badmin/i;
/** of those, what an icon button's name may give away */
const NOT_THIS_WAY_RE = /passkey|webauthn|security[- ]?(?:key|badge)|\bbadge\b|fingerprint|biometri|face ?id|touch ?id|newsletter|subscribe|another way|magic ?link/i;
const SIGN_UP_RE = /sign[- ]?up|join/i;

export interface ButtonDesc {
  label: string;
  /** its other names (aria-label, title, id, an icon's alt text), which can only rule it out */
  also?: string;
  /** type=submit (or type=image) */
  submit: boolean;
}

/** which of a form's buttons signs in: its index, or -1 when none clearly does */
export function pickSubmit(buttons: ButtonDesc[]): number {
  const ok = buttons.map((b) => {
    const label = b.label.trim();
    // "Sign up / Log in" is one button for both
    return !NOT_GO_RE.test(label) && !NOT_THIS_WAY_RE.test(b.also ?? "") && (!SIGN_UP_RE.test(label) || /log[- ]?in|sign[- ]?in/i.test(label));
  });
  const go = buttons.map((b, i) => ok[i] && (GO_RE.test(b.label.trim()) || /log[- ]?in|sign[- ]?in/i.test(b.label)));
  const both = buttons.findIndex((b, i) => go[i] && b.submit);
  if (both >= 0) return both;
  const named = go.indexOf(true);
  if (named >= 0) return named;
  return buttons.findIndex((b, i) => ok[i] && b.submit);
}

const LOGIN_RE = /התחבר|כניסה|accesso\b|area riservata|log[-_ ]?(?:in|on)\b|sign[-_ ]?(?:in|on)\b|\bsso\b|oauth|authenticat|\bauth\b|anmeld|einlogg|connexion|connecter|identifi|iniciar|acceder|entrar|accedi|inlog|logga in|logg inn|log ind|zaloguj|войти|ログイン|サインイン|登录|登錄|登入|로그인/i;
const OTHER_FORM_RE = /newsletter|news-?letter|subscri|\bdigest\b|mailing[-_ ]?list|wait[-_ ]?list|contact|\bcompose|recipient|\bvendor|\bsupplier|\bleads?\b|prospect|comment|give-?away|sweepstake|free[-_ ]?trial|check-?out|guest|search|track(?:ing)?[-_ ]?(?:my |your )?order|booking|invite|\bdemo\b|notify me|unsubscribe/i;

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

/** words of a username / email field */
export const USER_RE =
  /user|login|e-?mail|mail|account|ident|nick|member|uid|phone|signin|sign_in|logon|handle|access[-_ ]?(?:number|no\b|id\b)|customer[-_ ]?(?:number|no\b|id\b)|kunden?[-_ ]?(?:nummer|nr)|benutzer|bruker|brukar|f[øo]dselsnummer|personn?ummer|personn?r\b|anv[äa]ndar|k[äa]ytt[äa]j|gebruiker|usuario|usu[áa]rio|utente|utilisateur|u[žz]ivatel|korisni|felhaszn|kullan[ıi]c|логин|пользоват|почт|משתמש|דוא|מייל|ユーザー|メール|会員番号|ログイン\s*id|用户|用戶|账号|帳號|邮箱|아이디|이메일/i;
/** fields (by their name, id or autocomplete) that are never a username */
export const SKIP_RE = /search|query|newsletter|subscri|client[-_ ]?(?:id|secret)|\bq\b|coupon|promo|captcha|zip|postal|card|cvc|cvv|address|city|first[-_ ]?name|last[-_ ]?name/i;
const camel = (s: string) => s.replace(/([a-z])([A-Z])/g, "$1 $2").trim();
const NOT_USER_RE =
  /\b(?:client|app|application|tenant)[-_ ]?(?:id|secret|key)\b|newsletter|subscri|\b(?:sender|recipients?|reply[-_ ]?to|compose)\b|\b(?:vendor|supplier|lead|prospect|invitee|colleague|friend)(?:['’]?s)?[-_ ]?(?:contact|e-?mail|name|id|user|phone)\b|\bcontact[-_ ]?(?:e-?mail|name|person|address|phone)\b/i;
const MAIL_HEADER_RE = /^(?:from|to|cc|bcc)(?:[-_ ]?(?:e-?mail|address|name))*[\s:*]*$/i;

/**
 * Is a text field, from its name, id, label, placeholder and aria-label, something else than a username: a Client ID,
 * a message's sender or recipient, a vendor's or lead's contact, a newsletter?
 */
export const notUsername = (texts: readonly string[]): boolean => texts.some((t) => MAIL_HEADER_RE.test(camel(t)) || NOT_USER_RE.test(camel(t)));

const NOT_PASSWORD_RE = /\bcvc2?\b|\bcvv2?\b|\bcsc\b|\bcard[-_ ]?(?:verification|security|code)|\bclient[-_ ]?secret\b|\bssn\b|social[-_ ]?security/i;
/** a password-type field that holds something else than a password: a card's security code, an app's client secret… */
export const notPassword = (texts: readonly string[]): boolean => texts.some((t) => NOT_PASSWORD_RE.test(camel(t)));
/** a PIN: the password of a sign-in only when nothing else in the form is */
export const isPin = (texts: readonly string[]): boolean => texts.some((t) => /\bpin\b|\bpin[-_ ]?(?:code|number|kode|kod)/i.test(camel(t)));

export const OTP_RE =
  /one[-_ ]?time|\botp\b|otp[-_]?code|totp|2fa|mfa|two[-_ ]?factor|verification[-_ ]?code|verify[-_ ]?code|security[-_ ]?code|auth(entication|enticator)?[-_ ]?code|passcode|sms[-_ ]?code|mfa[-_ ]?code|^code$|[-_]code$|(?:best[äa]tigungs|sicherheits|einmal|authentifizierungs|pr[üu]f|verifizierungs)[-_ ]?(?:code|passwort|kennwort)|codice (?:di (?:verifica|sicurezza|accesso|autenticazione)|otp|monouso|temporaneo)|code (?:de (?:v[ée]rification|s[ée]curit[ée]|validation|confirmation)|[àa] usage unique)|c[óo]digo de (?:verificaci[óo]n|seguridad|verifica[çc][ãa]o|seguran[çc]a|confirma[çc][ãa]o|acceso)|engangs(?:kode|passord|kod)|eng[åa]ngskod|verifi(?:serings|erings|catie)[-_ ]?kode?|verificatiecode|verifieringskod|קוד (?:אימות|אבטחה|חד)|認証コード|確認コード|検証コード|ワンタイム|セキュリティ ?コード|(?:短信|手机|邮箱|動態|动态)?(?:验证码|驗證碼)|인증 ?(?:번호|코드)/i;

/** Where OpenPassword offers a saved username: signing in, or only a suggestion (an email field elsewhere, a sign-up)? */
export function usernameIsSuggestion(d: { /** password fields in the same form */ passwords: number; /** they set a new password */ newPassword: boolean; step: "yes" | "maybe" | "no" }): boolean {
  return d.passwords ? d.newPassword : d.step !== "yes";
}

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
