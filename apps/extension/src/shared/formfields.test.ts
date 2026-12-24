import assert from "node:assert/strict";
import { test } from "node:test";
import {
  cardValue,
  classifyFields,
  extractCard,
  extractIdentity,
  formSummary,
  identityValue,
  luhn,
  numberGroups,
  parseExpiry,
  splitNumber,
  words,
  type CardData,
  type FieldDesc,
  type FormPart,
  type IdentityData,
} from "./formfields.ts";
import { formFillTargets, type FrameRef } from "./frames.ts";
import { countryCode, sameCountry, sameRegion } from "./geo.ts";
import { parseForms } from "./testhtml.ts";

/** parts keyed by name (or id) for readable assertions */
function partsOf(fields: FieldDesc[]): Record<string, FormPart | null> {
  const parts = classifyFields(fields);
  return Object.fromEntries(fields.map((f, i) => [f.name || f.id || `#${i}`, parts[i]]));
}
const form = (html: string, i = 0) => parseForms(html).forms[i];

const CARD: CardData = { name: "Alice Q Example", number: "4111111111111111", expMonth: "07", expYear: "2029", csc: "123", type: "Visa" };
const ID: IdentityData = {
  firstName: "Alice",
  middleName: "Q",
  lastName: "Example",
  email: "alice@example.com",
  phone: "+1 415 555 0100",
  company: "Acme Inc",
  jobTitle: "Engineer",
  street: "1 Market St\nSuite 400",
  city: "San Francisco",
  region: "CA",
  postcode: "94105",
  country: "United States",
  birthDate: "1990-04-23",
};

// ───────────────────────────── checkout pages ─────────────────────────────

const SHOP_CHECKOUT = `
<form id="checkout">
  <h2>Contact</h2>
  <input id="email" name="checkout[email]" type="email" autocomplete="shipping email" placeholder="Email">
  <h2>Delivery</h2>
  <select name="checkout[shipping_address][country]" autocomplete="shipping country">
    <option value="CA">Canada</option><option value="DE">Germany</option><option value="US" selected>United States</option>
  </select>
  <input name="checkout[shipping_address][first_name]" autocomplete="shipping given-name" placeholder="First name (optional)">
  <input name="checkout[shipping_address][last_name]" autocomplete="shipping family-name" placeholder="Last name">
  <input name="checkout[shipping_address][company]" autocomplete="shipping organization" placeholder="Company (optional)">
  <input name="checkout[shipping_address][address1]" autocomplete="shipping address-line1" placeholder="Address">
  <input name="checkout[shipping_address][address2]" autocomplete="shipping address-line2" placeholder="Apartment, suite, etc. (optional)">
  <input name="checkout[shipping_address][city]" autocomplete="shipping address-level2" placeholder="City">
  <select name="checkout[shipping_address][province]" autocomplete="shipping address-level1">
    <option value="">State</option><option value="AL">Alabama</option><option value="CA">California</option><option value="NY">New York</option>
  </select>
  <input name="checkout[shipping_address][zip]" autocomplete="shipping postal-code" placeholder="ZIP code">
  <input name="checkout[shipping_address][phone]" type="tel" autocomplete="shipping tel" placeholder="Phone">
  <h2>Payment</h2>
  <input name="number" autocomplete="cc-number" placeholder="Card number" inputmode="numeric">
  <input name="expiry" autocomplete="cc-exp" placeholder="Expiration date (MM / YY)">
  <input name="verification_value" autocomplete="cc-csc" placeholder="Security code">
  <input name="name" autocomplete="cc-name" placeholder="Name on card">
  <button type="submit">Pay now</button>
</form>`;

test("checkout page with autocomplete tokens: every address and card part", () => {
  const f = form(SHOP_CHECKOUT);
  const p = partsOf(f);
  assert.deepEqual(p, {
    "checkout[email]": "email",
    "checkout[shipping_address][country]": "country",
    "checkout[shipping_address][first_name]": "given-name",
    "checkout[shipping_address][last_name]": "family-name",
    "checkout[shipping_address][company]": "organization",
    "checkout[shipping_address][address1]": "address-line1",
    "checkout[shipping_address][address2]": "address-line2",
    "checkout[shipping_address][city]": "address-level2",
    "checkout[shipping_address][province]": "address-level1",
    "checkout[shipping_address][zip]": "postal-code",
    "checkout[shipping_address][phone]": "tel",
    number: "cc-number",
    expiry: "cc-exp",
    verification_value: "cc-csc",
    name: "cc-name",
  });
  const s = formSummary(classifyFields(f));
  assert.equal(s.cardNumber, true);
  assert.equal(s.address, true);
});

test("fill values for the checkout page: selects, expiry format, street lines", () => {
  const f = form(SHOP_CHECKOUT);
  const parts = classifyFields(f);
  const v = (name: string) => {
    const i = f.findIndex((x) => x.name === name);
    const part = parts[i]!;
    return part.startsWith("cc-") ? cardValue(part as never, f[i], CARD) : identityValue(part as never, f[i], ID, "en-US");
  };
  assert.deepEqual(v("checkout[shipping_address][country]"), { option: 2 }, "United States → US option");
  assert.deepEqual(v("checkout[shipping_address][province]"), { option: 2 }, "CA → California option");
  assert.deepEqual(v("checkout[shipping_address][address1]"), { text: "1 Market St" });
  assert.deepEqual(v("checkout[shipping_address][address2]"), { text: "Suite 400" });
  assert.deepEqual(v("expiry"), { text: "07 / 29" }, "placeholder MM / YY keeps its spacing");
  assert.deepEqual(v("number"), { text: "4111111111111111" });
  assert.deepEqual(v("name"), { text: "Alice Q Example" });
});

const WOO_BILLING = `
<form name="checkout" method="post" class="checkout woocommerce-checkout">
  <p class="form-row"><label for="billing_first_name">First name&nbsp;<abbr title="required">*</abbr></label>
    <input type="text" class="input-text" name="billing_first_name" id="billing_first_name" value=""></p>
  <p><label for="billing_last_name">Last name</label><input type="text" name="billing_last_name" id="billing_last_name"></p>
  <p><label for="billing_company">Company name (optional)</label><input type="text" name="billing_company" id="billing_company"></p>
  <p><label for="billing_country">Country / Region</label>
    <select name="billing_country" id="billing_country"><option value="">Select a country / region…</option>
      <option value="AF">Afghanistan</option><option value="AL">Albania</option><option value="DZ">Algeria</option><option value="AR">Argentina</option>
      <option value="AU">Australia</option><option value="AT">Austria</option><option value="BE">Belgium</option><option value="BR">Brazil</option>
      <option value="CA">Canada</option><option value="CN">China</option><option value="DK">Denmark</option><option value="FI">Finland</option>
      <option value="FR">France</option><option value="DE">Germany</option><option value="IN">India</option><option value="IE">Ireland</option>
      <option value="IT">Italy</option><option value="JP">Japan</option><option value="MX">Mexico</option><option value="NL">Netherlands</option>
      <option value="GB">United Kingdom (UK)</option><option value="US">United States (US)</option></select></p>
  <p><label for="billing_address_1">Street address</label>
    <input type="text" name="billing_address_1" id="billing_address_1" placeholder="House number and street name"></p>
  <p><label for="billing_address_2" class="screen-reader-text">Apartment, suite, unit, etc. (optional)</label>
    <input type="text" name="billing_address_2" id="billing_address_2" placeholder="Apartment, suite, unit, etc. (optional)"></p>
  <p><label for="billing_city">Town / City</label><input type="text" name="billing_city" id="billing_city"></p>
  <p><label for="billing_state">State / County</label><input type="text" name="billing_state" id="billing_state"></p>
  <p><label for="billing_postcode">Postcode / ZIP</label><input type="text" name="billing_postcode" id="billing_postcode"></p>
  <p><label for="billing_phone">Phone</label><input type="tel" name="billing_phone" id="billing_phone"></p>
  <p><label for="billing_email">Email address</label><input type="email" name="billing_email" id="billing_email"></p>
  <p><label for="order_comments">Order notes</label><textarea name="order_comments" id="order_comments"></textarea></p>
  <p><label for="coupon_code">Coupon</label><input name="coupon_code" id="coupon_code"></p>
</form>`;

test("billing form without autocomplete (labels and names only)", () => {
  const f = form(WOO_BILLING);
  assert.deepEqual(partsOf(f), {
    billing_first_name: "given-name",
    billing_last_name: "family-name",
    billing_company: "organization",
    billing_country: "country",
    billing_address_1: "address-line1",
    billing_address_2: "address-line2",
    billing_city: "address-level2",
    billing_state: "address-level1",
    billing_postcode: "postal-code",
    billing_phone: "tel",
    billing_email: "email",
    order_comments: null,
    coupon_code: null,
  });
  const parts = classifyFields(f);
  const i = f.findIndex((x) => x.name === "billing_country");
  assert.deepEqual(identityValue("country", f[i], ID), { option: 22 }, "United States → 'United States (US)'");
  const s = f.findIndex((x) => x.name === "billing_state");
  assert.deepEqual(identityValue(parts[s] as never, f[s], ID), { text: "CA" });
});

const LEGACY_CARD = `
<form method="post" action="Payment.aspx" id="aspnetForm">
  <table>
    <tr><td>Card Type</td><td><select name="ctl00$cphMain$ddlCardType" id="ddlCardType">
      <option value="">-- Select --</option><option value="VI">Visa</option><option value="MC">MasterCard</option><option value="AX">American Express</option></select></td></tr>
    <tr><td>Name on Card</td><td><input name="ctl00$cphMain$txtNameOnCard" type="text" id="txtNameOnCard"></td></tr>
    <tr><td>Card Number</td><td><input name="ctl00$cphMain$txtCardNumber" type="text" maxlength="19" id="txtCardNumber"></td></tr>
    <tr><td>Expiration</td><td>
      <select name="ctl00$cphMain$ddlExpMonth" id="ddlExpMonth"><option value="">Month</option>
        <option value="1">01 - January</option><option value="2">02 - February</option><option value="3">03 - March</option><option value="4">04 - April</option>
        <option value="5">05 - May</option><option value="6">06 - June</option><option value="7">07 - July</option><option value="8">08 - August</option>
        <option value="9">09 - September</option><option value="10">10 - October</option><option value="11">11 - November</option><option value="12">12 - December</option></select>
      <select name="ctl00$cphMain$ddlExpYear" id="ddlExpYear"><option value="">Year</option>
        <option value="26">2026</option><option value="27">2027</option><option value="28">2028</option><option value="29">2029</option><option value="30">2030</option><option value="31">2031</option></select></td></tr>
    <tr><td>CVV2</td><td><input name="ctl00$cphMain$txtCVV" type="password" maxlength="4" id="txtCVV"></td></tr>
  </table>
</form>`;

test("legacy card form: card type select, month/year selects, CVV as password field is still not a login", () => {
  const f = form(LEGACY_CARD);
  assert.deepEqual(partsOf(f), {
    ctl00$cphMain$ddlCardType: "cc-type",
    ctl00$cphMain$txtNameOnCard: "cc-name",
    ctl00$cphMain$txtCardNumber: "cc-number",
    ctl00$cphMain$ddlExpMonth: "cc-exp-month",
    ctl00$cphMain$ddlExpYear: "cc-exp-year",
    ctl00$cphMain$txtCVV: null, // type=password: OpenPassword never fills a CVV into a password-type box (logins own those)
  });
  const parts = classifyFields(f);
  const at = (n: string) => f.findIndex((x) => x.name.endsWith(n));
  assert.deepEqual(cardValue("cc-type", f[at("ddlCardType")], CARD), { option: 1 });
  assert.deepEqual(cardValue("cc-type", f[at("ddlCardType")], { ...CARD, type: "Mastercard" }), { option: 2 });
  assert.deepEqual(cardValue("cc-type", f[at("ddlCardType")], { ...CARD, type: "American Express" }), { option: 3 });
  assert.deepEqual(cardValue(parts[at("ddlExpMonth")] as never, f[at("ddlExpMonth")], CARD), { option: 7 }, "07 → '07 - July'");
  assert.deepEqual(cardValue(parts[at("ddlExpYear")] as never, f[at("ddlExpYear")], CARD), { option: 4 }, "2029 → value 29 / text 2029");
});

// ───────────────────────────── split fields ─────────────────────────────

const SPLIT_CARD = `
<form id="pay">
  <label for="cc1">Card number</label>
  <div class="cc-boxes">
    <input id="cc1" name="cc1" maxlength="4" inputmode="numeric">
    <input id="cc2" name="cc2" maxlength="4" inputmode="numeric">
    <input id="cc3" name="cc3" maxlength="4" inputmode="numeric">
    <input id="cc4" name="cc4" maxlength="4" inputmode="numeric">
  </div>
  <label>Expires <input name="exp_mm" maxlength="2" placeholder="MM"></label> /
  <input name="exp_yy" maxlength="2" placeholder="YY" aria-label="Expiry year">
  <label>CVC <input name="cvc" maxlength="4"></label>
  <label>Cardholder <input name="holder"></label>
</form>`;

test("split card number boxes and separate MM / YY inputs", () => {
  const f = form(SPLIT_CARD);
  const parts = classifyFields(f);
  assert.deepEqual(partsOf(f), { cc1: "cc-number", cc2: "cc-number", cc3: "cc-number", cc4: "cc-number", exp_mm: "cc-exp-month", exp_yy: "cc-exp-year", cvc: "cc-csc", holder: "cc-name" });
  const groups = numberGroups(parts);
  assert.deepEqual(groups, [[0, 1, 2, 3]]);
  const chunks = splitNumber(CARD.number, groups[0].map((i) => f[i].maxLength));
  assert.deepEqual(chunks, ["4111", "1111", "1111", "1111"]);
  assert.deepEqual(cardValue("cc-exp-month", f[4], CARD), { text: "07" });
  assert.deepEqual(cardValue("cc-exp-year", f[5], CARD), { text: "29" }, "maxlength 2 → 2-digit year");
});

test("amex split boxes 4-6-5 and an unlabelled box following the labelled one", () => {
  const f = form(`<form>
    <span>Card number</span><input name="cardnum_a" maxlength="4"><input name="b" maxlength="6"><input name="c" maxlength="5">
    <input name="cardExpiry" placeholder="MM/YYYY"><input name="cvv" maxlength="4"></form>`);
  const parts = classifyFields(f);
  assert.deepEqual(parts, ["cc-number", "cc-number", "cc-number", "cc-exp", "cc-csc"]);
  assert.deepEqual(splitNumber("378282246310005", [4, 6, 5]), ["3782", "822463", "10005"]);
  assert.deepEqual(cardValue("cc-exp", f[3], CARD), { text: "07/2029" });
});

test("split boxes capture: the digits of all boxes make the card number", () => {
  const f = form(SPLIT_CARD);
  const vals = ["4111", "1111", "1111", "1111", "7", "29", "123", "Alice Example"];
  f.forEach((x, i) => (x.value = vals[i]));
  const card = extractCard(f, classifyFields(f));
  assert.deepEqual(card, { name: "Alice Example", number: "4111111111111111", expMonth: "07", expYear: "2029", csc: "123", type: "" });
});

// ───────────────────────────── placeholder-only / aria / React-style ─────────────────────────────

test("placeholder-only and aria-labelledby fields (no names)", () => {
  const f = form(`<form>
    <div id="l-num">Card number</div><input aria-labelledby="l-num" inputmode="numeric">
    <input placeholder="MM / YY"><input placeholder="CVC"><input placeholder="ZIP" aria-label="Billing ZIP code">
  </form>`);
  assert.deepEqual(classifyFields(f), ["cc-number", "cc-exp", "cc-csc", "postal-code"]);
});

test("a bare 'Name' next to the card number is the cardholder; with an address it's the person", () => {
  const card = form(`<form><label for="n">Name</label><input id="n" name="name"><label for="c">Card number</label><input id="c" name="card"><input name="cvc"></form>`);
  assert.deepEqual(classifyFields(card), ["cc-name", "cc-number", "cc-csc"]);
  const addr = form(`<form><label for="n">Name</label><input id="n" name="name"><input name="street" placeholder="Street"><input name="zip" placeholder="ZIP">
    <input name="city" placeholder="City"><input name="cardnumber" autocomplete="cc-number"></form>`);
  assert.equal(classifyFields(addr)[0], "name");
});

// ───────────────────────────── not card / address ─────────────────────────────

test("login, one-time-code and search forms have no card or address fields", () => {
  const login = form(`<form><label for="u">Email or username</label><input id="u" name="login" autocomplete="username"><input type="password" name="password"></form>`);
  assert.deepEqual(classifyFields(login), [null, null]);
  const otp = form(`<form><label for="c">Enter the security code we sent you</label><input id="c" name="code" inputmode="numeric" maxlength="6"></form>`);
  assert.deepEqual(classifyFields(otp), [null], "'security code' without a card number isn't a CVC");
  const search = form(`<form role="search"><input type="search" name="q" placeholder="Search"><input name="promo" placeholder="Promo code"></form>`);
  assert.deepEqual(classifyFields(search), [null, null]);
  const signup = form(`<form><input name="email" type="email"><input name="username" placeholder="Choose a username"><input type="password" name="pw"></form>`);
  assert.deepEqual(classifyFields(signup), ["email", null, null]);
});

test("gift card and membership numbers are not credit cards", () => {
  const f = form(`<form><input name="giftCardNumber" placeholder="Gift card number"><input name="memberCardNo" placeholder="Membership card number"></form>`);
  assert.deepEqual(classifyFields(f), [null, null]);
});

// ───────────────────────────── other languages, birthdays ─────────────────────────────

test("German address form", () => {
  const f = form(`<form>
    <label for="a">Vorname</label><input id="a" name="vorname">
    <label for="b">Nachname</label><input id="b" name="nachname">
    <label for="c">Straße und Hausnummer</label><input id="c" name="strasse">
    <label for="d">PLZ</label><input id="d" name="plz">
    <label for="e">Ort</label><input id="e" name="ort">
    <label for="f">Land</label><select id="f" name="land"><option value="DE">Deutschland</option><option value="AT">Österreich</option><option value="CH">Schweiz</option></select>
    <label for="g">Telefon</label><input id="g" name="telefon">
  </form>`);
  assert.deepEqual(classifyFields(f), ["given-name", "family-name", "address-line1", "postal-code", "address-level2", "country", "tel"]);
  assert.equal(countryCode("Deutschland"), "DE");
});

test("birthday as one date input and as day / month / year selects", () => {
  const one = form(`<form><label for="dob">Date of birth</label><input type="date" id="dob" name="dob"></form>`);
  assert.deepEqual(classifyFields(one), ["bday"]);
  assert.deepEqual(identityValue("bday", one[0], ID), { text: "1990-04-23" });
  const text = form(`<form><input name="birthdate" placeholder="DD.MM.YYYY"></form>`);
  assert.deepEqual(identityValue("bday", text[0], ID, "de-DE"), { text: "23.04.1990" });

  const days = Array.from({ length: 31 }, (_, i) => `<option value="${i + 1}">${i + 1}</option>`).join("");
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].map((m, i) => `<option value="${i + 1}">${m}</option>`).join("");
  const years = Array.from({ length: 80 }, (_, i) => `<option>${2010 - i}</option>`).join("");
  const sel = form(`<form><label>Birthday</label>
    <select name="bday_day" aria-label="Birthday day"><option value="">Day</option>${days}</select>
    <select name="bday_month"><option value="">Month</option>${months}</select>
    <select name="bday_year"><option value="">Year</option>${years}</select></form>`);
  const parts = classifyFields(sel);
  assert.deepEqual(parts, ["bday-day", "bday-month", "bday-year"]);
  assert.deepEqual(identityValue("bday-day", sel[0], ID), { option: 23 });
  assert.deepEqual(identityValue("bday-month", sel[1], ID), { option: 4 });
  assert.deepEqual(identityValue("bday-year", sel[2], ID), { option: 21 }, "1990 among 2010…1931");
});

test("birthdays follow the order the field shows, whatever the page's language", () => {
  const fill = (attrs: string, lang = "en-US") => {
    const f = form(`<form><input name="birthdate" ${attrs}></form>`);
    assert.deepEqual(classifyFields(f), ["bday"], attrs);
    return (identityValue("bday", f[0], ID, lang) as { text: string }).text;
  };
  for (const [shown, want] of [
    ["DD/MM/YYYY", "23/04/1990"],
    ["MM/DD/YYYY", "04/23/1990"],
    ["YYYY-MM-DD", "1990-04-23"],
    ["YYYY/MM/DD", "1990/04/23"],
    ["dd.mm.yy", "23.04.90"],
    ["TT.MM.JJJJ", "23.04.1990"],
    ["TT.MM.JJ", "23.04.90"],
    ["jj/mm/aaaa", "23/04/1990"],
    ["gg/mm/aaaa", "23/04/1990"],
    ["dd-mm-jjjj", "23-04-1990"],
    ["dd.mm.åååå", "23.04.1990"],
    ["ДД.ММ.ГГГГ", "23.04.1990"],
    ["DD / MM / YYYY", "23 / 04 / 1990"],
    ["DDMMYYYY", "23041990"],
    ["YYYYMMDD", "19900423"],
    ["e.g. 31/12/1980", "23/04/1990"],
    ["12/31/1980", "04/23/1990"],
    ["1980-12-31", "1990-04-23"],
  ])
    assert.equal(fill(`placeholder="${shown}"`, "de"), want, shown);
  assert.equal(fill(`aria-label="Date of birth (day/month/year)" placeholder="01/02/1980"`, "fr"), "23/04/1990", "an example that doesn't tell: the language's order");
  assert.equal(fill(""), "04/23/1990");
  assert.equal(fill("", "ja"), "1990/04/23");
  assert.equal(fill("", "sv-SE"), "1990-04-23");
});

test("loyalty, bonus and ID card numbers are not credit cards", () => {
  for (const label of ["Loyalty card number", "Rewards card number", "Bonus card number", "Clubcard number", "Frequent flyer card number", "Kundenkarte Kartennummer", "Numéro de carte de fidélité", "ID card number", "Insurance card number", "Student card number"])
    assert.deepEqual(classifyFields(form(`<form><label for="n">${label}</label><input id="n"></form>`)), [null], label);
});

test("card expiry years that start later than this year, or are few", () => {
  const y = new Date().getFullYear();
  for (const years of [Array.from({ length: 10 }, (_, i) => y + 1 + i), Array.from({ length: 8 }, (_, i) => y + 3 + i), [y, y + 1, y + 2]]) {
    const months = Array.from({ length: 12 }, (_, i) => `<option>${String(i + 1).padStart(2, "0")}</option>`).join("");
    const f = form(`<form><label for="n">Card number</label><input id="n"><select name="m"><option value="">Month</option>${months}</select><select name="y"><option value="">Year</option>${years.map((x) => `<option>${x}</option>`).join("")}</select></form>`);
    assert.deepEqual(classifyFields(f), ["cc-number", "cc-exp-month", "cc-exp-year"], String(years[0]));
    const at = years.length - 1;
    assert.deepEqual(cardValue("cc-exp-year", f[2], { ...CARD, expYear: String(years[at]) }), { option: at + 1 });
  }
});

// ───────────────────────────── payment iframes ─────────────────────────────

test("payment-provider iframes: each field alone in its own document is recognised", () => {
  const num = parseForms(`<div class="InputContainer"><input class="InputElement" name="cardnumber" autocomplete="cc-number" aria-label="Credit or debit card number" placeholder="1234 1234 1234 1234" inputmode="numeric"></div>`).all;
  const exp = parseForms(`<input name="exp-date" autocomplete="cc-exp" aria-label="Credit or debit card expiration date" placeholder="MM / YY">`).all;
  const cvc = parseForms(`<input name="cvc" autocomplete="cc-csc" aria-label="Credit or debit card CVC/CVV" placeholder="CVC">`).all;
  const hosted = parseForms(`<input id="credit-card-number" name="credit-card-number" placeholder="4111 1111 1111 1111">`).all;
  assert.deepEqual([classifyFields(num), classifyFields(exp), classifyFields(cvc), classifyFields(hosted)], [["cc-number"], ["cc-exp"], ["cc-csc"], ["cc-number"]]);
  assert.deepEqual(cardValue("cc-exp", exp[0], CARD), { text: "07 / 29" });
});

const frame = (frameId: number, origin: string, extra: Partial<FrameRef> = {}): FrameRef => ({ frameId, origin, secure: origin.startsWith("https:"), focused: false, ...extra });

test("frame policy: cards go to the top page and the origin the person chose, never to other cross-origin frames", () => {
  const frames = [
    frame(0, "https://shop.example"),
    frame(1, "https://js.pay.example"), // number
    frame(2, "https://js.pay.example"), // expiry
    frame(3, "https://ads.example"),
    frame(4, "null"),
    frame(5, "https://shop.example"),
  ];
  // chose a field in the payment frame → top page + all frames of the payment origin
  let plan = formFillTargets(frames, "card", 1);
  assert.ok(plan.ok);
  assert.deepEqual(plan.targets.map((f) => f.frameId), [0, 1, 2, 5]);
  // chose a field in the top page → top origin only; payment frames are NOT filled
  plan = formFillTargets(frames, "card", 0);
  assert.ok(plan.ok);
  assert.deepEqual(plan.targets.map((f) => f.frameId), [0, 5]);
  // popup / shortcut: the focused frame is the choice
  plan = formFillTargets(frames.map((f) => (f.frameId === 2 ? { ...f, focused: true } : f)), "card", null);
  assert.ok(plan.ok);
  assert.deepEqual(plan.targets.map((f) => f.frameId), [0, 1, 2, 5]);
  // the opaque-origin frame can never be the choice: falls back to the top page
  plan = formFillTargets(frames, "card", 4);
  assert.ok(plan.ok);
  assert.deepEqual(plan.targets.map((f) => f.frameId), [0, 5]);
  // the ad frame chosen (the person really clicked into it): only that origin besides the top page
  plan = formFillTargets(frames, "card", 3);
  assert.ok(plan.ok);
  assert.deepEqual(plan.targets.map((f) => f.frameId), [0, 3, 5]);
});

test("frame policy: no cards into insecure contexts (http page, https frame inside an http page)", () => {
  const frames = [frame(0, "http://shop.example"), frame(1, "https://js.pay.example", { secure: false })];
  const plan = formFillTargets(frames, "card", 1);
  assert.equal(plan.ok, false);
  const local = formFillTargets([frame(0, "http://localhost:5585", { secure: true })], "card", 0);
  assert.ok(local.ok && local.targets.length === 1, "localhost is a secure context");
  const addr = formFillTargets(frames, "identity", 0);
  assert.ok(addr.ok && addr.targets.length === 1, "addresses may go to http pages, still not to cross-origin frames");
});

// ───────────────────────────── capture ─────────────────────────────

test("capture: a submitted checkout gives a card (Luhn-checked) and an address", () => {
  const f = form(SHOP_CHECKOUT);
  const vals: Record<string, string> = {
    "checkout[email]": "bob@example.org",
    "checkout[shipping_address][first_name]": "Bob",
    "checkout[shipping_address][last_name]": "Builder",
    "checkout[shipping_address][address1]": "22 Elm Road",
    "checkout[shipping_address][address2]": "Flat 3",
    "checkout[shipping_address][city]": "Springfield",
    "checkout[shipping_address][zip]": "12345",
    "checkout[shipping_address][phone]": "555-0199",
    number: "5555 5555 5555 4444",
    expiry: "11 / 28",
    verification_value: "321",
    name: "Bob Builder",
  };
  for (const x of f) if (vals[x.name] !== undefined) x.value = vals[x.name];
  const parts = classifyFields(f);
  assert.deepEqual(extractCard(f, parts), { name: "Bob Builder", number: "5555555555554444", expMonth: "11", expYear: "2028", csc: "321", type: "" });
  const id = extractIdentity(f, parts)!;
  assert.equal(id.street, "22 Elm Road\nFlat 3");
  assert.equal(id.country, "United States");
  assert.equal(id.region, "", "the province select still shows its placeholder");
  assert.deepEqual([id.firstName, id.lastName, id.city, id.postcode, id.email, id.phone], ["Bob", "Builder", "Springfield", "12345", "bob@example.org", "555-0199"]);
  // a mistyped number is not offered for saving
  f.find((x) => x.name === "number")!.value = "4111 1111 1111 1112";
  assert.equal(extractCard(f, parts), null);
});

test("helpers: Luhn, expiry parsing, word splitting, countries and regions", () => {
  assert.equal(luhn("4111 1111 1111 1111"), true);
  assert.equal(luhn("4111 1111 1111 1112"), false);
  assert.deepEqual(parseExpiry("2029-07"), { month: "07", year: "2029" });
  assert.deepEqual(parseExpiry("7/29"), { month: "07", year: "2029" });
  assert.deepEqual(parseExpiry("0729"), { month: "07", year: "2029" });
  assert.equal(words("ccExpMonth"), "cc exp month");
  assert.equal(words("ctl00$cphMain$txtCardNumber"), "ctl00 cph main txt card number");
  assert.equal(words("billing_address_1"), "billing address 1");
  assert.ok(sameCountry("USA", "United States"));
  assert.ok(sameCountry("gb", "United Kingdom"));
  assert.ok(!sameCountry("Austria", "Australia"));
  assert.ok(sameRegion("CA", "California"));
  assert.ok(sameRegion("new york", "NY"));
});
