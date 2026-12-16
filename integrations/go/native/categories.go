package native

// packages/core/src/categories.ts: item categories and the fields a new item of each gets. Labels, section titles
// and menu values are stored in English (other code finds fields by them); the apps translate them for display.

import (
	"regexp"
	"strings"
)

type fieldSpec struct {
	label, typ, purpose string
	options             []string
}

type sectionSpec struct {
	title  string
	fields []fieldSpec
}

type categoryDef struct {
	id, name, plural string
	fields           []fieldSpec
	sections         []sectionSpec
	website          bool
	subtitle         []string
}

func fs(label string, typ ...string) fieldSpec {
	t := FieldText
	if len(typ) > 0 {
		t = typ[0]
	}
	return fieldSpec{label: label, typ: t}
}

func (f fieldSpec) purposed(p string) fieldSpec    { f.purpose = p; return f }
func (f fieldSpec) opts(o ...string) fieldSpec     { f.options = o; return f }
func sec(title string, f ...fieldSpec) sectionSpec { return sectionSpec{title, f} }

var (
	cardTypes = []string{"Visa", "Mastercard", "American Express", "Discover", "Diners Club", "JCB", "UnionPay", "Maestro", "RuPay", "Other"}
	security  = []string{"None", "SSL", "TLS"}
	authKinds = []string{"None", "Password", "MD5 Challenge-Response", "Kerberos v5", "NTLM"}
	sexes     = []string{"", "Female", "Male", "Non-binary", "Other"}
)

var categories = []categoryDef{
	{id: "LOGIN", name: "Login", plural: "Logins", website: true, subtitle: []string{"username"},
		fields: []fieldSpec{fs("username").purposed(PurposeUsername), fs("password", FieldConcealed).purposed(PurposePassword)}},
	{id: "SECURE_NOTE", name: "Secure Note", plural: "Secure Notes"},
	{id: "CREDIT_CARD", name: "Credit Card", plural: "Credit Cards", subtitle: []string{"number"},
		fields: []fieldSpec{fs("cardholder name"), fs("type", FieldCreditCardType).opts(cardTypes...), fs("number", FieldCreditCardNumber),
			fs("verification number", FieldConcealed), fs("expiry date", FieldMonthYear), fs("valid from", FieldMonthYear)},
		sections: []sectionSpec{
			sec("Contact Information", fs("issuing bank"), fs("phone (local)", FieldPhone), fs("phone (toll free)", FieldPhone), fs("phone (intl)", FieldPhone), fs("website", FieldURL)),
			sec("Additional Details", fs("PIN", FieldConcealed), fs("credit limit"), fs("cash withdrawal limit"), fs("interest rate"), fs("issue number")),
		}},
	{id: "IDENTITY", name: "Identity", plural: "Identities", subtitle: []string{"first name", "email"},
		sections: []sectionSpec{
			sec("Identification", fs("first name"), fs("initial"), fs("last name"), fs("sex", FieldMenu).opts(sexes...), fs("birth date", FieldDate),
				fs("occupation"), fs("company"), fs("department"), fs("job title")),
			sec("Address", fs("address", FieldAddress), fs("default phone", FieldPhone), fs("home", FieldPhone), fs("cell", FieldPhone), fs("business", FieldPhone)),
			sec("Internet Details", fs("username"), fs("reminder question"), fs("reminder answer", FieldConcealed), fs("email", FieldEmail), fs("website", FieldURL)),
		}},
	{id: "API_CREDENTIAL", name: "API Credentials", plural: "API Credentials", subtitle: []string{"username", "hostname"},
		fields: []fieldSpec{fs("username"), fs("credential", FieldConcealed), fs("type", FieldMenu).opts("", "bearer", "jwt", "oauth", "api key", "basic", "other"),
			fs("filename"), fs("valid from", FieldDate), fs("expires", FieldDate), fs("hostname")}},
	{id: "DOCUMENT", name: "Document", plural: "Documents", subtitle: []string{"document"}, fields: []fieldSpec{fs("document", FieldFile)}},
	{id: "BANK_ACCOUNT", name: "Bank Account", plural: "Bank Accounts", subtitle: []string{"bank name", "name on account"},
		fields: []fieldSpec{fs("bank name"), fs("name on account"), fs("type", FieldMenu).opts("", "Checking", "Savings", "Line of Credit", "ATM", "Money Market", "Other"),
			fs("routing number"), fs("account number", FieldConcealed), fs("SWIFT"), fs("IBAN", FieldConcealed), fs("PIN", FieldConcealed)},
		sections: []sectionSpec{sec("Branch Information", fs("phone", FieldPhone), fs("address", FieldAddress))}},
	{id: "CRYPTO_WALLET", name: "Crypto Wallet", plural: "Crypto Wallets", subtitle: []string{"wallet address"},
		fields:   []fieldSpec{fs("recovery phrase", FieldConcealed), fs("password", FieldConcealed).purposed(PurposePassword), fs("wallet address")},
		sections: []sectionSpec{sec("Wallet", fs("wallet type", FieldMenu).opts("", "Hardware", "Software", "Paper", "Exchange"), fs("network"))}},
	{id: "DATABASE", name: "Database", plural: "Databases", subtitle: []string{"server", "database"},
		fields: []fieldSpec{fs("type", FieldMenu).opts("", "PostgreSQL", "MySQL", "MariaDB", "SQL Server", "Oracle", "SQLite", "MongoDB", "Redis", "DB2", "Sybase", "Other"),
			fs("server"), fs("port"), fs("database"), fs("username").purposed(PurposeUsername), fs("password", FieldConcealed).purposed(PurposePassword),
			fs("SID"), fs("alias"), fs("connection options")}},
	{id: "DRIVER_LICENSE", name: "Driver License", plural: "Driver Licenses", subtitle: []string{"full name"},
		fields: []fieldSpec{fs("full name"), fs("address", FieldAddress), fs("date of birth", FieldDate), fs("sex", FieldMenu).opts(sexes...), fs("height"),
			fs("number"), fs("license class"), fs("conditions / restrictions"), fs("state"), fs("country"), fs("expiry date", FieldMonthYear)}},
	{id: "EMAIL_ACCOUNT", name: "Email", plural: "Email Accounts", subtitle: []string{"username"},
		fields: []fieldSpec{fs("type", FieldMenu).opts("", "IMAP", "POP3", "Exchange"), fs("username").purposed(PurposeUsername), fs("server"), fs("port number"),
			fs("password", FieldConcealed).purposed(PurposePassword), fs("security", FieldMenu).opts(security...), fs("auth method", FieldMenu).opts(authKinds...)},
		sections: []sectionSpec{
			sec("SMTP", fs("SMTP server"), fs("port number"), fs("username"), fs("password", FieldConcealed), fs("security", FieldMenu).opts(security...),
				fs("auth method", FieldMenu).opts(authKinds...)),
			sec("Contact Information", fs("provider"), fs("provider's website", FieldURL), fs("phone (local)", FieldPhone), fs("phone (toll free)", FieldPhone)),
		}},
	{id: "MEDICAL_RECORD", name: "Medical Record", plural: "Medical Records", subtitle: []string{"patient", "healthcare professional"},
		fields:   []fieldSpec{fs("date", FieldDate), fs("location"), fs("healthcare professional"), fs("patient"), fs("reason for visit", FieldMultiline)},
		sections: []sectionSpec{sec("Medication", fs("medication"), fs("dosage"), fs("medication notes", FieldMultiline))}},
	{id: "MEMBERSHIP", name: "Membership", plural: "Memberships", website: true, subtitle: []string{"member name", "member ID"},
		fields: []fieldSpec{fs("group"), fs("member name"), fs("member since", FieldMonthYear), fs("expiry date", FieldMonthYear), fs("member ID"),
			fs("PIN", FieldConcealed), fs("telephone", FieldPhone)}},
	{id: "OUTDOOR_LICENSE", name: "Outdoor License", plural: "Outdoor Licenses", subtitle: []string{"full name"},
		fields: []fieldSpec{fs("full name"), fs("valid from", FieldDate), fs("expires", FieldDate), fs("approved wildlife"), fs("maximum quota"), fs("state"), fs("country")}},
	{id: "PASSPORT", name: "Passport", plural: "Passports", subtitle: []string{"full name", "number"},
		fields: []fieldSpec{fs("type"), fs("issuing country"), fs("number"), fs("full name"), fs("sex", FieldMenu).opts("", "Female", "Male", "X"), fs("nationality"),
			fs("issuing authority"), fs("date of birth", FieldDate), fs("place of birth"), fs("issued on", FieldDate), fs("expiry date", FieldDate)}},
	{id: "PASSWORD", name: "Password", plural: "Passwords", fields: []fieldSpec{fs("password", FieldConcealed).purposed(PurposePassword)}},
	{id: "REWARD_PROGRAM", name: "Rewards", plural: "Reward Programs", subtitle: []string{"company name", "member ID"},
		fields: []fieldSpec{fs("company name"), fs("member name"), fs("member ID"), fs("PIN", FieldConcealed)},
		sections: []sectionSpec{sec("More Information", fs("member since", FieldMonthYear), fs("customer service phone", FieldPhone),
			fs("phone for reservations", FieldPhone), fs("website", FieldURL))}},
	{id: "SSH_KEY", name: "SSH Key", plural: "SSH Keys", subtitle: []string{"private key"}, fields: []fieldSpec{fs("private key", FieldSSHKey)}},
	{id: "SERVER", name: "Server", plural: "Servers", subtitle: []string{"URL", "username"},
		fields: []fieldSpec{fs("URL", FieldURL), fs("username").purposed(PurposeUsername), fs("password", FieldConcealed).purposed(PurposePassword)},
		sections: []sectionSpec{
			sec("Admin Console", fs("admin console URL", FieldURL), fs("admin console username"), fs("console password", FieldConcealed)),
			sec("Hosting Provider", fs("name"), fs("website", FieldURL), fs("support URL", FieldURL), fs("support phone", FieldPhone)),
		}},
	{id: "SOCIAL_SECURITY_NUMBER", name: "Social Security Number", plural: "Social Security Numbers", subtitle: []string{"name"},
		fields: []fieldSpec{fs("name"), fs("number", FieldConcealed)}},
	{id: "SOFTWARE_LICENSE", name: "Software License", plural: "Software Licenses", subtitle: []string{"version", "licensed to"},
		fields: []fieldSpec{fs("version"), fs("license key", FieldMultiline)},
		sections: []sectionSpec{
			sec("Customer", fs("licensed to"), fs("registered email", FieldEmail), fs("company")),
			sec("Publisher", fs("download page", FieldURL), fs("publisher"), fs("website", FieldURL), fs("retail price"), fs("support email", FieldEmail)),
			sec("Order", fs("purchase date", FieldDate), fs("order number"), fs("order total")),
		}},
	{id: "WIRELESS_ROUTER", name: "Wireless Router", plural: "Wireless Routers", subtitle: []string{"network name", "base station name"},
		fields: []fieldSpec{fs("base station name"), fs("base station password", FieldConcealed).purposed(PurposePassword), fs("server / IP address"),
			fs("AirPort ID"), fs("network name"),
			fs("wireless security", FieldMenu).opts("", "None", "WEP", "WPA", "WPA2 Personal", "WPA2 Enterprise", "WPA3 Personal", "WPA3 Enterprise"),
			fs("wireless network password", FieldConcealed), fs("attached storage password", FieldConcealed)}},
	// named variables for programs (environments.ts): every field's label is a variable name
	{id: "ENVIRONMENT", name: "Environment", plural: "Environments"},
}

func category(id string) *categoryDef {
	for i := range categories {
		if categories[i].id == id {
			return &categories[i]
		}
	}
	return nil
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

func normCategory(s string) string { return nonAlnum.ReplaceAllString(jsLower(s), "") }

// parseCategory is the SDK's categories.ts parseCategory: "login", "Secure Note", "secure-note", "SECURE_NOTE",
// "API Credentials", "note", "ssn", "wifi"….
func parseCategory(input string) (string, error) {
	n := normCategory(input)
	for _, c := range categories {
		if normCategory(c.id) == n || normCategory(c.name) == n || normCategory(c.plural) == n {
			return c.id, nil
		}
	}
	switch n {
	case "note":
		return "SECURE_NOTE", nil
	case "ssn":
		return "SOCIAL_SECURITY_NUMBER", nil
	case "wifi":
		return "WIRELESS_ROUTER", nil
	}
	var slugs []string
	for _, c := range categories {
		slugs = append(slugs, strings.ReplaceAll(strings.ToLower(c.id), "_", "-"))
	}
	return "", newError(CodeInvalid, "Unknown category %q", input).withHint("Categories: " + strings.Join(slugs, ", "))
}

func specToField(s fieldSpec) Field {
	f := Field{ID: newID(), Type: s.typ, Label: s.label, Purpose: s.purpose}
	if s.options != nil {
		f.Options = append([]string{}, s.options...)
	}
	if s.typ == FieldAddress {
		f.Address = &Address{}
	}
	return f
}

// templateSections is categories.ts templateSections.
func templateSections(cat *categoryDef) []Section {
	main := Section{ID: "main", Fields: []Field{}}
	for _, f := range cat.fields {
		main.Fields = append(main.Fields, specToField(f))
	}
	out := []Section{main}
	for _, s := range cat.sections {
		sec := Section{ID: newID(), Title: s.title, Fields: []Field{}}
		for _, f := range s.fields {
			sec.Fields = append(sec.Fields, specToField(f))
		}
		out = append(out, sec)
	}
	return out
}

// ───────────────────────────── subtitles ─────────────────────────────

var nonDigit = regexp.MustCompile(`\D`)

func cardLast4(num string) string {
	d := nonDigit.ReplaceAllString(num, "")
	if len(d) > 4 {
		return d[len(d)-4:]
	}
	return d
}

var cardPatterns = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`^4`), "Visa"},
	{regexp.MustCompile(`^(5[1-5]|2[2-7])`), "Mastercard"},
	{regexp.MustCompile(`^3[47]`), "American Express"},
	{regexp.MustCompile(`^(6011|65|64[4-9])`), "Discover"},
	{regexp.MustCompile(`^3(0[0-5]|[68])`), "Diners Club"},
	{regexp.MustCompile(`^35`), "JCB"},
	{regexp.MustCompile(`^62`), "UnionPay"},
	{regexp.MustCompile(`^(50|5[6-9]|6)`), "Maestro"},
}

func detectCardType(num string) string {
	d := nonDigit.ReplaceAllString(num, "")
	for _, p := range cardPatterns {
		if p.re.MatchString(d) {
			return p.name
		}
	}
	return ""
}

// itemSubtitle is items.ts itemSubtitle: the line under the title in item lists.
func itemSubtitle(it *Item) string {
	def := category(it.Category)
	if def == nil {
		return ""
	}
	value := func(label string) string {
		if f := it.FieldByLabel(label); f != nil {
			return f.Value
		}
		return ""
	}
	switch it.Category {
	case "CREDIT_CARD":
		if n := value("number"); n != "" {
			t := value("type")
			if t == "" {
				t = detectCardType(n)
			}
			if t != "" {
				t += " "
			}
			return t + "•••• " + cardLast4(n)
		}
	case "IDENTITY":
		var parts []string
		for _, l := range []string{"first name", "last name"} {
			if v := value(l); v != "" {
				parts = append(parts, v)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
	case "DOCUMENT", "SSH_KEY":
		if fields := it.Fields(); len(fields) > 0 {
			f := fields[0]
			if f.File != nil {
				return f.File.Name
			}
			if f.Type == FieldSSHKey && f.Value != "" {
				return "SSH key"
			}
		}
	}
	for _, l := range def.subtitle {
		if v := value(l); v != "" {
			return v
		}
	}
	if it.Category == "SECURE_NOTE" && it.Notes != "" {
		line, _, _ := strings.Cut(it.Notes, "\n")
		return truncateUTF16(line, 80)
	}
	if it.Category == "LOGIN" || it.Category == "PASSWORD" {
		if u := it.PrimaryURL(); u != "" {
			return hostname(u)
		}
	}
	return ""
}

// truncateUTF16 is s.slice(0, n) in JavaScript, which counts UTF-16 code units.
func truncateUTF16(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xFFFF {
			w = 2
		}
		if units+w > n {
			if units < n && w == 2 {
				return s[:i] + "\ufffd" // half a surrogate pair
			}
			return s[:i]
		}
		units += w
	}
	return s
}
