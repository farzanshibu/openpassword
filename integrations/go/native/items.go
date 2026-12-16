package native

// Building and changing items the way the TypeScript SDK does (packages/sdk/src/item-input.ts and client.ts), so
// items made here look the same in the apps: category templates, fields matched by label, values checked by type,
// the previous version kept in the item's history.

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// FieldDelete as FieldInput.Type removes the field.
const FieldDelete = "delete"

// String returns a pointer to s, for FieldInput.Value and ItemPatch.
func String(s string) *string { return &s }

// Bool returns a pointer to b.
func Bool(b bool) *bool { return &b }

// URL is a web address to put on an item.
type URL struct {
	URL string
	// Label defaults to "website".
	Label string
}

// FileInput is an attachment to encrypt and upload.
type FileInput struct {
	Name string
	Data []byte
	// Mime defaults to one guessed from the name.
	Mime string
}

// FieldInput sets one field. A field is found by its label or id (in Section when given, else the primary section
// first, then the others) and added when missing; a section that doesn't exist yet is added.
type FieldInput struct {
	// Section is a section's title or id; empty means wherever the label is (new fields go to the primary section).
	Section string
	Label   string
	// Type such as "text", "concealed" (or "password"), "url", "email", "otp", "date", "monthYear", "multiline",
	// "menu", "address", "sshKey", "reference" (Value names another item), "file" or FieldDelete. Empty keeps the
	// field's type; a new field is then "text" ("concealed" for a field labelled "password").
	Type string
	// Value nil leaves the value alone. Use String.
	Value   *string
	Purpose string
	Options []string
	// Address is the value of an address field.
	Address *Address
	// File attaches a file (Type is then "file").
	File *FileInput
}

// NewItem describes an item to create.
type NewItem struct {
	// Vault is a vault name or id; empty means the Personal vault, or the only vault this account can add items to.
	Vault string
	// Category is a category id or name, such as "login" (the default), "api-credential", "database" or "secure-note".
	Category string
	// Title defaults to the first website's host, or "Untitled <category>".
	Title    string
	Fields   []FieldInput
	URLs     []URL
	Tags     []string
	Notes    string
	Favorite bool
}

// ItemPatch changes an item. Nil members stay as they are; a pointer to an empty string or slice clears.
type ItemPatch struct {
	Title    *string
	URLs     *[]URL
	Tags     *[]string
	Notes    *string
	Favorite *bool
	Fields   []FieldInput
	// RemoveFields are labels ("Section.label" works) or ids of fields to remove.
	RemoveFields []string
}

// ───────────────────────────── assignments (item-input.ts) ─────────────────────────────

type assignment struct {
	section    string
	hasSection bool
	label      string
	typ        string
	value      string
	address    *Address
	options    []string
	purpose    string
	file       *FileInput
}

var fieldTypeAliases = map[string]string{
	"text": FieldText, "string": FieldText, "password": FieldConcealed, "concealed": FieldConcealed, "secret": FieldConcealed,
	"email": FieldEmail, "url": FieldURL, "link": FieldURL, "phone": FieldPhone, "date": FieldDate, "monthyear": FieldMonthYear,
	"month": FieldMonthYear, "otp": FieldOTP, "totp": FieldOTP, "address": FieldAddress, "menu": FieldMenu,
	"multiline": FieldMultiline, "sshkey": FieldSSHKey, "ssh": FieldSSHKey, "creditcardnumber": FieldCreditCardNumber,
	"ccnum": FieldCreditCardNumber, "creditcardtype": FieldCreditCardType, "cctype": FieldCreditCardType,
	"reference": FieldReference, "file": FieldFile, "delete": FieldDelete, "passkey": FieldPasskey,
}

var notLetter = regexp.MustCompile(`[^a-z]`)

// fieldTypeOf is item-input.ts fieldTypeOf.
func fieldTypeOf(name string) (string, error) {
	t := fieldTypeAliases[notLetter.ReplaceAllString(jsLower(name), "")]
	switch t {
	case "":
		var kinds []string
		for _, v := range []string{FieldText, FieldConcealed, FieldEmail, FieldURL, FieldPhone, FieldDate, FieldMonthYear, FieldOTP, FieldAddress,
			FieldMenu, FieldMultiline, FieldSSHKey, FieldCreditCardNumber, FieldCreditCardType, FieldReference, FieldFile, FieldDelete} {
			kinds = append(kinds, v)
		}
		return "", newError(CodeInvalid, "Unknown field type %q", name).withHint("Types: " + strings.Join(kinds, ", "))
	case FieldPasskey:
		return "", newError(CodeInvalid, "Passkeys can't be created or changed here.").withHint("Save passkeys with the browser extension or the apps.")
	}
	return t, nil
}

// templateAssignments is item-input.ts templateAssignments for FieldInputs.
func templateAssignments(fields []FieldInput) ([]assignment, error) {
	var out []assignment
	for _, f := range fields {
		if jsTrim(f.Label) == "" {
			return nil, newError(CodeInvalid, `Every field needs a "label".`)
		}
		if f.Type == FieldPasskey {
			continue // shown in items, never written
		}
		a := assignment{section: f.Section, hasSection: f.Section != "", label: f.Label, typ: f.Type, address: f.Address, options: f.Options, purpose: f.Purpose}
		switch {
		case f.File != nil:
			a.typ, a.file, a.value = FieldFile, f.File, f.File.Name
		case f.Value != nil:
			a.value = *f.Value
		case f.Address == nil && f.Type != FieldDelete:
			continue // nothing to set
		}
		out = append(out, a)
	}
	return out, nil
}

// buildAssignments: the fields to set, then the fields to remove ("Section.label" or a label or id).
func buildAssignments(it *Item, fields []FieldInput, removals []string) ([]assignment, error) {
	list, err := templateAssignments(fields)
	if err != nil {
		return nil, err
	}
	for _, r := range removals {
		dot := strings.IndexByte(r, '.')
		a := assignment{label: r, typ: FieldDelete}
		if dot > 0 && slices.ContainsFunc(it.Sections, func(s Section) bool { return jsLower(s.Title) == jsLower(r[:dot]) }) {
			a.section, a.hasSection, a.label = r[:dot], true, r[dot+1:]
		}
		list = append(list, a)
	}
	return list, nil
}

type applyHooks struct {
	upload  func(f *FileInput) (*FileRef, error)
	resolve func(q string) (*Item, error)
}

// findField is item-input.ts findField.
func findField(item *Item, section *Section, label string) (*Section, int) {
	sections := item.Sections
	if section != nil {
		for i := range item.Sections {
			if &item.Sections[i] == section {
				sections = item.Sections[i : i+1]
			}
		}
	}
	for i := range sections {
		for j, f := range sections[i].Fields {
			if jsEqualFold(f.Label, label) || f.ID == label {
				return &sections[i], j
			}
		}
	}
	return nil, -1
}

var notesLabel = regexp.MustCompile(`(?i)^notes(plain)?$`)

func applyAssignments(item *Item, list []assignment, h applyHooks) error {
	for _, a := range list {
		if err := applyOne(item, a, h); err != nil {
			return err
		}
	}
	return nil
}

func applyOne(item *Item, a assignment, h applyHooks) error {
	if !a.hasSection && isASCII(a.label) && notesLabel.MatchString(a.label) {
		if s, _ := findField(item, nil, a.label); s == nil {
			if a.typ != "" {
				t, err := fieldTypeOf(a.typ)
				if err != nil {
					return err
				}
				if t == FieldDelete {
					item.Notes = ""
					return nil
				}
			}
			item.Notes = a.value
			return nil
		}
	}
	typ := ""
	if a.typ != "" {
		t, err := fieldTypeOf(a.typ)
		if err != nil {
			return err
		}
		typ = t
	}
	title := item.Title
	if title == "" {
		title = "this item"
	}
	var section *Section
	if a.hasSection {
		for i := range item.Sections {
			if jsEqualFold(item.Sections[i].Title, a.section) || item.Sections[i].ID == a.section {
				section = &item.Sections[i]
				break
			}
		}
		if section == nil {
			if typ == FieldDelete {
				return newError(CodeInvalid, "No section %q in %q", a.section, title)
			}
			item.Sections = append(item.Sections, Section{ID: newID(), Title: a.section, Fields: []Field{}})
			section = &item.Sections[len(item.Sections)-1]
		}
	}
	fs, fi := findField(item, section, a.label)
	if typ == FieldDelete {
		if fs == nil {
			return newError(CodeInvalid, "No field %q to delete in %q", a.label, title)
		}
		if fs.Fields[fi].Type == FieldPasskey {
			return newError(CodeInvalid, "Passkeys can't be removed here.").withHint("Remove passkeys in the browser extension or the apps.")
		}
		fs.Fields = slices.Delete(fs.Fields, fi, fi+1)
		if fs != &item.Sections[0] && len(fs.Fields) == 0 {
			for i := range item.Sections {
				if &item.Sections[i] == fs {
					item.Sections = slices.Delete(item.Sections, i, i+1)
					break
				}
			}
		}
		return nil
	}
	var field *Field
	if fs != nil {
		field = &fs.Fields[fi]
		if field.Type == FieldPasskey {
			return newError(CodeInvalid, "%q is a passkey: passkeys can't be changed here.", field.Label)
		}
		if typ != "" && typ != field.Type {
			field.Type = typ
			if typ != FieldAddress {
				field.Address = nil
			}
			if typ != FieldFile {
				field.File = nil
			}
			if typ != FieldReference {
				field.Ref, field.SignIn = "", nil
			}
		}
	} else {
		t := typ
		if t == "" {
			t = FieldText
			if strings.EqualFold(a.label, "password") && isASCII(a.label) {
				t = FieldConcealed
			}
		}
		target := section
		if target == nil {
			target = &item.Sections[0]
		}
		target.Fields = append(target.Fields, Field{ID: newID(), Type: t, Label: a.label})
		field = &target.Fields[len(target.Fields)-1]
	}
	if a.purpose != "" && field.Purpose == "" {
		field.Purpose = a.purpose
	}
	if len(a.options) > 0 {
		field.Options = append([]string{}, a.options...)
	}
	return setValue(field, a, h)
}

func setValue(f *Field, a assignment, h applyHooks) error {
	switch f.Type {
	case FieldAddress:
		if a.address != nil {
			cp := *a.address
			f.Address = &cp
		} else {
			addr, err := parseAddress(a.value)
			if err != nil {
				return err
			}
			f.Address = addr
		}
		f.Value = ""
	case FieldFile:
		if a.value == "" && a.file == nil {
			f.File, f.Value = nil, ""
			return nil
		}
		if a.file == nil || h.upload == nil {
			return newError(CodeInvalid, "Give file fields as FieldInput.File.")
		}
		ref, err := h.upload(a.file)
		if err != nil {
			return err
		}
		f.File, f.Value = ref, ref.Name
	case FieldReference:
		if a.value == "" {
			f.Ref = ""
			if f.SignIn == nil {
				f.Value = ""
			}
			return nil
		}
		if h.resolve == nil {
			return newError(CodeInvalid, "Can't link items here (%q)", a.label)
		}
		target, err := h.resolve(a.value)
		if err != nil {
			return err
		}
		f.Ref = target.ID
		if f.SignIn == nil {
			f.Value = target.Title
		}
	case FieldMenu:
		if len(f.Options) > 0 && a.value != "" && !slices.ContainsFunc(f.Options, func(o string) bool { return jsEqualFold(o, a.value) }) {
			var opts []string
			for _, o := range f.Options {
				if o != "" {
					opts = append(opts, o)
				}
			}
			return newError(CodeInvalid, "That isn't an option for %q", f.Label).withHint("Options: " + strings.Join(opts, ", "))
		}
		f.Value = a.value
		for _, o := range f.Options {
			if jsEqualFold(o, a.value) {
				f.Value = o
				break
			}
		}
	default:
		v, err := checkValue(f.Type, a.value, f.Label)
		if err != nil {
			return err
		}
		f.Value = v
	}
	return nil
}

func parseAddress(v string) (*Address, error) {
	parts := strings.Split(v, ",")
	if len(parts) > 5 {
		return nil, newError(CodeInvalid, "Invalid address").withHint(`Use "street, city, state, zip, country"`)
	}
	for len(parts) < 5 {
		parts = append(parts, "")
	}
	for i := range parts {
		parts[i] = jsTrim(parts[i])
	}
	return &Address{Street: parts[0], City: parts[1], State: parts[2], Zip: parts[3], Country: parts[4]}, nil
}

var (
	isoMonth   = regexp.MustCompile(`^(\d{4})-(\d{1,2})$`)
	slashMonth = regexp.MustCompile(`^(\d{1,2})\s*/\s*(\d{2}|\d{4})$`)
	isoDate    = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})$`)
	emailLike  = regexp.MustCompile(`^[^\s@]+@[^\s@]+$`)
	cardSpaces = regexp.MustCompile(`[\s-]`)
)

func pad2(s string) string {
	if len(s) < 2 {
		return "0" + s
	}
	return s
}

// normalizeMonthYear is item-input.ts normalizeMonthYear: YYYY-MM or MM/YYYY (or MM/YY) as YYYY-MM.
func normalizeMonthYear(v string) (string, error) {
	t := jsTrim(v)
	if t == "" {
		return "", nil
	}
	if m := isoMonth.FindStringSubmatch(t); m != nil {
		return m[1] + "-" + pad2(m[2]), nil
	}
	if m := slashMonth.FindStringSubmatch(t); m != nil {
		y := m[2]
		if len(y) == 2 {
			y = "20" + y
		}
		return y + "-" + pad2(m[1]), nil
	}
	return "", newError(CodeInvalid, "Invalid month").withHint("Use YYYY-MM or MM/YYYY.")
}

// checkValue is item-input.ts checkValue.
func checkValue(typ, value, label string) (string, error) {
	if value == "" {
		return value, nil
	}
	switch typ {
	case FieldOTP:
		if parseOTP(value) == nil {
			return "", newError(CodeInvalid, "%q needs an otpauth://totp/… URI or a base32 secret.", label)
		}
		return jsTrim(value), nil
	case FieldDate:
		m := isoDate.FindStringSubmatch(jsTrim(value))
		// what Date.parse accepts for YYYY-MM-DD: any month 01-12 and day 01-31
		if m == nil || m[2] < "01" || m[2] > "12" || m[3] < "01" || m[3] > "31" {
			return "", newError(CodeInvalid, "Invalid date for %q", label).withHint("Use YYYY-MM-DD.")
		}
		return jsTrim(value), nil
	case FieldMonthYear:
		return normalizeMonthYear(value)
	case FieldEmail:
		if !emailLike.MatchString(jsTrim(value)) {
			return "", newError(CodeInvalid, "Invalid email address for %q", label)
		}
		return jsTrim(value), nil
	case FieldCreditCardNumber:
		return cardSpaces.ReplaceAllString(value, ""), nil
	}
	return value, nil
}

// ───────────────────────────── saving (client.ts) ─────────────────────────────

func newWebsite(u URL) Website {
	label := u.Label
	if label == "" {
		label = "website"
	}
	return Website{ID: newID(), URL: u.URL, Label: label, Autofill: "default"}
}

// newItem is items.ts newItem.
func newItem(cat *categoryDef, vaultID, userID string) *Item {
	t := now()
	it := &Item{
		ID: newID(), VaultID: vaultID, Category: cat.id, Sections: templateSections(cat), Websites: []Website{}, Tags: []string{},
		CreatedAt: t, UpdatedAt: t, CreatedBy: userID, UpdatedBy: userID, History: []ItemVersion{},
	}
	if cat.website {
		it.Websites = []Website{newWebsite(URL{})}
	}
	return it
}

// tidy is client.ts tidy: drops empty websites and sections, cleans tags, gives the item a title.
func tidy(it *Item) {
	var ws []Website
	for _, w := range it.Websites {
		if jsTrim(w.URL) != "" {
			w.URL = normalizeURL(w.URL)
			ws = append(ws, w)
		}
	}
	it.Websites = nonNil(ws)
	var ss []Section
	for i, s := range it.Sections {
		if i == 0 || len(s.Fields) > 0 || jsTrim(s.Title) != "" {
			ss = append(ss, s)
		}
	}
	it.Sections = nonNil(ss)
	var tags []string
	for _, t := range it.Tags {
		if t = jsTrim(t); t != "" && !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	it.Tags = nonNil(tags)
	it.Title = jsTrim(it.Title)
	if it.Title == "" && len(it.Websites) > 0 && it.Websites[0].URL != "" {
		it.Title = hostname(it.Websites[0].URL)
	}
	if it.Title == "" {
		name := it.Category
		if c := category(it.Category); c != nil {
			name = c.name
		}
		it.Title = "Untitled " + name
	}
}

const historyLimit = 30

// withHistory is items.ts withHistory: the previous saved state goes into the item's history.
func withHistory(prev, next *Item, userID string) (*Item, error) {
	snapshot, err := prev.payload("history", "shares")
	if err != nil {
		return nil, err
	}
	entry := ItemVersion{SavedAt: prev.UpdatedAt, SavedBy: prev.UpdatedBy, Snapshot: snapshot}
	next.UpdatedAt, next.UpdatedBy = now(), userID
	next.History = append([]ItemVersion{entry}, prev.History...)
	if len(next.History) > historyLimit {
		next.History = next.History[:historyLimit]
	}
	return next, nil
}

// itemFileIDs is events.ts itemFileIds: the attachments an item uses, in its current version and its history.
func itemFileIDs(it *Item) []string {
	ids := []string{}
	add := func(sections []Section) {
		for _, s := range sections {
			for _, f := range s.Fields {
				if f.File != nil && f.File.FileID != "" && !slices.Contains(ids, f.File.FileID) {
					ids = append(ids, f.File.FileID)
				}
			}
		}
	}
	add(it.Sections)
	for _, h := range it.History {
		var snap struct {
			Sections []Section `json:"sections"`
		}
		if json.Unmarshal(h.Snapshot, &snap) == nil {
			add(snap.Sections)
		}
	}
	return ids
}

var mimeTypes = map[string]string{
	"pdf": "application/pdf", "txt": "text/plain", "json": "application/json", "png": "image/png", "jpg": "image/jpeg",
	"jpeg": "image/jpeg", "csv": "text/csv", "zip": "application/zip", "pem": "application/x-pem-file",
}

func mimeOf(name string) string {
	ext := name
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		ext = name[i+1:]
	}
	if m, ok := mimeTypes[jsLower(ext)]; ok {
		return m
	}
	return "application/octet-stream"
}
