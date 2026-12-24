package native

// Secret references, resolved exactly as packages/sdk/src/refs.ts does (the CLI, Connect and the TypeScript SDK
// share it):
//
//	opw://<vault>/<item>/[<section>/]<field>[?attribute=<attribute> or ?ssh-format=<format>]
//
//	vault, item     name or id (names case-insensitive; ids when names are ambiguous)
//	section, field  label or id. Without a section the primary section is searched first, then the others.
//	                Also: "username"/"password" (the sign-in fields), "notesPlain" (notes), "title",
//	                "website"/"url" (primary website).
//	attribute       value (default) · otp / totp (current one-time code) · type · id · label
//	                · public-key / fingerprint (SSH keys)
//	ssh-format      SSH private keys only: openssh or pkcs8, whatever format the key was saved in
//
// Segments may be percent-encoded (%2F for a "/" in a name).

import (
	"context"
	"slices"
	"strings"
	"time"
)

// RefScheme starts every secret reference.
const RefScheme = "opw://"

var refAttributes = []string{"value", "otp", "totp", "type", "id", "label", "public-key", "fingerprint"}

var sshKeyFormats = []string{"openssh", "pkcs8"}

// SecretRef is a parsed secret reference.
type SecretRef struct {
	Vault string
	Item  string
	// Section is empty when the reference names none.
	Section    string
	HasSection bool
	Field      string
	Attribute  string
	// SSHFormat is "openssh" or "pkcs8", or empty for a key as it was saved.
	SSHFormat string
	Raw       string
}

// ParseRef parses a secret reference without resolving it.
func ParseRef(ref string) (*SecretRef, error) {
	raw := jsTrim(ref)
	if !strings.HasPrefix(raw, RefScheme) {
		return nil, newError(CodeInvalid, "%q isn't a secret reference", raw).withHint("References look like opw://<vault>/<item>/[<section>/]<field>")
	}
	body := raw[len(RefScheme):]
	pathPart, query, _ := strings.Cut(body, "?")
	var segs []string
	for _, s := range strings.Split(pathPart, "/") {
		d, ok := decodeURIComponent(s)
		if !ok {
			return nil, newError(CodeInvalid, "Invalid percent-encoding in %q", raw)
		}
		segs = append(segs, d)
	}
	if len(segs) < 3 || len(segs) > 4 || slices.ContainsFunc(segs, func(s string) bool { return jsTrim(s) == "" }) {
		return nil, newError(CodeInvalid, "Invalid secret reference %q", raw).withHint("Use opw://<vault>/<item>/<field> or opw://<vault>/<item>/<section>/<field>")
	}
	keys, get := formParams(query)
	for _, k := range keys {
		if k != "attribute" && k != "ssh-format" {
			return nil, newError(CodeInvalid, "Unknown parameter %q in %q", k, raw).withHint("Supported: ?attribute=" + strings.Join(refAttributes, "|") + ", ?ssh-format=" + strings.Join(sshKeyFormats, "|"))
		}
	}
	attr, ok := get("attribute")
	if !ok {
		attr = "value"
	}
	attr = jsLower(attr)
	if !slices.Contains(refAttributes, attr) {
		return nil, newError(CodeInvalid, "Unknown attribute %q in %q", attr, raw).withHint("Use one of: " + strings.Join(refAttributes, ", "))
	}
	format, ok := get("ssh-format")
	if format = jsLower(format); ok && !slices.Contains(sshKeyFormats, format) {
		return nil, newError(CodeInvalid, "Unknown SSH key format %q in %q", format, raw).withHint("Use one of: " + strings.Join(sshKeyFormats, ", "))
	}
	if ok && attr != "value" {
		return nil, newError(CodeInvalid, "\"ssh-format\" can't be combined with \"attribute=%s\" in %q", attr, raw)
	}
	r := &SecretRef{Vault: segs[0], Item: segs[1], Field: segs[2], Attribute: attr, SSHFormat: format, Raw: raw}
	if len(segs) == 4 {
		r.Section, r.HasSection, r.Field = segs[2], true, segs[3]
	}
	return r, nil
}

// resolved is refs.ts Resolved: the value is text, or bytes for files.
type resolved struct {
	item  *Item
	field *Field
	text  string
	bytes []byte
	file  bool
}

type resolveDeps struct {
	data *dataset
	// readFile downloads and decrypts a file field's attachment
	readFile func(ctx context.Context, item *Item, f *Field) ([]byte, error)
	// now is the time one-time codes are made for
	now func() time.Time
}

func pickField(item *Item, ref *SecretRef) (*Field, error) {
	find := func(fields []Field) *Field {
		for i := range fields {
			if jsEqualFold(fields[i].Label, ref.Field) || fields[i].ID == ref.Field {
				return &fields[i]
			}
		}
		return nil
	}
	if ref.HasSection {
		for i := range item.Sections {
			s := &item.Sections[i]
			if jsEqualFold(s.Title, ref.Section) || s.ID == ref.Section {
				return find(s.Fields), nil
			}
		}
		return nil, newError(CodeNotFound, "No section %q in %q (%s)", ref.Section, item.Title, ref.Raw)
	}
	for i := range item.Sections {
		if f := find(item.Sections[i].Fields); f != nil {
			return f, nil
		}
	}
	switch {
	case jsEqualFold(ref.Field, "username"):
		return item.FieldByPurpose(PurposeUsername), nil
	case jsEqualFold(ref.Field, "password"):
		return item.FieldByPurpose(PurposePassword), nil
	}
	return nil, nil
}

func formatAddress(f *Field) string {
	if f.Address == nil {
		return f.Value
	}
	var parts []string
	for _, p := range []string{f.Address.Street, f.Address.City, f.Address.State, f.Address.Zip, f.Address.Country} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

// signInText is "google" or "google:me@gmail.com" for a "Sign in with" field.
func signInText(f *Field) string {
	if f.SignIn == nil {
		return ""
	}
	id := jsLower(jsTrim(f.SignIn.Provider))
	if id == "" {
		id = "another account"
	}
	if f.SignIn.Account != "" {
		id += ":" + f.SignIn.Account
	}
	return id
}

// resolveRef is refs.ts lookupRef.
func resolveRef(ctx context.Context, deps resolveDeps, ref *SecretRef) (*resolved, error) {
	vault, err := deps.data.findVault(ref.Vault)
	if err != nil {
		return nil, err
	}
	item, err := deps.data.findItem(ref.Item, itemQuery{vault: vault})
	if err != nil {
		return nil, err
	}
	field, err := pickField(item, ref)
	if err != nil {
		return nil, err
	}
	if field == nil {
		if !ref.HasSection && (ref.Attribute == "value" || ref.Attribute == "label") {
			var v string
			ok := true
			switch jsLower(ref.Field) {
			case "notesplain", "notes":
				v = item.Notes
			case "title":
				v = item.Title
			case "website", "url":
				v = item.PrimaryURL()
			default:
				ok = false
			}
			if ok {
				if ref.Attribute == "label" {
					v = ref.Field
				}
				return &resolved{item: item, text: v}, nil
			}
		}
		var labels []string
		for _, f := range item.Fields() {
			if f.Label != "" {
				labels = append(labels, f.Label)
			}
		}
		all := strings.Join(labels, ", ")
		if all == "" {
			all = "none"
		}
		return nil, newError(CodeNotFound, "No field %q in %q (%s)", ref.Field, item.Title, ref.Raw).withHint("Fields: " + all)
	}
	// "View and copy passwords": concealed values and codes need it
	metadata := slices.Contains([]string{"type", "id", "label", "public-key", "fingerprint"}, ref.Attribute)
	if !metadata && field.Concealed() && !vault.Can(PermViewAndCopyPasswords) {
		return nil, newError(CodeForbidden, "Your permissions in %q don't include viewing and copying passwords (%s)", vault.Name, ref.Raw)
	}
	text := func(s string) (*resolved, error) { return &resolved{item: item, field: field, text: s}, nil }
	switch ref.Attribute {
	case "type":
		return text(field.Type)
	case "id":
		return text(field.ID)
	case "label":
		return text(field.Label)
	case "otp", "totp":
		var p *otpParams
		if parsed := parseOTP(field.Value); field.Type == FieldOTP || parsed != nil {
			p = parsed
		}
		if p == nil {
			return nil, newError(CodeNotFound, "%q in %q isn't a one-time password field (%s)", field.Label, item.Title, ref.Raw)
		}
		code, _, err := totpCode(p, deps.now())
		if err != nil {
			return nil, newError(CodeInvalid, "%q in %q: %v (%s)", field.Label, item.Title, err, ref.Raw)
		}
		return text(code)
	case "public-key", "fingerprint":
		var info *sshKeyInfo
		if field.Type == FieldSSHKey {
			info = inspectSSHKey(field.Value)
		}
		if info == nil {
			return nil, newError(CodeNotFound, "%q in %q isn't an SSH key (%s)", field.Label, item.Title, ref.Raw)
		}
		if ref.Attribute == "public-key" {
			return text(info.publicKey)
		}
		return text(info.fingerprint)
	}
	if ref.SSHFormat != "" {
		if field.Type != FieldSSHKey || field.Value == "" {
			return nil, newError(CodeNotFound, "%q in %q isn't an SSH key (%s)", field.Label, item.Title, ref.Raw)
		}
		key, err := convertSSHKey(field.Value, ref.SSHFormat)
		if err != nil {
			return nil, newError(CodeInvalid, "%v (%s)", err, ref.Raw)
		}
		return text(key)
	}
	switch field.Type {
	case FieldPasskey:
		return nil, newError(CodeInvalid, "%q is a passkey: its private key never leaves OpenPassword (%s)", field.Label, ref.Raw)
	case FieldFile:
		if field.File == nil || deps.readFile == nil {
			return nil, newError(CodeNotFound, "%q in %q has no file attached (%s)", field.Label, item.Title, ref.Raw)
		}
		b, err := deps.readFile(ctx, item, field)
		if err != nil {
			return nil, err
		}
		return &resolved{item: item, field: field, bytes: b, file: true}, nil
	case FieldAddress:
		return text(formatAddress(field))
	case FieldReference:
		if field.SignIn != nil {
			return text(signInText(field))
		}
		return text(field.Ref)
	}
	return text(field.Value)
}

// usageField is usage.ts referenceUsage: the kind of field a reference read, "" for metadata only.
func usageField(f *Field, attribute, name string) string {
	if f == nil {
		if l := strings.ToLower(name); attribute == "value" && isASCII(name) && (l == "notes" || l == "notesplain") {
			return "other"
		}
		return ""
	}
	if attribute == "otp" || attribute == "totp" {
		return "otp"
	}
	if attribute != "value" {
		return ""
	}
	return fieldUsage(f)
}

// fieldUsage is usage.ts usageFieldOf.
func fieldUsage(f *Field) string {
	switch {
	case f.Purpose == PurposeUsername:
		return "username"
	case f.Purpose == PurposePassword || strings.Contains(jsLower(f.Label), "password"):
		return "password"
	case f.Type == FieldOTP:
		return "otp"
	case f.Type == FieldCreditCardNumber:
		return "card"
	}
	return "other"
}

func (r *SecretRef) String() string { return r.Raw }
