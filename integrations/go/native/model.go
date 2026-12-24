package native

// The decrypted data, in the JSON shapes of packages/core/src/types.ts. Members this package doesn't know (a
// passkey's private key, a field's generator recipe, share links, newer additions) are kept as they are, so an item
// saved from Go keeps everything the apps put in it.

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Millis is a time in milliseconds since 1970, as JavaScript's Date.now() gives it.
type Millis int64

// Time returns m as a time.Time.
func (m Millis) Time() time.Time { return time.UnixMilli(int64(m)) }

// UnmarshalJSON accepts any JSON number (and null, as 0).
func (m *Millis) UnmarshalJSON(b []byte) error {
	s := string(bytes.TrimSpace(b))
	if s == "null" {
		*m = 0
		return nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*m = Millis(n)
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return &json.UnmarshalTypeError{Value: "number " + s, Type: reflect.TypeFor[Millis]()}
	}
	*m = Millis(math.Trunc(f))
	return nil
}

// now is the clock items are stamped with (tests fix it).
var now = func() Millis { return Millis(time.Now().UnixMilli()) }

// ───────────────────────────── keeping unknown members ─────────────────────────────

type extras map[string]json.RawMessage

var knownKeysCache sync.Map

// knownKeys lists the JSON member names of a struct type.
func knownKeys(t reflect.Type) map[string]bool {
	if v, ok := knownKeysCache.Load(t); ok {
		return v.(map[string]bool)
	}
	keys := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		keys[name] = true
	}
	knownKeysCache.Store(t, keys)
	return keys
}

// unmarshalKeeping decodes b into known (a pointer to a struct without methods) and returns the other members.
func unmarshalKeeping(b []byte, known any) (extras, error) {
	if err := json.Unmarshal(b, known); err != nil {
		return nil, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, err
	}
	keys := knownKeys(reflect.TypeOf(known).Elem())
	for k := range all {
		if keys[k] {
			delete(all, k)
		}
	}
	if len(all) == 0 {
		return nil, nil
	}
	return all, nil
}

// marshalKeeping encodes known (a struct without methods) with the extra members added back.
func marshalKeeping(known any, ex extras, drop ...string) ([]byte, error) {
	b, err := json.Marshal(known)
	if err != nil || (len(ex) == 0 && len(drop) == 0) {
		return b, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, err
	}
	for k, v := range ex {
		if _, ok := all[k]; !ok {
			all[k] = v
		}
	}
	for _, k := range drop {
		delete(all, k)
	}
	return json.Marshal(all)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// ───────────────────────────── items ─────────────────────────────

// Field types (Field.Type).
const (
	FieldText             = "text"
	FieldConcealed        = "concealed"
	FieldEmail            = "email"
	FieldURL              = "url"
	FieldPhone            = "phone"
	FieldDate             = "date"      // YYYY-MM-DD
	FieldMonthYear        = "monthYear" // YYYY-MM
	FieldOTP              = "otp"       // otpauth://totp/… URI or base32 secret
	FieldAddress          = "address"
	FieldMenu             = "menu"
	FieldFile             = "file"
	FieldReference        = "reference" // "Sign in with …", or a link to another item
	FieldMultiline        = "multiline"
	FieldSSHKey           = "sshKey" // OpenSSH private key
	FieldCreditCardNumber = "creditCardNumber"
	FieldCreditCardType   = "creditCardType"
	FieldPasskey          = "passkey"
)

// Field purposes (Field.Purpose).
const (
	PurposeUsername = "USERNAME"
	PurposePassword = "PASSWORD"
)

// Address is the value of an address field.
type Address struct {
	Street  string `json:"street"`
	City    string `json:"city"`
	State   string `json:"state"`
	Zip     string `json:"zip"`
	Country string `json:"country"`
}

// FileRef points at an encrypted attachment. SHA256 (base64) is checked on every download.
type FileRef struct {
	FileID string `json:"fileId"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Mime   string `json:"mime"`
	SHA256 string `json:"sha256"`
}

// SignInMethod is a "Sign in with …" method: a provider ("google") and the account used there.
type SignInMethod struct {
	Provider string `json:"provider"`
	Account  string `json:"account,omitempty"`
}

// Field is one field of an item.
type Field struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
	Value string `json:"value"`
	// Purpose is PurposeUsername or PurposePassword for the sign-in fields.
	Purpose string   `json:"purpose,omitempty"`
	Options []string `json:"options,omitempty"`
	Address *Address `json:"address,omitempty"`
	File    *FileRef `json:"file,omitempty"`
	// Ref is the id of the item a reference field links to.
	Ref    string        `json:"ref,omitempty"`
	SignIn *SignInMethod `json:"signIn,omitempty"`
	// Related marks a reference field that links a related item rather than a "Sign in with" method.
	Related bool `json:"related,omitempty"`

	extra extras
}

type fieldJSON Field

func (f Field) MarshalJSON() ([]byte, error) { return marshalKeeping(fieldJSON(f), f.extra) }

func (f *Field) UnmarshalJSON(b []byte) error {
	var v fieldJSON
	ex, err := unmarshalKeeping(b, &v)
	if err != nil {
		return err
	}
	*f = Field(v)
	f.extra = ex
	return nil
}

// Concealed reports whether the vault permission "View and copy passwords" governs the field's value
// (permissions.ts isConcealedField).
func (f *Field) Concealed() bool {
	return f.Type == FieldConcealed || f.Type == FieldOTP || f.Type == FieldSSHKey || f.Type == FieldCreditCardNumber || f.Purpose == PurposePassword
}

// Section is a group of fields. The first section of an item ("main") has no title.
type Section struct {
	ID     string  `json:"id"`
	Title  string  `json:"title"`
	Fields []Field `json:"fields"`

	extra extras
}

type sectionJSON Section

func (s Section) MarshalJSON() ([]byte, error) {
	s.Fields = nonNil(s.Fields)
	return marshalKeeping(sectionJSON(s), s.extra)
}

func (s *Section) UnmarshalJSON(b []byte) error {
	var v sectionJSON
	ex, err := unmarshalKeeping(b, &v)
	if err != nil {
		return err
	}
	*s = Section(v)
	s.extra = ex
	return nil
}

// Website is a web address of an item. Autofill is "default", "exact" or "never".
type Website struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Label    string `json:"label"`
	Autofill string `json:"autofill"`

	extra extras
}

type websiteJSON Website

func (w Website) MarshalJSON() ([]byte, error) { return marshalKeeping(websiteJSON(w), w.extra) }

func (w *Website) UnmarshalJSON(b []byte) error {
	var v websiteJSON
	ex, err := unmarshalKeeping(b, &v)
	if err != nil {
		return err
	}
	*w = Website(v)
	w.extra = ex
	return nil
}

// ItemVersion is an earlier version of an item, kept in its history.
type ItemVersion struct {
	SavedAt Millis `json:"savedAt"`
	SavedBy string `json:"savedBy,omitempty"`
	// Snapshot is the item as it was (without history), as JSON.
	Snapshot json.RawMessage `json:"snapshot"`

	extra extras
}

type itemVersionJSON ItemVersion

func (v ItemVersion) MarshalJSON() ([]byte, error) {
	if v.Snapshot == nil {
		v.Snapshot = json.RawMessage("{}")
	}
	return marshalKeeping(itemVersionJSON(v), v.extra)
}

func (v *ItemVersion) UnmarshalJSON(b []byte) error {
	var x itemVersionJSON
	ex, err := unmarshalKeeping(b, &x)
	if err != nil {
		return err
	}
	*v = ItemVersion(x)
	v.extra = ex
	return nil
}

// Item states (ItemSummary.State and Item.State).
const (
	StateActive   = "active"
	StateArchived = "archived"
	StateDeleted  = "deleted"
)

// Item is a decrypted item (core's Item: the encrypted ItemData plus its id, vault and version).
type Item struct {
	ID      string `json:"id"`
	VaultID string `json:"vaultId"`
	Version int    `json:"version"`

	Title string `json:"title"`
	// Category is the category id, such as "LOGIN" or "API_CREDENTIAL".
	Category string `json:"category"`
	// Sections[0] is the untitled primary section.
	Sections   []Section `json:"sections"`
	Websites   []Website `json:"websites"`
	Notes      string    `json:"notes"`
	Tags       []string  `json:"tags"`
	Favorite   bool      `json:"favorite"`
	CreatedAt  Millis    `json:"createdAt"`
	UpdatedAt  Millis    `json:"updatedAt"`
	CreatedBy  string    `json:"createdBy,omitempty"`
	UpdatedBy  string    `json:"updatedBy,omitempty"`
	ArchivedAt *Millis   `json:"archivedAt"`
	TrashedAt  *Millis   `json:"trashedAt"`
	// History holds earlier versions, newest first.
	History []ItemVersion `json:"history"`
	// Template marks an item template: a starting point for new items, left out of lists and found by id only.
	Template bool `json:"template,omitempty"`

	extra extras
}

type itemJSON Item

func (it Item) MarshalJSON() ([]byte, error) {
	it.Sections, it.Websites, it.Tags, it.History = nonNil(it.Sections), nonNil(it.Websites), nonNil(it.Tags), nonNil(it.History)
	return marshalKeeping(itemJSON(it), it.extra)
}

func (it *Item) UnmarshalJSON(b []byte) error {
	var v itemJSON
	ex, err := unmarshalKeeping(b, &v)
	if err != nil {
		return err
	}
	*it = Item(v)
	it.extra = ex
	return nil
}

// payload is session.ts itemPayload: what is encrypted (everything but the id, vault and version).
func (it *Item) payload(drop ...string) ([]byte, error) {
	cp := *it
	cp.Sections, cp.Websites, cp.Tags, cp.History = nonNil(cp.Sections), nonNil(cp.Websites), nonNil(cp.Tags), nonNil(cp.History)
	return marshalKeeping(itemJSON(cp), cp.extra, append([]string{"id", "vaultId", "version"}, drop...)...)
}

// clone returns a deep copy.
func (it *Item) clone() *Item {
	b, err := json.Marshal(it)
	if err != nil {
		panic(err)
	}
	var out Item
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return &out
}

// State is StateActive, StateArchived or StateDeleted (in Recently Deleted).
func (it *Item) State() string {
	switch {
	case it.TrashedAt != nil && *it.TrashedAt != 0:
		return StateDeleted
	case it.ArchivedAt != nil && *it.ArchivedAt != 0:
		return StateArchived
	}
	return StateActive
}

// recordState is types.ts itemState: what the server is told.
func (it *Item) recordState() string {
	if s := it.State(); s == StateDeleted {
		return "trashed"
	} else {
		return s
	}
}

func (it *Item) trashed() bool  { return it.State() == StateDeleted }
func (it *Item) archived() bool { return it.State() == StateArchived }

// Fields returns every field, section by section.
func (it *Item) Fields() []*Field {
	var out []*Field
	for i := range it.Sections {
		for j := range it.Sections[i].Fields {
			out = append(out, &it.Sections[i].Fields[j])
		}
	}
	return out
}

// FieldByPurpose returns the first field with this purpose (PurposeUsername, PurposePassword), or nil.
func (it *Item) FieldByPurpose(purpose string) *Field {
	for _, f := range it.Fields() {
		if f.Purpose == purpose {
			return f
		}
	}
	return nil
}

// FieldByLabel returns the first field with this label (case-insensitive), or nil.
func (it *Item) FieldByLabel(label string) *Field {
	l := jsLower(label)
	for _, f := range it.Fields() {
		if jsLower(f.Label) == l {
			return f
		}
	}
	return nil
}

// Username is the value of the username field ("" when there is none).
func (it *Item) Username() string {
	if f := it.FieldByPurpose(PurposeUsername); f != nil {
		return f.Value
	}
	return ""
}

// Password is the value of the password field ("" when there is none).
func (it *Item) Password() string {
	if f := it.FieldByPurpose(PurposePassword); f != nil {
		return f.Value
	}
	return ""
}

// PrimaryURL is the first website that has an address.
func (it *Item) PrimaryURL() string {
	for _, w := range it.Websites {
		if w.URL != "" {
			return w.URL
		}
	}
	return ""
}

// ───────────────────────────── vaults ─────────────────────────────

// Vault is a vault this account can open.
type Vault struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Icon        string `json:"icon"`
	Color       string `json:"color"`
	// Type is "personal", "shared" or "everyone".
	Type string `json:"type"`
	// Permission is the closest of the earlier three levels: "view", "edit" or "manage". Use Permissions.
	Permission string `json:"permission"`
	// Permissions are this account's effective permissions in the vault.
	Permissions Permission `json:"permissions"`
	CreatedAt   Millis     `json:"createdAt"`
	UpdatedAt   Millis     `json:"updatedAt"`
	MemberCount int        `json:"memberCount"`
	TravelSafe  bool       `json:"travelSafe"`
}

// Can reports whether this account has all of the permissions p in the vault.
func (v *Vault) Can(p Permission) bool { return v != nil && v.Permissions&p == p }
