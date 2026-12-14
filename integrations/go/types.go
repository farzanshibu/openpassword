package openpassword

import (
	"encoding/json"
	"time"
)

// The JSON shapes of the Connect API (docs/connect.md).

// Health is the answer of GET /v1/health.
type Health struct {
	Status string `json:"status"`
	// Offline means the Connect server couldn't reach the OpenPassword server.
	Offline bool `json:"offline"`
}

// NamedRef points at a vault by id and name.
type NamedRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Vault is a vault the access token may use.
type Vault struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Type        string     `json:"type"`
	Permission  string     `json:"permission"`
	Permissions []string   `json:"permissions"`
	Icon        string     `json:"icon"`
	Color       string     `json:"color"`
	Items       int        `json:"items"`
	Members     int        `json:"members"`
	TravelSafe  bool       `json:"travelSafe"`
	CreatedAt   *time.Time `json:"createdAt"`
	UpdatedAt   *time.Time `json:"updatedAt"`
}

// EnvironmentSummary is an environment without its values.
type EnvironmentSummary struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Vault     NamedRef   `json:"vault"`
	UpdatedAt *time.Time `json:"updatedAt"`
	Variables []string   `json:"variables"`
}

// Variable is one variable of an environment.
type Variable struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret"`
}

// Environment is an environment with its values.
type Environment struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Vault     NamedRef   `json:"vault"`
	UpdatedAt *time.Time `json:"updatedAt"`
	// Variables are in the order the apps show them.
	Variables []Variable `json:"variables"`
	// Values is name → value.
	Values map[string]string `json:"values"`
}

// ItemFilter narrows Items. Zero values don't filter.
type ItemFilter struct {
	Vault string
	// Categories such as "login" or "api-credential".
	Categories []string
	Tag        string
	// Search matches part of the title.
	Search string
}

// ItemSummary is an item without its field values.
type ItemSummary struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Category  string     `json:"category"`
	Vault     NamedRef   `json:"vault"`
	State     string     `json:"state"`
	Favorite  bool       `json:"favorite"`
	Tags      []string   `json:"tags"`
	Subtitle  string     `json:"subtitle"`
	URLs      []string   `json:"urls"`
	Version   int        `json:"version"`
	CreatedAt *time.Time `json:"createdAt"`
	UpdatedAt *time.Time `json:"updatedAt"`
}

// Item states.
const (
	StateActive   = "active"
	StateArchived = "archived"
	StateDeleted  = "deleted"
)

// Website is a web address of an item.
type Website struct {
	Label    string `json:"label"`
	URL      string `json:"url"`
	Primary  bool   `json:"primary"`
	Autofill string `json:"autofill"`
}

// Section is a group of fields. The first section of an item has no label.
type Section struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Address is the value of an address field.
type Address struct {
	Street  string `json:"street,omitempty"`
	City    string `json:"city,omitempty"`
	State   string `json:"state,omitempty"`
	Zip     string `json:"zip,omitempty"`
	Country string `json:"country,omitempty"`
}

// File describes an attachment. Its content isn't in the item; resolve the field's reference with Secret
// to read a text file.
type File struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
	Mime string `json:"mime"`
}

// SSHKey describes an SSH key field.
type SSHKey struct {
	KeyType     string `json:"keyType"`
	PublicKey   string `json:"publicKey"`
	Fingerprint string `json:"fingerprint"`
	Encrypted   bool   `json:"encrypted"`
}

// Passkey describes a saved passkey. The private key is never sent.
type Passkey struct {
	RPID            string `json:"rpId"`
	RPName          string `json:"rpName"`
	UserName        string `json:"userName"`
	UserDisplayName string `json:"userDisplayName"`
	CredentialID    string `json:"credentialId"`
}

// LinkedItem is the target of a reference field.
type LinkedItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// Field is one field of an item.
type Field struct {
	ID      string  `json:"id"`
	Section Section `json:"section"`
	Label   string  `json:"label"`
	Type    string  `json:"type"`
	Purpose string  `json:"purpose"`
	// Value is empty for files and passkeys, and when Withheld.
	Value string `json:"value"`
	// Withheld: the field is concealed and the service account may not view passwords in this vault.
	Withheld bool `json:"-"`
	// Reference is the opw:// reference of the field.
	Reference string `json:"reference"`
	Concealed bool   `json:"concealed"`
	// TOTP is the current one-time code of an otp field (Value is its secret).
	TOTP          string      `json:"totp"`
	TOTPRemaining int         `json:"totpRemaining"`
	Options       []string    `json:"options"`
	Address       *Address    `json:"address"`
	File          *File       `json:"file"`
	SSH           *SSHKey     `json:"ssh"`
	Passkey       *Passkey    `json:"passkey"`
	Ref           *LinkedItem `json:"ref"`
}

// UnmarshalJSON tells a withheld value (null) from an empty one.
func (f *Field) UnmarshalJSON(b []byte) error {
	type plain Field
	var v struct {
		plain
		Value *string `json:"value"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*f = Field(v.plain)
	if v.Value != nil {
		f.Value = *v.Value
	} else {
		f.Withheld = f.Concealed
	}
	return nil
}

// SignInMethod is a "Sign in with …" method of a login.
type SignInMethod struct {
	Provider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"provider"`
	Account string      `json:"account"`
	Item    *LinkedItem `json:"item"`
	FieldID string      `json:"fieldId"`
}

// Item is an item with its values.
type Item struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Category   string         `json:"category"`
	Vault      NamedRef       `json:"vault"`
	State      string         `json:"state"`
	Favorite   bool           `json:"favorite"`
	Tags       []string       `json:"tags"`
	Version    int            `json:"version"`
	CreatedAt  *time.Time     `json:"createdAt"`
	UpdatedAt  *time.Time     `json:"updatedAt"`
	URLs       []Website      `json:"urls"`
	Sections   []Section      `json:"sections"`
	Fields     []Field        `json:"fields"`
	Notes      string         `json:"notes"`
	Files      []File         `json:"files"`
	Passkeys   []Passkey      `json:"passkeys"`
	SignInWith []SignInMethod `json:"signInWith"`
	Shares     int            `json:"shares"`
}

// String returns a pointer to s, for the optional fields of FieldInput and ItemPatch.
func String(s string) *string { return &s }

// Bool returns a pointer to b.
func Bool(b bool) *bool { return &b }

// FieldTypeDelete as the Type of a FieldInput removes the field.
const FieldTypeDelete = "delete"

// FieldInput sets one field. A field is found by its label (and section); it is added when missing.
type FieldInput struct {
	// Section is the section's title; empty means wherever the label is (new fields go to the first section).
	Section string `json:"section,omitempty"`
	Label   string `json:"label"`
	// Type such as "text", "concealed", "url", "otp" or "multiline". Empty keeps the field's type.
	Type string `json:"type,omitempty"`
	// Value nil leaves the field alone.
	Value   *string  `json:"value,omitempty"`
	Purpose string   `json:"purpose,omitempty"`
	Options []string `json:"options,omitempty"`
	Address *Address `json:"address,omitempty"`
}

// URL is a web address to put on an item.
type URL struct {
	URL   string `json:"url"`
	Label string `json:"label,omitempty"`
}

// NewItem is the body of POST /v1/items.
type NewItem struct {
	// Vault is an id or name. Required.
	Vault string `json:"vault"`
	// Category such as "login" (the default) or "api-credential".
	Category string       `json:"category,omitempty"`
	Title    string       `json:"title,omitempty"`
	Fields   []FieldInput `json:"fields,omitempty"`
	URLs     []URL        `json:"urls,omitempty"`
	Tags     []string     `json:"tags,omitempty"`
	Notes    string       `json:"notes,omitempty"`
	Favorite bool         `json:"favorite,omitempty"`
}

// ItemPatch is the body of PATCH /v1/items/{item}. Nil members stay as they are; a pointer to an empty
// slice or string clears.
type ItemPatch struct {
	Title    *string      `json:"title,omitempty"`
	Tags     *[]string    `json:"tags,omitempty"`
	Notes    *string      `json:"notes,omitempty"`
	Favorite *bool        `json:"favorite,omitempty"`
	URLs     *[]URL       `json:"urls,omitempty"`
	Fields   []FieldInput `json:"fields,omitempty"`
}
