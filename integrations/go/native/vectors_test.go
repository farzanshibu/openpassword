package native

// Known answers from the TypeScript implementation (gen/vectors.ts → testdata/vectors.json).

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type pair [2]string

type vectors struct {
	Text struct {
		NFKD      []pair       `json:"nfkd"`
		Password  []pair       `json:"password"`
		Lower     []pair       `json:"lower"`
		Trim      []pair       `json:"trim"`
		SecretKey []pair       `json:"secretKey"`
		FromB64   [][2]*string `json:"fromB64"`
	} `json:"text"`
	AES []struct {
		Key, Plaintext, AAD string
		RNG                 []string `json:"rng"`
		Blob                encBlob
	} `json:"aes"`
	XWing []struct {
		Seed, PublicKey, ESeed, CipherText, SharedSecret string
	} `json:"xwing"`
	Wraps []struct {
		Seed, Purpose, Data, ESeed, IV, Wrapped string
	} `json:"wraps"`
	KDF []struct {
		Password, Email, SecretKey, Salt string
		Iterations                       int
		AuthKey, Verifier                string
		Keyset                           keyset
		SymKey                           string
	} `json:"kdf"`
	SRP []struct {
		AuthKey  string `json:"authKey"`
		Verifier string `json:"verifier"`
		B        string `json:"B"`
		Secret   string `json:"a"`
		A        string `json:"A"`
		M1       string `json:"M1"`
		M2       string `json:"M2"`
		K        string `json:"K"`
	} `json:"srp"`
	TOTP []struct {
		Input     string
		At        int64
		Code      *string
		Remaining *int
	} `json:"totp"`
	SSHKeys []struct {
		Text                            string
		PublicKey, Fingerprint, KeyType *string
		Encrypted                       bool
		OpenSSH, PKCS8                  *string
	} `json:"sshKeys"`
	URLs       [][3]string     `json:"urls"`
	Categories json.RawMessage `json:"categories"`
	ParseCats  [][2]*string    `json:"parseCategories"`
	Account    struct {
		Email, Password, SecretKey, Salt string
		Iterations                       int
		AuthKey                          string
		Keyset                           keyset
		UserID                           string `json:"userId"`
		Now                              int64
		Sync                             syncResponse
		Files                            map[string]string
		IDs                              map[string]string `json:"ids"`
		Vaults                           []json.RawMessage
		Items                            map[string]json.RawMessage
		Refs                             []struct {
			Ref   string
			Value *string
			Bytes *string
			Error string
		}
		Finds []struct {
			Q               string `json:"q"`
			Vault           string
			ExcludeArchived bool
			IncludeTrashed  bool
			ID              string `json:"id"`
			Error           string
		}
		FindVaults []struct {
			Q     string `json:"q"`
			ID    string `json:"id"`
			Error string
		}
		Subtitles   map[string]string
		Payloads    map[string]json.RawMessage
		Environment []Variable
		Edited      struct {
			ID   string `json:"id"`
			Item json.RawMessage
		}
		Delta struct {
			Sync   syncResponse
			Titles map[string]string
		}
	} `json:"account"`
	Edits []struct {
		Category string
		Fields   []struct {
			Section *string
			Label   string
			Type    string
			Value   *string
			Options []string
			Address *Address
			Purpose string
		}
		Removals []string
		Result   json.RawMessage
		Error    string
	} `json:"edits"`
}

func load(t *testing.T) *vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := fromB64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sameJSON compares two JSON documents structurally.
func sameJSON(t *testing.T, what string, got any, want []byte) {
	t.Helper()
	g, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal(g, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s:\n got  %s\n want %s", what, g, want)
	}
}

func TestStrings(t *testing.T) {
	v := load(t)
	check := func(name string, list []pair, f func(string) string) {
		for _, p := range list {
			if got := f(p[0]); got != p[1] {
				t.Errorf("%s(%+q) = %+q, want %+q", name, p[0], got, p[1])
			}
		}
	}
	check("nfkd", v.Text.NFKD, nfkd)
	check("normalizePassword", v.Text.Password, normalizePassword)
	check("toLowerCase", v.Text.Lower, jsLower)
	check("trim", v.Text.Trim, jsTrim)
	check("normalizeSecretKey", v.Text.SecretKey, normalizeSecretKey)
	for _, p := range v.Text.FromB64 {
		got, err := fromB64(*p[0])
		switch {
		case p[1] == nil && err == nil:
			t.Errorf("fromB64(%q) = %x, want an error", *p[0], got)
		case p[1] != nil && (err != nil || hex.EncodeToString(got) != *p[1]):
			t.Errorf("fromB64(%q) = %x, %v, want %s", *p[0], got, err, *p[1])
		}
	}
	if len(v.Text.NFKD) < 400 {
		t.Fatal("too few string vectors")
	}
}

func TestAESGCM(t *testing.T) {
	for i, c := range load(t).AES {
		key, pt := unhex(t, c.Key), unhex(t, c.Plaintext)
		got, err := decryptBytes(key, c.Blob, c.AAD)
		if err != nil || !bytes.Equal(got, pt) {
			t.Errorf("%d: decrypt: %v", i, err)
		}
		blob, err := encryptBytesIV(key, unhex(t, c.RNG[0]), pt, c.AAD)
		if err != nil || blob != c.Blob {
			t.Errorf("%d: encrypt: %+v, want %+v", i, blob, c.Blob)
		}
		if _, err := decryptBytes(key, c.Blob, c.AAD+"x"); err == nil {
			t.Errorf("%d: decrypted with other associated data", i)
		}
	}
}

func TestXWingKnownAnswers(t *testing.T) {
	for i, c := range load(t).XWing {
		k, err := newXWingPrivateKey(unhex(t, c.Seed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(k.publicKey, b64(t, c.PublicKey)) {
			t.Errorf("%d: public key differs", i)
		}
		ss, err := k.decapsulate(b64(t, c.CipherText))
		if err != nil || hex.EncodeToString(ss) != c.SharedSecret {
			t.Errorf("%d: decapsulate: %x, %v", i, ss, err)
		}
		// and a round trip of this package's own encapsulation
		ct, ss2, err := xwingEncapsulate(k.publicKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ss3, err := k.decapsulate(ct); err != nil || !bytes.Equal(ss2, ss3) {
			t.Errorf("%d: encapsulation round trip: %v", i, err)
		}
	}
}

func TestKEMWrap(t *testing.T) {
	for i, c := range load(t).Wraps {
		k, err := newXWingPrivateKey(unhex(t, c.Seed))
		if err != nil {
			t.Fatal(err)
		}
		got, err := kemUnwrap(c.Wrapped, k, c.Purpose)
		if err != nil || hex.EncodeToString(got) != c.Data {
			t.Errorf("%d: unwrap: %x, %v", i, got, err)
		}
		other := map[string]string{"key": "account-key", "account-key": "key"}[c.Purpose]
		if _, err := kemUnwrap(c.Wrapped, k, other); err == nil {
			t.Errorf("%d: opened for another purpose", i)
		}
		raw := b64(t, c.Wrapped)
		raw[len(raw)-1] ^= 1
		if _, err := kemUnwrap(toB64(raw), k, c.Purpose); err == nil {
			t.Errorf("%d: opened a changed wrap", i)
		}
		// this package's wraps open here too
		w, err := kemWrap(unhex(t, c.Data), k.publicKey, c.Purpose)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := kemUnwrap(w, k, c.Purpose); err != nil || hex.EncodeToString(got) != c.Data {
			t.Errorf("%d: own wrap: %v", i, err)
		}
	}
}

func TestKeyDerivation(t *testing.T) {
	for i, c := range load(t).KDF {
		d, err := deriveKeys(c.Password, c.SecretKey, c.Email, c.Salt, c.Iterations)
		if err != nil {
			t.Fatal(err)
		}
		if d.authKey != c.AuthKey {
			t.Errorf("%d (%q, %q): auth key %s, want %s", i, c.Password, c.Email, d.authKey, c.AuthKey)
			continue
		}
		if v, _ := srpVerifier(d.authKey); v != c.Verifier {
			t.Errorf("%d: verifier differs", i)
		}
		keys, err := unlockKeyset(d.encKey, c.Keyset)
		if err != nil || hex.EncodeToString(keys.symKey) != c.SymKey {
			t.Errorf("%d: unlock: %v", i, err)
		}
		if _, err := deriveKeys(c.Password+"x", c.SecretKey, c.Email, c.Salt, c.Iterations); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSRPKnownAnswers(t *testing.T) {
	for i, c := range load(t).SRP {
		p, err := srpClientProof(c.AuthKey, c.B, unhex(t, c.Secret))
		if err != nil {
			t.Fatal(err)
		}
		if p.A != c.A || p.M1 != c.M1 || p.M2 != c.M2 || p.K != c.K {
			t.Errorf("%d: proof %+v differs", i, p)
		}
		if v, _ := srpVerifier(c.AuthKey); v != c.Verifier {
			t.Errorf("%d: verifier differs", i)
		}
	}
	if _, err := srpClientProof(toB64(make([]byte, 32)), srpNHex, nil); err == nil {
		t.Error("accepted B = N")
	}
	if _, err := srpClientProof(toB64(make([]byte, 32)), "xyz", nil); err == nil {
		t.Error("accepted a B that isn't hex")
	}
}

func TestTOTPKnownAnswers(t *testing.T) {
	for _, c := range load(t).TOTP {
		p := parseOTP(c.Input)
		if (p == nil) != (c.Code == nil) {
			t.Errorf("parseOTP(%q) = %+v, want code %v", c.Input, p, c.Code)
			continue
		}
		if p == nil {
			continue
		}
		code, rem, err := totpCode(p, time.UnixMilli(c.At))
		if err != nil || code != *c.Code || rem != *c.Remaining {
			t.Errorf("totp(%q) = %s, %d, %v; want %s, %d", c.Input, code, rem, err, *c.Code, *c.Remaining)
		}
	}
}

func TestSSHKeys(t *testing.T) {
	v := load(t)
	if len(v.SSHKeys) < 12 {
		t.Fatal("too few SSH keys")
	}
	for _, c := range v.SSHKeys {
		info := inspectSSHKey(c.Text)
		if (info == nil) != (c.KeyType == nil) {
			t.Errorf("inspect %.40q: %+v", c.Text, info)
			continue
		}
		if info != nil && (info.publicKey != *c.PublicKey || info.fingerprint != *c.Fingerprint || info.keyType != *c.KeyType || info.encrypted != c.Encrypted) {
			t.Errorf("inspect %.40q: %+v, want %s %s %s", c.Text, info, *c.KeyType, *c.PublicKey, *c.Fingerprint)
		}
		for format, want := range map[string]*string{"openssh": c.OpenSSH, "pkcs8": c.PKCS8} {
			got, err := convertSSHKey(c.Text, format)
			if (err != nil) != (want == nil) || want != nil && got != *want {
				t.Errorf("%.40q as %s: %v\n%s", c.Text, format, err, got)
			}
		}
	}
}

func TestURLs(t *testing.T) {
	for _, c := range load(t).URLs {
		if h := hostname(c[0]); h != c[1] {
			t.Errorf("hostname(%q) = %q, want %q", c[0], h, c[1])
		}
		if n := normalizeURL(c[0]); n != c[2] {
			t.Errorf("normalizeUrl(%q) = %q, want %q", c[0], n, c[2])
		}
	}
}

func TestCategories(t *testing.T) {
	v := load(t)
	type spec struct {
		Label   string   `json:"label"`
		Type    string   `json:"type"`
		Purpose string   `json:"purpose,omitempty"`
		Options []string `json:"options,omitempty"`
	}
	type sect struct {
		Title  string `json:"title"`
		Fields []spec `json:"fields"`
	}
	type cat struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Plural   string   `json:"plural"`
		Website  bool     `json:"website"`
		Subtitle []string `json:"subtitle"`
		Fields   []spec   `json:"fields"`
		Sections []sect   `json:"sections"`
	}
	specs := func(l []fieldSpec) []spec {
		out := []spec{}
		for _, f := range l {
			out = append(out, spec{f.label, f.typ, f.purpose, f.options})
		}
		return out
	}
	var mine []cat
	for _, c := range categories {
		sections := []sect{}
		for _, s := range c.sections {
			sections = append(sections, sect{s.title, specs(s.fields)})
		}
		mine = append(mine, cat{c.id, c.name, c.plural, c.website, nonNil(c.subtitle), specs(c.fields), sections})
	}
	sameJSON(t, "categories", mine, v.Categories)
	for _, p := range v.ParseCats {
		got, err := parseCategory(*p[0])
		if (p[1] == nil) != (err != nil) || (p[1] != nil && got != *p[1]) {
			t.Errorf("parseCategory(%q) = %q, %v", *p[0], got, err)
		}
	}
}

// account opens the vector account the way a sign-in does, from its credentials and sync answer.
func account(t *testing.T, v *vectors) (*keyRing, *dataset, resolveDeps) {
	t.Helper()
	a := v.Account
	d, err := deriveKeys(a.Password, a.SecretKey, a.Email, a.Salt, a.Iterations)
	if err != nil || d.authKey != a.AuthKey {
		t.Fatalf("derive: %v", err)
	}
	keys, err := unlockKeyset(d.encKey, a.Keyset)
	if err != nil {
		t.Fatal(err)
	}
	ring := newKeyRing(keys)
	data := applySync(ring, mergeSync(nil, &a.Sync, true), map[string]cachedItem{})
	deps := resolveDeps{
		data: data,
		now:  func() time.Time { return time.UnixMilli(a.Now) },
		readFile: func(_ context.Context, it *Item, f *Field) ([]byte, error) {
			return decryptFile(ring.vaultKeys[it.VaultID], b64(t, a.Files[f.File.FileID]), f.File.SHA256)
		},
	}
	return ring, data, deps
}

func TestAccountDecryption(t *testing.T) {
	v := load(t)
	a := v.Account
	_, data, _ := account(t, v)

	if len(data.vaults) != len(a.Vaults) {
		t.Fatalf("%d vaults, want %d", len(data.vaults), len(a.Vaults))
	}
	for i, want := range a.Vaults {
		sameJSON(t, "vault "+data.vaults[i].Name, data.vaults[i], want)
	}
	if len(data.items) != len(a.Items) {
		t.Errorf("%d items, want %d", len(data.items), len(a.Items))
	}
	for id, want := range a.Items {
		it := data.items[id]
		if it == nil {
			t.Errorf("item %s missing", id)
			continue
		}
		sameJSON(t, "item "+it.Title, it, want)
		p, err := it.payload()
		if err != nil {
			t.Fatal(err)
		}
		sameJSON(t, "payload of "+it.Title, json.RawMessage(p), a.Payloads[id])
		if s := itemSubtitle(it); s != a.Subtitles[id] {
			t.Errorf("subtitle of %s = %q, want %q", it.Title, s, a.Subtitles[id])
		}
	}
	if got := environmentVariables(data.items[a.IDs["production"]]); !reflect.DeepEqual(got, a.Environment) {
		t.Errorf("environment %+v, want %+v", got, a.Environment)
	}
}

func TestDeltaSync(t *testing.T) {
	v := load(t)
	ring, _, _ := account(t, v)
	cache := map[string]cachedItem{}
	recs := mergeSync(nil, &v.Account.Sync, true)
	applySync(ring, recs, cache)
	before := cache[v.Account.IDs["sharedEng"]].item
	recs = mergeSync(recs, &v.Account.Delta.Sync, false)
	after := applySync(ring, recs, cache)
	titles := map[string]string{}
	for id, it := range after.items {
		titles[id] = it.Title
	}
	if !reflect.DeepEqual(titles, v.Account.Delta.Titles) {
		t.Errorf("after the delta sync: %v\nwant %v", titles, v.Account.Delta.Titles)
	}
	if after.items[v.Account.IDs["sharedEng"]] != before {
		t.Error("an unchanged item was decrypted again")
	}
}

func TestReferences(t *testing.T) {
	v := load(t)
	_, data, deps := account(t, v)
	ctx := context.Background()
	for _, c := range v.Account.Refs {
		var r *resolved
		ref, err := ParseRef(c.Ref)
		if err == nil {
			r, err = resolveRef(ctx, deps, ref)
		}
		switch {
		case c.Error != "":
			if err == nil {
				t.Errorf("%s: resolved, want %s", c.Ref, c.Error)
			} else if want := c.Error; !strings.HasPrefix(want, "throw:") && ErrorCode(err) != want {
				t.Errorf("%s: %v (%s), want %s", c.Ref, err, ErrorCode(err), want)
			}
		case err != nil:
			t.Errorf("%s: %v", c.Ref, err)
		case c.Bytes != nil:
			if !r.file || hex.EncodeToString(r.bytes) != *c.Bytes {
				t.Errorf("%s: %x, want %s", c.Ref, r.bytes, *c.Bytes)
			}
		case r.file || r.text != *c.Value:
			t.Errorf("%s: %q, want %q", c.Ref, r.text, *c.Value)
		}
	}
	for _, c := range v.Account.Finds {
		q := itemQuery{excludeArchived: c.ExcludeArchived, includeTrashed: c.IncludeTrashed}
		if c.Vault != "" {
			q.vault, _ = data.findVault(c.Vault)
		}
		it, err := data.findItem(c.Q, q)
		switch {
		case c.Error != "" && ErrorCode(err) != c.Error:
			t.Errorf("findItem %+v: %v", c, err)
		case c.Error == "" && (err != nil || it.ID != c.ID):
			t.Errorf("findItem %+v: %v %v", c, it, err)
		}
	}
	for _, c := range v.Account.FindVaults {
		vault, err := data.findVault(c.Q)
		switch {
		case c.Error != "" && ErrorCode(err) != c.Error:
			t.Errorf("findVault %q: %v", c.Q, err)
		case c.Error == "" && (err != nil || vault.ID != c.ID):
			t.Errorf("findVault %q: %v", c.Q, err)
		}
	}
}

func TestWithHistory(t *testing.T) {
	v := load(t)
	_, data, _ := account(t, v)
	defer func(f func() Millis) { now = f }(now)
	now = func() Millis { return Millis(v.Account.Now) }
	prev := data.items[v.Account.Edited.ID]
	next := prev.clone()
	next.Title, next.UpdatedBy = "Renamed", v.Account.UserID
	got, err := withHistory(prev, next, v.Account.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, "edited item", got, v.Account.Edited.Item)
}

func TestFieldInputs(t *testing.T) {
	v := load(t)
	_, data, _ := account(t, v)
	norm := func(it *Item) any {
		cp := it.clone()
		for i := range cp.Sections {
			if cp.Sections[i].ID != "main" {
				cp.Sections[i].ID = "S"
			}
			for j := range cp.Sections[i].Fields {
				cp.Sections[i].Fields[j].ID = "F"
			}
		}
		for i := range cp.Websites {
			cp.Websites[i].ID = "W"
		}
		return map[string]any{"sections": cp.Sections, "notes": cp.Notes, "websites": cp.Websites}
	}
	for i, c := range v.Edits {
		var fields []FieldInput
		for _, f := range c.Fields {
			in := FieldInput{Label: f.Label, Type: f.Type, Value: f.Value, Options: f.Options, Address: f.Address, Purpose: f.Purpose}
			if f.Section != nil {
				in.Section = *f.Section
			}
			fields = append(fields, in)
		}
		it := newItem(category(c.Category), "vault-x", "user-x")
		list, err := buildAssignments(it, fields, c.Removals)
		if err == nil {
			err = applyAssignments(it, list, applyHooks{resolve: func(q string) (*Item, error) { return data.findItem(q, itemQuery{}) }})
		}
		switch {
		case c.Error != "":
			if ErrorCode(err) != c.Error {
				t.Errorf("%d %+v: %v, want %s", i, c.Fields, err, c.Error)
			}
		case err != nil:
			t.Errorf("%d %+v: %v", i, c.Fields, err)
		default:
			sameJSON(t, "edit "+string(rune('A'+i)), norm(it), c.Result)
		}
	}
}
