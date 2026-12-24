package native

// The Client against a fake server that holds the vector account (testdata/vectors.json, made by the TypeScript
// code) and plays the server's side of SRP: sign-in, two-factor, sync, saves, conflicts, ended sessions and usage
// reports, without a real server.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeServer struct {
	t   *testing.T
	v   *vectors
	srv *httptest.Server

	mu         sync.Mutex
	verifier   *big.Int
	b, B       *big.Int
	mfa        bool
	sso        bool
	badProof   bool
	tokens     map[string]bool
	serverTime int64
	items      map[string]itemRecord
	changedAt  map[string]int64
	puts       []putItemRequest
	usage      []usageEvent
	signouts   int
	logins     int
}

func newFakeServer(t *testing.T) *fakeServer {
	v := load(t)
	f := &fakeServer{t: t, v: v, tokens: map[string]bool{}, serverTime: 1000, items: map[string]itemRecord{}, changedAt: map[string]int64{}}
	vh, err := srpVerifier(v.Account.AuthKey)
	if err != nil {
		t.Fatal(err)
	}
	f.verifier, _ = new(big.Int).SetString(vh, 16)
	for _, r := range v.Account.Sync.Items {
		f.items[r.ID] = r
		f.changedAt[r.ID] = f.serverTime
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) creds() Credentials {
	a := f.v.Account
	return Credentials{Server: f.srv.URL, Email: a.Email, SecretKey: a.SecretKey, Password: a.Password}
}

func (f *fakeServer) serviceToken() string {
	c := f.creds()
	b, _ := json.Marshal(map[string]any{"v": 1, "url": f.srv.URL, "email": c.Email, "secretKey": c.SecretKey, "password": c.Password})
	return "opw_sa_" + toB64URL(b)
}

func (f *fakeServer) session() map[string]any {
	f.logins++
	tok := fmt.Sprintf("token-%d", f.logins)
	f.tokens[tok] = true
	a := f.v.Account
	return map[string]any{"token": tok, "user": map[string]any{"id": a.UserID, "email": jsLower(jsTrim(a.Email)), "name": "KAT"}, "account": map[string]any{"id": "acct", "name": "Acme", "type": "business"}, "keyset": a.Keyset}
}

func (f *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(status int, code string) { reply(status, map[string]string{"error": code + "!", "code": code}) }
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	str := func(k string) string { s, _ := body[k].(string); return s }
	if r.Header.Get("x-opw-client") != "1" {
		fail(400, "no_client_header")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/auth/srp/") && r.URL.Path != "/api/auth/mfa" && !f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		fail(401, "unauthorized")
		return
	}
	switch {
	case r.URL.Path == "/api/auth/srp/start":
		if str("email") != jsLower(jsTrim(f.v.Account.Email)) {
			fail(400, "wrong_email")
			return
		}
		f.b = new(big.Int).SetBytes(randomBytes(32))
		f.B = new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(srpK, f.verifier), new(big.Int).Exp(srpG, f.b, srpN)), srpN)
		method := "password"
		if f.sso {
			method = "sso"
		}
		reply(200, map[string]any{"handshakeId": "h", "salt": f.v.Account.Salt, "iterations": f.v.Account.Iterations, "B": f.B.Text(16), "authMethod": method})
	case r.URL.Path == "/api/auth/srp/verify":
		A, _ := new(big.Int).SetString(str("A"), 16)
		u := new(big.Int).SetBytes(srpH(srpPad(A), srpPad(f.B)))
		S := new(big.Int).Exp(new(big.Int).Mod(new(big.Int).Mul(A, new(big.Int).Exp(f.verifier, u, srpN)), srpN), f.b, srpN)
		K := srpH(srpPad(S))
		m1 := srpH(srpPad(A), srpPad(f.B), K)
		if hex.EncodeToString(m1) != str("M1") || str("deviceName") == "" {
			fail(401, "bad_credentials")
			return
		}
		m2 := hex.EncodeToString(srpH(srpPad(A), m1, K))
		if f.badProof {
			m2 = strings.Repeat("0", 64)
		}
		if f.mfa {
			reply(200, map[string]any{"mfaRequired": true, "mfaToken": "mfa-1", "M2": m2})
			return
		}
		s := f.session()
		s["M2"] = m2
		reply(200, s)
	case r.URL.Path == "/api/auth/mfa":
		if str("mfaToken") != "mfa-1" || str("code") != "123456" {
			fail(401, "bad_code")
			return
		}
		reply(200, f.session())
	case r.URL.Path == "/api/auth/signout":
		delete(f.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		f.signouts++
		reply(200, map[string]bool{"ok": true})
	case r.URL.Path == "/api/sync":
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		items := []itemRecord{}
		for id, rec := range f.items {
			if f.changedAt[id] > since {
				items = append(items, rec)
			}
		}
		reply(200, syncResponse{ServerTime: f.serverTime, Vaults: f.v.Account.Sync.Vaults, Items: items})
	case strings.HasPrefix(r.URL.Path, "/api/items/") && r.Method == http.MethodPut:
		id := strings.TrimPrefix(r.URL.Path, "/api/items/")
		var req putItemRequest
		b, _ := json.Marshal(body)
		_ = json.Unmarshal(b, &req)
		if cur, ok := f.items[id]; ok && cur.Version != req.BaseVersion || !ok && req.BaseVersion != 0 {
			fail(409, "conflict")
			return
		}
		f.puts = append(f.puts, req)
		f.serverTime++
		rec := itemRecord{ID: id, VaultID: req.VaultID, Enc: req.Enc, State: req.State, Version: f.items[id].Version + 1, UpdatedAt: Millis(f.serverTime)}
		f.items[id], f.changedAt[id] = rec, f.serverTime
		reply(200, rec)
	case strings.HasPrefix(r.URL.Path, "/api/files/"):
		raw, err := fromB64(f.v.Account.Files[strings.TrimPrefix(r.URL.Path, "/api/files/")])
		if err != nil || raw == nil {
			fail(404, "not_found")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(raw)
	case r.URL.Path == "/api/items/usage":
		b, _ := json.Marshal(body["events"])
		var ev []usageEvent
		_ = json.Unmarshal(b, &ev)
		f.usage = append(f.usage, ev...)
		reply(200, map[string]int{"accepted": len(ev)})
	default:
		fail(404, "not_found")
	}
}

// changeBehindTheClientsBack saves a newer version of an item, as another device would.
func (f *fakeServer) changeBehindTheClientsBack(id string, edit func(*Item)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := f.items[id]
	ring, _, _ := account(f.t, f.v)
	key, err := ring.vaultKey(f.vault(rec.VaultID))
	if err != nil {
		f.t.Fatal(err)
	}
	it, err := decryptItem(key, &rec)
	if err != nil {
		f.t.Fatal(err)
	}
	edit(it)
	pt, _ := it.payload()
	enc, _ := encryptBytes(key, pt, id)
	f.serverTime++
	rec.Enc, rec.Version, rec.UpdatedAt = enc, rec.Version+1, Millis(f.serverTime)
	f.items[id], f.changedAt[id] = rec, f.serverTime
}

func (f *fakeServer) lastPut() putItemRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.puts[len(f.puts)-1]
}

func (f *fakeServer) vault(id string) *vaultRecord {
	for i := range f.v.Account.Sync.Vaults {
		if f.v.Account.Sync.Vaults[i].ID == id {
			return &f.v.Account.Sync.Vaults[i]
		}
	}
	return nil
}

func TestClientReads(t *testing.T) {
	f := newFakeServer(t)
	ctx := context.Background()
	c, err := SignIn(ctx, f.creds())
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return time.UnixMilli(f.v.Account.Now) }
	ids := f.v.Account.IDs

	vaults, err := c.Vaults(ctx)
	if err != nil || len(vaults) != len(f.v.Account.Vaults) || vaults[0].Name != "Personal" {
		t.Fatalf("vaults %v %v", vaults, err)
	}
	if v, err := c.Vault(ctx, "fill only"); err != nil || v.Can(PermViewAndCopyPasswords) || !v.Can(PermViewItems) {
		t.Fatalf("vault %+v %v", v, err)
	}
	if _, err := c.Vault(ctx, "Dup"); !IsAmbiguous(err) {
		t.Fatalf("ambiguous vault: %v", err)
	}

	s, err := c.Secret(ctx, "opw://Personal/GitHub/one-time password?attribute=otp")
	if err != nil || s != "944253" {
		t.Fatalf("otp %q %v", s, err)
	}
	doc, err := c.Secret(ctx, "opw://Personal/Contract/document")
	if err != nil || doc != "hello\nworld ü" {
		t.Fatalf("document as text %q %v (a byte order mark is dropped, as TextDecoder does)", doc, err)
	}
	blob, err := c.SecretBytes(ctx, "opw://Personal/Contract/blob")
	if err != nil || hex.EncodeToString(blob) != "0001fffee282" {
		t.Fatalf("blob %x %v", blob, err)
	}
	if s, err := c.Secret(ctx, "opw://Personal/Contract/blob"); err != nil || s != "\x00\x01���" {
		t.Fatalf("blob as text %+q %v", s, err)
	}
	if _, err := c.Secret(ctx, "opw://Personal/Contract/tampered"); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("tampered attachment: %v", err)
	}
	if _, err := c.Secret(ctx, "opw://Fill Only/Deploy/credential"); !IsForbidden(err) {
		t.Fatalf("fill only: %v", err)
	}
	m, err := c.Secrets(ctx, map[string]string{"A": "opw://Eng/Database/password", "B": "opw://Group Vault/Group Secret/password"})
	if err != nil || m["A"] != "db-pass-e2e" || m["B"] != "group-pass" {
		t.Fatalf("secrets %v %v", m, err)
	}
	if _, err := c.Secrets(ctx, map[string]string{"A": "opw://Eng/Twin/password"}); !IsAmbiguous(err) || !strings.Contains(err.Error(), "A: More than one item") {
		t.Fatalf("ambiguous: %v", err)
	}

	it, err := c.Item(ctx, "github.com", "")
	if err != nil || it.ID != ids["github"] || it.Password() != "gh-pass-123" || !it.Favorite {
		t.Fatalf("item %v %v", it, err)
	}
	it.Title = "changed by the caller"
	if again, _ := c.Item(ctx, ids["github"], ""); again.Title != "GitHub" {
		t.Fatal("Item returned the client's own copy")
	}
	if gone, err := c.Item(ctx, "Gone", ""); err != nil || gone.State() != StateDeleted {
		t.Fatalf("Item looks in Recently Deleted too: %v", err)
	}

	list, err := c.Items(ctx, ItemFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, s := range list {
		titles = append(titles, s.Title)
	}
	if !slices.IsSortedFunc(titles, collate) || slices.Contains(titles, "Old") || slices.Contains(titles, "Gone") || slices.Contains(titles, "Hidden") {
		t.Fatalf("items %v", titles)
	}
	for _, tc := range []struct {
		f    ItemFilter
		want []string
	}{
		{ItemFilter{Vault: "Eng", Categories: []string{"login"}, IncludeArchived: true}, []string{"Host Only", "Old", "Server Says Archived", "Shared Title", "Twin", "Twin"}},
		{ItemFilter{Tags: []string{"dev"}}, []string{"GitHub"}},
		{ItemFilter{Favorite: true}, []string{"GitHub"}},
		{ItemFilter{Search: "VISA"}, []string{"Card"}},
		{ItemFilter{Search: "example.org"}, []string{"Host Only"}},
		{ItemFilter{Vault: "Eng", IncludeDeleted: true, Search: "gone"}, []string{"Gone"}},
	} {
		got, err := c.Items(ctx, tc.f)
		var names []string
		for _, s := range got {
			names = append(names, s.Title)
		}
		if err != nil || !slices.Equal(names, tc.want) {
			t.Errorf("Items(%+v) = %v, %v; want %v", tc.f, names, err, tc.want)
		}
	}
	if _, err := c.Items(ctx, ItemFilter{Categories: []string{"nope"}}); ErrorCode(err) != CodeInvalid {
		t.Fatalf("unknown category: %v", err)
	}

	env, err := c.Environment(ctx, "production", "")
	if err != nil || env.Values["API_KEY"] != "sk_live_kat" || env.Values["MULTI"] != "a\nb\n" || env.Notes != "env notes" {
		t.Fatalf("environment %+v %v", env, err)
	}
	envs, err := c.Environments(ctx, "Eng")
	if err != nil || len(envs) != 1 || !slices.Equal(envs[0].Variables, []string{"API_KEY", "LOG_LEVEL", "MULTI"}) {
		t.Fatalf("environments %+v %v", envs, err)
	}
	if _, err := c.Environment(ctx, "GitHub", ""); !IsNotFound(err) {
		t.Fatalf("an item that isn't an environment: %v", err)
	}

	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signouts != 1 {
		t.Fatal("Close didn't sign out")
	}
	// usage reports: ids, actions and kinds of fields only
	kinds := map[string]bool{}
	for _, e := range f.usage {
		kinds[e.Action+"/"+e.Field] = true
		if e.ItemID == "" || e.VaultID == "" {
			t.Fatalf("usage event %+v", e)
		}
	}
	for _, k := range []string{"fill/otp", "fill/other", "fill/password", "reveal/"} {
		if !kinds[k] {
			t.Errorf("no %s usage event in %v", k, kinds)
		}
	}
	if _, err := c.Vaults(ctx); !IsUnauthorized(err) {
		t.Fatalf("after Close: %v", err)
	}
}

// TestEnvironmentChanges checks setVariables and removeVariables against core (gen/environments.ts).
func TestEnvironmentChanges(t *testing.T) {
	raw, err := os.ReadFile("testdata/environments.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Items map[string]*Item
		Cases []struct {
			Item, Op  string
			Vars      []VariableInput
			Replace   bool
			Names     []string
			Error     string
			Sections  json.RawMessage
			Variables []Variable
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, it := range f.Items {
		for _, fl := range it.Fields() {
			known[fl.ID] = true
		}
	}
	for i, c := range f.Cases {
		it := f.Items[c.Item].clone()
		if c.Op == "set" {
			err := setVariables(it, c.Vars, c.Replace)
			if (err != nil) != (c.Error != "") {
				t.Fatalf("case %d: %v, want %q", i, err, c.Error)
			}
			if err != nil {
				continue
			}
		} else {
			removeVariables(it, c.Names)
		}
		for s := range it.Sections {
			for n := range it.Sections[s].Fields {
				if fl := &it.Sections[s].Fields[n]; !known[fl.ID] {
					fl.ID = "new"
				}
			}
		}
		got, _ := json.Marshal(it.Sections)
		var a, b any
		if json.Unmarshal(got, &a) != nil || json.Unmarshal(c.Sections, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("case %d:\n got %s\nwant %s", i, got, c.Sections)
		}
		if vars := environmentVariables(it); !reflect.DeepEqual(vars, c.Variables) {
			t.Errorf("case %d: variables %+v, want %+v", i, vars, c.Variables)
		}
	}
}

func TestClientEnvironmentWrites(t *testing.T) {
	f := newFakeServer(t)
	ctx := context.Background()
	c, err := SignInWithToken(ctx, f.serviceToken(), WithCacheTTL(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	plain := false
	check := func(env *Environment, err error, want map[string]string) {
		t.Helper()
		if err != nil || !reflect.DeepEqual(env.Values, want) {
			t.Fatalf("%+v %v, want %v", env, err, want)
		}
	}
	env, err := c.CreateEnvironment(ctx, NewEnvironment{Name: " Staging ", Vault: "Eng", Notes: "n", Tags: []string{"ci"},
		Variables: []VariableInput{{Name: "KEY", Value: "s1"}, {Name: "LEVEL", Value: "info", Secret: &plain}}})
	check(env, err, map[string]string{"KEY": "s1", "LEVEL": "info"})
	if env.Name != "Staging" || !env.Variables[0].Secret || env.Variables[1].Secret {
		t.Fatalf("created %+v", env)
	}
	put := f.lastPut()
	ring, _, _ := account(t, f.v)
	key, _ := ring.vaultKey(f.vault(put.VaultID))
	var stored Item
	if err := decryptJSON(key, put.Enc, env.ID, &stored); err != nil || stored.Category != "ENVIRONMENT" || stored.Title != "Staging" || put.BaseVersion != 0 {
		t.Fatalf("stored %+v %v", stored, err)
	}

	// changed on another device: the change is applied again, on the newer version
	f.changeBehindTheClientsBack(env.ID, func(it *Item) { it.Notes = "from elsewhere" })
	env, err = c.SetVariables(ctx, "staging", "", VariableInput{Name: "KEY", Value: "s2"}, VariableInput{Name: "NEW", Value: "3"})
	check(env, err, map[string]string{"KEY": "s2", "LEVEL": "info", "NEW": "3"})
	if env.Notes != "from elsewhere" {
		t.Fatalf("notes %q", env.Notes)
	}
	it, err := c.Item(ctx, env.ID, "")
	if err != nil || len(it.History) != 1 || !strings.Contains(string(it.History[0].Snapshot), "s1") {
		t.Fatalf("history %+v %v", it, err)
	}
	env, err = c.UnsetVariables(ctx, "Staging", "Eng", "LEVEL", "NEW")
	check(env, err, map[string]string{"KEY": "s2"})
	env, err = c.ReplaceVariables(ctx, "Staging", "", VariableInput{Name: "ONLY", Value: "1"})
	check(env, err, map[string]string{"ONLY": "1"})
	if env, err = c.RenameEnvironment(ctx, "Staging", "", "STAGING"); err != nil || env.Name != "STAGING" {
		t.Fatalf("its own name: %v", err)
	}
	if env, err = c.RenameEnvironment(ctx, "staging", "", "QA"); err != nil || env.Name != "QA" {
		t.Fatalf("rename: %v", err)
	}

	sent := len(f.puts)
	refused := func(what, code string, err error) {
		t.Helper()
		if ErrorCode(err) != code {
			t.Errorf("%s: %v, want %s", what, err, code)
		}
	}
	_, err = c.RenameEnvironment(ctx, "QA", "", "production")
	refused("a name in use", CodeInvalid, err)
	_, err = c.RenameEnvironment(ctx, "QA", "", " ")
	refused("no name", CodeInvalid, err)
	_, err = c.CreateEnvironment(ctx, NewEnvironment{Name: "PRODUCTION", Vault: "Eng"})
	refused("creating a name in use", CodeInvalid, err)
	_, err = c.CreateEnvironment(ctx, NewEnvironment{Name: "x", Vault: "Fill Only"})
	refused("no Create items", CodeForbidden, err)
	_, err = c.SetVariables(ctx, "QA", "", VariableInput{Name: "not a name", Value: "x"})
	refused("a bad name", CodeInvalid, err)
	_, err = c.UnsetVariables(ctx, "QA", "", "ONLY", "NOPE")
	refused("a missing variable", CodeNotFound, err)
	_, err = c.SetVariables(ctx, "GitHub", "", VariableInput{Name: "A", Value: "1"})
	refused("not an environment", CodeNotFound, err)
	if len(f.puts) != sent {
		t.Fatal("a refused change was sent")
	}

	if err := c.DeleteEnvironment(ctx, "QA", "Eng"); err != nil || f.lastPut().State != "trashed" {
		t.Fatalf("delete: %v", err)
	}
	_, err = c.Environment(ctx, "QA", "")
	refused("deleted", CodeNotFound, err)
}

func TestTemplatesAreLeftOut(t *testing.T) {
	f := newFakeServer(t)
	ctx := context.Background()
	gh, prod := f.v.Account.IDs["github"], f.v.Account.IDs["production"]
	for _, id := range []string{gh, prod} {
		f.changeBehindTheClientsBack(id, func(it *Item) { it.Template = true })
	}
	c, err := SignInWithToken(ctx, f.serviceToken(), WithCacheTTL(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	has := func(list []ItemSummary, id string) bool {
		return slices.ContainsFunc(list, func(s ItemSummary) bool { return s.ID == id })
	}
	items, err := c.Items(ctx, ItemFilter{})
	if err != nil || has(items, gh) {
		t.Fatalf("listed: %v", err)
	}
	if items, err = c.Items(ctx, ItemFilter{Templates: true}); err != nil || len(items) != 2 || !has(items, gh) {
		t.Fatalf("templates %+v %v", items, err)
	}
	if envs, err := c.Environments(ctx, "Eng"); err != nil || len(envs) != 0 {
		t.Fatalf("environments %+v %v", envs, err)
	}
	if _, err := c.Item(ctx, "GitHub", "Personal"); !IsNotFound(err) {
		t.Fatalf("by name: %v", err)
	}
	it, err := c.EditItem(ctx, gh, "", func(it *Item) error { it.Notes = "x"; return nil })
	if err != nil || !it.Template {
		t.Fatalf("edited by id: %+v %v", it, err)
	}
}

func TestClientWrites(t *testing.T) {
	f := newFakeServer(t)
	ctx := context.Background()
	c, err := SignInWithToken(ctx, f.serviceToken(), WithCacheTTL(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)

	created, err := c.CreateItem(ctx, NewItem{
		Vault: "eng", Category: "Database", URLs: []URL{{URL: "db.example.com"}}, Tags: []string{" a ", "a", ""},
		Fields: []FieldInput{
			{Label: "username", Value: String("svc")},
			{Label: "password", Value: String("p1")},
			{Section: "Replica", Label: "host", Value: String("r1")},
			{Label: "linked", Type: "reference", Value: String("GitHub")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Title != "db.example.com" || !slices.Equal(created.Tags, []string{"a"}) || created.Version != 1 || created.CreatedBy != f.v.Account.UserID {
		t.Fatalf("created %+v", created)
	}
	// what the server got decrypts with the vault key into the same item
	put := f.lastPut()
	ring, _, _ := account(t, f.v)
	key, _ := ring.vaultKey(f.vault(put.VaultID))
	var stored Item
	if err := decryptJSON(key, put.Enc, created.ID, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.FieldByLabel("password").Value != "p1" || stored.FieldByLabel("linked").Ref != f.v.Account.IDs["github"] || put.State != "active" || put.BaseVersion != 0 {
		t.Fatalf("stored %+v %+v", stored, put)
	}
	if _, err := c.CreateItem(ctx, NewItem{Vault: "Fill Only", Title: "x"}); !IsForbidden(err) {
		t.Fatalf("a vault without Create items: %v", err)
	}
	if it, err := c.CreateItem(ctx, NewItem{}); err != nil || it.Title != "Untitled Login" || it.VaultID != f.v.Account.Sync.Vaults[0].ID {
		t.Fatalf("default vault: %v", err)
	}

	updated, err := c.UpdateItem(ctx, created.ID, "Eng", ItemPatch{Notes: String("n"), RemoveFields: []string{"Replica.host"}, Fields: []FieldInput{{Label: "password", Value: String("p2")}}})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || len(updated.History) != 1 || updated.FieldByLabel("host") != nil || len(updated.Sections) != 1 || updated.Password() != "p2" {
		t.Fatalf("updated %+v", updated)
	}
	var snap Item
	if err := json.Unmarshal(updated.History[0].Snapshot, &snap); err != nil || snap.Password() != "p1" || snap.FieldByLabel("host") == nil {
		t.Fatalf("history snapshot %s", updated.History[0].Snapshot)
	}

	// changed on another device: the save is refused, synced, and the change applied again
	f.changeBehindTheClientsBack(created.ID, func(it *Item) { it.Notes = "from elsewhere" })
	edited, err := c.EditItem(ctx, created.ID, "", func(it *Item) error {
		it.Favorite = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !edited.Favorite || edited.Notes != "from elsewhere" || edited.Version != 4 {
		t.Fatalf("after the conflict %+v", edited)
	}
	if _, err := c.EditItem(ctx, created.ID, "", func(it *Item) error { it.VaultID = "other"; return nil }); ErrorCode(err) != CodeInvalid {
		t.Fatalf("moving: %v", err)
	}

	// an ended session is renewed, and the vault keys are still there afterwards
	f.mu.Lock()
	clear(f.tokens)
	f.mu.Unlock()
	if err := c.DeleteItem(ctx, created.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.ArchiveItem(ctx, "GitHub", "Personal"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	logins := f.logins
	f.mu.Unlock()
	if logins != 2 {
		t.Fatalf("%d sign-ins", logins)
	}
	last := f.lastPut()
	if last.State != "archived" || last.TrashedAt != nil {
		t.Fatalf("archive %+v", last)
	}
	restored, err := c.RestoreItem(ctx, created.ID, "")
	if err != nil || restored.State() != StateActive {
		t.Fatalf("restore %v", err)
	}
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSignInFailures(t *testing.T) {
	ctx := context.Background()
	f := newFakeServer(t)

	cr := f.creds()
	cr.Password += "x"
	if _, err := SignIn(ctx, cr); !IsUnauthorized(err) {
		t.Fatalf("wrong password: %v", err)
	}
	f.badProof = true
	if _, err := SignIn(ctx, f.creds()); !IsUnauthorized(err) || !strings.Contains(err.Error(), "couldn't prove") {
		t.Fatalf("server proof: %v", err)
	}
	f.badProof = false
	f.mfa = true
	if _, err := SignIn(ctx, f.creds()); !IsUnauthorized(err) || !strings.Contains(err.Error(), "TwoFactor") {
		t.Fatalf("two-factor without a callback: %v", err)
	}
	if _, err := SignInWithToken(ctx, f.serviceToken()); !IsUnauthorized(err) {
		t.Fatalf("service account with two-factor: %v", err)
	}
	cr = f.creds()
	cr.TwoFactor = func(context.Context) (string, error) { return " 123 456 ", nil }
	c, err := SignIn(ctx, cr)
	if err != nil {
		t.Fatalf("two-factor: %v", err)
	}
	c.Close(ctx)
	f.mfa = false
	f.sso = true
	if _, err := SignIn(ctx, f.creds()); !IsUnauthorized(err) || !strings.Contains(err.Error(), "single sign-on") {
		t.Fatalf("sso: %v", err)
	}
	for _, tok := range []string{"", "opwc_x", "opw_sa_", "opw_sa_e30", "opw_sa_" + toB64URL([]byte(`{"v":2,"url":"x","email":"e","secretKey":"s","password":"p"}`))} {
		if _, err := SignInWithToken(ctx, tok); !IsUnauthorized(err) {
			t.Errorf("token %q: %v", tok, err)
		}
	}
	if _, err := SignIn(ctx, Credentials{Server: "ftp://x"}); ErrorCode(err) != CodeInvalid {
		t.Fatalf("server address: %v", err)
	}
	if _, err := SignIn(ctx, Credentials{Server: "http://127.0.0.1:1", Email: "a@b.c"}); !IsOffline(err) {
		t.Fatalf("no server: %v", err)
	}
	t.Setenv(EnvServiceAccountToken, "")
	if _, err := FromEnv(ctx); !IsUnauthorized(err) {
		t.Fatalf("FromEnv without a token: %v", err)
	}
}
