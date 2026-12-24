package native

// Against a real OpenPassword server, with the data e2e/with-connect.ts makes there (the vault owner's items, made
// with the TypeScript CLI, and a service account). What Go writes is read back by Connect and by the CLI, which
// decrypt with the TypeScript code, and the other way round:
//
//	node --experimental-strip-types --no-warnings integrations/go/e2e/with-connect.ts \
//	  --server <url> --data <dir> --tmp <dir> -- go test -C integrations/go -count=1 ./...

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

func TestAgainstServer(t *testing.T) {
	token := os.Getenv("OPW_E2E_SERVICE_ACCOUNT_TOKEN")
	if token == "" {
		t.Skip("run through e2e/with-connect.ts")
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c, err := SignInWithToken(ctx, token, WithDeviceName("native go e2e"))
	must(err)
	defer c.Close(ctx)
	if !c.IsServiceAccount() || c.User().Email == "" || c.Server() != os.Getenv("OPW_E2E_SERVER") {
		t.Fatalf("session %+v %s", c.User(), c.Server())
	}
	// Connect reads (and writes) with the TypeScript SDK: an independent implementation of the same protocol
	connect, err := opw.FromEnv()
	must(err)

	// ── reading what the TypeScript CLI made ──
	vaults, err := c.Vaults(ctx)
	must(err)
	var names []string
	for _, v := range vaults {
		names = append(names, v.Name)
	}
	if !slices.Equal(names, []string{"Eng", "Ops"}) {
		t.Fatalf("vaults %v", names)
	}
	eng, err := c.Vault(ctx, "eng")
	must(err)
	if !eng.Can(PermCreateItems|PermEditItems|PermDeleteItems|PermViewAndCopyPasswords) || eng.Type != "shared" {
		t.Fatalf("vault %+v", eng)
	}
	pw, err := c.Secret(ctx, "opw://Eng/Database/password")
	must(err)
	port, err := c.Secret(ctx, "opw://Eng/Database/Server/port")
	must(err)
	if pw != "db-pass-e2e-xyz" || port != "5432" {
		t.Fatal("wrong secret")
	}
	m, err := c.Secrets(ctx, map[string]string{"PW": "opw://Eng/Database/password", "USER": "opw://eng/database/username", "OPS": "opw://Ops/Deploy key/credential"})
	must(err)
	if m["PW"] != "db-pass-e2e-xyz" || m["USER"] != "app" || m["OPS"] != "ops-cred-e2e-abc" {
		t.Fatalf("secrets %v", m)
	}
	if _, err := c.Secrets(ctx, map[string]string{"X": "opw://Eng/Database/nope"}); !IsNotFound(err) || !strings.Contains(err.Error(), "X: ") {
		t.Fatalf("missing field: %v", err)
	}
	blob, err := c.SecretBytes(ctx, "opw://Eng/Binary/blob")
	must(err)
	if !bytes.Equal(blob, []byte{0, 1, 0xff, 0xfe}) {
		t.Fatalf("blob %v", blob)
	}
	db, err := c.Item(ctx, "Database", "Eng")
	must(err)
	if db.Category != "LOGIN" || db.Username() != "app" || db.Password() != "db-pass-e2e-xyz" || db.PrimaryURL() != "" && !strings.Contains(db.PrimaryURL(), "postgres") {
		t.Fatalf("item %+v", db)
	}
	env, err := c.Environment(ctx, "Production", "Eng")
	must(err)
	if env.Values["API_KEY"] != "sk_live_e2e_0123456789" || env.Values["LOG_LEVEL"] != "info" || env.Values["PRIVATE_KEY"] != "line one\nline two\n" {
		t.Fatalf("environment %+v", env.Values)
	}
	envs, err := c.Environments(ctx, "")
	must(err)
	if len(envs) != 1 || !slices.Contains(envs[0].Variables, "API_KEY") {
		t.Fatalf("environments %+v", envs)
	}

	// ── environments: Go writes, the CLI reads, and the other way round ──
	plain := false
	made, err := c.CreateEnvironment(ctx, NewEnvironment{Name: "Go env", Vault: "Eng", Notes: "made in Go",
		Variables: []VariableInput{{Name: "KEY", Value: "go-env-1"}, {Name: "LEVEL", Value: "info", Secret: &plain}}})
	must(err)
	if got := cli(t, "environment", "export", "Go env", "--format", "json"); !strings.Contains(got, `"KEY": "go-env-1"`) || !strings.Contains(got, `"LEVEL": "info"`) {
		t.Fatalf("the CLI sees %s", got)
	}
	cli(t, "environment", "set", "Go env", "LEVEL=debug")
	// the client's copy may be older now: the save conflicts, and is applied again on the newer version
	set, err := c.SetVariables(ctx, "Go env", "Eng", VariableInput{Name: "MORE", Value: "1"})
	must(err)
	if set.Values["LEVEL"] != "debug" || set.Values["MORE"] != "1" || set.Values["KEY"] != "go-env-1" {
		t.Fatalf("set %+v", set.Values)
	}
	if _, err := c.RenameEnvironment(ctx, "Go env", "", "PRODUCTION"); ErrorCode(err) != CodeInvalid {
		t.Fatalf("a name in use: %v", err)
	}
	_, err = c.RenameEnvironment(ctx, "Go env", "", "Go env 2")
	must(err)
	_, err = c.UnsetVariables(ctx, "Go env 2", "", "MORE", "LEVEL")
	must(err)
	if got := cli(t, "read", "-n", "opw://Eng/Go env 2/KEY"); got != "go-env-1" {
		t.Fatalf("CLI read %q", got)
	}
	must(c.DeleteEnvironment(ctx, "Go env 2", ""))
	if _, err := c.Environment(ctx, "Go env 2", ""); !IsNotFound(err) {
		t.Fatalf("deleted: %v", err)
	}
	must(c.DeleteItemPermanently(ctx, made.ID, ""))

	// ── writing: Go encrypts, TypeScript decrypts ──
	title := "Native Go item " + time.Now().Format("150405.000")
	created, err := c.CreateItem(ctx, NewItem{
		Vault: "Eng", Category: "api-credential", Title: title, Tags: []string{"native"}, Notes: "made in Go",
		URLs: []URL{{URL: "api.example.com", Label: "api"}},
		Fields: []FieldInput{
			{Label: "credential", Value: String("go-cred-1")},
			{Section: "Extra", Label: "region", Value: String("eu-west")},
			{Section: "Extra", Label: "signing key", Type: "password", Value: String("sk-go")},
			{Label: "manual", File: &FileInput{Name: "manual.txt", Data: []byte("from Go\n")}},
		},
	})
	must(err)
	if created.Category != "API_CREDENTIAL" || created.Websites[0].URL != "https://api.example.com" || created.Version < 1 {
		t.Fatalf("created %+v", created)
	}
	viaConnect, err := connect.Item(ctx, created.ID, "")
	must(err)
	field := func(it *opw.Item, label string) *opw.Field {
		for i := range it.Fields {
			if it.Fields[i].Label == label {
				return &it.Fields[i]
			}
		}
		return nil
	}
	if viaConnect.Title != title || field(viaConnect, "credential").Value != "go-cred-1" || !field(viaConnect, "credential").Concealed ||
		field(viaConnect, "region").Section.Label != "Extra" || !field(viaConnect, "signing key").Concealed || viaConnect.Notes != "made in Go" ||
		!slices.Equal(viaConnect.Tags, []string{"native"}) || viaConnect.URLs[0].URL != "https://api.example.com" {
		t.Fatalf("Connect sees %+v", viaConnect)
	}
	manual, err := connect.Secret(ctx, "opw://Eng/"+created.ID+"/manual")
	must(err)
	if manual != "from Go\n" {
		t.Fatalf("attachment through Connect: %q", manual)
	}
	// the vault owner, a person with other keys, through the CLI
	if got := cli(t, "read", "-n", "opw://Eng/"+created.ID+"/Extra/signing key"); got != "sk-go" {
		t.Fatalf("CLI read %q", got)
	}

	updated, err := c.UpdateItem(ctx, created.ID, "", ItemPatch{
		Title: String(title + " (renamed)"), Favorite: Bool(true), Tags: &[]string{"native", "updated"},
		Fields:       []FieldInput{{Label: "credential", Value: String("go-cred-2")}},
		RemoveFields: []string{"Extra.region"},
	})
	must(err)
	if updated.Version <= created.Version || len(updated.History) != 1 || updated.FieldByLabel("region") != nil {
		t.Fatalf("updated %+v", updated)
	}
	viaConnect, err = connect.Item(ctx, created.ID, "")
	must(err)
	if viaConnect.Title != title+" (renamed)" || field(viaConnect, "credential").Value != "go-cred-2" || field(viaConnect, "region") != nil || !viaConnect.Favorite {
		t.Fatalf("Connect sees the update as %+v", viaConnect)
	}

	// TypeScript changes it; Go reads the change
	_, err = connect.UpdateItem(ctx, created.ID, "", opw.ItemPatch{Fields: []opw.FieldInput{{Label: "credential", Value: opw.String("ts-cred-3")}}})
	must(err)
	if v, err := c.Secret(ctx, "opw://Eng/"+created.ID+"/credential"); err != nil || v != "ts-cred-3" {
		t.Fatalf("after the TypeScript update: %q %v", v, err)
	}
	again, err := c.Item(ctx, created.ID, "")
	must(err)
	if len(again.History) != 2 {
		t.Fatalf("history %d", len(again.History))
	}

	// a stale copy: the save is refused (409), synced and applied again
	stale, err := SignInWithToken(ctx, token, WithCacheTTL(time.Hour))
	must(err)
	defer stale.Close(ctx)
	_, err = c.UpdateItem(ctx, created.ID, "", ItemPatch{Notes: String("newer elsewhere")})
	must(err)
	merged, err := stale.EditItem(ctx, created.ID, "", func(it *Item) error {
		it.FieldByLabel("credential").Value = "after-conflict"
		return nil
	})
	must(err)
	if merged.Notes != "newer elsewhere" || merged.FieldByLabel("credential").Value != "after-conflict" {
		t.Fatalf("after the conflict: %+v", merged)
	}

	// archive, delete, restore, delete for good
	must(c.ArchiveItem(ctx, created.ID, ""))
	if viaConnect, err = connect.Item(ctx, created.ID, ""); err != nil || viaConnect.State != opw.StateArchived {
		t.Fatalf("archived: %v %v", viaConnect, err)
	}
	must(c.DeleteItem(ctx, created.ID, ""))
	if viaConnect, err = connect.Item(ctx, created.ID, ""); err != nil || viaConnect.State != opw.StateDeleted {
		t.Fatalf("deleted: %v %v", viaConnect, err)
	}
	// as in the TypeScript SDK: Item looks in Recently Deleted too, references don't
	if it, err := c.Item(ctx, title+" (renamed)", ""); err != nil || it.State() != StateDeleted {
		t.Fatalf("a deleted item by name: %v", err)
	}
	if _, err := c.Secret(ctx, "opw://Eng/"+title+" (renamed)/credential"); !IsNotFound(err) {
		t.Fatalf("a reference to a deleted item: %v", err)
	}
	restored, err := c.RestoreItem(ctx, created.ID, "")
	must(err)
	if restored.State() != StateActive {
		t.Fatalf("restored %s", restored.State())
	}
	must(c.DeleteItemPermanently(ctx, created.ID, ""))
	if _, err := connect.Item(ctx, created.ID, ""); !opw.IsNotFound(err) {
		t.Fatalf("deleted for good: %v", err)
	}

	items, err := c.Items(ctx, ItemFilter{Vault: "Eng", Categories: []string{"login"}})
	must(err)
	if len(items) == 0 || !slices.ContainsFunc(items, func(s ItemSummary) bool { return s.Title == "Database" && s.Subtitle == "app" }) {
		t.Fatalf("items %+v", items)
	}

	// a session that ends is renewed by itself (service accounts)
	must(c.api.call(ctx, *c.token.Load(), http.MethodPost, "/api/auth/signout", nil, nil))
	if v, err := c.Secret(ctx, "opw://Ops/Deploy key/credential"); err != nil || v != "ops-cred-e2e-abc" {
		t.Fatalf("after the session ended: %v", err)
	}

	// ── a person: account password and Secret Key ──
	owner, err := SignIn(ctx, Credentials{Server: os.Getenv("OPW_E2E_SERVER"), Email: " " + strings.ToUpper(os.Getenv("OPW_E2E_OWNER_EMAIL")),
		SecretKey: strings.ToLower(os.Getenv("OPW_E2E_OWNER_SECRET_KEY")), Password: os.Getenv("OPW_E2E_OWNER_PASSWORD")})
	must(err)
	defer owner.Close(ctx)
	ov, err := owner.Vaults(ctx)
	must(err)
	if len(ov) < 3 || ov[0].Type != "personal" {
		t.Fatalf("owner's vaults %+v", ov)
	}
	if v, err := owner.Secret(ctx, "opw://Ops/Deploy key/credential"); err != nil || v != "ops-cred-e2e-abc" {
		t.Fatalf("owner: %v", err)
	}
	note, err := owner.CreateItem(ctx, NewItem{Category: "secure-note", Title: "Native owner note", Notes: "personal"})
	must(err)
	if v := ov[0]; note.VaultID != v.ID {
		t.Fatalf("went to %s, not the Personal vault", note.VaultID)
	}
	if got := cli(t, "read", "-n", "opw://"+ov[0].ID+"/"+note.ID+"/notesPlain"); got != "personal" {
		t.Fatalf("CLI read of the owner's note: %q", got)
	}
	if _, err := SignIn(ctx, Credentials{Server: os.Getenv("OPW_E2E_SERVER"), Email: os.Getenv("OPW_E2E_OWNER_EMAIL"),
		SecretKey: os.Getenv("OPW_E2E_OWNER_SECRET_KEY"), Password: "wrong password"}); !IsUnauthorized(err) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := SignInWithToken(ctx, "opw_sa_bm90IGEgdG9rZW4"); !IsUnauthorized(err) {
		t.Fatalf("bad token: %v", err)
	}

	must(c.Close(ctx))
	if _, err := c.Vaults(ctx); !IsUnauthorized(err) {
		t.Fatalf("closed client: %v", err)
	}
}

// cli runs opw as the vault owner (the session with-connect.ts signed in).
func cli(t *testing.T, args ...string) string {
	t.Helper()
	var command []string
	var env map[string]string
	if json.Unmarshal([]byte(os.Getenv("OPW_E2E_CLI")), &command) != nil || json.Unmarshal([]byte(os.Getenv("OPW_E2E_OWNER_ENV")), &env) != nil {
		t.Fatal("OPW_E2E_CLI and OPW_E2E_OWNER_ENV are needed")
	}
	cmd := exec.Command(command[0], append(command[1:], args...)...)
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("opw %v: %v\n%s", args, err, stderr.String())
	}
	return string(out)
}
