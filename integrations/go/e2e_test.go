package openpassword_test

// Against a real Connect server, started by e2e/with-connect.ts (which sets up the data used here):
//
//	node --experimental-strip-types --no-warnings integrations/go/e2e/with-connect.ts \
//	  --server <url> --data <dir> --tmp <dir> -- go test -C integrations/go -count=1 ./...

import (
	"context"
	"os"
	"slices"
	"testing"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

func TestAgainstConnect(t *testing.T) {
	if os.Getenv("OPW_E2E_TOKEN_RO") == "" {
		t.Skip("run through e2e/with-connect.ts")
	}
	ctx := context.Background()
	c, err := opw.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	client := func(env string) *opw.Client {
		o, err := opw.New(os.Getenv(opw.EnvURL), os.Getenv(env))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	ro, ops := client("OPW_E2E_TOKEN_RO"), client("OPW_E2E_TOKEN_OPS")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	h, err := c.Health(ctx)
	must(err)
	if h.Status != "ok" || h.Offline {
		t.Fatalf("health %+v", h)
	}

	vaults, err := c.Vaults(ctx)
	must(err)
	names := []string{}
	for _, v := range vaults {
		names = append(names, v.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"Eng", "Ops"}) {
		t.Fatalf("vaults %v", names)
	}
	eng, err := c.Vault(ctx, "Eng")
	must(err)
	if eng.ID == "" || eng.Items < 2 || eng.CreatedAt == nil || len(eng.Permissions) == 0 {
		t.Fatalf("vault %+v", eng)
	}

	v, err := c.Secret(ctx, "opw://Eng/Database/password")
	must(err)
	if v != "db-pass-e2e-xyz" {
		t.Fatal("wrong secret")
	}
	m, err := c.Secrets(ctx, map[string]string{"PW": "opw://Eng/Database/password", "PORT": "opw://Eng/Database/Server/port"})
	must(err)
	if m["PW"] != "db-pass-e2e-xyz" || m["PORT"] != "5432" {
		t.Fatal("wrong secrets")
	}
	if _, err := c.Secret(ctx, "opw://Eng/Database/nope"); !opw.IsNotFound(err) {
		t.Fatalf("missing field: %v", err)
	}

	if _, err := c.Secret(ctx, "opw://Eng/Binary/blob"); err == nil {
		t.Fatal("a binary file as text")
	}
	blob, err := c.SecretBytes(ctx, "opw://Eng/Binary/blob")
	must(err)
	if !slices.Equal(blob, []byte{0, 1, 0xff, 0xfe}) {
		t.Fatalf("blob %v", blob)
	}

	// an ID token instead of an access token: read-only, as its trust rule says
	workload := client("OPW_E2E_ID_TOKEN")
	if v, err := workload.Secret(ctx, "opw://Eng/Database/password"); err != nil || v != "db-pass-e2e-xyz" {
		t.Fatalf("ID token: %v", err)
	}
	if _, err := workload.CreateItem(ctx, opw.NewItem{Vault: "Eng", Title: "no"}); !opw.IsForbidden(err) {
		t.Fatalf("ID token write: %v", err)
	}

	envs, err := c.Environments(ctx, "")
	must(err)
	if len(envs) != 1 || envs[0].Name != "Production" || !slices.Contains(envs[0].Variables, "API_KEY") {
		t.Fatalf("environments %+v", envs)
	}
	env, err := c.Environment(ctx, "Production", "Eng")
	must(err)
	if env.Values["API_KEY"] != "sk_live_e2e_0123456789" || env.Values["LOG_LEVEL"] != "info" || env.Values["PRIVATE_KEY"] != "line one\nline two\n" {
		t.Fatal("wrong environment values")
	}
	for _, x := range env.Variables {
		if x.Secret != (x.Name != "LOG_LEVEL") {
			t.Fatalf("secret flag of %s", x.Name)
		}
	}

	created, err := c.CreateItem(ctx, opw.NewItem{
		Vault: "Eng", Category: "api-credential", Title: "From Go / client", Tags: []string{"go"}, Notes: "n",
		URLs:   []opw.URL{{URL: "example.com", Label: "home"}},
		Fields: []opw.FieldInput{{Label: "credential", Value: opw.String("go-cred-1")}, {Section: "Extra", Label: "region", Type: "text", Value: opw.String("eu")}},
	})
	must(err)
	field := func(it *opw.Item, label string) *opw.Field {
		for i := range it.Fields {
			if it.Fields[i].Label == label {
				return &it.Fields[i]
			}
		}
		return nil
	}
	if created.Category != "API_CREDENTIAL" || field(created, "credential").Value != "go-cred-1" || !field(created, "credential").Concealed || field(created, "region").Section.Label != "Extra" || created.URLs[0].URL != "https://example.com" {
		t.Fatalf("created %+v", created)
	}

	items, err := c.Items(ctx, opw.ItemFilter{Vault: "Eng", Categories: []string{"api-credential"}, Tag: "go", Search: "from go"})
	must(err)
	if len(items) != 1 || items[0].ID != created.ID {
		t.Fatalf("items %+v", items)
	}
	// a name with a slash and spaces
	byName, err := c.Item(ctx, "From Go / client", "Eng")
	must(err)
	if byName.ID != created.ID {
		t.Fatal("by name")
	}

	empty := []string{}
	updated, err := c.UpdateItem(ctx, created.ID, "", opw.ItemPatch{
		Title: opw.String("Renamed"), Tags: &empty, Notes: opw.String(""), Favorite: opw.Bool(true),
		Fields: []opw.FieldInput{{Label: "credential", Value: opw.String("go-cred-2")}, {Section: "Extra", Label: "region", Type: opw.FieldTypeDelete}},
	})
	must(err)
	if updated.Title != "Renamed" || len(updated.Tags) != 0 || updated.Notes != "" || !updated.Favorite || field(updated, "region") != nil || field(updated, "credential").Value != "go-cred-2" || updated.Version <= created.Version {
		t.Fatalf("updated %+v", updated)
	}

	if _, err := ro.UpdateItem(ctx, created.ID, "", opw.ItemPatch{Title: opw.String("x")}); !opw.IsForbidden(err) {
		t.Fatalf("read-only: %v", err)
	}
	if _, err := ops.Vault(ctx, "Eng"); !opw.IsForbidden(err) {
		t.Fatalf("outside the token's vaults: %v", err)
	}
	if _, err := ops.Item(ctx, created.ID, ""); !opw.IsNotFound(err) {
		t.Fatalf("an item outside the token's vaults: %v", err)
	}
	bad, err := opw.New(os.Getenv(opw.EnvURL), "opwc_not-a-token")
	must(err)
	if _, err := bad.Vaults(ctx); !opw.IsUnauthorized(err) {
		t.Fatalf("bad token: %v", err)
	}

	must(c.DeleteItem(ctx, created.ID, ""))
	gone, err := c.Item(ctx, created.ID, "")
	must(err)
	if gone.State != opw.StateDeleted {
		t.Fatalf("state %s", gone.State)
	}
	if _, err := c.Item(ctx, "Renamed", ""); !opw.IsNotFound(err) {
		t.Fatalf("deleted item by name: %v", err)
	}
	if _, err := c.Item(ctx, "no-such-item", ""); !opw.IsNotFound(err) {
		t.Fatalf("missing item: %v", err)
	}
}
