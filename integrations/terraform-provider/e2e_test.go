package main_test

// The provider driven by a real terraform or tofu binary against a real Connect server:
//
//	TF_BINARY=/path/to/tofu node --experimental-strip-types --no-warnings integrations/go/e2e/with-connect.ts \
//	  --server <url> --data <dir> --tmp <dir> -- go test -C integrations/terraform-provider -count=1 -v ./...

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

// values the configuration only reads through ephemeral resources: never in state or plan files
var ephemeralOnly = []string{"sk_live_e2e_0123456789", "ops-cred-e2e-abc"}

const header = `
terraform {
  required_providers {
    openpassword = { source = "openpassword.local/openpassword/openpassword" }
  }
}
provider "openpassword" {}
`

const reads = `
data "openpassword_secret" "db" {
  reference = "opw://Eng/Database/password"
}
data "openpassword_item" "db" {
  item  = "Database"
  vault = "Eng"
}
data "openpassword_environment" "staging" {
  name = "Staging"
}
ephemeral "openpassword_environment" "prod" {
  name  = "Production"
  vault = "Eng"
}
ephemeral "openpassword_secret" "key" {
  reference = "opw://Eng/Production/API_KEY"
}
ephemeral "openpassword_item" "deploy" {
  item = "Deploy key"
}
output "staging_names" {
  value = data.openpassword_environment.staging.variable_names
}
output "db_port" {
  value     = data.openpassword_item.db.values["Server.port"]
  sensitive = true
}
`

const app = `
resource "openpassword_item" "app" {
  vault = "Eng"
  title = "Terraform app"
  tags  = ["tf", "app"]
  urls  = ["app.example.com"]
  notes = "managed by tf"
  fields = [
    { label = "username", value = "svc" },
    { label = "password", value = "tf-managed-pw-1" },
    { section = "Card", label = "until", type = "monthYear", value = "4/27" },
    { label = "from_env", type = "concealed", value_wo = ephemeral.openpassword_environment.prod.values["API_KEY"], value_wo_version = 1 },
    { label = "from_ref", type = "concealed", value_wo = ephemeral.openpassword_secret.key.value, value_wo_version = 1 },
    { label = "from_item", type = "concealed", value_wo = ephemeral.openpassword_item.deploy.values["credential"], value_wo_version = 1 },
  ]
}
`

const appChanged = `
resource "openpassword_item" "app" {
  vault    = "Eng"
  title    = "Terraform app renamed"
  favorite = true
  fields = [
    { label = "password", value = "tf-managed-pw-2" },
    { label = "from_env", type = "concealed", value_wo = "rotated-write-only-9", value_wo_version = 2 },
    { label = "from_ref", type = "concealed", value_wo = "not-sent-same-version", value_wo_version = 1 },
    { label = "extra", value = "plain" },
  ]
}
`

type tofu struct {
	t      *testing.T
	bin    string
	dir    string
	env    []string
	output bytes.Buffer
}

func (tf *tofu) write(config string) {
	if err := os.WriteFile(filepath.Join(tf.dir, "main.tf"), []byte(config), 0o600); err != nil {
		tf.t.Fatal(err)
	}
}

// run returns the exit code and fails the test unless it is one of want (default 0).
func (tf *tofu) run(args []string, want ...int) (int, string) {
	tf.t.Helper()
	cmd := exec.Command(tf.bin, args...)
	cmd.Dir, cmd.Env = tf.dir, tf.env
	out, err := cmd.CombinedOutput()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		tf.t.Fatal(err)
	}
	if len(want) == 0 {
		want = []int{0}
	}
	if !slices.Contains(want, code) {
		tf.t.Fatalf("%s %s exited %d\n%s", filepath.Base(tf.bin), strings.Join(args, " "), code, out)
	}
	if args[0] != "show" {
		tf.output.Write(out)
	}
	return code, string(out)
}

func (tf *tofu) apply() {
	tf.t.Helper()
	tf.run([]string{"apply", "-auto-approve", "-input=false", "-no-color"})
}

// clean checks that there is nothing left to change.
func (tf *tofu) clean() {
	tf.t.Helper()
	tf.run([]string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, 0)
}

func (tf *tofu) drifted() string {
	tf.t.Helper()
	_, out := tf.run([]string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, 2)
	return out
}

func TestAgainstConnect(t *testing.T) {
	bin := os.Getenv("TF_BINARY")
	if bin == "" || os.Getenv("OPW_E2E_TOKEN_RO") == "" {
		t.Skip("set TF_BINARY and run through integrations/go/e2e/with-connect.ts")
	}
	ctx := context.Background()
	c, err := opw.FromEnv()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	_, err = c.CreateItem(ctx, opw.NewItem{Vault: "Ops", Category: "environment", Title: "Staging", Fields: []opw.FieldInput{{Label: "TOKEN", Type: "concealed", Value: opw.String("staging-token-1")}}})
	must(err)

	tmp := t.TempDir()
	plugins, dir := filepath.Join(tmp, "plugins"), filepath.Join(tmp, "work")
	must(os.MkdirAll(plugins, 0o700))
	must(os.MkdirAll(dir, 0o700))
	build := exec.Command("go", "build", "-o", filepath.Join(plugins, "terraform-provider-openpassword"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cli := filepath.Join(tmp, "cli.tfrc")
	must(os.WriteFile(cli, []byte(fmt.Sprintf(`
provider_installation {
  dev_overrides { "openpassword.local/openpassword/openpassword" = %q }
}
`, plugins)), 0o600))
	tf := &tofu{t: t, bin: bin, dir: dir, env: []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "TMPDIR=" + os.Getenv("TMPDIR"), // the plugin's unix socket lives there: its path must be short
		"TF_CLI_CONFIG_FILE=" + cli, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
		opw.EnvURL + "=" + os.Getenv(opw.EnvURL), opw.EnvToken + "=" + os.Getenv(opw.EnvToken),
	}}
	read := func(name, vault string) *opw.Item {
		t.Helper()
		it, err := c.Item(ctx, name, vault)
		must(err)
		return it
	}
	values := func(it *opw.Item) map[string]string {
		m := map[string]string{}
		for _, f := range it.Fields {
			m[f.Label] = f.Value
		}
		return m
	}
	stateText := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
		must(err)
		return string(b)
	}
	noEphemeralIn := func(where, text string) {
		t.Helper()
		for _, s := range append(slices.Clone(ephemeralOnly), "rotated-write-only-9", "not-sent-same-version") {
			if strings.Contains(text, s) {
				t.Errorf("%s holds a value that must not be kept (%s…)", where, s[:4])
			}
		}
	}

	// ── create ──
	tf.write(header + reads + app)
	tf.run([]string{"validate", "-no-color"})
	tf.run([]string{"plan", "-out=plan.bin", "-input=false", "-no-color"})
	_, planJSON := tf.run([]string{"show", "-json", "plan.bin"})
	noEphemeralIn("the saved plan", planJSON)
	tf.apply()
	tf.clean()
	it := read("Terraform app", "Eng")
	got := values(it)
	if got["username"] != "svc" || got["password"] != "tf-managed-pw-1" || got["until"] != "2027-04" ||
		got["from_env"] != ephemeralOnly[0] || got["from_ref"] != ephemeralOnly[0] || got["from_item"] != ephemeralOnly[1] {
		t.Fatalf("created item has the wrong values")
	}
	if it.URLs[0].URL != "https://app.example.com" || it.Notes != "managed by tf" || len(it.Tags) != 2 {
		t.Fatalf("created %+v", it)
	}
	state := stateText()
	noEphemeralIn("the state", state)
	// what the docs say: data sources and `value` are in the state in plain text
	for _, s := range []string{"tf-managed-pw-1", "db-pass-e2e-xyz", "staging-token-1"} {
		if !strings.Contains(state, s) {
			t.Errorf("expected the state to hold what data sources and values read (%s)", s)
		}
	}
	version := it.Version
	tf.apply()
	if read(it.ID, "").Version != version {
		t.Error("an apply without changes wrote the item")
	}

	// ── update: change, remove, add; only declared things are touched ──
	_, err = c.UpdateItem(ctx, it.ID, "", opw.ItemPatch{Fields: []opw.FieldInput{{Label: "by_hand", Value: opw.String("keep me")}}})
	must(err)
	tf.clean()
	tf.write(header + reads + appChanged)
	tf.apply()
	tf.clean()
	up := read(it.ID, "")
	got = values(up)
	if up.Title != "Terraform app renamed" || !up.Favorite || len(up.Tags) != 0 || len(up.URLs) != 0 || up.Notes != "" {
		t.Fatalf("updated %+v", up)
	}
	_, hasUntil := got["until"]
	_, hasItem := got["from_item"]
	if got["password"] != "tf-managed-pw-2" || got["from_env"] != "rotated-write-only-9" || got["from_ref"] != ephemeralOnly[0] ||
		got["extra"] != "plain" || got["by_hand"] != "keep me" || hasUntil || hasItem {
		t.Fatalf("updated item has the wrong fields")
	}
	noEphemeralIn("the state", stateText())

	// ── drift ──
	_, err = c.UpdateItem(ctx, it.ID, "", opw.ItemPatch{Title: opw.String("Changed by hand"), Fields: []opw.FieldInput{{Label: "password", Value: opw.String("changed-by-hand")}}})
	must(err)
	if out := tf.drifted(); strings.Contains(out, "changed-by-hand") || strings.Contains(out, "tf-managed-pw-2") {
		t.Error("the plan shows a password")
	}
	tf.apply()
	tf.clean()
	if v := values(read(it.ID, "")); v["password"] != "tf-managed-pw-2" || v["by_hand"] != "keep me" {
		t.Fatal("drift not corrected")
	}

	// ── another category replaces the item; another spelling of the vault doesn't ──
	vault, err := c.Vault(ctx, "Eng")
	must(err)
	tf.write(header + reads + strings.Replace(appChanged, `vault    = "Eng"`, `vault    = "`+vault.ID+`"`, 1))
	tf.apply()
	tf.clean()
	if x := read(it.ID, ""); x.State != opw.StateActive {
		t.Fatal("writing the vault's id replaced the item")
	}
	tf.write(header + reads + strings.Replace(appChanged, `vault    = "Eng"`, "vault    = \"Eng\"\n  category = \"api-credential\"", 1))
	tf.apply()
	tf.clean()
	if x := read(it.ID, ""); x.State != opw.StateDeleted {
		t.Fatal("changing the category didn't replace the item")
	}
	second := read("Terraform app renamed", "Eng")
	if second.Category != "API_CREDENTIAL" {
		t.Fatalf("category %s", second.Category)
	}

	// ── deleted elsewhere: created again ──
	must(c.DeleteItem(ctx, second.ID, ""))
	tf.drifted()
	tf.apply()
	third := read("Terraform app renamed", "Eng")
	if third.ID == second.ID {
		t.Fatal("not recreated")
	}

	// ── import ──
	manual, err := c.CreateItem(ctx, opw.NewItem{Vault: "Eng", Category: "password", Title: "By hand", Fields: []opw.FieldInput{{Label: "password", Value: opw.String("old-pw")}}})
	must(err)
	tf.write(header + `
resource "openpassword_item" "imported" {
  vault    = "Eng"
  category = "password"
  title    = "By hand"
  fields   = [{ label = "password", value = "new-pw-after-import" }]
}
`)
	// drop the state of the earlier resource so that only the import is planned
	tf.run([]string{"state", "rm", "-no-color", "openpassword_item.app"})
	tf.run([]string{"import", "-no-color", "-input=false", "openpassword_item.imported", manual.ID})
	tf.apply()
	tf.clean()
	if v := values(read(manual.ID, "")); v["password"] != "new-pw-after-import" {
		t.Fatal("import then apply")
	}

	// ── destroy ──
	tf.run([]string{"destroy", "-auto-approve", "-input=false", "-no-color"})
	if x := read(manual.ID, ""); x.State != opw.StateDeleted {
		t.Fatal("not deleted")
	}

	// ── errors don't quote values; nothing printed a secret ──
	tf.write(header + `
resource "openpassword_item" "bad" {
  vault  = "Eng"
  title  = "Bad"
  fields = [{ label = "mail", type = "email", value = "not-an-address-s3cret" }]
}
`)
	_, out := tf.run([]string{"apply", "-auto-approve", "-input=false", "-no-color"}, 1)
	if strings.Contains(out, "not-an-address-s3cret") {
		t.Error("an error quotes the value")
	}
	all := tf.output.String()
	for _, s := range append(slices.Clone(ephemeralOnly), "tf-managed-pw-1", "tf-managed-pw-2", "db-pass-e2e-xyz", "staging-token-1", "new-pw-after-import", os.Getenv(opw.EnvToken)) {
		if strings.Contains(all, s) {
			t.Errorf("the output shows a secret (%s…)", s[:4])
		}
	}
}
