package native

// Environments (core's environments.ts and the SDK's environments.ts): items of category ENVIRONMENT whose fields
// are named variables. Values are used exactly as stored: opw:// references inside them aren't followed.

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// NamedRef points at a vault by id and name.
type NamedRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// EnvironmentSummary is an environment's name and variable names, without values.
type EnvironmentSummary struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Vault     NamedRef `json:"vault"`
	Variables []string `json:"variables"`
	CreatedAt Millis   `json:"createdAt"`
	UpdatedAt Millis   `json:"updatedAt"`
}

// Variable is one variable of an environment. Secret ones are hidden in the apps unless revealed.
type Variable struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret"`
}

// Environment is an environment with its values.
type Environment struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Vault NamedRef `json:"vault"`
	Notes string   `json:"notes"`
	// Variables are in the order the apps show them.
	Variables []Variable `json:"variables"`
	// Values is name → value, ready for os/exec's Cmd.Env.
	Values    map[string]string `json:"values"`
	CreatedAt Millis            `json:"createdAt"`
	UpdatedAt Millis            `json:"updatedAt"`
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

var (
	variableTypes = []string{FieldText, FieldConcealed, FieldMultiline, FieldURL, FieldEmail, FieldPhone, FieldMenu, FieldDate, FieldMonthYear, FieldOTP, FieldSSHKey}
	publicTypes   = []string{FieldText, FieldURL, FieldEmail, FieldPhone, FieldMenu, FieldDate, FieldMonthYear}
)

// environmentVariables is environments.ts environmentVariables: a name used twice counts once, the first one.
func environmentVariables(it *Item) []Variable {
	seen := map[string]bool{}
	out := []Variable{}
	for _, f := range it.Fields() {
		if !slices.Contains(variableTypes, f.Type) || !envName.MatchString(f.Label) || seen[f.Label] {
			continue
		}
		seen[f.Label] = true
		out = append(out, Variable{Name: f.Label, Value: f.Value, Secret: !slices.Contains(publicTypes, f.Type)})
	}
	return out
}

// listEnvironments: environments that aren't archived or deleted, by name.
func (d *dataset) listEnvironments(vault *Vault) []*Item {
	var out []*Item
	for _, i := range d.items {
		if i.Category == "ENVIRONMENT" && !i.trashed() && !i.archived() && (vault == nil || i.VaultID == vault.ID) {
			out = append(out, i)
		}
	}
	slices.SortFunc(out, func(a, b *Item) int {
		if c := collate(a.Title, b.Title); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

// findEnvironment: by id or name, among environments only (archived ones too, when nothing active matches).
func (d *dataset) findEnvironment(q string, vault *Vault) (*Item, error) {
	envs := &dataset{vaults: d.vaults, items: map[string]*Item{}}
	for id, i := range d.items {
		if i.Category == "ENVIRONMENT" && !i.trashed() {
			envs.items[id] = i
		}
	}
	it, err := envs.findItem(q, itemQuery{vault: vault})
	if err == nil || !IsNotFound(err) {
		return it, err
	}
	in := ""
	if vault != nil {
		in = fmt.Sprintf(" in vault %q", vault.Name)
	}
	var names []string
	for _, i := range d.listEnvironments(vault) {
		names = append(names, i.Title)
	}
	hint := "There are no environments yet."
	if len(names) > 0 {
		hint = "Environments: " + strings.Join(names, ", ")
	}
	return nil, newError(CodeNotFound, "No environment %q%s", q, in).withHint(hint)
}

func (d *dataset) environmentSummary(i *Item) EnvironmentSummary {
	names := []string{}
	for _, v := range environmentVariables(i) {
		names = append(names, v.Name)
	}
	return EnvironmentSummary{ID: i.ID, Name: i.Title, Vault: NamedRef{ID: i.VaultID, Name: d.vaultName(i.VaultID)}, Variables: names, CreatedAt: i.CreatedAt, UpdatedAt: i.UpdatedAt}
}

// environment: the variables with their values, refused when some are secret and the vault permissions don't
// include "View and copy passwords" (the rule opw:// references follow).
func (d *dataset) environment(i *Item) (*Environment, error) {
	vars := environmentVariables(i)
	vault := d.vault(i.VaultID)
	if slices.ContainsFunc(vars, func(v Variable) bool { return v.Secret }) && !vault.Can(PermViewAndCopyPasswords) {
		name := i.VaultID
		if vault != nil {
			name = vault.Name
		}
		return nil, newError(CodeForbidden, "Your permissions in %q don't include viewing and copying passwords, which the secret variables of %q need.", name, i.Title)
	}
	values := map[string]string{}
	for _, v := range vars {
		values[v.Name] = v.Value
	}
	return &Environment{
		ID: i.ID, Name: i.Title, Vault: NamedRef{ID: i.VaultID, Name: d.vaultName(i.VaultID)}, Notes: i.Notes,
		Variables: vars, Values: values, CreatedAt: i.CreatedAt, UpdatedAt: i.UpdatedAt,
	}, nil
}
