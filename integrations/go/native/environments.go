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

// VariableInput is a variable to set.
type VariableInput struct {
	Name  string
	Value string
	// Secret hides the value in the apps unless revealed. Nil keeps what the variable was; a new one is secret.
	Secret *bool
}

// NewEnvironment describes an environment to create.
type NewEnvironment struct {
	Name string
	// Vault is a name or id; empty for the Personal vault (or the only one the service account can use).
	Vault     string
	Variables []VariableInput
	Notes     string
	Tags      []string
}

func checkVariables(vars []VariableInput) error {
	for _, v := range vars {
		if !envName.MatchString(v.Name) {
			// not quoted: it may be a value in the wrong place
			return newError(CodeInvalid, "Invalid variable name.").withHint("Letters, digits, _ . and -, not starting with a digit, . or -.")
		}
	}
	return nil
}

func isVariable(f *Field) bool {
	return slices.Contains(variableTypes, f.Type) && envName.MatchString(f.Label)
}

// setVariables is environments.ts setEnvironmentVariables: variables that exist change where they are, new ones go
// at the end of the first section. replace also removes every variable not listed (other fields stay).
func setVariables(it *Item, vars []VariableInput, replace bool) error {
	if err := checkVariables(vars); err != nil {
		return err
	}
	pending := map[string]VariableInput{}
	var order []string
	for _, v := range vars {
		if _, ok := pending[v.Name]; !ok {
			order = append(order, v.Name)
		}
		pending[v.Name] = v
	}
	done := map[string]bool{}
	for s := range it.Sections {
		fields := []Field{}
		for _, f := range it.Sections[s].Fields {
			if !isVariable(&f) {
				fields = append(fields, f)
				continue
			}
			next, ok := pending[f.Label]
			switch {
			case ok && !done[f.Label]:
				done[f.Label] = true
				if next.Secret != nil {
					f.Type = FieldText
					if *next.Secret {
						f.Type = FieldConcealed
					}
				}
				f.Value = next.Value
				fields = append(fields, f)
			case done[f.Label]:
				// a second field with a name already set would be ignored anyway
			case !replace:
				fields = append(fields, f)
			}
		}
		it.Sections[s].Fields = fields
	}
	if len(it.Sections) == 0 {
		it.Sections = []Section{{ID: "main"}}
	}
	for _, name := range order {
		if done[name] {
			continue
		}
		v := pending[name]
		f := Field{ID: newID(), Type: FieldConcealed, Label: name, Value: v.Value}
		if v.Secret != nil && !*v.Secret {
			f.Type = FieldText
		}
		it.Sections[0].Fields = append(it.Sections[0].Fields, f)
	}
	return nil
}

// removeVariables is environments.ts removeEnvironmentVariables.
func removeVariables(it *Item, names []string) {
	for s := range it.Sections {
		it.Sections[s].Fields = slices.DeleteFunc(it.Sections[s].Fields, func(f Field) bool { return isVariable(&f) && slices.Contains(names, f.Label) })
	}
}

// requireFreeName refuses a name another environment of the vault has (names are compared without case).
func (d *dataset) requireFreeName(vault *Vault, name, selfID string) error {
	for _, i := range d.listEnvironments(vault) {
		if i.ID != selfID && jsEqualFold(i.Title, name) {
			return newError(CodeInvalid, "There's already an environment %q in %q.", name, vault.Name)
		}
	}
	return nil
}

// listEnvironments: environments that aren't archived, deleted or templates, by name.
func (d *dataset) listEnvironments(vault *Vault) []*Item {
	var out []*Item
	for _, i := range d.items {
		if i.Category == "ENVIRONMENT" && !i.trashed() && !i.archived() && !i.Template && (vault == nil || i.VaultID == vault.ID) {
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
	return d.ownEnvironment(i), nil
}

// ownEnvironment is environment without the permission check: for values the caller could read, or gave.
func (d *dataset) ownEnvironment(i *Item) *Environment {
	vars := environmentVariables(i)
	values := map[string]string{}
	for _, v := range vars {
		values[v.Name] = v.Value
	}
	return &Environment{
		ID: i.ID, Name: i.Title, Vault: NamedRef{ID: i.VaultID, Name: d.vaultName(i.VaultID)}, Notes: i.Notes,
		Variables: vars, Values: values, CreatedAt: i.CreatedAt, UpdatedAt: i.UpdatedAt,
	}
}
