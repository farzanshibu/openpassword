package provider

// What the data sources and the ephemeral resources share: their models and how they're filled. The two
// differ only in where Terraform keeps the result (state and plan files, or memory).

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

type secretModel struct {
	Reference types.String `tfsdk:"reference"`
	Value     types.String `tfsdk:"value"`
}

func (m *secretModel) read(ctx context.Context, c *opw.Client) (d diag.Diagnostics) {
	v, err := c.Secret(ctx, m.Reference.ValueString())
	if err != nil {
		d.AddError("Can't read the secret", err.Error())
		return
	}
	m.Value = types.StringValue(v)
	return
}

type itemFieldModel struct {
	ID      types.String `tfsdk:"id"`
	Section types.String `tfsdk:"section"`
	Label   types.String `tfsdk:"label"`
	Type    types.String `tfsdk:"type"`
	Value   types.String `tfsdk:"value"`
}

type itemModel struct {
	Item      types.String     `tfsdk:"item"`
	Vault     types.String     `tfsdk:"vault"`
	ID        types.String     `tfsdk:"id"`
	Title     types.String     `tfsdk:"title"`
	Category  types.String     `tfsdk:"category"`
	VaultID   types.String     `tfsdk:"vault_id"`
	VaultName types.String     `tfsdk:"vault_name"`
	Tags      []types.String   `tfsdk:"tags"`
	URLs      []types.String   `tfsdk:"urls"`
	Notes     types.String     `tfsdk:"notes"`
	Fields    []itemFieldModel `tfsdk:"fields"`
	Values    types.Map        `tfsdk:"values"`
}

func stringList(in []string) []types.String {
	out := make([]types.String, 0, len(in))
	for _, s := range in {
		out = append(out, types.StringValue(s))
	}
	return out
}

// fieldValues maps "label" (first section) or "section.label" to the value. Empty values are left out; of two
// fields with one name the first wins.
func fieldValues(it *opw.Item) map[string]string {
	out := map[string]string{}
	for _, f := range it.Fields {
		if f.Value == "" || f.Label == "" {
			continue
		}
		key := f.Label
		if f.Section.Label != "" {
			key = f.Section.Label + "." + f.Label
		}
		if _, ok := out[key]; !ok {
			out[key] = f.Value
		}
	}
	return out
}

func (m *itemModel) read(ctx context.Context, c *opw.Client) (d diag.Diagnostics) {
	it, err := c.Item(ctx, m.Item.ValueString(), m.Vault.ValueString())
	if err != nil {
		d.AddError("Can't read the item", err.Error())
		return
	}
	if it.State == opw.StateDeleted {
		d.AddError("The item is in Recently Deleted", "Restore it in OpenPassword, or name another item.")
		return
	}
	m.ID = types.StringValue(it.ID)
	m.Title = types.StringValue(it.Title)
	m.Category = types.StringValue(categorySlug(it.Category))
	m.VaultID = types.StringValue(it.Vault.ID)
	m.VaultName = types.StringValue(it.Vault.Name)
	m.Tags = stringList(it.Tags)
	urls := []string{}
	for _, u := range it.URLs {
		urls = append(urls, u.URL)
	}
	m.URLs = stringList(urls)
	m.Notes = types.StringValue(it.Notes)
	m.Fields = []itemFieldModel{}
	withheld := false
	for _, f := range it.Fields {
		withheld = withheld || f.Withheld
		m.Fields = append(m.Fields, itemFieldModel{
			ID:      types.StringValue(f.ID),
			Section: types.StringValue(f.Section.Label),
			Label:   types.StringValue(f.Label),
			Type:    types.StringValue(f.Type),
			Value:   types.StringValue(f.Value),
		})
	}
	if withheld {
		d.AddWarning("Concealed values are missing", "The service account may not view passwords in this vault, so concealed fields are empty.")
	}
	values, diags := types.MapValueFrom(ctx, types.StringType, fieldValues(it))
	d.Append(diags...)
	m.Values = values
	return
}

type environmentModel struct {
	Name          types.String   `tfsdk:"name"`
	Vault         types.String   `tfsdk:"vault"`
	ID            types.String   `tfsdk:"id"`
	VaultID       types.String   `tfsdk:"vault_id"`
	VaultName     types.String   `tfsdk:"vault_name"`
	VariableNames []types.String `tfsdk:"variable_names"`
	Values        types.Map      `tfsdk:"values"`
}

func (m *environmentModel) read(ctx context.Context, c *opw.Client) (d diag.Diagnostics) {
	e, err := c.Environment(ctx, m.Name.ValueString(), m.Vault.ValueString())
	if err != nil {
		d.AddError("Can't read the environment", err.Error())
		return
	}
	m.ID = types.StringValue(e.ID)
	m.VaultID = types.StringValue(e.Vault.ID)
	m.VaultName = types.StringValue(e.Vault.Name)
	names := []string{}
	for _, v := range e.Variables {
		names = append(names, v.Name)
	}
	m.VariableNames = stringList(names)
	values, diags := types.MapValueFrom(ctx, types.StringType, e.Values)
	d.Append(diags...)
	m.Values = values
	return
}
