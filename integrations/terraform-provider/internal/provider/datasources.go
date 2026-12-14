package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

const inState = " Terraform keeps what a data source reads in the state (and saved plan files) in plain text, sensitive or not; the ephemeral resource of the same name doesn't."

type reader[M any] interface {
	*M
	read(context.Context, *opw.Client) diag.Diagnostics
}

type dataSource[M any, P reader[M]] struct {
	name   string
	schema schema.Schema
	client *opw.Client
}

func (s *dataSource[M, P]) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + s.name
}

func (s *dataSource[M, P]) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = s.schema
}

func (s *dataSource[M, P]) Configure(_ context.Context, req datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	s.client, _ = req.ProviderData.(*opw.Client)
}

func (s *dataSource[M, P]) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m M
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !configured(s.client, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(P(&m).read(ctx, s.client)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func configured(c *opw.Client, d *diag.Diagnostics) bool {
	if c == nil {
		d.AddError("OpenPassword provider isn't configured", "Set url and token.")
	}
	return c != nil
}

func newSecretDataSource() datasource.DataSource {
	return &dataSource[secretModel, *secretModel]{name: "secret", schema: schema.Schema{
		Description: "One secret, by opw:// reference." + inState,
		Attributes: map[string]schema.Attribute{
			"reference": schema.StringAttribute{Required: true, Description: "opw://vault/item/field or opw://vault/item/section/field."},
			"value":     schema.StringAttribute{Computed: true, Sensitive: true},
		},
	}}
}

func newItemDataSource() datasource.DataSource {
	return &dataSource[itemModel, *itemModel]{name: "item", schema: schema.Schema{
		Description: "An item with its fields." + inState,
		Attributes: map[string]schema.Attribute{
			"item":       schema.StringAttribute{Required: true, Description: "Item name or id."},
			"vault":      schema.StringAttribute{Optional: true, Description: "Vault name or id; needed when the name is used in several vaults."},
			"id":         schema.StringAttribute{Computed: true},
			"title":      schema.StringAttribute{Computed: true},
			"category":   schema.StringAttribute{Computed: true},
			"vault_id":   schema.StringAttribute{Computed: true},
			"vault_name": schema.StringAttribute{Computed: true},
			"tags":       schema.ListAttribute{Computed: true, ElementType: types.StringType},
			"urls":       schema.ListAttribute{Computed: true, ElementType: types.StringType},
			"notes":      schema.StringAttribute{Computed: true, Sensitive: true},
			"fields": schema.ListNestedAttribute{Computed: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
				"id":      schema.StringAttribute{Computed: true},
				"section": schema.StringAttribute{Computed: true},
				"label":   schema.StringAttribute{Computed: true},
				"type":    schema.StringAttribute{Computed: true},
				"value":   schema.StringAttribute{Computed: true, Sensitive: true},
			}}},
			"values": schema.MapAttribute{Computed: true, Sensitive: true, ElementType: types.StringType, Description: `Field values by "label", or "section.label" outside the first section. Empty fields are left out.`},
		},
	}}
}

func newEnvironmentDataSource() datasource.DataSource {
	return &dataSource[environmentModel, *environmentModel]{name: "environment", schema: schema.Schema{
		Description: "The variables of an environment." + inState,
		Attributes: map[string]schema.Attribute{
			"name":           schema.StringAttribute{Required: true, Description: "Environment name or id."},
			"vault":          schema.StringAttribute{Optional: true},
			"id":             schema.StringAttribute{Computed: true},
			"vault_id":       schema.StringAttribute{Computed: true},
			"vault_name":     schema.StringAttribute{Computed: true},
			"variable_names": schema.ListAttribute{Computed: true, ElementType: types.StringType},
			"values":         schema.MapAttribute{Computed: true, Sensitive: true, ElementType: types.StringType},
		},
	}}
}
