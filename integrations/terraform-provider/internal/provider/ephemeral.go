package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

const notInState = " Ephemeral: the values are never written to state or plan files (Terraform 1.10+, OpenTofu 1.11+)."

type ephemeralSource[M any, P reader[M]] struct {
	name   string
	schema schema.Schema
	client *opw.Client
}

func (s *ephemeralSource[M, P]) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + s.name
}

func (s *ephemeralSource[M, P]) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = s.schema
}

func (s *ephemeralSource[M, P]) Configure(_ context.Context, req ephemeral.ConfigureRequest, _ *ephemeral.ConfigureResponse) {
	s.client, _ = req.ProviderData.(*opw.Client)
}

func (s *ephemeralSource[M, P]) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m M
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !configured(s.client, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(P(&m).read(ctx, s.client)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
}

func newSecretEphemeral() ephemeral.EphemeralResource {
	return &ephemeralSource[secretModel, *secretModel]{name: "secret", schema: schema.Schema{
		Description: "One secret, by opw:// reference." + notInState,
		Attributes: map[string]schema.Attribute{
			"reference": schema.StringAttribute{Required: true},
			"value":     schema.StringAttribute{Computed: true, Sensitive: true},
		},
	}}
}

func newItemEphemeral() ephemeral.EphemeralResource {
	return &ephemeralSource[itemModel, *itemModel]{name: "item", schema: schema.Schema{
		Description: "An item with its fields." + notInState,
		Attributes: map[string]schema.Attribute{
			"item":       schema.StringAttribute{Required: true},
			"vault":      schema.StringAttribute{Optional: true},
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
			"values": schema.MapAttribute{Computed: true, Sensitive: true, ElementType: types.StringType},
		},
	}}
}

func newEnvironmentEphemeral() ephemeral.EphemeralResource {
	return &ephemeralSource[environmentModel, *environmentModel]{name: "environment", schema: schema.Schema{
		Description: "The variables of an environment." + notInState,
		Attributes: map[string]schema.Attribute{
			"name":           schema.StringAttribute{Required: true},
			"vault":          schema.StringAttribute{Optional: true},
			"id":             schema.StringAttribute{Computed: true},
			"vault_id":       schema.StringAttribute{Computed: true},
			"vault_name":     schema.StringAttribute{Computed: true},
			"variable_names": schema.ListAttribute{Computed: true, ElementType: types.StringType},
			"values":         schema.MapAttribute{Computed: true, Sensitive: true, ElementType: types.StringType},
		},
	}}
}
