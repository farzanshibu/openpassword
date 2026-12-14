// Package provider implements the OpenPassword provider on top of the Connect API.
//
// The provider does no cryptography: `opw connect serve` decrypts and sends plaintext.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

var (
	_ provider.Provider                       = (*openPassword)(nil)
	_ provider.ProviderWithEphemeralResources = (*openPassword)(nil)
)

type openPassword struct{ version string }

// New returns the provider constructor.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &openPassword{version: version} }
}

type config struct {
	URL       types.String `tfsdk:"url"`
	Token     types.String `tfsdk:"token"`
	AllowHTTP types.Bool   `tfsdk:"allow_http"`
}

func (p *openPassword) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "openpassword"
	resp.Version = p.version
}

func (p *openPassword) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Secrets, items and environments of OpenPassword, through an opw connect server.",
		Attributes: map[string]schema.Attribute{
			"url":        schema.StringAttribute{Optional: true, Description: "Address of the Connect server. Default: $" + opw.EnvURL + ", else " + opw.DefaultURL + "."},
			"token":      schema.StringAttribute{Optional: true, Sensitive: true, Description: "Connect access token (opwc_…) or OIDC ID token. Prefer $" + opw.EnvToken + " to writing it in the configuration."},
			"allow_http": schema.BoolAttribute{Optional: true, Description: "Allow plain HTTP to another machine. Default: $" + opw.EnvAllowHTTP + " is 1."},
		},
	}
}

func (p *openPassword) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var c config
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if c.URL.IsUnknown() || c.Token.IsUnknown() {
		resp.Diagnostics.AddError("OpenPassword provider configuration isn't known yet", "url and token can't depend on resources that haven't been created.")
		return
	}
	url, token := c.URL.ValueString(), c.Token.ValueString()
	if url == "" {
		url = os.Getenv(opw.EnvURL)
	}
	if token == "" {
		token = os.Getenv(opw.EnvToken)
	}
	if url == "" {
		url = opw.DefaultURL
	}
	if token == "" {
		resp.Diagnostics.AddError("OpenPassword provider isn't configured", "Set token, or $"+opw.EnvToken+".")
		return
	}
	opts := []opw.Option{opw.WithUserAgent("terraform-provider-openpassword/" + p.version)}
	if c.AllowHTTP.ValueBool() || (c.AllowHTTP.IsNull() && os.Getenv(opw.EnvAllowHTTP) == "1") {
		opts = append(opts, opw.WithPlainHTTP())
	}
	client, err := opw.New(url, token, opts...)
	if err != nil {
		resp.Diagnostics.AddError("OpenPassword provider configuration", err.Error())
		return
	}
	resp.DataSourceData = client
	resp.ResourceData = client
	resp.EphemeralResourceData = client
}

func (p *openPassword) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newItemResource}
}

func (p *openPassword) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{newSecretDataSource, newItemDataSource, newEnvironmentDataSource}
}

func (p *openPassword) EphemeralResources(context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{newSecretEphemeral, newItemEphemeral, newEnvironmentEphemeral}
}
