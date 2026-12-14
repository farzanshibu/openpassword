package provider

// openpassword_item manages what the configuration declares and nothing else: template fields of the
// category, other people's fields, tags or notes that aren't in the configuration stay as they are. Removing
// something from the configuration removes it from the item.

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	opw "github.com/farzanshibu/openpassword/integrations/go"
)

var (
	_ resource.Resource                   = (*itemResource)(nil)
	_ resource.ResourceWithImportState    = (*itemResource)(nil)
	_ resource.ResourceWithValidateConfig = (*itemResource)(nil)
)

type itemResource struct{ client *opw.Client }

func newItemResource() resource.Resource { return &itemResource{} }

type managedField struct {
	Section        types.String `tfsdk:"section"`
	Label          types.String `tfsdk:"label"`
	Type           types.String `tfsdk:"type"`
	Value          types.String `tfsdk:"value"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int64  `tfsdk:"value_wo_version"`
}

type itemResourceModel struct {
	ID       types.String `tfsdk:"id"`
	Vault    types.String `tfsdk:"vault"`
	VaultID  types.String `tfsdk:"vault_id"`
	Title    types.String `tfsdk:"title"`
	Category types.String `tfsdk:"category"`
	Tags     types.Set    `tfsdk:"tags"`
	URLs     types.List   `tfsdk:"urls"`
	Notes    types.String `tfsdk:"notes"`
	Favorite types.Bool   `tfsdk:"favorite"`
	Fields   types.List   `tfsdk:"fields"`
}

func (r *itemResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_item"
}

func (r *itemResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	r.client, _ = req.ProviderData.(*opw.Client)
}

var (
	trimmed    = stringvalidator.RegexMatches(regexp.MustCompile(`^\S(?s:.*\S)?$`), "can't be empty or start or end with spaces")
	fieldTypes = []string{"text", "concealed", "email", "url", "phone", "date", "monthYear", "otp", "menu", "multiline", "sshKey", "creditCardNumber", "creditCardType"}
)

func (r *itemResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "An item. Values set with `value` are kept in Terraform state in plain text; use `value_wo` to keep them out. Destroying moves the item to Recently Deleted.",
		Attributes: map[string]schema.Attribute{
			"id":       schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"vault":    schema.StringAttribute{Required: true, Description: "Vault name or id. Changing it replaces the item.", PlanModifiers: []planmodifier.String{replaceOnOtherVault{}}},
			"vault_id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"title":    schema.StringAttribute{Required: true, Validators: []validator.String{trimmed}},
			"category": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString("login"),
				Description: `Such as "login" (default), "api-credential", "database", "server" or "secure-note". Changing it replaces the item.`,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(func(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
					resp.RequiresReplace = !sameCategory(req.StateValue.ValueString(), req.PlanValue.ValueString())
				}, "another category replaces the item", "another category replaces the item")},
			},
			"tags":     schema.SetAttribute{Optional: true, ElementType: types.StringType, Validators: []validator.Set{setvalidator.ValueStringsAre(trimmed)}},
			"urls":     schema.ListAttribute{Optional: true, ElementType: types.StringType, Validators: []validator.List{listvalidator.ValueStringsAre(trimmed)}},
			"notes":    schema.StringAttribute{Optional: true, Sensitive: true},
			"favorite": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"fields": schema.ListNestedAttribute{Optional: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
				"section": schema.StringAttribute{Optional: true, Description: "Section title. Without it the field is looked for in every section and created in the first.", Validators: []validator.String{trimmed}},
				"label":   schema.StringAttribute{Required: true, Validators: []validator.String{trimmed}},
				"type":    schema.StringAttribute{Optional: true, Description: `Set "concealed" for secrets: a new custom field is plain text otherwise. Template fields of the category keep their type.`, Validators: []validator.String{stringvalidator.OneOf(fieldTypes...)}},
				"value":   schema.StringAttribute{Optional: true, Sensitive: true},
				"value_wo": schema.StringAttribute{Optional: true, Sensitive: true, WriteOnly: true,
					Description: "Like value, but never stored in state or plan (Terraform 1.11+, OpenTofu 1.11+); accepts ephemeral values. Changes made elsewhere aren't noticed."},
				"value_wo_version": schema.Int64Attribute{Optional: true, Description: "Raise it to send value_wo again."},
			}}},
		},
	}
}

// replaceOnOtherVault: "vault" may be spelled as a name or an id; only another vault replaces the item.
type replaceOnOtherVault struct{}

func (replaceOnOtherVault) Description(context.Context) string {
	return "another vault replaces the item"
}
func (m replaceOnOtherVault) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}
func (replaceOnOtherVault) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() || req.PlanValue.Equal(req.StateValue) {
		return
	}
	var id types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("vault_id"), &id)...)
	if !req.PlanValue.IsUnknown() && (req.PlanValue.ValueString() == id.ValueString() || strings.EqualFold(req.PlanValue.ValueString(), req.StateValue.ValueString())) {
		return
	}
	resp.RequiresReplace = true
}

func fieldsOf(ctx context.Context, l types.List, d *diag.Diagnostics) []managedField {
	var out []managedField
	if !l.IsNull() && !l.IsUnknown() {
		d.Append(l.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func (f managedField) key() string {
	return strings.ToLower(f.Section.ValueString()) + "\x00" + strings.ToLower(f.Label.ValueString())
}

func (r *itemResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var l types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("fields"), &l)...)
	if l.IsNull() || l.IsUnknown() {
		return
	}
	// element by element: whole elements can be unknown (dynamic blocks, for expressions)
	seen := map[string]bool{}
	for i, v := range l.Elements() {
		obj, ok := v.(types.Object)
		if !ok || obj.IsUnknown() || obj.IsNull() {
			continue
		}
		a := obj.Attributes()
		value, wo, version := a["value"], a["value_wo"], a["value_wo_version"]
		at := path.Root("fields").AtListIndex(i)
		switch {
		case value.IsNull() && wo.IsNull():
			resp.Diagnostics.AddAttributeError(at, "Missing value", "Set value or value_wo.")
		case !value.IsNull() && !wo.IsNull():
			resp.Diagnostics.AddAttributeError(at, "Two values", "Set value or value_wo, not both.")
		case !wo.IsNull() && version.IsNull():
			resp.Diagnostics.AddAttributeError(at, "Missing value_wo_version", "value_wo is only sent again when value_wo_version changes.")
		}
		label, _ := a["label"].(types.String)
		section, _ := a["section"].(types.String)
		if label.IsUnknown() || section.IsUnknown() {
			continue
		}
		name := strings.ToLower(label.ValueString())
		if section.IsNull() && (name == "notes" || name == "notesplain") {
			resp.Diagnostics.AddAttributeError(at, "Reserved label", "Use the notes attribute.")
		}
		k := (managedField{Section: section, Label: label}).key()
		if seen[k] {
			resp.Diagnostics.AddAttributeError(at, "Duplicate field", "Each section and label can be declared once.")
		}
		seen[k] = true
	}
}

// findField looks a field up the way the server does: in the named section, else the first section first.
func findField(it *opw.Item, section, label string) *opw.Field {
	match := func(f *opw.Field) bool {
		return strings.EqualFold(strings.TrimSpace(f.Label), label) || f.ID == label
	}
	if section != "" {
		id := ""
		for _, s := range it.Sections {
			if strings.EqualFold(strings.TrimSpace(s.Label), section) || s.ID == section {
				id = s.ID
				break
			}
		}
		for i := range it.Fields {
			if it.Fields[i].Section.ID == id && match(&it.Fields[i]) {
				return &it.Fields[i]
			}
		}
		return nil
	}
	// fields are listed section by section, first section first
	for i := range it.Fields {
		if match(&it.Fields[i]) {
			return &it.Fields[i]
		}
	}
	return nil
}

// input is what to send for a field. value is nil to leave a write-only value alone.
func input(f managedField, value *string) opw.FieldInput {
	return opw.FieldInput{Section: f.Section.ValueString(), Label: f.Label.ValueString(), Type: f.Type.ValueString(), Value: value}
}

// scrub keeps values out of diagnostics: the server's validation errors quote what it was sent.
func scrub(err error, values []string) string {
	msg := err.Error()
	for _, v := range values {
		if len(v) >= 3 {
			msg = strings.ReplaceAll(msg, v, "(value)")
		}
	}
	return msg
}

func websites(ctx context.Context, l types.List, d *diag.Diagnostics) []opw.URL {
	var in []string
	if !l.IsNull() {
		d.Append(l.ElementsAs(ctx, &in, false)...)
	}
	out := []opw.URL{}
	for _, u := range in {
		out = append(out, opw.URL{URL: u})
	}
	return out
}

func tagsOf(ctx context.Context, s types.Set, d *diag.Diagnostics) []string {
	out := []string{}
	if !s.IsNull() {
		d.Append(s.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func (r *itemResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg itemResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	body := opw.NewItem{
		Vault:    plan.Vault.ValueString(),
		Category: plan.Category.ValueString(),
		Title:    plan.Title.ValueString(),
		Tags:     tagsOf(ctx, plan.Tags, &resp.Diagnostics),
		URLs:     websites(ctx, plan.URLs, &resp.Diagnostics),
		Notes:    plan.Notes.ValueString(),
		Favorite: plan.Favorite.ValueBool(),
	}
	// write-only values are only in the configuration
	planned, conf := fieldsOf(ctx, plan.Fields, &resp.Diagnostics), fieldsOf(ctx, cfg.Fields, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	var secrets []string
	for i, f := range planned {
		v := f.Value.ValueString()
		if f.Value.IsNull() {
			v = conf[i].ValueWO.ValueString()
		}
		secrets = append(secrets, v)
		body.Fields = append(body.Fields, input(f, &v))
	}
	it, err := r.client.CreateItem(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError("Can't create the item", scrub(err, secrets))
		return
	}
	plan.ID = types.StringValue(it.ID)
	plan.VaultID = types.StringValue(it.Vault.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *itemResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var s itemResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &s)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	it, err := r.client.Item(ctx, s.ID.ValueString(), "")
	if opw.IsNotFound(err) {
		// "not found" is also what a token that lost the vault gets: don't forget the item (and then create a
		// duplicate) unless the vault can still be seen
		if s.VaultID.ValueString() != "" {
			if _, verr := r.client.Vault(ctx, s.VaultID.ValueString()); verr != nil {
				resp.Diagnostics.AddError("Can't read the item", "It wasn't found and its vault can't be checked: "+verr.Error())
				return
			}
		}
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Can't read the item", err.Error())
		return
	}
	if it.State == opw.StateDeleted || it.ID != s.ID.ValueString() {
		resp.State.RemoveResource(ctx)
		return
	}
	imported := s.Title.IsNull()
	if s.VaultID.ValueString() != it.Vault.ID {
		if imported {
			s.Vault = types.StringValue(it.Vault.Name)
		} else {
			s.Vault = types.StringValue(it.Vault.ID) // moved: the plan replaces it
		}
		s.VaultID = types.StringValue(it.Vault.ID)
	}
	s.Title = types.StringValue(it.Title)
	if !sameCategory(s.Category.ValueString(), it.Category) {
		s.Category = types.StringValue(categorySlug(it.Category))
	}
	s.Favorite = types.BoolValue(it.Favorite)

	// only what is managed (non-null) is compared
	if !s.Tags.IsNull() {
		have := tagsOf(ctx, s.Tags, &resp.Diagnostics)
		got := slices.Clone(it.Tags)
		slices.Sort(have)
		slices.Sort(got)
		if !slices.Equal(have, got) {
			v, d := types.SetValueFrom(ctx, types.StringType, it.Tags)
			resp.Diagnostics.Append(d...)
			s.Tags = v
		}
	}
	if !s.URLs.IsNull() {
		have, got := []string{}, []string{}
		for _, u := range websites(ctx, s.URLs, &resp.Diagnostics) {
			have = append(have, normalizeURL(u.URL))
		}
		for _, u := range it.URLs {
			got = append(got, u.URL)
		}
		if !slices.Equal(have, got) {
			v, d := types.ListValueFrom(ctx, types.StringType, got)
			resp.Diagnostics.Append(d...)
			s.URLs = v
		}
	}
	if !s.Notes.IsNull() && s.Notes.ValueString() != it.Notes {
		s.Notes = types.StringValue(it.Notes)
	}
	if !s.Fields.IsNull() {
		kept := []managedField{}
		for _, f := range fieldsOf(ctx, s.Fields, &resp.Diagnostics) {
			got := findField(it, f.Section.ValueString(), f.Label.ValueString())
			if got == nil {
				continue // gone: the plan adds it again
			}
			if !f.Type.IsNull() && f.Type.ValueString() != got.Type {
				f.Type = types.StringValue(got.Type)
			}
			// a value the service account may not view can't be compared
			if !f.Value.IsNull() && !got.Withheld && !sameValue(got.Type, f.Value.ValueString(), got.Value) {
				f.Value = types.StringValue(got.Value)
			}
			kept = append(kept, f)
		}
		v, d := types.ListValueFrom(ctx, s.Fields.ElementType(ctx), kept)
		resp.Diagnostics.Append(d...)
		s.Fields = v
	}
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &s)...)
}

func (r *itemResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg itemResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	id, vault := state.ID.ValueString(), state.VaultID.ValueString()
	cur, err := r.client.Item(ctx, id, vault)
	if err != nil {
		resp.Diagnostics.AddError("Can't read the item", err.Error())
		return
	}
	var patch opw.ItemPatch
	changed := false
	if !plan.Title.Equal(state.Title) {
		patch.Title, changed = opw.String(plan.Title.ValueString()), true
	}
	if !plan.Favorite.Equal(state.Favorite) {
		patch.Favorite, changed = opw.Bool(plan.Favorite.ValueBool()), true
	}
	if !plan.Notes.Equal(state.Notes) {
		patch.Notes, changed = opw.String(plan.Notes.ValueString()), true
	}
	if !plan.Tags.Equal(state.Tags) {
		tags := tagsOf(ctx, plan.Tags, &resp.Diagnostics)
		patch.Tags, changed = &tags, true
	}
	if !plan.URLs.Equal(state.URLs) {
		urls := websites(ctx, plan.URLs, &resp.Diagnostics)
		patch.URLs, changed = &urls, true
	}

	planned := fieldsOf(ctx, plan.Fields, &resp.Diagnostics)
	conf := fieldsOf(ctx, cfg.Fields, &resp.Diagnostics)
	before := map[string]managedField{}
	for _, f := range fieldsOf(ctx, state.Fields, &resp.Diagnostics) {
		before[f.key()] = f
	}
	if resp.Diagnostics.HasError() {
		return
	}
	declared := map[string]bool{}
	for _, f := range planned {
		declared[f.key()] = true
	}
	// deletions first, by field id
	for k, f := range before {
		if declared[k] {
			continue
		}
		if got := findField(cur, f.Section.ValueString(), f.Label.ValueString()); got != nil {
			patch.Fields, changed = append(patch.Fields, opw.FieldInput{Label: got.ID, Type: opw.FieldTypeDelete}), true
		}
	}
	var secrets []string
	for i, f := range planned {
		old, existed := before[f.key()]
		got := findField(cur, f.Section.ValueString(), f.Label.ValueString())
		var value string
		if !f.Value.IsNull() {
			value = f.Value.ValueString()
			if existed && got != nil && f.Value.Equal(old.Value) && f.Type.Equal(old.Type) {
				continue
			}
		} else {
			value = conf[i].ValueWO.ValueString()
			if existed && got != nil && f.ValueWOVersion.Equal(old.ValueWOVersion) && f.Type.Equal(old.Type) {
				continue
			}
		}
		secrets = append(secrets, value)
		in := input(f, &value)
		if got != nil {
			in.Section, in.Label = "", got.ID
		}
		patch.Fields, changed = append(patch.Fields, in), true
	}
	// an empty patch would still add a version to the item's history
	if changed {
		if _, err := r.client.UpdateItem(ctx, id, vault, patch); err != nil {
			resp.Diagnostics.AddError("Can't update the item", scrub(err, secrets))
			return
		}
	}
	plan.ID, plan.VaultID = state.ID, state.VaultID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *itemResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var s itemResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &s)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	err := r.client.DeleteItem(ctx, s.ID.ValueString(), s.VaultID.ValueString())
	if err != nil && !opw.IsNotFound(err) {
		resp.Diagnostics.AddError("Can't delete the item", err.Error())
	}
}

func (r *itemResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
