package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	opw "github.com/farzanshibu/openpassword/integrations/go"
	"github.com/farzanshibu/openpassword/integrations/kubernetes/api/v1alpha1"
)

var (
	validKey  = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)
	badInKeys = regexp.MustCompile(`[^-._a-zA-Z0-9]+`)
)

// errSpec marks mistakes in the resource or its source that retrying can't fix.
type errSpec struct{ msg string }

func (e errSpec) Error() string { return e.msg }

func specError(format string, a ...any) error { return errSpec{fmt.Sprintf(format, a...)} }

func checkKey(k string) error {
	if !validKey.MatchString(k) || k == "." || k == ".." {
		return specError("%q can't be a key of a Secret", k)
	}
	return nil
}

// fetch reads the resource's source. Errors name vaults, items and keys, never values.
func fetch(ctx context.Context, c *opw.Client, spec *v1alpha1.Spec) (map[string][]byte, error) {
	sources := 0
	for _, set := range []bool{spec.Environment != nil, spec.Item != nil, len(spec.Data) > 0} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return nil, specError("set exactly one of environment, item and data")
	}
	out := map[string][]byte{}
	put := func(k, v string) error {
		if err := checkKey(k); err != nil {
			return err
		}
		if _, ok := out[k]; ok {
			return specError("two values would get the key %q: use data with references instead", k)
		}
		out[k] = []byte(v)
		return nil
	}
	switch {
	case spec.Environment != nil:
		e, err := c.Environment(ctx, spec.Environment.Name, spec.Environment.Vault)
		if err != nil {
			return nil, err
		}
		for k, v := range e.Values {
			if err := put(k, v); err != nil {
				return nil, err
			}
		}
	case spec.Item != nil:
		it, err := c.Item(ctx, spec.Item.Name, spec.Item.Vault)
		if err != nil {
			return nil, err
		}
		// by id the server still returns deleted items
		if it.State == opw.StateDeleted {
			return nil, &opw.Error{Status: 404, Code: "not_found", Message: "The item is in Recently Deleted"}
		}
		for _, f := range it.Fields {
			if f.Withheld {
				return nil, &opw.Error{Status: 403, Code: "forbidden", Message: "The service account may not view passwords in the item's vault"}
			}
			// links to other items aren't values; files and passkeys have none
			if f.Value == "" || f.Type == "reference" || f.Label == "" {
				continue
			}
			k := badInKeys.ReplaceAllString(f.Label, "_")
			if f.Section.Label != "" {
				k = badInKeys.ReplaceAllString(f.Section.Label, "_") + "." + k
			}
			if err := put(k, f.Value); err != nil {
				return nil, err
			}
		}
		if it.Notes != "" {
			if err := put("notesPlain", it.Notes); err != nil {
				return nil, err
			}
		}
	default:
		refs := map[string]string{}
		for _, d := range spec.Data {
			if err := checkKey(d.Key); err != nil {
				return nil, err
			}
			if _, ok := refs[d.Key]; ok {
				return nil, specError("the key %q is listed twice", d.Key)
			}
			refs[d.Key] = d.Ref
		}
		values, err := c.Secrets(ctx, refs)
		if err != nil {
			return nil, err
		}
		for k := range refs {
			out[k] = []byte(values[k])
		}
	}
	return out, nil
}

// reason turns an error from fetch into a condition reason.
func reason(err error) string {
	var s errSpec
	var e *opw.Error
	switch {
	case errors.As(err, &s):
		return "InvalidSpec"
	case opw.IsNotFound(err):
		return "SourceNotFound"
	case opw.IsUnauthorized(err):
		return "Unauthorized"
	case opw.IsForbidden(err):
		return "Forbidden"
	case errors.As(err, &e) && (e.Status == 400 || e.Status == 404):
		return "InvalidSpec" // a bad reference, or a name used more than once
	}
	return "ConnectUnavailable"
}
