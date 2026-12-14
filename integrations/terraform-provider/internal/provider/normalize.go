package provider

// The server tidies some values when it saves them (docs/connect.md; packages/sdk/src/item-input.ts). These
// functions say when a stored value still is what the configuration asked for, so that it isn't reported as
// a change on every plan.

import (
	"regexp"
	"strings"
)

var (
	urlScheme  = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*:`)
	cardSpaces = regexp.MustCompile(`[\s-]`)
	isoMonth   = regexp.MustCompile(`^(\d{4})-(\d{1,2})$`)
	slashMonth = regexp.MustCompile(`^(\d{1,2})\s*/\s*(\d{2}|\d{4})$`)
)

func normalizeURL(u string) string {
	u = strings.TrimSpace(u)
	if u == "" || urlScheme.MatchString(u) {
		return u
	}
	return "https://" + u
}

func normalizeMonth(v string) string {
	t := strings.TrimSpace(v)
	pad := func(s string) string {
		if len(s) < 2 {
			return "0" + s
		}
		return s
	}
	if m := isoMonth.FindStringSubmatch(t); m != nil {
		return m[1] + "-" + pad(m[2])
	}
	if m := slashMonth.FindStringSubmatch(t); m != nil {
		year := m[2]
		if len(year) == 2 {
			year = "20" + year
		}
		return year + "-" + pad(m[1])
	}
	return t
}

// sameValue reports whether stored is what the server makes of wanted, for a field of this type.
func sameValue(fieldType, wanted, stored string) bool {
	if wanted == stored {
		return true
	}
	switch fieldType {
	case "otp", "date", "email":
		return strings.TrimSpace(wanted) == stored
	case "monthYear":
		return normalizeMonth(wanted) == stored
	case "creditCardNumber":
		return cardSpaces.ReplaceAllString(wanted, "") == stored
	case "menu":
		return strings.EqualFold(strings.TrimSpace(wanted), strings.TrimSpace(stored))
	}
	return false
}

func letters(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, s)
}

// categorySlug turns the API's "API_CREDENTIAL" into "api-credential".
func categorySlug(id string) string { return strings.ReplaceAll(strings.ToLower(id), "_", "-") }

// sameCategory matches the spellings the server accepts for one id: "api-credential", "API Credential"…
func sameCategory(a, b string) bool { return letters(a) == letters(b) }
