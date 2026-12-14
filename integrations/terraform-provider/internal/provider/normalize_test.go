package provider

import "testing"

func TestSameValue(t *testing.T) {
	for _, c := range []struct {
		typ, wanted, stored string
		same                bool
	}{
		{"concealed", " x ", "x", false},
		{"concealed", "x", "x", true},
		{"email", " a@b.co ", "a@b.co", true},
		{"monthYear", "4/27", "2027-04", true},
		{"monthYear", "2027-4", "2027-04", true},
		{"monthYear", "2027-05", "2027-04", false},
		{"creditCardNumber", "4111 1111-1111 1111", "4111111111111111", true},
		{"menu", "POSTGRESQL", "PostgreSQL", true},
		{"text", "A", "a", false},
	} {
		if got := sameValue(c.typ, c.wanted, c.stored); got != c.same {
			t.Errorf("sameValue(%s, %q, %q) = %v", c.typ, c.wanted, c.stored, got)
		}
	}
}

func TestURLsAndCategories(t *testing.T) {
	for in, want := range map[string]string{"example.com": "https://example.com", "http://a": "http://a", "localhost:3000": "localhost:3000", "postgres://db": "postgres://db"} {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q", in, got)
		}
	}
	if categorySlug("API_CREDENTIAL") != "api-credential" || !sameCategory("API Credential", "api-credential") || sameCategory("login", "password") {
		t.Error("categories")
	}
}
