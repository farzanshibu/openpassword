package openpassword

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testToken = "opwc_test-token-value"

func fake(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c, err := New(s.URL+"/", testToken)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRefusesBadInput(t *testing.T) {
	for _, c := range []struct{ url, token string }{
		{"ftp://x", testToken},
		{"127.0.0.1:8484", testToken},
		{"http://user:pw@host", testToken},
		{"http://host?x=1", testToken},
		{"http://host", ""},
		{"http://host", "opw_sa_secretserviceaccounttoken"},
		{"http://host", "opwc_a b"},
		{"https://host", "eyJ.not-a-jwt"},
		{"http://connect.example.com", testToken},
		{"http://10.0.0.5:8484", testToken},
	} {
		_, err := New(c.url, c.token)
		if err == nil {
			t.Errorf("New(%q, …) accepted", c.url)
		} else if c.token != "" && strings.Contains(err.Error(), c.token) {
			t.Errorf("the error repeats the token: %v", err)
		}
	}
}

func TestNewAccepts(t *testing.T) {
	for _, c := range []struct {
		url, token string
		opts       []Option
	}{
		{url: "http://localhost:8484", token: testToken},
		{url: "http://[::1]:8484", token: testToken},
		{url: "https://connect.example.com", token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"},
		{url: "http://connect:8484", token: testToken, opts: []Option{WithPlainHTTP()}},
	} {
		if _, err := New(c.url, c.token, c.opts...); err != nil {
			t.Errorf("New(%q): %v", c.url, err)
		}
	}
}

func TestBytesAndWithheldValues(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/secrets" {
			if r.URL.Query().Get("encoding") != "base64" {
				t.Error("no encoding")
			}
			io.WriteString(w, `{"value":"AAH/","encoding":"base64"}`)
			return
		}
		io.WriteString(w, `{"fields":[{"label":"a","type":"concealed","concealed":true,"value":null},{"label":"b","type":"concealed","concealed":true,"value":""},{"label":"f","type":"file","value":null}]}`)
	})
	b, err := c.SecretBytes(context.Background(), "opw://v/i/f")
	if err != nil || string(b) != "\x00\x01\xff" {
		t.Fatalf("bytes %v %v", b, err)
	}
	it, err := c.Item(context.Background(), "x", "")
	if err != nil {
		t.Fatal(err)
	}
	if !it.Fields[0].Withheld || it.Fields[1].Withheld || it.Fields[2].Withheld || it.Fields[1].Label != "b" {
		t.Errorf("withheld %+v", it.Fields)
	}
}

func TestTokenIsNotPrinted(t *testing.T) {
	c, err := New("http://127.0.0.1:1", testToken)
	if err != nil {
		t.Fatal(err)
	}
	holder := struct{ c Client }{*c}
	for _, s := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%+v", *c), fmt.Sprintf("%#v", holder)} {
		if strings.Contains(s, "test-token-value") {
			t.Errorf("token printed: %s", s)
		}
	}
}

func TestPathsQueriesAndHeaders(t *testing.T) {
	var got []string
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+string(body)))
		wantAuth := "Bearer " + testToken
		if r.URL.Path == "/v1/health" {
			wantAuth = ""
		}
		if r.Header.Get("Authorization") != wantAuth {
			t.Errorf("%s: Authorization %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/v1/secrets" && r.Method == http.MethodGet:
			io.WriteString(w, `{"reference":"x","value":"v"}`)
		case r.URL.Path == "/v1/secrets":
			io.WriteString(w, `{"values":{"A":"1"}}`)
		case r.URL.Path == "/v1/vaults" || r.URL.Path == "/v1/environments" || (r.URL.Path == "/v1/items" && r.Method == http.MethodGet):
			io.WriteString(w, `[]`)
		default:
			io.WriteString(w, `{}`)
		}
	})
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := c.Health(ctx)
	check(err)
	_, err = c.Secret(ctx, "opw://V/a&b/c")
	check(err)
	_, err = c.Secrets(ctx, map[string]string{"A": "opw://V/i/f"})
	check(err)
	_, err = c.Vaults(ctx)
	check(err)
	_, err = c.Vault(ctx, "a/b c")
	check(err)
	_, err = c.Environments(ctx, "Eng")
	check(err)
	_, err = c.Environment(ctx, "Prod?", "")
	check(err)
	_, err = c.Items(ctx, ItemFilter{Vault: "Eng", Categories: []string{"login", "password"}, Tag: "t", Search: "s"})
	check(err)
	_, err = c.Item(ctx, "id1", "Eng")
	check(err)
	_, err = c.CreateItem(ctx, NewItem{Vault: "Eng", Title: "T", Fields: []FieldInput{{Label: "password", Value: String("")}}})
	check(err)
	empty := []string{}
	_, err = c.UpdateItem(ctx, "id1", "", ItemPatch{Tags: &empty, Notes: String(""), Fields: []FieldInput{{Label: "x", Type: FieldTypeDelete}}})
	check(err)
	check(c.DeleteItem(ctx, "id1", ""))
	want := []string{
		"GET /v1/health",
		"GET /v1/secrets?ref=opw%3A%2F%2FV%2Fa%26b%2Fc",
		`POST /v1/secrets {"references":{"A":"opw://V/i/f"}}`,
		"GET /v1/vaults",
		"GET /v1/vaults/a%2Fb%20c",
		"GET /v1/environments?vault=Eng",
		"GET /v1/environments/Prod%3F",
		"GET /v1/items?category=login%2Cpassword&search=s&tag=t&vault=Eng",
		"GET /v1/items/id1?vault=Eng",
		`POST /v1/items {"vault":"Eng","title":"T","fields":[{"label":"password","value":""}]}`,
		`PATCH /v1/items/id1 {"tags":[],"notes":"","fields":[{"label":"x","type":"delete"}]}`,
		"DELETE /v1/items/id1",
	}
	if g, w := strings.Join(got, "\n"), strings.Join(want, "\n"); g != w {
		t.Errorf("requests:\n%s\nwant:\n%s", g, w)
	}
	for _, name := range []string{"", ".", ".."} {
		if err := c.DeleteItem(ctx, name, ""); err == nil {
			t.Errorf("DeleteItem(%q) was sent", name)
		}
		if _, err := c.Vault(ctx, name); err == nil {
			t.Errorf("Vault(%q) was sent", name)
		}
	}
}

func TestErrors(t *testing.T) {
	answer := func(status int, body string) error {
		c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		})
		_, err := c.Item(context.Background(), "x", "")
		return err
	}
	e := func(code, msg string) string {
		b, _ := json.Marshal(map[string]any{"error": map[string]string{"code": code, "message": msg}})
		return string(b)
	}
	if err := answer(404, e("not_found", `No item "x"`)); !IsNotFound(err) {
		t.Errorf("not found: %v", err)
	}
	if err := answer(404, e("ambiguous", "More than one")); IsNotFound(err) {
		t.Error("ambiguous must not be not found")
	}
	if err := answer(404, e("not_found", "Unknown endpoint.")); IsNotFound(err) {
		t.Error("unknown endpoint must not be not found")
	}
	err := answer(404, "<html>secret-looking body</html>")
	if IsNotFound(err) || strings.Contains(err.Error(), "secret-looking") {
		t.Errorf("foreign 404: %v", err)
	}
	if !IsUnauthorized(answer(401, e("unauthorized", "no"))) || !IsForbidden(answer(403, e("read_only", "no"))) || !IsConflict(answer(409, e("conflict", "no"))) {
		t.Error("status helpers")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	t.Cleanup(other.Close)
	c := fake(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) })
	if _, err := c.Vaults(context.Background()); err == nil {
		t.Error("a redirect is not an answer")
	}
	if hit {
		t.Error("the redirect was followed")
	}
}
