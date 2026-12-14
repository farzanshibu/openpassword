// Package openpassword is a client for the OpenPassword Connect server (`opw connect serve`,
// see docs/connect.md), using only the standard library.
//
// The client does no cryptography. The Connect server signs in with a service account, decrypts on the
// machine it runs on and answers with plaintext JSON. Whoever can read the traffic between this client and
// that server, or holds its access token, can read the secrets: keep the server on loopback, or put a TLS
// proxy in front of it. Plain HTTP to another machine is refused unless asked for (WithPlainHTTP).
package openpassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Environment variables read by FromEnv, the same as the other OpenPassword clients.
const (
	EnvURL   = "OPENPASSWORD_CONNECT_URL"
	EnvToken = "OPENPASSWORD_CONNECT_TOKEN"
	// EnvAllowHTTP set to 1 allows plain HTTP to another machine (see WithPlainHTTP).
	EnvAllowHTTP = "OPENPASSWORD_CONNECT_ALLOW_HTTP"
)

// DefaultURL is where `opw connect serve` listens by default.
const DefaultURL = "http://127.0.0.1:8484"

const (
	tokenPrefix = "opwc_"
	maxResponse = 32 << 20
	// the server refuses larger request bodies
	maxRequest = 1_000_000
)

// Client talks to one Connect server with one access token. It is safe for concurrent use.
type Client struct {
	base string
	// authorize adds the access token. It's a function, not a string, so that printing a Client (or a struct
	// that holds one) can't show the token.
	authorize func(*http.Request)
	http      *http.Client
	userAgent string
	plainHTTP bool
}

// Option changes how a Client is built.
type Option func(*Client)

// WithHTTPClient uses a copy of h, for example one that trusts a private certificate authority.
// Redirects are never followed, whatever h says.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			cp := *h
			c.http = &cp
		}
	}
}

// WithPlainHTTP allows an http:// server that isn't on loopback: the token and the secrets then cross the
// network unencrypted, so only for a network you trust, such as a private container network.
func WithPlainHTTP() Option { return func(c *Client) { c.plainHTTP = true } }

// an OIDC ID token, which a Connect trust rule may accept instead of an access token
var idToken = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

// WithUserAgent sets the User-Agent header.
func WithUserAgent(ua string) Option { return func(c *Client) { c.userAgent = ua } }

// New returns a client for the server at serverURL (for example http://127.0.0.1:8484). token is a Connect
// access token (opwc_…) or an OIDC ID token that a trust rule of the server accepts.
func New(serverURL, token string, opts ...Option) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("openpassword: the Connect server URL must look like http(s)://host[:port]")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("openpassword: the Connect server URL can't have credentials, a query or a fragment")
	}
	token = strings.TrimSpace(token)
	// Refusing other strings also keeps a service account token (opw_sa_…) from being sent over the wire.
	if !(strings.HasPrefix(token, tokenPrefix) && !strings.ContainsAny(token, " \t\r\n")) && !idToken.MatchString(token) {
		return nil, errors.New("openpassword: expected a Connect access token (opwc_…, see `opw connect token create`) or an OIDC ID token")
	}
	c := &Client{
		base:      strings.TrimRight(u.String(), "/"),
		authorize: func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) },
		userAgent: "openpassword-go",
	}
	for _, o := range opts {
		o(c)
	}
	if u.Scheme == "http" && !c.plainHTTP && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("openpassword: refusing plain HTTP to %s: use https, or allow it (%s=1, WithPlainHTTP) on a network you trust", u.Hostname(), EnvAllowHTTP)
	}
	if c.http == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		// a proxy from the environment would see the token and the secrets of a plain HTTP connection
		if u.Scheme == "http" {
			tr.Proxy = nil
		}
		c.http = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// FromEnv builds a client from OPENPASSWORD_CONNECT_URL (default http://127.0.0.1:8484),
// OPENPASSWORD_CONNECT_TOKEN and OPENPASSWORD_CONNECT_ALLOW_HTTP.
func FromEnv(opts ...Option) (*Client, error) {
	u, t := os.Getenv(EnvURL), os.Getenv(EnvToken)
	if u == "" {
		u = DefaultURL
	}
	if t == "" {
		return nil, fmt.Errorf("openpassword: set %s", EnvToken)
	}
	if os.Getenv(EnvAllowHTTP) == "1" {
		opts = append([]Option{WithPlainHTTP()}, opts...)
	}
	return New(u, t, opts...)
}

// Error is an answer from the server other than success.
type Error struct {
	// Status is the HTTP status.
	Status int
	// Code is the server's error code, such as "not_found", "ambiguous" or "read_only". Empty when the
	// answer didn't come from a Connect server.
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("openpassword: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("openpassword: %s (HTTP %d, %s)", e.Message, e.Status, e.Code)
}

func asError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// IsNotFound reports that the vault, item, environment or field asked for doesn't exist (or the token can't
// see it). An ambiguous name or a wrong server URL is not "not found".
func IsNotFound(err error) bool {
	e := asError(err)
	return e != nil && e.Status == http.StatusNotFound && e.Code == "not_found" && e.Message != "Unknown endpoint."
}

// IsUnauthorized reports a missing, unknown, expired or revoked access token.
func IsUnauthorized(err error) bool {
	e := asError(err)
	return e != nil && e.Status == http.StatusUnauthorized
}

// IsForbidden reports a vault outside the token's, a read-only token, or missing account permissions.
func IsForbidden(err error) bool {
	e := asError(err)
	return e != nil && e.Status == http.StatusForbidden
}

// IsConflict reports that the item changed while it was being saved.
func IsConflict(err error) bool {
	e := asError(err)
	return e != nil && e.Status == http.StatusConflict
}

// segment escapes a name or id for use as one path segment.
func segment(s string) (string, error) {
	// "", "." and ".." would change which endpoint is called
	if s == "" || s == "." || s == ".." {
		return "", fmt.Errorf("openpassword: %q can't be used as a name here; use the id", s)
	}
	return url.PathEscape(s), nil
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, auth bool, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("openpassword: encoding the request: %w", err)
		}
		if len(b) > maxRequest {
			return errors.New("openpassword: request bodies can be up to 1 MB")
		}
		body = bytes.NewReader(b)
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return fmt.Errorf("openpassword: %w", err)
	}
	if auth {
		c.authorize(req)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("openpassword: %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("openpassword: reading the response: %w", err)
	}
	if len(data) > maxResponse {
		return errors.New("openpassword: the response is too large")
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var eb struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &eb) == nil && eb.Error.Code != "" {
			return &Error{Status: res.StatusCode, Code: eb.Error.Code, Message: eb.Error.Message}
		}
		// not ours: don't repeat an arbitrary body in an error that may end up in a log
		return &Error{Status: res.StatusCode, Message: http.StatusText(res.StatusCode) + " (not an answer from opw connect; check the URL)"}
	}
	if out == nil || res.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("openpassword: %s %s: the response isn't the expected JSON", method, path)
	}
	return nil
}

func vaultQuery(vault string) url.Values {
	q := url.Values{}
	if vault != "" {
		q.Set("vault", vault)
	}
	return q
}

// Health asks whether the Connect server is running. It needs no token and sends none.
func (c *Client) Health(ctx context.Context) (*Health, error) {
	var h Health
	if err := c.do(ctx, http.MethodGet, "/v1/health", nil, false, nil, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// Secret resolves one secret reference, such as opw://vault/item/field.
func (c *Client) Secret(ctx context.Context, reference string) (string, error) {
	var r struct {
		Value *string `json:"value"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/secrets", url.Values{"ref": {reference}}, true, nil, &r); err != nil {
		return "", err
	}
	if r.Value == nil {
		return "", errors.New("openpassword: the response has no value")
	}
	return *r.Value, nil
}

// SecretBytes resolves one secret reference as bytes, for files that aren't text (Secret refuses those with
// the code "binary").
func (c *Client) SecretBytes(ctx context.Context, reference string) ([]byte, error) {
	var r struct {
		Value    *[]byte `json:"value"` // base64 in the answer
		Encoding string  `json:"encoding"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/secrets", url.Values{"ref": {reference}, "encoding": {"base64"}}, true, nil, &r); err != nil {
		return nil, err
	}
	if r.Value == nil || r.Encoding != "base64" {
		return nil, errors.New("openpassword: the server didn't answer in base64 (an older opw connect?)")
	}
	return *r.Value, nil
}

// Secrets resolves several references at once: the result has the same keys as references. It fails as a
// whole when one of them can't be resolved.
func (c *Client) Secrets(ctx context.Context, references map[string]string) (map[string]string, error) {
	if len(references) == 0 {
		return map[string]string{}, nil
	}
	var r struct {
		Values map[string]string `json:"values"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/secrets", nil, true, map[string]any{"references": references}, &r); err != nil {
		return nil, err
	}
	for k := range references {
		if _, ok := r.Values[k]; !ok {
			return nil, fmt.Errorf("openpassword: the response has no value for %q", k)
		}
	}
	return r.Values, nil
}

// Vaults lists the vaults the access token may use.
func (c *Client) Vaults(ctx context.Context) ([]Vault, error) {
	var v []Vault
	err := c.do(ctx, http.MethodGet, "/v1/vaults", nil, true, nil, &v)
	return v, err
}

// Vault returns one vault by id or name.
func (c *Client) Vault(ctx context.Context, vault string) (*Vault, error) {
	s, err := segment(vault)
	if err != nil {
		return nil, err
	}
	var v Vault
	if err := c.do(ctx, http.MethodGet, "/v1/vaults/"+s, nil, true, nil, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// Environments lists environments with their variable names, without values. An empty vault means every
// vault of the token.
func (c *Client) Environments(ctx context.Context, vault string) ([]EnvironmentSummary, error) {
	var e []EnvironmentSummary
	err := c.do(ctx, http.MethodGet, "/v1/environments", vaultQuery(vault), true, nil, &e)
	return e, err
}

// Environment returns one environment by id or name, with its values. vault may be empty.
func (c *Client) Environment(ctx context.Context, environment, vault string) (*Environment, error) {
	s, err := segment(environment)
	if err != nil {
		return nil, err
	}
	var e Environment
	if err := c.do(ctx, http.MethodGet, "/v1/environments/"+s, vaultQuery(vault), true, nil, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// Items lists item summaries, without secret values. Archived and deleted items are left out.
func (c *Client) Items(ctx context.Context, f ItemFilter) ([]ItemSummary, error) {
	q := vaultQuery(f.Vault)
	if len(f.Categories) > 0 {
		q.Set("category", strings.Join(f.Categories, ","))
	}
	if f.Tag != "" {
		q.Set("tag", f.Tag)
	}
	if f.Search != "" {
		q.Set("search", f.Search)
	}
	var items []ItemSummary
	err := c.do(ctx, http.MethodGet, "/v1/items", q, true, nil, &items)
	return items, err
}

// Item returns one item by id or name, with its values. vault may be empty. An item asked for by id is
// returned even when it is in Recently Deleted: check State.
func (c *Client) Item(ctx context.Context, item, vault string) (*Item, error) {
	s, err := segment(item)
	if err != nil {
		return nil, err
	}
	var it Item
	if err := c.do(ctx, http.MethodGet, "/v1/items/"+s, vaultQuery(vault), true, nil, &it); err != nil {
		return nil, err
	}
	return &it, nil
}

// CreateItem creates an item. The access token needs --write.
func (c *Client) CreateItem(ctx context.Context, item NewItem) (*Item, error) {
	var it Item
	if err := c.do(ctx, http.MethodPost, "/v1/items", nil, true, item, &it); err != nil {
		return nil, err
	}
	return &it, nil
}

// UpdateItem changes the parts of an item that are set in patch. vault may be empty.
func (c *Client) UpdateItem(ctx context.Context, item, vault string, patch ItemPatch) (*Item, error) {
	s, err := segment(item)
	if err != nil {
		return nil, err
	}
	var it Item
	if err := c.do(ctx, http.MethodPatch, "/v1/items/"+s, vaultQuery(vault), true, patch, &it); err != nil {
		return nil, err
	}
	return &it, nil
}

// DeleteItem moves an item to Recently Deleted. vault may be empty.
func (c *Client) DeleteItem(ctx context.Context, item, vault string) error {
	s, err := segment(item)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, "/v1/items/"+s, vaultQuery(vault), true, nil, nil)
}
