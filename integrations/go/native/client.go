package native

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EnvServiceAccountToken is the environment variable FromEnv reads, the same as opw and the TypeScript SDK.
const EnvServiceAccountToken = "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN"

// Option changes how a Client is made.
type Option func(*config)

type config struct {
	http       *http.Client
	deviceName string
	userAgent  string
	cacheTTL   time.Duration
}

// WithHTTPClient uses a copy of h (for a private certificate authority, a proxy…). Redirects are never followed.
func WithHTTPClient(h *http.Client) Option { return func(c *config) { c.http = h } }

// WithDeviceName sets the name the session gets in Settings → Devices (default "OpenPassword Go SDK").
func WithDeviceName(name string) Option { return func(c *config) { c.deviceName = name } }

// WithUserAgent sets the User-Agent header.
func WithUserAgent(ua string) Option { return func(c *config) { c.userAgent = ua } }

// WithCacheTTL reuses synced data for d before the next (delta) sync. The default, 0, syncs before each call.
func WithCacheTTL(d time.Duration) Option { return func(c *config) { c.cacheTTL = d } }

// User is the signed-in account member.
type User struct {
	ID        string `json:"id"`
	AccountID string `json:"accountId"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	Role      string `json:"role"`
}

// Account is the OpenPassword account (team or family) the user belongs to.
type Account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Type is "individual", "family" or "business".
	Type string `json:"type"`
}

// Client is a signed-in, unlocked OpenPassword account. The account's keys and the decrypted data are held in
// memory only; the server sees ciphertext. A Client is safe for concurrent use (calls run one at a time).
type Client struct {
	mu     sync.Mutex
	api    *apiClient
	server string
	kind   string
	token  atomic.Pointer[string]
	user   userInfo
	acct   accountInfo
	keys   *unlockedKeys
	ring   *keyRing
	recs   *records
	cache  map[string]cachedItem
	data   *dataset
	synced time.Time
	ttl    time.Duration
	closed bool
	// relogin renews a service account's session when it ends
	relogin        func(ctx context.Context) (*session, error)
	signOutOnClose bool
	usage          *usageReporter
	now            func() time.Time
}

type session struct {
	token   string
	user    userInfo
	account accountInfo
	keys    *unlockedKeys
}

// ───────────────────────────── signing in ─────────────────────────────

type serviceToken struct {
	V         int    `json:"v"`
	URL       string `json:"url"`
	Email     string `json:"email"`
	SecretKey string `json:"secretKey"`
	Password  string `json:"password"`
}

// parseServiceToken is auth.ts parseServiceToken: "opw_sa_" + base64url(JSON {v: 1, url, email, secretKey, password}).
func parseServiceToken(token string) (*serviceToken, error) {
	bad := &Error{Code: CodeAuth, Message: "That isn't a valid OpenPassword service account token.", ServerCode: "bad_token",
		Hint: "Tokens start with opw_sa_. Create one in the admin console under Developer."}
	t := jsTrim(token)
	if !strings.HasPrefix(t, "opw_sa_") {
		return nil, bad
	}
	raw, err := fromB64(t[len("opw_sa_"):])
	if err != nil {
		return nil, bad
	}
	var fields map[string]json.RawMessage
	var st serviceToken
	if json.Unmarshal([]byte(decodeUTF8(raw)), &fields) != nil || json.Unmarshal([]byte(decodeUTF8(raw)), &st) != nil || st.V != 1 {
		return nil, bad
	}
	for _, k := range []string{"url", "email", "secretKey", "password"} {
		var s string
		if json.Unmarshal(fields[k], &s) != nil {
			return nil, bad
		}
	}
	return &st, nil
}

func checkServer(server string) (string, error) {
	s := strings.TrimRight(jsTrim(server), "/")
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", newError(CodeInvalid, "The server address must look like https://host[:port], not %q.", server)
	}
	return s, nil
}

type mfaRequired struct{ token string }

// a code from an authenticator app, rather than a two-factor recovery code
var otpCode = regexp.MustCompile(`^\d[\d\s]{5,7}$`)

func (mfaRequired) Error() string { return "two-factor authentication required" }

// login is session.ts login: SRP-6a with keys from the password and Secret Key; nothing that could decrypt data
// is sent. The server's proof is checked before its answer is used.
func login(ctx context.Context, api *apiClient, email, secretKey, password, deviceName string, twoFactor func(ctx context.Context) (string, error)) (*session, error) {
	email = jsLower(jsTrim(email))
	var st srpStartResponse
	if err := api.call(ctx, "", http.MethodPost, "/api/auth/srp/start", map[string]string{"email": email}, &st); err != nil {
		return nil, err
	}
	if st.AuthMethod == "sso" {
		return nil, newError(CodeAuth, "This account signs in with single sign-on, which isn't supported here.").withHint("For automation, use a service account token.")
	}
	if st.CredentialsChanged != nil && st.CredentialsChanged.Kind != "password" {
		return nil, newError(CodeAuth, "This account's Secret Key was replaced, or the account was recovered. Sign in with the new details.")
	}
	dk, err := deriveKeys(password, secretKey, email, st.Salt, st.Iterations)
	if err != nil {
		return nil, err
	}
	p, err := srpClientProof(dk.authKey, st.B, nil)
	if err != nil {
		return nil, newError(CodeAuth, "The server sent an invalid sign-in value.")
	}
	var r srpVerifyResponse
	body := map[string]string{"handshakeId": st.HandshakeID, "A": p.A, "M1": p.M1, "deviceName": deviceName}
	if err := api.call(ctx, "", http.MethodPost, "/api/auth/srp/verify", body, &r); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(r.M2), []byte(p.M2)) != 1 {
		return nil, &Error{Code: CodeAuth, Message: "The server couldn't prove it knows your account. Don't continue signing in.", ServerCode: "server_proof"}
	}
	s := r.sessionInfo
	if r.MfaRequired {
		if twoFactor == nil {
			return nil, mfaRequired{r.MfaToken}
		}
		code, err := twoFactor(ctx)
		if err != nil {
			return nil, err
		}
		code = jsTrim(code)
		second := map[string]string{"mfaToken": r.MfaToken}
		if otpCode.MatchString(code) {
			second["code"] = removeSpaces(code)
		} else {
			second["recoveryCode"] = code
		}
		s = sessionInfo{}
		if err := api.call(ctx, "", http.MethodPost, "/api/auth/mfa", second, &s); err != nil {
			return nil, err
		}
	}
	keys, err := unlockKeyset(dk.encKey, s.Keyset)
	if err != nil {
		return nil, newError(CodeAuth, "The account's keys couldn't be opened: %v", err)
	}
	return &session{token: s.Token, user: s.User, account: s.Account, keys: keys}, nil
}

func signinFailure(err error, server string) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.status == 401 {
		msg := ae.message
		if msg == "" || msg == http.StatusText(401) {
			msg = "Incorrect email address, Secret Key or password."
		}
		return &Error{Code: CodeAuth, Message: msg, Status: 401, ServerCode: ae.code, Err: err}
	}
	return toError(err, server)
}

func newConfig(opts []Option) *config {
	c := &config{deviceName: "OpenPassword Go SDK", userAgent: "openpassword-go-native"}
	for _, o := range opts {
		o(c)
	}
	return c
}

func start(ctx context.Context, server, kind string, cfg *config, s *session, relogin func(context.Context) (*session, error), api *apiClient) (*Client, error) {
	c := &Client{
		api: api, server: server, kind: kind, user: s.user, acct: s.account, keys: s.keys, ring: newKeyRing(s.keys),
		cache: map[string]cachedItem{}, ttl: cfg.cacheTTL, relogin: relogin, signOutOnClose: true, now: time.Now,
	}
	c.token.Store(&s.token)
	c.usage = newUsageReporter(func(ctx context.Context, events []usageEvent) error {
		return c.api.call(ctx, *c.token.Load(), http.MethodPost, "/api/items/usage", map[string]any{"events": events}, nil)
	})
	c.mu.Lock()
	err := c.sync(ctx, true)
	c.mu.Unlock()
	if err != nil {
		_ = c.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return c, nil
}

// SignInWithToken signs in with a service account token (opw_sa_…, from the admin console under Developer). The
// token holds the server's address. When the session ends (it expires, or the server restarts), the client signs
// in again by itself.
func SignInWithToken(ctx context.Context, token string, opts ...Option) (*Client, error) {
	cfg := newConfig(opts)
	t, err := parseServiceToken(token)
	if err != nil {
		return nil, err
	}
	server, err := checkServer(t.URL)
	if err != nil {
		return nil, err
	}
	api := newAPI(server, cfg.http, cfg.userAgent)
	relogin := func(ctx context.Context) (*session, error) {
		s, err := login(ctx, api, t.Email, t.SecretKey, t.Password, cfg.deviceName, nil)
		if err == nil {
			return s, nil
		}
		var mfa mfaRequired
		var ae *apiError
		switch {
		case errors.As(err, &mfa):
			return nil, newError(CodeAuth, "This service account asks for two-factor authentication, which service accounts can't use.")
		case errors.As(err, &ae) && ae.status == 401:
			return nil, &Error{Code: CodeAuth, Status: 401, ServerCode: "bad_token", Err: err,
				Message: "The service account token was rejected: the service account may have been deleted, or its token rotated or expired."}
		}
		return nil, signinFailure(err, server)
	}
	s, err := relogin(ctx)
	if err != nil {
		return nil, err
	}
	return start(ctx, server, "service", cfg, s, relogin, api)
}

// FromEnv signs in with the service account token in OPENPASSWORD_SERVICE_ACCOUNT_TOKEN.
func FromEnv(ctx context.Context, opts ...Option) (*Client, error) {
	t := os.Getenv(EnvServiceAccountToken)
	if t == "" {
		return nil, newError(CodeAuth, "No credentials: set %s to a service account token.", EnvServiceAccountToken)
	}
	return SignInWithToken(ctx, t, opts...)
}

// Credentials are a person's sign-in details.
type Credentials struct {
	// Server is the address of the OpenPassword server, such as https://vault.example.com.
	Server    string
	Email     string
	SecretKey string
	Password  string
	// TwoFactor returns a code from an authenticator app (or a two-factor recovery code) when the account asks for
	// one. Security keys and Duo aren't supported here.
	TwoFactor func(ctx context.Context) (string, error)
}

// SignIn signs in as a person, with the account password and Secret Key. Signing in again is needed when the
// session ends.
func SignIn(ctx context.Context, cr Credentials, opts ...Option) (*Client, error) {
	cfg := newConfig(opts)
	server, err := checkServer(cr.Server)
	if err != nil {
		return nil, err
	}
	api := newAPI(server, cfg.http, cfg.userAgent)
	s, err := login(ctx, api, cr.Email, cr.SecretKey, cr.Password, cfg.deviceName, cr.TwoFactor)
	if err != nil {
		if errors.As(err, new(mfaRequired)) {
			return nil, newError(CodeAuth, "This account uses two-factor authentication: set Credentials.TwoFactor to a function that returns the code.")
		}
		return nil, signinFailure(err, server)
	}
	return start(ctx, server, "user", cfg, s, nil, api)
}

// ───────────────────────────── plumbing ─────────────────────────────

// call sends a request with the session; a service account's ended session is renewed once.
func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	if c.closed {
		return newError(CodeAuth, "This client was closed.")
	}
	err := c.api.call(ctx, *c.token.Load(), method, path, body, out)
	var ae *apiError
	if errors.As(err, &ae) && ae.status == 401 && c.relogin != nil {
		s, rerr := c.relogin(ctx)
		if rerr != nil {
			return rerr
		}
		c.token.Store(&s.token)
		if !bytes.Equal(s.keys.privateKey.publicKey, c.keys.privateKey.publicKey) {
			// new keys (the account was rotated from the admin console): open everything again
			c.keys, c.ring, c.cache, c.synced = s.keys, newKeyRing(s.keys), map[string]cachedItem{}, time.Time{}
		}
		err = c.api.call(ctx, s.token, method, path, body, out)
	}
	return toError(err, c.server)
}

func (c *Client) sync(ctx context.Context, full bool) error {
	path := "/api/sync"
	if !full && c.recs != nil && c.recs.serverTime != 0 {
		path += "?since=" + strconv.FormatInt(c.recs.serverTime, 10)
	}
	var r syncResponse
	if err := c.call(ctx, http.MethodGet, path, nil, &r); err != nil {
		return err
	}
	c.recs = mergeSync(c.recs, &r, full || c.recs == nil)
	c.data = applySync(c.ring, c.recs, c.cache)
	c.synced = time.Now()
	return nil
}

func (c *Client) fresh(ctx context.Context) (*dataset, error) {
	if c.closed {
		return nil, newError(CodeAuth, "This client was closed.")
	}
	if c.data == nil || time.Since(c.synced) > c.ttl {
		if err := c.sync(ctx, false); err != nil {
			return nil, err
		}
	}
	return c.data, nil
}

// Sync fetches what changed on the server since the last sync. Calls sync by themselves unless WithCacheTTL says
// otherwise.
func (c *Client) Sync(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sync(ctx, false)
}

// Close flushes item usage reports and ends the server session. The client can't be used afterwards.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.usage.flush()
	var err error
	if c.signOutOnClose {
		err = toError(c.api.call(ctx, *c.token.Load(), http.MethodPost, "/api/auth/signout", nil, nil), c.server)
	}
	c.closed = true
	c.data, c.recs, c.cache, c.keys, c.ring = nil, nil, nil, nil, nil
	return err
}

// Server is the address of the OpenPassword server.
func (c *Client) Server() string { return c.server }

// IsServiceAccount reports whether the client signed in with a service account token.
func (c *Client) IsServiceAccount() bool { return c.kind == "service" }

// User is the signed-in member.
func (c *Client) User() User {
	return User{ID: c.user.ID, AccountID: c.user.AccountID, Email: c.user.Email, Name: c.user.Name, Role: c.user.Role}
}

// Account is the account the member belongs to.
func (c *Client) Account() Account {
	return Account{ID: c.acct.ID, Name: c.acct.Name, Type: c.acct.Type}
}

// ───────────────────────────── vaults ─────────────────────────────

// Vaults lists the vaults this account can open: Personal first, then by name.
func (c *Client) Vaults(ctx context.Context) ([]Vault, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Vault, 0, len(d.vaults))
	for _, v := range d.vaults {
		out = append(out, *v)
	}
	return out, nil
}

// Vault returns a vault by name (case-insensitive) or id.
func (c *Client) Vault(ctx context.Context, vault string) (*Vault, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	v, err := d.findVault(vault)
	if err != nil {
		return nil, err
	}
	cp := *v
	return &cp, nil
}

// ───────────────────────────── items ─────────────────────────────

// ItemFilter narrows Items. Zero values don't filter.
type ItemFilter struct {
	// Vault is a vault name or id.
	Vault string
	// Categories such as "login" or "api-credential".
	Categories []string
	// Tags: items with any of these tags (nested tags included).
	Tags     []string
	Favorite bool
	// IncludeArchived and IncludeDeleted add archived items and items in Recently Deleted.
	IncludeArchived bool
	IncludeDeleted  bool
	// Templates lists item templates (starting points for new items) instead of items.
	Templates bool
	// Search matches part of the title, websites, tags and subtitle (case-insensitive).
	Search string
}

// ItemSummary is an item without its field values.
type ItemSummary struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Vault    NamedRef `json:"vault"`
	// State is StateActive, StateArchived or StateDeleted.
	State     string   `json:"state"`
	Favorite  bool     `json:"favorite"`
	Tags      []string `json:"tags"`
	Subtitle  string   `json:"subtitle"`
	URLs      []string `json:"urls"`
	Version   int      `json:"version"`
	CreatedAt Millis   `json:"createdAt"`
	UpdatedAt Millis   `json:"updatedAt"`
}

func itemHasTag(it *Item, path string) bool {
	return slices.ContainsFunc(it.Tags, func(t string) bool { return t == path || strings.HasPrefix(t, path+"/") })
}

func (d *dataset) summary(i *Item) ItemSummary {
	urls := []string{}
	for _, w := range i.Websites {
		if w.URL != "" {
			urls = append(urls, w.URL)
		}
	}
	return ItemSummary{
		ID: i.ID, Title: i.Title, Category: i.Category, Vault: NamedRef{ID: i.VaultID, Name: d.vaultName(i.VaultID)}, State: i.State(),
		Favorite: i.Favorite, Tags: append([]string{}, i.Tags...), Subtitle: itemSubtitle(i), URLs: urls, Version: i.Version,
		CreatedAt: i.CreatedAt, UpdatedAt: i.UpdatedAt,
	}
}

// Items lists item summaries (no field values), sorted by title. Archived and deleted items are left out unless
// the filter asks for them.
func (c *Client) Items(ctx context.Context, f ItemFilter) ([]ItemSummary, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	var vault *Vault
	if f.Vault != "" {
		if vault, err = d.findVault(f.Vault); err != nil {
			return nil, err
		}
	}
	var cats []string
	for _, x := range f.Categories {
		id, err := parseCategory(x)
		if err != nil {
			return nil, err
		}
		cats = append(cats, id)
	}
	search := jsLower(f.Search)
	var hits []*Item
	for _, i := range d.items {
		switch {
		case vault != nil && i.VaultID != vault.ID,
			i.trashed() && !f.IncludeDeleted,
			i.Template != f.Templates,
			i.archived() && !f.IncludeArchived,
			len(cats) > 0 && !slices.Contains(cats, i.Category),
			len(f.Tags) > 0 && !slices.ContainsFunc(f.Tags, func(t string) bool { return itemHasTag(i, t) }),
			f.Favorite && !i.Favorite:
			continue
		}
		if search != "" {
			var urls []string
			for _, w := range i.Websites {
				urls = append(urls, w.URL)
			}
			hay := i.Title + "\n" + strings.Join(urls, "\n") + "\n" + strings.Join(i.Tags, "\n") + "\n" + itemSubtitle(i)
			if !strings.Contains(jsLower(hay), search) {
				continue
			}
		}
		hits = append(hits, i)
	}
	sort.Slice(hits, func(a, b int) bool {
		if c := collate(hits[a].Title, hits[b].Title); c != 0 {
			return c < 0
		}
		return hits[a].ID < hits[b].ID
	})
	out := make([]ItemSummary, 0, len(hits))
	for _, i := range hits {
		out = append(out, d.summary(i))
	}
	return out, nil
}

func (c *Client) itemFor(d *dataset, item, vault string, includeTrashed bool) (*Item, error) {
	var v *Vault
	if vault != "" {
		var err error
		if v, err = d.findVault(vault); err != nil {
			return nil, err
		}
	}
	return d.findItem(item, itemQuery{vault: v, includeTrashed: includeTrashed})
}

// Item returns a decrypted item by id, title or website host ("github.com"); vault (a name or id) may be empty.
// An item asked for by id is returned even from Recently Deleted: check State.
func (c *Client) Item(ctx context.Context, item, vault string) (*Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	it, err := c.itemFor(d, item, vault, true)
	if err != nil {
		return nil, err
	}
	c.usage.record(it, "reveal", "")
	return it.clone(), nil
}

// ───────────────────────────── secrets ─────────────────────────────

func (c *Client) resolveDeps(d *dataset) resolveDeps {
	return resolveDeps{data: d, now: c.now, readFile: func(ctx context.Context, it *Item, f *Field) ([]byte, error) { return c.download(ctx, it, f) }}
}

func (c *Client) resolve(ctx context.Context, d *dataset, reference string) (*resolved, error) {
	ref, err := ParseRef(reference)
	if err != nil {
		return nil, err
	}
	r, err := resolveRef(ctx, c.resolveDeps(d), ref)
	if err != nil {
		return nil, err
	}
	if kind := usageField(r.field, ref.Attribute, ref.Field); kind != "" {
		c.usage.record(r.item, "fill", kind)
	}
	return r, nil
}

// Secret resolves a secret reference (opw://vault/item/[section/]field[?attribute=…]). File fields give their
// content as text (UTF-8).
func (c *Client) Secret(ctx context.Context, reference string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return "", err
	}
	r, err := c.resolve(ctx, d, reference)
	if err != nil {
		return "", err
	}
	if r.file {
		return decodeUTF8(r.bytes), nil
	}
	return r.text, nil
}

// SecretBytes resolves a secret reference like Secret, but file fields come back as they are.
func (c *Client) SecretBytes(ctx context.Context, reference string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	r, err := c.resolve(ctx, d, reference)
	if err != nil {
		return nil, err
	}
	if r.file {
		return r.bytes, nil
	}
	return []byte(r.text), nil
}

// Secrets resolves several references after one sync: the result has the same keys. It fails as a whole when one
// of them can't be resolved, with the key in the error.
func (c *Client) Secrets(ctx context.Context, references map[string]string) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(references))
	for k := range references {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys {
		r, err := c.resolve(ctx, d, references[k])
		if err != nil {
			var e *Error
			if errors.As(err, &e) {
				cp := *e
				cp.Message = k + ": " + e.Message
				return nil, &cp
			}
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		if r.file {
			out[k] = decodeUTF8(r.bytes)
		} else {
			out[k] = r.text
		}
	}
	return out, nil
}

// ───────────────────────────── environments ─────────────────────────────

// Environments lists environments with their variable names (no values); vault (a name or id) may be empty.
func (c *Client) Environments(ctx context.Context, vault string) ([]EnvironmentSummary, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	var v *Vault
	if vault != "" {
		if v, err = d.findVault(vault); err != nil {
			return nil, err
		}
	}
	out := []EnvironmentSummary{}
	for _, i := range d.listEnvironments(v) {
		out = append(out, d.environmentSummary(i))
	}
	return out, nil
}

// Environment returns an environment by name or id, with its values; vault (a name or id) may be empty.
func (c *Client) Environment(ctx context.Context, environment, vault string) (*Environment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	it, err := c.environmentFor(d, environment, vault)
	if err != nil {
		return nil, err
	}
	env, err := d.environment(it)
	if err != nil {
		return nil, err
	}
	c.usage.record(it, "fill", "other")
	return env, nil
}

// CreateEnvironment creates an environment. Its name must be free in the vault.
func (c *Client) CreateEnvironment(ctx context.Context, in NewEnvironment) (*Environment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := checkVariables(in.Variables); err != nil {
		return nil, err
	}
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	vault, err := d.defaultVault(in.Vault)
	if err != nil {
		return nil, err
	}
	if !vault.Can(PermCreateItems) {
		return nil, newError(CodeForbidden, "You can't add items to %q (needs \"Create items\").", vault.Name)
	}
	name := jsTrim(in.Name)
	if name == "" {
		return nil, newError(CodeInvalid, "The environment needs a name.")
	}
	if err := d.requireFreeName(vault, name, ""); err != nil {
		return nil, err
	}
	it := newItem(category("ENVIRONMENT"), vault.ID, c.user.ID)
	if err := setVariables(it, in.Variables, false); err != nil {
		return nil, err
	}
	it.Title, it.Notes, it.Tags = name, in.Notes, append([]string{}, in.Tags...)
	saved, err := c.put(ctx, it, 0)
	if err != nil {
		return nil, err
	}
	return c.data.ownEnvironment(saved), nil
}

// changeEnvironment applies edit to an environment. The previous version goes into its history; when it changed
// elsewhere at the same time, edit runs again on the newer version.
func (c *Client) changeEnvironment(ctx context.Context, environment, vault string, edit func(d *dataset, next *Item) error) (*Environment, error) {
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	target, err := c.environmentFor(d, environment, vault)
	if err != nil {
		return nil, err
	}
	saved, err := c.change(ctx, target.ID, func(cur *Item) (*Item, error) {
		// the result has every value: refuse before saving, not after
		if _, err := c.data.environment(cur); err != nil {
			return nil, err
		}
		next := cur.clone()
		if err := edit(c.data, next); err != nil {
			return nil, err
		}
		return withHistory(cur, next, c.user.ID)
	})
	if err != nil {
		return nil, err
	}
	return c.data.ownEnvironment(saved), nil
}

func (c *Client) environmentFor(d *dataset, environment, vault string) (*Item, error) {
	var v *Vault
	if vault != "" {
		var err error
		if v, err = d.findVault(vault); err != nil {
			return nil, err
		}
	}
	return d.findEnvironment(environment, v)
}

// RenameEnvironment gives an environment (name or id; vault may be empty) another name, which must be free in its
// vault.
func (c *Client) RenameEnvironment(ctx context.Context, environment, vault, newName string) (*Environment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	name := jsTrim(newName)
	if name == "" {
		return nil, newError(CodeInvalid, "The environment needs a name.")
	}
	return c.changeEnvironment(ctx, environment, vault, func(d *dataset, next *Item) error {
		v, err := d.findVault(next.VaultID)
		if err != nil {
			return err
		}
		next.Title = name
		return d.requireFreeName(v, name, next.ID)
	})
}

// SetVariables sets variables of an environment (name or id; vault may be empty). The others stay as they are.
func (c *Client) SetVariables(ctx context.Context, environment, vault string, variables ...VariableInput) (*Environment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeEnvironment(ctx, environment, vault, func(_ *dataset, next *Item) error { return setVariables(next, variables, false) })
}

// ReplaceVariables is SetVariables that also removes every variable not given.
func (c *Client) ReplaceVariables(ctx context.Context, environment, vault string, variables ...VariableInput) (*Environment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeEnvironment(ctx, environment, vault, func(_ *dataset, next *Item) error { return setVariables(next, variables, true) })
}

// UnsetVariables removes variables from an environment. All of them must exist, or nothing is changed.
func (c *Client) UnsetVariables(ctx context.Context, environment, vault string, names ...string) (*Environment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeEnvironment(ctx, environment, vault, func(_ *dataset, next *Item) error {
		have := environmentVariables(next)
		var missing []string
		for _, n := range names {
			if !slices.ContainsFunc(have, func(v Variable) bool { return v.Name == n }) {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			return newError(CodeNotFound, "%q has no variable %s.", next.Title, strings.Join(missing, ", "))
		}
		removeVariables(next, names)
		return nil
	})
}

// DeleteEnvironment moves an environment to Recently Deleted (the server deletes it for good after 30 days).
func (c *Client) DeleteEnvironment(ctx context.Context, environment, vault string) error {
	id, err := c.environmentID(ctx, environment, vault)
	if err != nil {
		return err
	}
	return c.DeleteItem(ctx, id, "")
}

// DeleteEnvironmentPermanently deletes an environment for good.
func (c *Client) DeleteEnvironmentPermanently(ctx context.Context, environment, vault string) error {
	id, err := c.environmentID(ctx, environment, vault)
	if err != nil {
		return err
	}
	return c.DeleteItemPermanently(ctx, id, "")
}

func (c *Client) environmentID(ctx context.Context, environment, vault string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return "", err
	}
	it, err := c.environmentFor(d, environment, vault)
	if err != nil {
		return "", err
	}
	return it.ID, nil
}

// ───────────────────────────── changing items ─────────────────────────────

func (c *Client) vaultKey(vaultID string) ([]byte, error) {
	if k, ok := c.ring.vaultKeys[vaultID]; ok {
		return k, nil
	}
	return nil, newError(CodeForbidden, "You don't have access to that vault.")
}

// put is client.ts put: checks the vault permissions the server will check, encrypts and saves.
func (c *Client) put(ctx context.Context, it *Item, baseVersion int) (*Item, error) {
	var prev *Item
	if baseVersion != 0 {
		prev = c.data.items[it.ID]
	}
	vault := c.data.vault(it.VaultID)
	for _, p := range permissionsForSave(prev, it) {
		if !vault.Can(p) {
			name := "that vault"
			if vault != nil {
				name = vault.Name
			}
			return nil, newError(CodeForbidden, "You don't have permission to do that in %q (needs %q).", name, p.label())
		}
	}
	key, err := c.vaultKey(it.VaultID)
	if err != nil {
		return nil, err
	}
	pt, err := it.payload()
	if err != nil {
		return nil, err
	}
	enc, err := encryptBytes(key, pt, it.ID)
	if err != nil {
		return nil, err
	}
	var trashedAt *Millis
	if it.trashed() {
		trashedAt = it.TrashedAt
	}
	body := putItemRequest{VaultID: it.VaultID, Enc: enc, State: it.recordState(), TrashedAt: trashedAt, BaseVersion: baseVersion, FileIDs: itemFileIDs(it)}
	var rec itemRecord
	if err := c.call(ctx, http.MethodPut, "/api/items/"+esc(it.ID), body, &rec); err != nil {
		return nil, err
	}
	if c.recs != nil {
		if rec.Deleted {
			delete(c.recs.items, rec.ID)
		} else {
			c.recs.items[rec.ID] = rec
		}
	}
	saved := it.clone()
	saved.Version = rec.Version
	c.data.items[saved.ID] = saved
	return saved, nil
}

// change is client.ts change: when the item changed elsewhere meanwhile, syncs and applies the change again
// (twice at most).
func (c *Client) change(ctx context.Context, id string, mutate func(cur *Item) (*Item, error)) (*Item, error) {
	for attempt := 0; ; attempt++ {
		cur := c.data.items[id]
		if cur == nil {
			return nil, newError(CodeNotFound, "That item no longer exists.")
		}
		next, err := mutate(cur.clone())
		if err == nil {
			var saved *Item
			if saved, err = c.put(ctx, next, cur.Version); err == nil {
				return saved, nil
			}
		}
		var e *Error
		if errors.As(err, &e) && e.Code == CodeConflict && e.Status == http.StatusConflict && attempt < 2 {
			if err := c.sync(ctx, false); err != nil {
				return nil, err
			}
			continue
		}
		return nil, err
	}
}

const maxFile = 50 << 20

func (c *Client) upload(ctx context.Context, vaultID string, f *FileInput) (*FileRef, error) {
	switch {
	case jsTrim(f.Name) == "":
		return nil, newError(CodeInvalid, "Give the file a name.")
	case len(f.Data) == 0:
		return nil, newError(CodeInvalid, "The file is empty.")
	case len(f.Data) > maxFile:
		return nil, newError(CodeInvalid, "Files can be up to 50 MB.")
	}
	key, err := c.vaultKey(vaultID)
	if err != nil {
		return nil, err
	}
	enc, err := encryptFile(key, f.Data)
	if err != nil {
		return nil, err
	}
	var r struct {
		ID string `json:"id"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/files?vaultId="+url.QueryEscape(vaultID), enc, &r); err != nil {
		return nil, err
	}
	mime := f.Mime
	if mime == "" {
		mime = mimeOf(f.Name)
	}
	return &FileRef{FileID: r.ID, Name: f.Name, Size: int64(len(f.Data)), Mime: mime, SHA256: fileDigest(f.Data)}, nil
}

func (c *Client) download(ctx context.Context, it *Item, f *Field) ([]byte, error) {
	if f.File == nil {
		return nil, newError(CodeNotFound, "%q has no file attached.", f.Label)
	}
	var enc []byte
	if err := c.call(ctx, http.MethodGet, "/api/files/"+esc(f.File.FileID), nil, &enc); err != nil {
		return nil, err
	}
	key, err := c.vaultKey(it.VaultID)
	if err != nil {
		return nil, err
	}
	out, err := decryptFile(key, enc, f.File.SHA256)
	if err != nil {
		return nil, &Error{Code: CodeError, Message: errIntegrity.Error() + ". Nothing was opened.", Err: err}
	}
	return out, nil
}

func (c *Client) applyFields(ctx context.Context, d *dataset, it *Item, fields []FieldInput, removals []string) error {
	list, err := buildAssignments(it, fields, removals)
	if err != nil {
		return err
	}
	return applyAssignments(it, list, applyHooks{
		upload: func(f *FileInput) (*FileRef, error) { return c.upload(ctx, it.VaultID, f) },
		resolve: func(q string) (*Item, error) {
			return d.findItem(q, itemQuery{})
		},
	})
}

// CreateItem creates an item, encrypted with its vault's key.
func (c *Client) CreateItem(ctx context.Context, in NewItem) (*Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	vault, err := d.defaultVault(in.Vault)
	if err != nil {
		return nil, err
	}
	if !vault.Can(PermCreateItems) {
		return nil, newError(CodeForbidden, "You can't add items to %q (needs \"Create items\").", vault.Name)
	}
	catName := in.Category
	if catName == "" {
		catName = "login"
	}
	catID, err := parseCategory(catName)
	if err != nil {
		return nil, err
	}
	it := newItem(category(catID), vault.ID, c.user.ID)
	it.Title = in.Title
	if len(in.URLs) > 0 {
		it.Websites = nil
		for _, u := range in.URLs {
			it.Websites = append(it.Websites, newWebsite(u))
		}
	}
	it.Tags = append([]string{}, in.Tags...)
	it.Notes = in.Notes
	it.Favorite = in.Favorite
	if err := c.applyFields(ctx, d, it, in.Fields, nil); err != nil {
		return nil, err
	}
	tidy(it)
	it.CreatedAt = now()
	it.UpdatedAt = it.CreatedAt
	saved, err := c.put(ctx, it, 0)
	if err != nil {
		return nil, err
	}
	return saved.clone(), nil
}

func (c *Client) update(ctx context.Context, item, vault string, edit func(d *dataset, next *Item) error) (*Item, error) {
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	target, err := c.itemFor(d, item, vault, false)
	if err != nil {
		return nil, err
	}
	saved, err := c.change(ctx, target.ID, func(cur *Item) (*Item, error) {
		next := cur.clone()
		if err := edit(c.data, next); err != nil {
			return nil, err
		}
		if next.ID != cur.ID || next.VaultID != cur.VaultID {
			return nil, newError(CodeInvalid, "An update can't change an item's id or vault.")
		}
		tidy(next)
		next.UpdatedBy = c.user.ID
		return withHistory(cur, next, c.user.ID)
	})
	if err != nil {
		return nil, err
	}
	return saved.clone(), nil
}

// UpdateItem changes an item (by id, title or website host; vault may be empty). The previous version goes into the
// item's history, as in the apps.
func (c *Client) UpdateItem(ctx context.Context, item, vault string, p ItemPatch) (*Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.update(ctx, item, vault, func(d *dataset, next *Item) error {
		if p.Title != nil {
			next.Title = *p.Title
		}
		if p.URLs != nil {
			next.Websites = []Website{}
			for _, u := range *p.URLs {
				next.Websites = append(next.Websites, newWebsite(u))
			}
		}
		if p.Tags != nil {
			next.Tags = append([]string{}, (*p.Tags)...)
		}
		if p.Notes != nil {
			next.Notes = *p.Notes
		}
		if p.Favorite != nil {
			next.Favorite = *p.Favorite
		}
		return c.applyFields(ctx, d, next, p.Fields, p.RemoveFields)
	})
}

// EditItem changes an item with a function that gets a copy of it to change (not its id or vault). As with
// UpdateItem, the previous version goes into the item's history. fn may run more than once when the item changes
// elsewhere at the same time.
func (c *Client) EditItem(ctx context.Context, item, vault string, fn func(*Item) error) (*Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.update(ctx, item, vault, func(_ *dataset, next *Item) error { return fn(next) })
}

func (c *Client) setState(ctx context.Context, item, vault string, includeTrashed bool, apply func(it *Item, t Millis)) (*Item, error) {
	d, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	target, err := c.itemFor(d, item, vault, includeTrashed)
	if err != nil {
		return nil, err
	}
	t := now()
	saved, err := c.change(ctx, target.ID, func(cur *Item) (*Item, error) {
		apply(cur, t)
		return cur, nil
	})
	if err != nil {
		return nil, err
	}
	return saved.clone(), nil
}

// DeleteItem moves an item to Recently Deleted (the server deletes it for good after 30 days).
func (c *Client) DeleteItem(ctx context.Context, item, vault string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.setState(ctx, item, vault, false, func(it *Item, t Millis) { it.TrashedAt = &t })
	return err
}

// ArchiveItem moves an item to the Archive.
func (c *Client) ArchiveItem(ctx context.Context, item, vault string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.setState(ctx, item, vault, false, func(it *Item, t Millis) { it.ArchivedAt, it.TrashedAt = &t, nil })
	return err
}

// RestoreItem brings an archived or deleted item back.
func (c *Client) RestoreItem(ctx context.Context, item, vault string) (*Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.setState(ctx, item, vault, true, func(it *Item, _ Millis) { it.ArchivedAt, it.TrashedAt = nil, nil })
}

// DeleteItemPermanently deletes an item and its attachments for good.
func (c *Client) DeleteItemPermanently(ctx context.Context, item, vault string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.fresh(ctx)
	if err != nil {
		return err
	}
	it, err := c.itemFor(d, item, vault, true)
	if err != nil {
		return err
	}
	files := itemFileIDs(it)
	if err := c.call(ctx, http.MethodDelete, "/api/items/"+esc(it.ID), nil, nil); err != nil {
		return err
	}
	for _, id := range files {
		_ = c.call(ctx, http.MethodDelete, "/api/files/"+esc(id), nil, nil)
	}
	delete(c.data.items, it.ID)
	if c.recs != nil {
		delete(c.recs.items, it.ID)
	}
	return nil
}
