package native

// The server's API, as packages/core/src/api.ts calls it. Everything sent and received here is ciphertext,
// wrapped keys, SRP values or metadata; plaintext never leaves this process.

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
	"strconv"
	"strings"
	"time"
)

const (
	maxResponse    = 512 << 20
	defaultTimeout = 15 * time.Second
	totalTimeout   = 5 * time.Minute
)

type apiClient struct {
	base      string
	http      *http.Client
	userAgent string
}

// apiError is an answer other than success (core's ApiError).
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return fmt.Sprintf("HTTP %d %s: %s", e.status, e.code, e.message) }

func newAPI(server string, h *http.Client, userAgent string) *apiClient {
	if h == nil {
		timeout := defaultTimeout
		if ms, err := strconv.Atoi(os.Getenv("OPENPASSWORD_TIMEOUT_MS")); err == nil && ms > 0 {
			timeout = time.Duration(ms) * time.Millisecond
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = timeout
		h = &http.Client{Transport: tr, Timeout: totalTimeout}
	} else {
		cp := *h
		h = &cp
	}
	// a redirect would take the session token somewhere else; the address in the token or config is the one to use
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &apiClient{base: strings.TrimRight(server, "/"), http: h, userAgent: userAgent}
}

// call sends a request. body is JSON (or raw bytes when it is a []byte); out is decoded from JSON, or set when it
// is a *[]byte and the answer is binary.
func (a *apiClient) call(ctx context.Context, token, method, path string, body, out any) error {
	var rd io.Reader
	contentType := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rd, contentType = bytes.NewReader(b), "application/octet-stream"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd, contentType = bytes.NewReader(j), "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("x-opw-client", "1")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", a.userAgent)
	res, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponse {
		return errors.New("the response is too large")
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var eb struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(data, &eb)
		e := &apiError{status: res.StatusCode, code: eb.Code, message: eb.Error}
		if e.code == "" {
			e.code = "error"
		}
		if e.message == "" {
			e.message = http.StatusText(res.StatusCode)
			if loc := res.Header.Get("Location"); res.StatusCode >= 300 && res.StatusCode < 400 && loc != "" {
				e.message = fmt.Sprintf("the server redirects to %s: use that address", loc)
			}
		}
		return e
	}
	if out == nil {
		return nil
	}
	ct := res.Header.Get("Content-Type")
	if p, ok := out.(*[]byte); ok && strings.Contains(ct, "application/octet-stream") {
		*p = data
		return nil
	}
	if !strings.Contains(ct, "application/json") {
		return fmt.Errorf("%s %s: the server didn't answer with JSON", method, path)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: the response isn't the expected JSON", method, path)
	}
	return nil
}

// toError is net.ts toOpenPasswordError: API and network errors as *Error (never with secrets in them).
func toError(err error, server string) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	var ae *apiError
	if errors.As(err, &ae) {
		o := &Error{Status: ae.status, ServerCode: ae.code, Message: ae.message, Err: err}
		switch {
		case ae.status == 502 || ae.status == 503 || ae.status == 504:
			return &Error{Code: CodeOffline, Message: fmt.Sprintf("Can't reach the server at %s (%d %s).", server, ae.status, ae.message),
				Hint: "Check the address and your connection, then try again.", Status: ae.status, ServerCode: ae.code, Err: err}
		case ae.status == 401:
			o.Code = CodeAuth
		case ae.status == 403:
			o.Code = CodeForbidden
		case ae.status == 404:
			o.Code = CodeNotFound
		case ae.status == 409 || ae.status == 410:
			o.Code = CodeConflict
		case ae.status == 400 || ae.status == 413 || ae.status == 422:
			o.Code = CodeInvalid
		default:
			o.Code = CodeError
		}
		return o
	}
	var ne net.Error
	var ue *url.Error
	if errors.As(err, &ne) || errors.As(err, &ue) || errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: CodeOffline, Message: fmt.Sprintf("Can't reach the server at %s.", server), Hint: "Check the address and your connection, then try again.", Err: err}
	}
	return &Error{Code: CodeError, Message: err.Error(), Err: err}
}

// ───────────────────────────── shapes ─────────────────────────────

type userInfo struct {
	ID        string `json:"id"`
	AccountID string `json:"accountId"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	State     string `json:"state"`
}

type accountInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Domain string `json:"domain"`
}

type sessionInfo struct {
	Token   string      `json:"token"`
	User    userInfo    `json:"user"`
	Account accountInfo `json:"account"`
	Keyset  keyset      `json:"keyset"`
}

type srpStartResponse struct {
	HandshakeID        string `json:"handshakeId"`
	Salt               string `json:"salt"`
	Iterations         int    `json:"iterations"`
	B                  string `json:"B"`
	AuthMethod         string `json:"authMethod"`
	CredentialsChanged *struct {
		Kind string `json:"kind"`
	} `json:"credentialsChanged"`
}

type srpVerifyResponse struct {
	sessionInfo
	M2          string `json:"M2"`
	MfaRequired bool   `json:"mfaRequired"`
	MfaToken    string `json:"mfaToken"`
}

type vaultRecord struct {
	ID          string  `json:"id"`
	Type        string  `json:"type"`
	EncAttrs    encBlob `json:"encAttrs"`
	EncVaultKey string  `json:"encVaultKey"`
	Permission  string  `json:"permission"`
	Permissions *int    `json:"permissions"`
	MemberCount int     `json:"memberCount"`
	CreatedAt   Millis  `json:"createdAt"`
	UpdatedAt   Millis  `json:"updatedAt"`
	TravelSafe  bool    `json:"travelSafe"`
	Via         *struct {
		GroupID            string  `json:"groupId"`
		EncGroupKey        string  `json:"encGroupKey"`
		GroupEncPrivateKey encBlob `json:"groupEncPrivateKey"`
	} `json:"via"`
}

type itemRecord struct {
	ID        string  `json:"id"`
	VaultID   string  `json:"vaultId"`
	Enc       encBlob `json:"enc"`
	State     string  `json:"state"`
	Version   int     `json:"version"`
	UpdatedAt Millis  `json:"updatedAt"`
	Deleted   bool    `json:"deleted"`
}

type syncResponse struct {
	ServerTime int64         `json:"serverTime"`
	Vaults     []vaultRecord `json:"vaults"`
	Items      []itemRecord  `json:"items"`
	TravelMode bool          `json:"travelMode"`
}

type putItemRequest struct {
	VaultID     string   `json:"vaultId"`
	Enc         encBlob  `json:"enc"`
	State       string   `json:"state"`
	TrashedAt   *Millis  `json:"trashedAt"`
	BaseVersion int      `json:"baseVersion"`
	FileIDs     []string `json:"fileIds"`
}

type usageEvent struct {
	ItemID  string `json:"itemId"`
	VaultID string `json:"vaultId"`
	Action  string `json:"action"`
	Field   string `json:"field,omitempty"`
	At      int64  `json:"at"`
}

func esc(s string) string { return url.PathEscape(s) }
