package native

import (
	"errors"
	"fmt"
)

// Error codes, the same as the TypeScript SDK's (packages/sdk/src/errors.ts).
const (
	// CodeInvalid: bad input, such as a malformed secret reference or field.
	CodeInvalid = "invalid"
	// CodeNotFound: no such vault, item, field or file.
	CodeNotFound = "not_found"
	// CodeAmbiguous: a name matches more than one vault or item (use the id).
	CodeAmbiguous = "ambiguous"
	// CodeAuth: not signed in, the token was rejected, wrong credentials or two-factor code, session ended.
	CodeAuth = "auth"
	// CodeOffline: the server can't be reached (nothing was saved).
	CodeOffline = "offline"
	// CodeForbidden: not allowed, by the vault's permissions or an account policy.
	CodeForbidden = "forbidden"
	// CodeConflict: the item changed elsewhere and the change couldn't be applied again.
	CodeConflict = "conflict"
	// CodeError: anything else.
	CodeError = "error"
)

// Error is what this package returns on purpose. It never contains secret values.
type Error struct {
	Code    string
	Message string
	// Hint says what to do about it, when there's something useful to say.
	Hint string
	// Status is the HTTP status, for answers from the server.
	Status int
	// ServerCode is the server's own error code, when it sent one.
	ServerCode string
	Err        error
}

func (e *Error) Error() string {
	s := "openpassword: " + e.Message
	if e.Hint != "" {
		s += " (" + e.Hint + ")"
	}
	return s
}

func (e *Error) Unwrap() error { return e.Err }

func newError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func (e *Error) withHint(h string) *Error {
	e.Hint = h
	return e
}

// ErrorCode returns the Code of an *Error in err's chain, or "" when there is none.
func ErrorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// IsNotFound reports that the vault, item, field or file doesn't exist (or this account can't open it).
func IsNotFound(err error) bool { return ErrorCode(err) == CodeNotFound }

// IsAmbiguous reports a name that matches several vaults or items.
func IsAmbiguous(err error) bool { return ErrorCode(err) == CodeAmbiguous }

// IsForbidden reports something the vault's permissions or an account policy don't allow.
func IsForbidden(err error) bool { return ErrorCode(err) == CodeForbidden }

// IsUnauthorized reports a failed sign-in or a session that ended.
func IsUnauthorized(err error) bool { return ErrorCode(err) == CodeAuth }

// IsConflict reports an item that kept changing elsewhere while it was being saved.
func IsConflict(err error) bool { return ErrorCode(err) == CodeConflict }

// IsOffline reports that the server couldn't be reached.
func IsOffline(err error) bool { return ErrorCode(err) == CodeOffline }
