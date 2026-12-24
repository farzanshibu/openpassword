package native

// packages/core/src/totp.ts: one-time passwords (RFC 6238) from an otpauth://totp/ URI or a bare base32 secret.

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"math"
	"strconv"
	"strings"
	"time"
)

type otpParams struct {
	secret    string // base32
	algorithm string // SHA-1, SHA-256, SHA-512
	digits    int
	period    float64
	steam     bool // Steam Guard: five characters of Steam's own alphabet
}

const steamAlphabet = "23456789BCDFGHJKMNPQRTVWXY"

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// fromBase32 is encoding.ts fromBase32: spaces, dashes and padding are ignored.
func fromBase32(input string) ([]byte, error) {
	s, ok := upperForBase32(input)
	if !ok {
		return nil, errors.New("invalid base32 character")
	}
	var out []byte
	bits, value := 0, 0
	for _, ch := range s {
		if jsIsSpace(ch) || ch == '=' || ch == '-' {
			continue
		}
		idx := strings.IndexRune(base32Alphabet, ch)
		if idx < 0 {
			return nil, errors.New("invalid base32 character")
		}
		value = (value<<5 | idx) & 0xffff
		bits += 5
		if bits >= 8 {
			out = append(out, byte(value>>(bits-8)))
			bits -= 8
		}
	}
	return out, nil
}

func removeSpaces(s string, also ...rune) string {
	return strings.Map(func(r rune) rune {
		if jsIsSpace(r) {
			return -1
		}
		for _, a := range also {
			if r == a {
				return -1
			}
		}
		return r
	}, s)
}

// parseOTP is totp.ts parseOtp; nil when the input isn't a TOTP URI or secret.
func parseOTP(input string) *otpParams {
	raw := jsTrim(input)
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(jsLower(raw), "steam://") {
		rest := raw[len("steam://"):]
		if strings.Contains(rest, "://") {
			return nil
		}
		p := parseOTP(strings.TrimSuffix(rest, "/"))
		if p != nil {
			p.digits, p.steam = 5, true
		}
		return p
	}
	if strings.HasPrefix(jsLower(raw), "otpauth://") {
		// the URL parser drops tabs and newlines; the scheme, host and query are what's needed
		raw = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(raw)
		rest := raw[len("otpauth://"):]
		if i := strings.IndexByte(rest, '#'); i >= 0 {
			rest = rest[:i]
		}
		query := ""
		if i := strings.IndexByte(rest, '?'); i >= 0 {
			rest, query = rest[:i], rest[i+1:]
		}
		host, path := rest, ""
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			host, path = rest[:i], rest[i+1:]
		}
		if at := strings.LastIndexByte(host, '@'); at >= 0 {
			host = host[at+1:]
		}
		if jsLower(host) != "totp" {
			return nil
		}
		_, get := formParams(query)
		secret, _ := get("secret")
		if secret == "" {
			return nil
		}
		alg, _ := get("algorithm")
		if alg == "" {
			alg = "SHA1"
		}
		alg, _ = upperForBase32(alg)
		alg = strings.Replace(alg, "-", "", 1)
		label, ok := decodeURIComponent(path)
		if !ok {
			return nil
		}
		if _, err := fromBase32(secret); err != nil {
			return nil
		}
		up, _ := upperForBase32(secret)
		p := &otpParams{secret: removeSpaces(up), algorithm: "SHA-1", digits: 6, period: 30}
		switch alg {
		case "SHA256":
			p.algorithm = "SHA-256"
		case "SHA512":
			p.algorithm = "SHA-512"
		}
		if d, _ := get("digits"); d != "" {
			if n := jsNumber(d); n != 0 && !math.IsNaN(n) {
				p.digits = int(n)
			}
		}
		if s, _ := get("period"); s != "" {
			if n := jsNumber(s); n != 0 && !math.IsNaN(n) {
				p.period = n
			}
		}
		issuer, _ := get("issuer")
		if issuer == "" {
			if i := strings.IndexByte(label, ':'); i >= 0 {
				issuer = label[:i]
			}
		}
		encoder, _ := get("encoder")
		if jsLower(encoder) == "steam" || jsLower(issuer) == "steam" {
			p.digits, p.steam = 5, true
		}
		return p
	}
	up, ok := upperForBase32(raw)
	if !ok {
		return nil
	}
	secret := removeSpaces(up, '-')
	if b, err := fromBase32(secret); err != nil || len(b) < 5 {
		return nil
	}
	return &otpParams{secret: secret, algorithm: "SHA-1", digits: 6, period: 30}
}

// totpCode is totp.ts totp: the code at a time, and the seconds it stays valid.
func totpCode(p *otpParams, at time.Time) (code string, remaining int, err error) {
	if p.digits < 1 || p.digits > 10 || p.period <= 0 || math.IsInf(p.period, 0) {
		return "", 0, errors.New("unsupported one-time password settings")
	}
	key, err := fromBase32(p.secret)
	if err != nil {
		return "", 0, err
	}
	ms := float64(at.UnixMilli())
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(math.Floor(ms/1000/p.period)))
	var h func() hash.Hash
	switch p.algorithm {
	case "SHA-256":
		h = sha256.New
	case "SHA-512":
		h = sha512.New
	default:
		h = sha1.New
	}
	if len(key) == 0 {
		return "", 0, errors.New("empty one-time password secret")
	}
	m := hmac.New(h, key)
	m.Write(msg[:])
	mac := m.Sum(nil)
	off := mac[len(mac)-1] & 0x0f
	bin := binary.BigEndian.Uint32(mac[off:off+4]) & 0x7fffffff
	remaining = int(p.period - math.Mod(math.Floor(ms/1000), p.period))
	if p.steam {
		var out [5]byte
		for i := range out {
			out[i] = steamAlphabet[bin%uint32(len(steamAlphabet))]
			bin /= uint32(len(steamAlphabet))
		}
		return string(out[:]), remaining, nil
	}
	code = strconv.FormatUint(uint64(bin)%uint64(math.Pow10(p.digits)), 10)
	for len(code) < p.digits {
		code = "0" + code
	}
	return code, remaining, nil
}
