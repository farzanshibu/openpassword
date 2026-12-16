package native

// The symmetric half of packages/core/src/crypto.ts: base64 as the browsers do it, AES-256-GCM blobs, the two-secret
// key derivation (account password + Secret Key), keysets and file attachments.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// KDFIterations is the PBKDF2 iteration count of new accounts (the server says which one an account uses).
const KDFIterations = 650_000

// ───────────────────────────── base64 ─────────────────────────────

// toB64 is btoa: standard alphabet, padded.
func toB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// toB64URL is the url-safe alphabet without padding.
func toB64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fromB64 is encoding.ts fromB64: either alphabet, padded or not, whitespace ignored (atob's forgiving decoding).
func fromB64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch {
		case jsIsSpace(r):
			return -1
		case r == '-':
			return '+'
		case r == '_':
			return '/'
		}
		return r
	}, s)
	if len(s)%4 == 0 {
		s = strings.TrimSuffix(s, "=")
		s = strings.TrimSuffix(s, "=")
	}
	if len(s)%4 == 1 || strings.Contains(s, "=") {
		return nil, errors.New("invalid base64")
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// ───────────────────────────── AES-256-GCM ─────────────────────────────

// encBlob is crypto.ts EncBlob: base64 nonce and ciphertext+tag.
type encBlob struct {
	IV string `json:"iv"`
	CT string `json:"ct"`
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand doesn't fail
	}
	return b
}

func newGCM(key []byte) (cipher.AEAD, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, errors.New("invalid AES key")
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

// aadBytes: an empty AAD is the same as none, as in WebCrypto.
func aadBytes(aad string) []byte {
	if aad == "" {
		return nil
	}
	return []byte(aad)
}

func encryptBytesIV(key, iv, data []byte, aad string) (encBlob, error) {
	g, err := newGCM(key)
	if err != nil {
		return encBlob{}, err
	}
	if len(iv) != g.NonceSize() {
		return encBlob{}, errors.New("invalid nonce")
	}
	return encBlob{IV: toB64(iv), CT: toB64(g.Seal(nil, iv, data, aadBytes(aad)))}, nil
}

func encryptBytes(key, data []byte, aad string) (encBlob, error) {
	return encryptBytesIV(key, randomBytes(12), data, aad)
}

// errDecrypt hides why a decryption failed: wrong key, changed bytes or a different purpose look the same.
var errDecrypt = errors.New("decryption failed")

func decryptBytes(key []byte, b encBlob, aad string) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	iv, err1 := fromB64(b.IV)
	ct, err2 := fromB64(b.CT)
	if err1 != nil || err2 != nil || len(iv) != g.NonceSize() {
		return nil, errDecrypt
	}
	out, err := g.Open(nil, iv, ct, aadBytes(aad))
	if err != nil {
		return nil, errDecrypt
	}
	return out, nil
}

func encryptJSON(key []byte, v any, aad string) (encBlob, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return encBlob{}, err
	}
	return encryptBytes(key, b, aad)
}

func decryptJSON(key []byte, b encBlob, aad string, v any) error {
	pt, err := decryptBytes(key, b, aad)
	if err != nil {
		return err
	}
	return json.Unmarshal(pt, v)
}

// ───────────────────────────── account keys (2SKD) ─────────────────────────────

func hkdf32(ikm, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, salt, info, 32)
	if err != nil {
		panic(err) // only for lengths HKDF-SHA256 can't give
	}
	return k
}

// derivedKeys is crypto.ts DerivedKeys.
type derivedKeys struct {
	// encKey wraps the account's symmetric key. It never leaves this process.
	encKey []byte
	// authKey (base64) is the SRP secret x. It is never sent either; the server only has g^x mod N.
	authKey string
}

// deriveKeys is crypto.ts deriveKeys:
//
//	salt = HKDF(ikm = account salt, salt = email, "OPW-PBKDF2-SALT")
//	MUK  = PBKDF2-SHA256(NFKD(password), salt, iterations) XOR HKDF(ikm = Secret Key, salt = email, "OPW-SECRET-KEY")
//	encKey = HKDF(MUK, "OPW-ENC"), authKey = HKDF(MUK, "OPW-AUTH")
func deriveKeys(password, secretKey, email, saltB64 string, iterations int) (derivedKeys, error) {
	if iterations < 1 {
		return derivedKeys{}, errors.New("invalid key derivation iterations")
	}
	accountSalt, err := fromB64(saltB64)
	if err != nil {
		return derivedKeys{}, errors.New("invalid key derivation salt")
	}
	em := []byte(jsLower(jsTrim(email)))
	salt := hkdf32(accountSalt, em, "OPW-PBKDF2-SALT")
	pw, err := pbkdf2.Key(sha256.New, normalizePassword(password), salt, iterations, 32)
	if err != nil {
		return derivedKeys{}, err
	}
	sk := hkdf32([]byte(normalizeSecretKey(secretKey)), em, "OPW-SECRET-KEY")
	muk := make([]byte, 32)
	for i := range muk {
		muk[i] = pw[i] ^ sk[i]
	}
	return derivedKeys{encKey: hkdf32(muk, nil, "OPW-ENC"), authKey: toB64(hkdf32(muk, nil, "OPW-AUTH"))}, nil
}

// ───────────────────────────── keysets ─────────────────────────────

// publicKeyJWK is kem.ts PublicKeyJwk: {kty: "AKP", alg: "X-Wing", pub: base64url}.
type publicKeyJWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`
}

// publicKeyBytes is kem.ts publicKeyBytes: the raw key, or an error unless it is an X-Wing public key.
func publicKeyBytes(j publicKeyJWK) ([]byte, error) {
	bad := errors.New("not an X-Wing public key")
	if j.Kty != "AKP" || j.Alg != "X-Wing" || len(j.Pub) != (xwingPublicKeySize*4+2)/3 {
		return nil, bad
	}
	for _, c := range j.Pub {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, bad
		}
	}
	raw, err := fromB64(j.Pub)
	if err != nil || len(raw) != xwingPublicKeySize {
		return nil, bad
	}
	return raw, nil
}

// keyset is crypto.ts Keyset: what the server stores of an account's keys.
type keyset struct {
	PublicKey     publicKeyJWK `json:"publicKey"`
	EncPrivateKey encBlob      `json:"encPrivateKey"`
	EncSymKey     encBlob      `json:"encSymKey"`
}

// unlockedKeys is crypto.ts UnlockedKeyset.
type unlockedKeys struct {
	symKey     []byte
	privateKey *xwingPrivateKey
}

// unlockKeyset is crypto.ts unlockKeyset.
func unlockKeyset(encKey []byte, ks keyset) (*unlockedKeys, error) {
	sym, err := decryptBytes(encKey, ks.EncSymKey, "OPW-SYM-KEY")
	if err != nil {
		return nil, err
	}
	return unlockKeysetWithSymKey(sym, ks)
}

func unlockKeysetWithSymKey(sym []byte, ks keyset) (*unlockedKeys, error) {
	seed, err := decryptBytes(sym, ks.EncPrivateKey, "OPW-PRIVATE-KEY")
	if err != nil {
		return nil, err
	}
	priv, err := newXWingPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	// the public key others wrap to must be the one that belongs to our private key, whatever the server says
	pub, err := publicKeyBytes(ks.PublicKey)
	if err != nil || !bytes.Equal(pub, priv.publicKey) {
		return nil, errors.New("the account's public key doesn't match its private key")
	}
	return &unlockedKeys{symKey: sym, privateKey: priv}, nil
}

// unwrapVaultKey is crypto.ts unwrapVaultKey (also used for group keys).
func unwrapVaultKey(wrapped string, priv *xwingPrivateKey) ([]byte, error) {
	raw, err := kemUnwrap(wrapped, priv, "key")
	if err != nil {
		return nil, err
	}
	if _, err := newGCM(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ───────────────────────────── file attachments ─────────────────────────────

// errIntegrity: what the server sent isn't the file that was attached.
var errIntegrity = errors.New("this file failed its integrity check: what the server sent isn't the file that was attached")

func fileDigest(data []byte) string {
	d := sha256.Sum256(data)
	return toB64(d[:])
}

func fileAAD(digest string) string { return "OPW-FILE-v1:" + digest }

// encryptFile is crypto.ts encryptFile: nonce (12) ‖ AES-GCM(data) with the file's digest as associated data.
func encryptFile(key, data []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	iv := randomBytes(12)
	return g.Seal(iv, iv, data, []byte(fileAAD(fileDigest(data)))), nil
}

// decryptFile is crypto.ts decryptFile: nothing is returned unless the digest in the item matches.
func decryptFile(key, data []byte, sha string) ([]byte, error) {
	if sha == "" || len(data) < 12 {
		return nil, errIntegrity
	}
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out, err := g.Open(nil, data[:12], data[12:], []byte(fileAAD(sha)))
	if err != nil || fileDigest(out) != sha {
		return nil, errIntegrity
	}
	return out, nil
}

// ───────────────────────────── ids ─────────────────────────────

// newID is crypto.ts newId: 26 characters of a-z2-7.
func newID() string {
	const a = "abcdefghijklmnopqrstuvwxyz234567"
	b := randomBytes(26)
	for i := range b {
		b[i] = a[b[i]&31]
	}
	return string(b)
}

func wrapErr(what string, err error) error { return fmt.Errorf("%s: %w", what, err) }
