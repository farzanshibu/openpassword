package native

// packages/core/src/ssh.ts inspectSshKey: the public half of an OpenSSH private key (encrypted keys too).

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

type sshKeyInfo struct {
	keyType     string
	publicKey   string // authorized_keys line
	fingerprint string // SHA256:…
	encrypted   bool
}

var (
	opensshPEM = regexp.MustCompile(`-----BEGIN OPENSSH PRIVATE KEY-----((?s:.+?))-----END OPENSSH PRIVATE KEY-----`)
	otherPEM   = regexp.MustCompile(`BEGIN (RSA|EC|DSA)? ?PRIVATE KEY`)
	otherKind  = regexp.MustCompile(`BEGIN (RSA|EC|DSA)`)
)

type sshReader struct{ b []byte }

func (r *sshReader) bytes() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(len(r.b)-4) < uint64(n) {
		return nil, false
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v, true
}

func inspectSSHKey(text string) *sshKeyInfo {
	m := opensshPEM.FindStringSubmatch(text)
	if m == nil {
		if otherPEM.MatchString(text) {
			kind := "PKCS#8"
			if k := otherKind.FindStringSubmatch(text); k != nil {
				kind = k[1]
			}
			return &sshKeyInfo{keyType: kind, encrypted: strings.Contains(text, "ENCRYPTED")}
		}
		return nil
	}
	raw, err := fromB64(m[1])
	const magic = "openssh-key-v1\x00"
	if err != nil || !strings.HasPrefix(string(raw), magic) {
		return nil
	}
	r := &sshReader{raw[len(magic):]}
	cipherName, ok1 := r.bytes()
	_, ok2 := r.bytes() // kdf
	_, ok3 := r.bytes() // kdf options
	if !ok1 || !ok2 || !ok3 || len(r.b) < 4 {
		return nil
	}
	r.b = r.b[4:] // number of keys
	pub, ok := r.bytes()
	if !ok {
		return nil
	}
	pr := &sshReader{pub}
	t, ok := pr.bytes()
	if !ok {
		return nil
	}
	typ := string(t)
	keyType := typ
	switch {
	case typ == "ssh-ed25519":
		keyType = "Ed25519"
	case typ == "ssh-rsa":
		if _, ok := pr.bytes(); !ok { // e
			return nil
		}
		n, ok := pr.bytes()
		if !ok || len(n) == 0 {
			return nil
		}
		bits := len(n) * 8
		if n[0] == 0 {
			bits -= 8
		}
		keyType = fmt.Sprintf("RSA %d-bit", bits)
	case strings.HasPrefix(typ, "ecdsa-sha2-"):
		keyType = "ECDSA " + strings.Replace(typ, "ecdsa-sha2-nistp", "P-", 1)
	}
	d := sha256.Sum256(pub)
	return &sshKeyInfo{
		keyType:     keyType,
		publicKey:   typ + " " + toB64(pub),
		fingerprint: "SHA256:" + strings.TrimRight(toB64(d[:]), "="),
		encrypted:   string(cipherName) != "none",
	}
}
