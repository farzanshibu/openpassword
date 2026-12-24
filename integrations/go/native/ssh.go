package native

// packages/core/src/ssh.ts: the public half of a private key (inspectSshKey), and keys in another format
// (convertSshKey), byte for byte as the TypeScript code writes them.

import (
	"crypto/dsa" //nolint:staticcheck // to say what an old key is
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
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
	otherPEM   = regexp.MustCompile(`-----BEGIN (?:(RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----`)
	pemBody    = regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----((?s:.+?))-----END`)

	errNotSSHKey = errors.New("This isn't an SSH key OpenPassword can convert (Ed25519, RSA or ECDSA).") //nolint:staticcheck // shown as is
	errSSHLocked = errors.New("This SSH key is protected with a passphrase, so its format can't be changed.")
)

const opensshMagic = "openssh-key-v1\x00"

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
	if m := opensshPEM.FindStringSubmatch(text); m != nil {
		cipherName, pub, _, ok := opensshContainer(m[1])
		if !ok {
			return nil
		}
		return sshInfoOf(pub, cipherName != "none")
	}
	m := otherPEM.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	encrypted := m[1] == "ENCRYPTED" || strings.Contains(text, "Proc-Type: 4,ENCRYPTED")
	if !encrypted {
		if key, err := parsePEMKey(text, m[1]); err == nil {
			if blob, err := sshPublicBlob(key); err == nil {
				if info := sshInfoOf(blob, false); info != nil {
					return info
				}
			}
		}
	}
	kind := "PKCS#8"
	if m[1] != "" && m[1] != "ENCRYPTED" {
		kind = m[1]
	}
	return &sshKeyInfo{keyType: kind, encrypted: encrypted}
}

func opensshContainer(b64 string) (cipherName string, pub, secret []byte, ok bool) {
	raw, err := fromB64(b64)
	if err != nil || !strings.HasPrefix(string(raw), opensshMagic) {
		return "", nil, nil, false
	}
	r := &sshReader{raw[len(opensshMagic):]}
	c, ok1 := r.bytes()
	_, ok2 := r.bytes() // kdf
	_, ok3 := r.bytes() // kdf options
	if !ok1 || !ok2 || !ok3 || len(r.b) < 4 {
		return "", nil, nil, false
	}
	r.b = r.b[4:] // number of keys
	pub, ok = r.bytes()
	if !ok {
		return "", nil, nil, false
	}
	secret, _ = r.bytes()
	return string(c), pub, secret, true
}

func sshInfoOf(pub []byte, encrypted bool) *sshKeyInfo {
	pr := &sshReader{pub}
	t, ok := pr.bytes()
	if !ok {
		return nil
	}
	typ := string(t)
	keyType := typ
	bits := func(skip int) int {
		for range skip {
			pr.bytes()
		}
		n, _ := pr.bytes()
		return new(big.Int).SetBytes(n).BitLen()
	}
	switch {
	case typ == "ssh-ed25519":
		keyType = "Ed25519"
	case typ == "ssh-rsa":
		keyType = fmt.Sprintf("RSA %d-bit", bits(1))
	case typ == "ssh-dss":
		keyType = fmt.Sprintf("DSA %d-bit", bits(0))
	case strings.HasPrefix(typ, "ecdsa-sha2-"):
		keyType = "ECDSA " + strings.Replace(typ, "ecdsa-sha2-nistp", "P-", 1)
	}
	d := sha256.Sum256(pub)
	return &sshKeyInfo{
		keyType:     keyType,
		publicKey:   typ + " " + toB64(pub),
		fingerprint: "SHA256:" + strings.TrimRight(toB64(d[:]), "="),
		encrypted:   encrypted,
	}
}

// parsePEMKey reads an unencrypted PKCS#1, SEC1, DSA or PKCS#8 key.
func parsePEMKey(text, label string) (any, error) {
	m := pemBody.FindStringSubmatch(text)
	if m == nil {
		return nil, errNotSSHKey
	}
	der, err := fromB64(m[1])
	if err != nil {
		return nil, errNotSSHKey
	}
	switch label {
	case "RSA":
		return x509.ParsePKCS1PrivateKey(der)
	case "EC":
		return x509.ParseECPrivateKey(der)
	case "DSA":
		var k struct {
			Version       int
			P, Q, G, Y, X *big.Int
		}
		if _, err := asn1.Unmarshal(der, &k); err != nil {
			return nil, err
		}
		return &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y}, X: k.X}, nil
	}
	return x509.ParsePKCS8PrivateKey(der)
}

func parseOpenSSHKey(secret []byte) (any, error) {
	if len(secret) < 8 || string(secret[:4]) != string(secret[4:8]) {
		return nil, errNotSSHKey
	}
	r := &sshReader{secret[8:]}
	bad := false
	next := func() []byte {
		b, ok := r.bytes()
		bad = bad || !ok
		return b
	}
	num := func() *big.Int { return new(big.Int).SetBytes(next()) }
	switch typ := string(next()); typ {
	case "ssh-ed25519":
		next() // public key
		seed := next()
		if bad || len(seed) < ed25519.SeedSize {
			return nil, errNotSSHKey
		}
		return ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), nil
	case "ssh-rsa":
		n, e, d, _, p, q := num(), num(), num(), num(), num(), num()
		if bad || !e.IsInt64() || p.Sign() == 0 || q.Sign() == 0 {
			return nil, errNotSSHKey
		}
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}}
		if err := k.Validate(); err != nil {
			return nil, err
		}
		k.Precompute()
		return k, nil
	default:
		c, ok := map[string]struct {
			curve elliptic.Curve
			dh    ecdh.Curve
		}{"ecdsa-sha2-nistp256": {elliptic.P256(), ecdh.P256()}, "ecdsa-sha2-nistp384": {elliptic.P384(), ecdh.P384()}, "ecdsa-sha2-nistp521": {elliptic.P521(), ecdh.P521()}}[typ]
		if !ok {
			return nil, errNotSSHKey
		}
		next() // curve name
		next() // public key
		d := num()
		size := (c.curve.Params().BitSize + 7) / 8
		if bad || d.BitLen() > size*8 {
			return nil, errNotSSHKey
		}
		priv, err := c.dh.NewPrivateKey(d.FillBytes(make([]byte, size)))
		if err != nil {
			return nil, err
		}
		point := priv.PublicKey().Bytes() // 4 ‖ x ‖ y
		return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: c.curve, X: new(big.Int).SetBytes(point[1 : 1+size]), Y: new(big.Int).SetBytes(point[1+size:])}, D: d}, nil
	}
}

func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func sshMPInt(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshString(b)
}

func sshJoin(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func sshPublicBlob(key any) ([]byte, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return sshJoin(sshString([]byte("ssh-ed25519")), sshString(k.Public().(ed25519.PublicKey))), nil
	case *rsa.PrivateKey:
		return sshJoin(sshString([]byte("ssh-rsa")), sshMPInt(big.NewInt(int64(k.E))), sshMPInt(k.N)), nil
	case *dsa.PrivateKey:
		return sshJoin(sshString([]byte("ssh-dss")), sshMPInt(k.P), sshMPInt(k.Q), sshMPInt(k.G), sshMPInt(k.Y)), nil
	case *ecdsa.PrivateKey:
		curve, point, err := sshECPoint(k)
		if err != nil {
			return nil, err
		}
		return sshJoin(sshString([]byte("ecdsa-sha2-"+curve)), sshString([]byte(curve)), sshString(point)), nil
	}
	return nil, errNotSSHKey
}

func sshECPoint(k *ecdsa.PrivateKey) (string, []byte, error) {
	curve := map[elliptic.Curve]string{elliptic.P256(): "nistp256", elliptic.P384(): "nistp384", elliptic.P521(): "nistp521"}[k.Curve]
	if curve == "" {
		return "", nil, errNotSSHKey
	}
	pub, err := k.PublicKey.ECDH()
	if err != nil {
		return "", nil, err
	}
	return curve, pub.Bytes(), nil
}

// convertSSHKey gives a private key in the format "openssh" or "pkcs8"; unchanged when it's in that one already.
func convertSSHKey(text, format string) (string, error) {
	ossh := opensshPEM.FindStringSubmatch(text)
	if ossh != nil && format == "openssh" || ossh == nil && format == "pkcs8" && strings.Contains(text, "-----BEGIN PRIVATE KEY-----") {
		return text, nil
	}
	if info := inspectSSHKey(text); info != nil && info.encrypted {
		return "", errSSHLocked
	}
	var key any
	err := errNotSSHKey
	if ossh != nil {
		if _, _, secret, ok := opensshContainer(ossh[1]); ok {
			key, err = parseOpenSSHKey(secret)
		}
	} else if m := otherPEM.FindStringSubmatch(text); m != nil {
		key, err = parsePEMKey(text, m[1])
	}
	if err != nil {
		return "", errNotSSHKey
	}
	blob, err := sshPublicBlob(key)
	if err != nil {
		return "", errNotSSHKey
	}
	if format == "pkcs8" {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", errNotSSHKey
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
	}
	var secret []byte
	switch k := key.(type) {
	case ed25519.PrivateKey:
		secret = sshJoin(sshString([]byte("ssh-ed25519")), sshString(k.Public().(ed25519.PublicKey)), sshString(k))
	case *rsa.PrivateKey:
		k.Precompute()
		secret = sshJoin(sshString([]byte("ssh-rsa")), sshMPInt(k.N), sshMPInt(big.NewInt(int64(k.E))), sshMPInt(k.D), sshMPInt(k.Precomputed.Qinv), sshMPInt(k.Primes[0]), sshMPInt(k.Primes[1]))
	case *ecdsa.PrivateKey:
		curve, point, err := sshECPoint(k)
		if err != nil {
			return "", errNotSSHKey
		}
		secret = sshJoin(sshString([]byte("ecdsa-sha2-"+curve)), sshString([]byte(curve)), sshString(point), sshMPInt(k.D))
	default:
		return "", errNotSSHKey
	}
	sum := sha256.Sum256(blob)
	priv := sshJoin(sum[:4], sum[:4], secret, sshString(nil))
	for i := byte(1); len(priv)%8 != 0; i++ {
		priv = append(priv, i)
	}
	none := sshString([]byte("none"))
	body := sshJoin([]byte(opensshMagic), none, none, sshString(nil), []byte{0, 0, 0, 1}, sshString(blob), sshString(priv))
	var out strings.Builder
	out.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for b64 := base64.StdEncoding.EncodeToString(body); b64 != ""; {
		n := min(70, len(b64))
		out.WriteString(b64[:n] + "\n")
		b64 = b64[n:]
	}
	out.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return out.String(), nil
}
