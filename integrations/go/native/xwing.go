package native

// packages/core/src/kem.ts: public-key encryption of keys with the hybrid KEM X-Wing (X25519 + ML-KEM-768,
// draft-connolly-cfrg-xwing-kem, as @noble/post-quantum implements it), HKDF-SHA256 and AES-256-GCM.
//
//	private key   32-byte seed → SHAKE256(seed, 96) = ML-KEM-768 seed d‖z (64) ‖ X25519 secret (32)
//	public key    ML-KEM-768 encapsulation key (1184) ‖ X25519 public key (32)
//	ciphertext    ML-KEM-768 ciphertext (1088) ‖ X25519 ephemeral public key (32)
//	secret        SHA3-256(ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519 ‖ "\.//^\")
//
//	wrapped key (base64)  0x01 ‖ ciphertext (1120) ‖ nonce (12) ‖ AES-256-GCM(kek, key)
//	kek = HKDF-SHA256(ikm = secret, salt = SHA-256(ciphertext ‖ recipient public key), info = "OPW-XWING-WRAP-v1:" ‖ purpose)
//	AAD = info

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"errors"
)

const (
	xwingSeedSize       = 32
	xwingPublicKeySize  = mlkem.EncapsulationKeySize768 + 32
	xwingCipherTextSize = mlkem.CiphertextSize768 + 32
	wrapVersion         = 1
	wrapInfo            = "OPW-XWING-WRAP-v1:"
)

var xwingLabel = []byte(`\.//^\`)

type xwingPrivateKey struct {
	mlkem     *mlkem.DecapsulationKey768
	x25519    *ecdh.PrivateKey
	publicKey []byte
}

// newXWingPrivateKey expands a 32-byte seed (what the protocol stores, encrypted) into the key pair.
func newXWingPrivateKey(seed []byte) (*xwingPrivateKey, error) {
	if len(seed) != xwingSeedSize {
		return nil, errors.New("invalid private key")
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	dk, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, err
	}
	xk, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, err
	}
	pub := append(dk.EncapsulationKey().Bytes(), xk.PublicKey().Bytes()...)
	return &xwingPrivateKey{mlkem: dk, x25519: xk, publicKey: pub}, nil
}

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	for _, p := range [][]byte{ssM, ssX, ctX, pkX, xwingLabel} {
		h.Write(p)
	}
	return h.Sum(nil)
}

// mlkemEncapsulate is replaced by tests with a derandomized version.
var mlkemEncapsulate = func(ek *mlkem.EncapsulationKey768) (sharedKey, ciphertext []byte, err error) {
	sharedKey, ciphertext = ek.Encapsulate()
	return sharedKey, ciphertext, nil
}

// xwingEncapsulate: ephemeral is the X25519 ephemeral secret (random when nil).
func xwingEncapsulate(publicKey, ephemeral []byte) (cipherText, sharedSecret []byte, err error) {
	if len(publicKey) != xwingPublicKeySize {
		return nil, nil, errors.New("not an X-Wing public key")
	}
	ek, err := mlkem.NewEncapsulationKey768(publicKey[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, errors.New("not an X-Wing public key")
	}
	pkX, err := ecdh.X25519().NewPublicKey(publicKey[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, nil, err
	}
	if ephemeral == nil {
		ephemeral = randomBytes(32)
	}
	esk, err := ecdh.X25519().NewPrivateKey(ephemeral)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := esk.ECDH(pkX)
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM, err := mlkemEncapsulate(ek)
	if err != nil {
		return nil, nil, err
	}
	ctX := esk.PublicKey().Bytes()
	return append(ctM, ctX...), xwingCombine(ssM, ssX, ctX, pkX.Bytes()), nil
}

func (k *xwingPrivateKey) decapsulate(cipherText []byte) ([]byte, error) {
	if len(cipherText) != xwingCipherTextSize {
		return nil, errors.New("invalid X-Wing ciphertext")
	}
	ssM, err := k.mlkem.Decapsulate(cipherText[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	ctX := cipherText[mlkem.CiphertextSize768:]
	epk, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, err
	}
	ssX, err := k.x25519.ECDH(epk)
	if err != nil {
		return nil, err
	}
	return xwingCombine(ssM, ssX, ctX, k.publicKey[mlkem.EncapsulationKeySize768:]), nil
}

func wrappingKey(sharedSecret, cipherText, publicKey []byte, info string) []byte {
	salt := sha256.Sum256(append(append([]byte{}, cipherText...), publicKey...))
	return hkdf32(sharedSecret, salt[:], info)
}

// kemWrapWith is kemWrap with the X25519 ephemeral secret and the nonce given (tests); nil means random.
func kemWrapWith(data, publicKey []byte, purpose string, ephemeral, iv []byte) (string, error) {
	cipherText, sharedSecret, err := xwingEncapsulate(publicKey, ephemeral)
	if err != nil {
		return "", err
	}
	info := wrapInfo + purpose
	if iv == nil {
		iv = randomBytes(12)
	}
	g, err := newGCM(wrappingKey(sharedSecret, cipherText, publicKey, info))
	if err != nil {
		return "", err
	}
	out := append([]byte{wrapVersion}, cipherText...)
	out = append(out, iv...)
	return toB64(g.Seal(out, iv, data, []byte(info))), nil
}

// kemWrap is kem.ts kemWrap: encrypts data (a key) to an X-Wing public key, for one purpose ("key" or "account-key").
func kemWrap(data, publicKey []byte, purpose string) (string, error) {
	return kemWrapWith(data, publicKey, purpose, nil, nil)
}

// kemUnwrap is kem.ts kemUnwrap. It fails when the wrap isn't ours to open: another recipient or purpose, or
// changed bytes.
func kemUnwrap(wrapped string, priv *xwingPrivateKey, purpose string) ([]byte, error) {
	raw, err := fromB64(wrapped)
	head := 1 + xwingCipherTextSize
	if err != nil || len(raw) < head+12+16 || raw[0] != wrapVersion {
		return nil, errors.New("invalid wrapped key")
	}
	cipherText := raw[1:head]
	info := wrapInfo + purpose
	ss, err := priv.decapsulate(cipherText)
	if err != nil {
		return nil, errDecrypt
	}
	g, err := newGCM(wrappingKey(ss, cipherText, priv.publicKey, info))
	if err != nil {
		return nil, err
	}
	out, err := g.Open(nil, raw[head:head+12], raw[head+12:], []byte(info))
	if err != nil {
		return nil, errDecrypt
	}
	return out, nil
}
