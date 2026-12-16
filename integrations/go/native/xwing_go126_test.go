//go:build go1.26

package native

// With crypto/mlkem/mlkemtest (Go 1.26), ML-KEM's randomness can be fixed: then encapsulation and whole wraps must
// come out byte for byte as @noble/post-quantum and kem.ts made them.

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"testing"
)

func fixedMLKEM(t *testing.T, coins []byte) func() {
	t.Helper()
	prev := mlkemEncapsulate
	mlkemEncapsulate = func(ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
		return mlkemtest.Encapsulate768(ek, coins)
	}
	return func() { mlkemEncapsulate = prev }
}

func TestXWingEncapsulationKnownAnswers(t *testing.T) {
	for i, c := range load(t).XWing {
		eseed := unhex(t, c.ESeed)
		restore := fixedMLKEM(t, eseed[:32])
		ct, ss, err := xwingEncapsulate(b64(t, c.PublicKey), eseed[32:])
		restore()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ct, b64(t, c.CipherText)) || hex.EncodeToString(ss) != c.SharedSecret {
			t.Errorf("%d: encapsulation differs", i)
		}
	}
}

func TestKEMWrapKnownAnswers(t *testing.T) {
	for i, c := range load(t).Wraps {
		k, err := newXWingPrivateKey(unhex(t, c.Seed))
		if err != nil {
			t.Fatal(err)
		}
		eseed := unhex(t, c.ESeed)
		restore := fixedMLKEM(t, eseed[:32])
		w, err := kemWrapWith(unhex(t, c.Data), k.publicKey, c.Purpose, eseed[32:], unhex(t, c.IV))
		restore()
		if err != nil || w != c.Wrapped {
			t.Errorf("%d: wrap differs: %v", i, err)
		}
	}
}
