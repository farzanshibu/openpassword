package native

// packages/core/src/srp.ts: the client side of SRP-6a over the RFC 5054 4096-bit group with SHA-256.
//
// x is the 256-bit auth key derived from the account password and Secret Key, so the server stores only the
// verifier v = g^x mod N. Neither the password, the Secret Key nor anything that decrypts data is sent; both sides
// prove that they know the session key K, and the server's proof M2 is checked before anything else is trusted.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
)

const srpNHex = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd" +
	"ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed" +
	"ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f" +
	"83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b" +
	"e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa0510" +
	"15728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7" +
	"abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200c" +
	"bbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7" +
	"88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8dbbbc2db04de8ef92e8efc141fbecaa6" +
	"287c59474e6bc05d99b2964fa090c3a2233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9" +
	"93b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff"

const srpNBytes = 512

var (
	srpN, _ = new(big.Int).SetString(srpNHex, 16)
	srpG    = big.NewInt(5)
	// k = H(pad(N) ‖ pad(g))
	srpK = new(big.Int).SetBytes(srpH(srpPad(srpN), srpPad(srpG)))
)

func srpH(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// srpPad is srp.ts bigToBytes(n, 512): big-endian, left-padded to the size of N (longer numbers aren't cut).
func srpPad(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) >= srpNBytes {
		return b
	}
	out := make([]byte, srpNBytes)
	copy(out[srpNBytes-len(b):], b)
	return out
}

func srpHexToBig(h string) (*big.Int, error) {
	// srp.ts: /^[0-9a-f]{1,1100}$/i
	if len(h) < 1 || len(h) > 1100 || strings.IndexFunc(h, func(r rune) bool { return !(r < 0x80 && isHex(byte(r))) }) >= 0 {
		return nil, errors.New("invalid SRP number")
	}
	n, _ := new(big.Int).SetString(h, 16)
	return n, nil
}

// srpVerifier is srp.ts srpVerifier: v = g^x mod N, hex.
func srpVerifier(authKeyB64 string) (string, error) {
	raw, err := fromB64(authKeyB64)
	if err != nil {
		return "", err
	}
	return new(big.Int).Exp(srpG, new(big.Int).SetBytes(raw), srpN).Text(16), nil
}

type srpProof struct {
	A, M1 string // hex, sent to the server
	M2    string // hex, what the server must answer
	K     string // hex session key
}

// srpClientProof is srp.ts srpClientProof. a is the client's secret exponent (32 random bytes when nil).
func srpClientProof(authKeyB64, bHex string, a []byte) (*srpProof, error) {
	B, err := srpHexToBig(bHex)
	if err != nil {
		return nil, err
	}
	if new(big.Int).Mod(B, srpN).Sign() == 0 {
		return nil, errors.New("invalid server value")
	}
	raw, err := fromB64(authKeyB64)
	if err != nil {
		return nil, err
	}
	x := new(big.Int).SetBytes(raw)
	var aN, A *big.Int
	for A == nil || A.Sign() == 0 {
		if a == nil {
			aN = new(big.Int).SetBytes(randomBytes(32))
		} else {
			aN = new(big.Int).SetBytes(a)
			a = nil
		}
		A = new(big.Int).Exp(srpG, aN, srpN)
	}
	u := new(big.Int).SetBytes(srpH(srpPad(A), srpPad(B)))
	if u.Sign() == 0 {
		return nil, errors.New("invalid server value")
	}
	// S = (B - k·g^x) ^ (a + u·x) mod N
	gx := new(big.Int).Exp(srpG, x, srpN)
	kgx := new(big.Int).Mod(new(big.Int).Mul(srpK, gx), srpN)
	base := new(big.Int).Mod(new(big.Int).Sub(B, kgx), srpN)
	exp := new(big.Int).Add(aN, new(big.Int).Mul(u, x))
	S := new(big.Int).Exp(base, exp, srpN)
	K := srpH(srpPad(S))
	M1 := srpH(srpPad(A), srpPad(B), K)
	M2 := srpH(srpPad(A), M1, K)
	return &srpProof{A: A.Text(16), M1: hex.EncodeToString(M1), M2: hex.EncodeToString(M2), K: hex.EncodeToString(K)}, nil
}
