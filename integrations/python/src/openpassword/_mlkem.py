"""ML-KEM-768 (FIPS 203), in pure Python.

``cryptography`` has no ML-KEM yet, and X-Wing (``_xwing.py``) needs it. This follows the standard's algorithms
directly (section numbers in the comments) and is checked against the X-Wing draft's test vectors and against
``@noble/post-quantum`` (tests/test_crypto.py).

It is written for correctness, not speed (a key generation or decapsulation takes some milliseconds), and it is not
constant time: Python integers aren't. The SDK only decapsulates key wraps addressed to the account, on the
account's own machine, so there is no remote timing oracle to speak of; don't reuse this module as a network-facing
KEM.
"""

from __future__ import annotations

import hashlib
import hmac

__all__ = ["decaps", "encaps", "keygen", "EK_SIZE", "DK_SIZE", "CT_SIZE"]

Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

EK_SIZE = 384 * K + 32  # 1184
DK_SIZE = 768 * K + 96  # 2400
CT_SIZE = 32 * (DU * K + DV)  # 1088

Poly = list[int]


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


# zeta = 17 is a primitive 256th root of unity mod q (section 4.3)
_ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
_N_INV = pow(128, -1, Q)  # 3303


# ───────────────────────────── hashes (section 4.1) ─────────────────────────────


def _H(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def _J(s: bytes) -> bytes:
    return hashlib.shake_256(s).digest(32)


def _G(c: bytes) -> tuple[bytes, bytes]:
    d = hashlib.sha3_512(c).digest()
    return d[:32], d[32:]


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ───────────────────────────── encoding (section 4.2) ─────────────────────────────


def _byte_encode(f: Poly, d: int) -> bytes:
    acc = 0
    for i, c in enumerate(f):
        acc |= c << (d * i)
    return acc.to_bytes(32 * d, "little")


def _byte_decode(b: bytes, d: int) -> Poly:
    acc = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    out = [(acc >> (d * i)) & mask for i in range(N)]
    if d == 12:
        out = [c % Q for c in out]
    return out


def _compress(f: Poly, d: int) -> Poly:
    mask = (1 << d) - 1
    # round(2^d / q * x) with ties up; q is odd, so adding (q - 1) / 2 before flooring gives the same result
    return [(((x << d) + (Q >> 1)) // Q) & mask for x in f]


def _decompress(f: Poly, d: int) -> Poly:
    half = 1 << (d - 1)
    return [(y * Q + half) >> d for y in f]


# ───────────────────────────── sampling (section 4.2.2) ─────────────────────────────


def _sample_ntt(seed: bytes) -> Poly:
    """Algorithm 7 (SampleNTT): rejection sampling from SHAKE128(rho || j || i)."""
    length = 840  # five SHAKE128 blocks: enough for 256 coefficients except with negligible probability
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        out: Poly = []
        for p in range(0, length - 2, 3):
            c0, c1, c2 = stream[p], stream[p + 1], stream[p + 2]
            d1 = c0 + 256 * (c1 & 15)
            d2 = (c1 >> 4) + 16 * c2
            if d1 < Q:
                out.append(d1)
                if len(out) == N:
                    return out
            if d2 < Q:
                out.append(d2)
                if len(out) == N:
                    return out
        # the XOF is a stream, so a longer read starts with the same bytes
        length += 168 * 5


def _sample_cbd(b: bytes, eta: int) -> Poly:
    """Algorithm 8 (SamplePolyCBD)."""
    bits = int.from_bytes(b, "little")
    out: Poly = []
    for i in range(N):
        base = 2 * i * eta
        x = sum((bits >> (base + j)) & 1 for j in range(eta))
        y = sum((bits >> (base + eta + j)) & 1 for j in range(eta))
        out.append((x - y) % Q)
    return out


# ───────────────────────────── NTT (section 4.3) ─────────────────────────────


def _ntt(f: Poly) -> Poly:
    """Algorithm 9."""
    a = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length >>= 1
    return a


def _ntt_inv(f: Poly) -> Poly:
    """Algorithm 10."""
    a = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = zeta * (a[j + length] - t) % Q
        length <<= 1
    return [x * _N_INV % Q for x in a]


def _multiply_ntts(f: Poly, g: Poly) -> Poly:
    """Algorithms 11 and 12."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * _GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f: Poly, g: Poly) -> Poly:
    return [(x + y) % Q for x, y in zip(f, g, strict=True)]


def _sub(f: Poly, g: Poly) -> Poly:
    return [(x - y) % Q for x, y in zip(f, g, strict=True)]


def _matrix(rho: bytes) -> list[list[Poly]]:
    # A_hat[i][j] = SampleNTT(rho || j || i)
    return [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


# ───────────────────────────── K-PKE (section 5) ─────────────────────────────


def _pke_keygen(d: bytes) -> tuple[bytes, bytes]:
    """Algorithm 13."""
    rho, sigma = _G(d + bytes([K]))
    a = _matrix(rho)
    n = 0
    s = []
    for _ in range(K):
        s.append(_sample_cbd(_prf(ETA1, sigma, n), ETA1))
        n += 1
    e = []
    for _ in range(K):
        e.append(_sample_cbd(_prf(ETA1, sigma, n), ETA1))
        n += 1
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = []
    for i in range(K):
        acc = e_hat[i]
        for j in range(K):
            acc = _add(acc, _multiply_ntts(a[i][j], s_hat[j]))
        t_hat.append(acc)
    ek = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek, dk


def _pke_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    """Algorithm 14."""
    t_hat = [_byte_decode(ek[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K :]
    a = _matrix(rho)
    n = 0
    y = []
    for _ in range(K):
        y.append(_sample_cbd(_prf(ETA1, r, n), ETA1))
        n += 1
    e1 = []
    for _ in range(K):
        e1.append(_sample_cbd(_prf(ETA2, r, n), ETA2))
        n += 1
    e2 = _sample_cbd(_prf(ETA2, r, n), ETA2)
    y_hat = [_ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, _multiply_ntts(a[j][i], y_hat[j]))  # A_hat transposed
        u.append(_add(_ntt_inv(acc), e1[i]))
    mu = _decompress(_byte_decode(m, 1), 1)
    acc = [0] * N
    for j in range(K):
        acc = _add(acc, _multiply_ntts(t_hat[j], y_hat[j]))
    v = _add(_add(_ntt_inv(acc), e2), mu)
    c1 = b"".join(_byte_encode(_compress(p, DU), DU) for p in u)
    c2 = _byte_encode(_compress(v, DV), DV)
    return c1 + c2


def _pke_decrypt(dk: bytes, c: bytes) -> bytes:
    """Algorithm 15."""
    step = 32 * DU
    u = [_decompress(_byte_decode(c[step * i : step * (i + 1)], DU), DU) for i in range(K)]
    v = _decompress(_byte_decode(c[step * K :], DV), DV)
    s_hat = [_byte_decode(dk[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, _multiply_ntts(s_hat[i], _ntt(u[i])))
    w = _sub(v, _ntt_inv(acc))
    return _byte_encode(_compress(w, 1), 1)


# ───────────────────────────── ML-KEM (sections 6 and 7) ─────────────────────────────


def keygen(seed: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.KeyGen_internal(d, z) with ``seed = d || z`` (64 bytes). Returns (encapsulation key, decapsulation key)."""
    if len(seed) != 64:
        raise ValueError("ML-KEM-768 key generation needs a 64-byte seed")
    d, z = seed[:32], seed[32:]
    ek, dk_pke = _pke_keygen(d)
    return ek, dk_pke + ek + _H(ek) + z


def _check_ek(ek: bytes) -> None:
    """Section 7.2: the encapsulation key's type and modulus checks."""
    if len(ek) != EK_SIZE:
        raise ValueError("Invalid ML-KEM-768 encapsulation key")
    for i in range(K):
        chunk = ek[384 * i : 384 * (i + 1)]
        if _byte_encode(_byte_decode(chunk, 12), 12) != chunk:
            raise ValueError("Invalid ML-KEM-768 encapsulation key")


def encaps(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal with the 32 random bytes ``m``. Returns (ciphertext, shared secret)."""
    _check_ek(ek)
    if len(m) != 32:
        raise ValueError("ML-KEM-768 encapsulation needs 32 random bytes")
    shared, r = _G(m + _H(ek))
    return _pke_encrypt(ek, m, r), shared


def decaps(dk: bytes, c: bytes) -> bytes:
    """ML-KEM.Decaps_internal (with the input checks of section 7.3). Returns the shared secret.

    A ciphertext that doesn't decrypt properly gives a pseudo-random secret (implicit rejection), not an error.
    """
    if len(dk) != DK_SIZE:
        raise ValueError("Invalid ML-KEM-768 decapsulation key")
    if len(c) != CT_SIZE:
        raise ValueError("Invalid ML-KEM-768 ciphertext")
    dk_pke = dk[: 384 * K]
    ek = dk[384 * K : 768 * K + 32]
    h = dk[768 * K + 32 : 768 * K + 64]
    z = dk[768 * K + 64 :]
    if _H(ek) != h:
        raise ValueError("Invalid ML-KEM-768 decapsulation key")
    m = _pke_decrypt(dk_pke, c)
    shared, r = _G(m + h)
    rejected = _J(z + c)
    again = _pke_encrypt(ek, m, r)
    # compare in full either way; the result doesn't depend on where they differ
    return shared if hmac.compare_digest(again, c) else rejected
