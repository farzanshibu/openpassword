"""SRP-6a client over the RFC 5054 4096-bit group with SHA-256, as packages/core/src/srp.ts does it.

x is the 256-bit auth key from password + Secret Key (``_crypto.derive_keys``); the server stores only the verifier
``v = g^x mod N``. Both sides prove knowledge of the session key K::

    k  = H(pad(N) | pad(g))          u  = H(pad(A) | pad(B))
    S  = (B - k * g^x) ^ (a + u * x) mod N
    K  = H(pad(S))                   M1 = H(pad(A) | pad(B) | K)       M2 = H(pad(A) | M1 | K)

Numbers travel as lowercase hex without leading zeros; pad() is big-endian to 512 bytes.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field

from ._encoding import from_b64

N_HEX = (
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd"
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f"
    "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa0510"
    "15728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7"
    "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200c"
    "bbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7"
    "88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8dbbbc2db04de8ef92e8efc141fbecaa6"
    "287c59474e6bc05d99b2964fa090c3a2233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9"
    "93b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff"
)
N = int(N_HEX, 16)
G = 5
_N_BYTES = 512


class SrpError(ValueError):
    """The server sent an SRP value that can't be used."""


def _pad(n: int) -> bytes:
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return raw if len(raw) >= _N_BYTES else raw.rjust(_N_BYTES, b"\x00")


def _H(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _Hn(*parts: bytes) -> int:
    return int.from_bytes(_H(*parts), "big")


_K_MULT = _Hn(_pad(N), _pad(G))


def hex_to_int(h: str) -> int:
    if not isinstance(h, str) or re.fullmatch(r"[0-9a-fA-F]{1,1100}", h) is None:
        raise SrpError("Invalid SRP number")
    return int(h, 16)


def verifier(auth_key_b64: str) -> str:
    """v = g^x mod N (hex), what the server stores."""
    return format(pow(G, int.from_bytes(from_b64(auth_key_b64), "big"), N), "x")


@dataclass(frozen=True)
class ClientProof:
    A: str
    M1: str
    #: the server proof to expect: compare it with the server's M2 to authenticate the server
    M2: str = field(repr=False)
    #: session key (hex)
    K: str = field(repr=False)


def client_proof(auth_key_b64: str, b_hex: str, *, a: int | None = None) -> ClientProof:
    """The client's half of the handshake. ``a`` (the client's secret exponent) only for test vectors."""
    B = hex_to_int(b_hex)
    if B % N == 0:
        raise SrpError("Invalid server value")
    x = int.from_bytes(from_b64(auth_key_b64), "big")
    while True:
        if a is None:
            a = int.from_bytes(os.urandom(32), "big")
        A = pow(G, a, N)
        if A != 0:
            break
        a = None
    u = _Hn(_pad(A), _pad(B))
    if u == 0:
        raise SrpError("Invalid server value")
    base = (B - (_K_MULT * pow(G, x, N)) % N) % N
    S = pow(base, a + u * x, N)
    K = _H(_pad(S))
    M1 = _H(_pad(A), _pad(B), K)
    M2 = _H(_pad(A), M1, K)
    return ClientProof(format(A, "x"), M1.hex(), M2.hex(), K.hex())


def same_proof(expected_hex: str, got: object) -> bool:
    """Constant-time comparison of the server's M2 with the expected one."""
    return isinstance(got, str) and hmac.compare_digest(expected_hex.encode(), got.encode())
