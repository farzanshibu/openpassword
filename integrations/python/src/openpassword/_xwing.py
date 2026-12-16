"""X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem) and OpenPassword's key wrap on top of it.

Matches packages/core/src/kem.ts (which uses ``ml_kem768_x25519`` from @noble/post-quantum):

* private key: a 32-byte seed. ``SHAKE256(seed, 96)`` gives the ML-KEM-768 key-generation seed ``d || z`` (64 bytes)
  and the X25519 private key (32 bytes).
* public key (1216 bytes): ``ek_ML-KEM (1184) || pk_X25519 (32)``; ciphertext (1120): ``ct_ML-KEM || ct_X25519``.
* shared secret: ``SHA3-256(ss_ML-KEM || ss_X25519 || ct_X25519 || pk_X25519 || "\\.//^\\")``.

Wrapped key (base64): ``0x01 || ct (1120) || iv (12) || AES-256-GCM(kek, key)``, where
``kek = HKDF-SHA256(ikm = ss, salt = SHA-256(ct || recipient public key), info)``,
``info = "OPW-XWING-WRAP-v1:" + purpose`` and the AES-GCM associated data is ``info``.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import NoReturn

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import _mlkem
from ._encoding import b64, b64url, from_b64

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 1216
CIPHERTEXT_SIZE = 1120
_LABEL = b"\\.//^\\"

WRAP_VERSION = 1
_WRAP_INFO = "OPW-XWING-WRAP-v1:"
_IV = 12
_TAG = 16
_PUB_CHARS = -(-PUBLIC_KEY_SIZE * 4 // 3)  # base64url without padding


def _x25519(private: bytes, public: bytes) -> bytes:
    try:
        return X25519PrivateKey.from_private_bytes(private).exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError as e:  # a low-order point: the result would be all zero
        raise ValueError("Invalid X25519 value in an X-Wing key or ciphertext") from e


def _x25519_base(private: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def _expand(seed: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """(ML-KEM decapsulation key, X25519 private key, ML-KEM encapsulation key, X25519 public key)"""
    if len(seed) != SEED_SIZE:
        raise ValueError("Invalid private key")
    expanded = hashlib.shake_256(seed).digest(96)
    ek_m, dk_m = _mlkem.keygen(expanded[:64])
    sk_x = expanded[64:]
    return dk_m, sk_x, ek_m, _x25519_base(sk_x)


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _LABEL).digest()


def public_key(seed: bytes) -> bytes:
    """The X-Wing public key of a private key (seed)."""
    _, _, ek_m, pk_x = _expand(seed)
    return ek_m + pk_x


def encapsulate(public: bytes, eseed: bytes | None = None) -> tuple[bytes, bytes]:
    """(ciphertext, shared secret). ``eseed`` (64 bytes) only for test vectors: leave it out to use fresh randomness."""
    if len(public) != PUBLIC_KEY_SIZE:
        raise ValueError("Not an X-Wing public key")
    if eseed is None:
        eseed = os.urandom(64)
    if len(eseed) != 64:
        raise ValueError("X-Wing encapsulation needs 64 random bytes")
    ek_m, pk_x = public[: _mlkem.EK_SIZE], public[_mlkem.EK_SIZE :]
    ct_m, ss_m = _mlkem.encaps(ek_m, eseed[:32])
    ek_x = eseed[32:]
    ct_x = _x25519_base(ek_x)
    ss_x = _x25519(ek_x, pk_x)
    return ct_m + ct_x, _combine(ss_m, ss_x, ct_x, pk_x)


def decapsulate(ciphertext: bytes, seed: bytes) -> bytes:
    """The shared secret of a ciphertext, for the private key ``seed``."""
    if len(ciphertext) != CIPHERTEXT_SIZE:
        raise ValueError("Invalid X-Wing ciphertext")
    dk_m, sk_x, _, pk_x = _expand(seed)
    ct_m, ct_x = ciphertext[: _mlkem.CT_SIZE], ciphertext[_mlkem.CT_SIZE :]
    ss_m = _mlkem.decaps(dk_m, ct_m)
    ss_x = _x25519(sk_x, ct_x)
    return _combine(ss_m, ss_x, ct_x, pk_x)


# ───────────────────────────── public keys (JWK) ─────────────────────────────


def public_key_bytes(jwk: object) -> bytes:
    """The raw public key of ``{"kty": "AKP", "alg": "X-Wing", "pub": …}``; ValueError for anything else."""
    if not isinstance(jwk, dict):
        raise ValueError("Not an X-Wing public key")
    pub = jwk.get("pub")
    ok = (
        jwk.get("kty") == "AKP"
        and jwk.get("alg") == "X-Wing"
        and isinstance(pub, str)
        and len(pub) == _PUB_CHARS
        and re.fullmatch(r"[A-Za-z0-9_-]+", pub) is not None
    )
    if not ok:
        raise ValueError("Not an X-Wing public key")
    raw = from_b64(pub)  # type: ignore[arg-type]
    if len(raw) != PUBLIC_KEY_SIZE:
        raise ValueError("Not an X-Wing public key")
    return raw


def public_key_jwk(public: bytes) -> dict[str, str]:
    return {"kty": "AKP", "alg": "X-Wing", "pub": b64url(public)}


@dataclass(frozen=True)
class PrivateKey:
    """An X-Wing private key (its seed) with its public key. The repr shows neither."""

    seed: bytes = field(repr=False)
    public: bytes = field(repr=False)

    @classmethod
    def from_seed(cls, seed: bytes) -> PrivateKey:
        return cls(bytes(seed), public_key(seed))

    def __reduce__(self) -> NoReturn:
        raise TypeError("Private keys can't be pickled")


# ───────────────────────────── wrapping ─────────────────────────────


def _kek(shared: bytes, ciphertext: bytes, public: bytes, info: str) -> AESGCM:
    salt = hashlib.sha256(ciphertext + public).digest()
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info.encode()).derive(shared)
    return AESGCM(key)


def wrap(data: bytes, public: bytes, purpose: str, *, eseed: bytes | None = None, iv: bytes | None = None) -> str:
    """Encrypts ``data`` (a 32-byte key) to an X-Wing public key. ``eseed`` and ``iv`` only for test vectors."""
    ct, shared = encapsulate(public, eseed)
    info = _WRAP_INFO + purpose
    nonce = os.urandom(_IV) if iv is None else iv
    sealed = _kek(shared, ct, public, info).encrypt(nonce, data, info.encode())
    return b64(bytes([WRAP_VERSION]) + ct + nonce + sealed)


def unwrap(wrapped: str, key: PrivateKey, purpose: str) -> bytes:
    """Opens a wrap made for this key and purpose; ValueError for anything else (another recipient or purpose,
    changed bytes)."""
    raw = from_b64(wrapped)
    head = 1 + CIPHERTEXT_SIZE
    if len(raw) < head + _IV + _TAG or raw[0] != WRAP_VERSION:
        raise ValueError("Invalid wrapped key")
    ct = raw[1:head]
    info = _WRAP_INFO + purpose
    shared = decapsulate(ct, key.seed)
    try:
        return _kek(shared, ct, key.public, info).decrypt(raw[head : head + _IV], raw[head + _IV :], info.encode())
    except InvalidTag:
        raise ValueError("This wrapped key isn't for this key or purpose, or it was changed") from None
