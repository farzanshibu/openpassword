"""End-to-end encryption, as packages/core/src/crypto.ts and session.ts do it.

Key hierarchy (the server never sees anything it could decrypt)::

    password ─PBKDF2-SHA256(650k)─┐
                                  XOR ─► MUK ─HKDF─► encKey  (wraps the account symmetric key)
    Secret Key ──────HKDF─────────┘          └─HKDF─► authKey (the SRP-6a secret; the server stores g^x mod N)

    symKey (random AES-256)     wraps the account's X-Wing private key (a 32-byte seed)
    X-Wing keypair              its public key wraps vault keys (and group keys)
    vaultKey (random AES-256)   encrypts vault attributes, items and file attachments
"""

from __future__ import annotations

import hashlib
import json
import os
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, NoReturn

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import _xwing
from ._encoding import b64, from_b64, js_trim, utf8

KDF_ITERATIONS = 650_000
SECRET_KEY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_SECRET_KEY_VERSION = "K2"

EncBlob = Mapping[str, str]


class DecryptionError(Exception):
    """Authenticated decryption failed: wrong key, wrong associated data, or changed bytes."""


# ───────────────────────────── Secret Key ─────────────────────────────


def normalize_secret_key(sk: str) -> str:
    return "".join(ch for ch in sk.upper() if ch in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def is_valid_secret_key(sk: str) -> bool:
    n = normalize_secret_key(sk)
    if not n.startswith(_SECRET_KEY_VERSION) or len(n) != len(_SECRET_KEY_VERSION) + 32:
        return False
    return all(c in SECRET_KEY_ALPHABET for c in n[len(_SECRET_KEY_VERSION) :])


def normalize_password(pw: str) -> str:
    return js_trim(unicodedata.normalize("NFKD", pw))


# ───────────────────────────── primitives ─────────────────────────────


def hkdf(ikm: bytes, salt: bytes, info: str, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=utf8(info)).derive(ikm)


def pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", utf8(password), salt, iterations, 32)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def new_id() -> str:
    """26-character id, like the apps' (newId)."""
    a = "abcdefghijklmnopqrstuvwxyz234567"
    return "".join(a[b & 31] for b in os.urandom(26))


@dataclass(frozen=True)
class AesKey:
    """A 256-bit AES-GCM key. The repr doesn't show it."""

    raw: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.raw) != 32:
            raise ValueError("AES keys are 32 bytes")

    def __reduce__(self) -> NoReturn:
        raise TypeError("Keys can't be pickled")


def encrypt_bytes(key: AesKey, data: bytes, aad: str | None = None, *, iv: bytes | None = None) -> dict[str, str]:
    """{iv, ct} with a fresh 12-byte nonce. ``iv`` only for test vectors."""
    nonce = os.urandom(12) if iv is None else iv
    ct = AESGCM(key.raw).encrypt(nonce, data, utf8(aad) if aad else None)
    return {"iv": b64(nonce), "ct": b64(ct)}


def decrypt_bytes(key: AesKey, blob: EncBlob, aad: str | None = None) -> bytes:
    try:
        iv = from_b64(blob["iv"])
        ct = from_b64(blob["ct"])
        return AESGCM(key.raw).decrypt(iv, ct, utf8(aad) if aad else None)
    except (InvalidTag, ValueError, KeyError, TypeError) as e:
        raise DecryptionError("decryption failed") from e


def _js_json(value: Any) -> str:
    # JSON.stringify: no spaces, non-ASCII as is
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def encrypt_json(key: AesKey, value: Any, aad: str | None = None) -> dict[str, str]:
    return encrypt_bytes(key, utf8(_js_json(value)), aad)


def decrypt_json(key: AesKey, blob: EncBlob, aad: str | None = None) -> Any:
    data = decrypt_bytes(key, blob, aad)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise DecryptionError("decrypted data isn't JSON") from e


# ───────────────────────────── attachments ─────────────────────────────


def file_digest(data: bytes) -> str:
    """base64 SHA-256 of a file's contents (FileRef.sha256)."""
    return b64(hashlib.sha256(data).digest())


def encrypt_file(key: AesKey, data: bytes, *, iv: bytes | None = None) -> bytes:
    """iv (12) || AES-GCM(data), with ``OPW-FILE-v1:<digest>`` as associated data."""
    nonce = os.urandom(12) if iv is None else iv
    return nonce + AESGCM(key.raw).encrypt(nonce, data, utf8(f"OPW-FILE-v1:{file_digest(data)}"))


def decrypt_file(key: AesKey, data: bytes, sha256: str | None) -> bytes:
    """Raises DecryptionError unless the file is exactly the one the item's reference describes."""
    if not sha256:
        raise DecryptionError("no digest")
    try:
        out = AESGCM(key.raw).decrypt(data[:12], data[12:], utf8(f"OPW-FILE-v1:{sha256}"))
    except (InvalidTag, ValueError) as e:
        raise DecryptionError("integrity check failed") from e
    if file_digest(out) != sha256:
        raise DecryptionError("integrity check failed")
    return out


# ───────────────────────────── account keys ─────────────────────────────


@dataclass(frozen=True)
class DerivedKeys:
    enc_key: AesKey = field(repr=False)
    #: base64 SRP secret
    auth_key: str = field(repr=False)


def derive_keys(password: str, secret_key: str, email: str, salt_b64: str, iterations: int = KDF_ITERATIONS) -> DerivedKeys:
    """2SKD: the account unlock key and the SRP auth key from password + Secret Key (deriveKeys)."""
    em = utf8(js_trim(email).lower())
    salt = hkdf(from_b64(salt_b64), em, "OPW-PBKDF2-SALT")
    pw = pbkdf2(normalize_password(password), salt, iterations)
    sk = hkdf(utf8(normalize_secret_key(secret_key)), em, "OPW-SECRET-KEY")
    muk = bytes(a ^ b for a, b in zip(pw, sk, strict=True))
    enc_raw = hkdf(muk, b"", "OPW-ENC")
    auth_raw = hkdf(muk, b"", "OPW-AUTH")
    return DerivedKeys(AesKey(enc_raw), b64(auth_raw))


@dataclass(frozen=True)
class UnlockedKeyset:
    sym_key: AesKey = field(repr=False)
    private_key: _xwing.PrivateKey = field(repr=False)
    public_key_jwk: Mapping[str, str] = field(repr=False)

    def __reduce__(self) -> NoReturn:
        raise TypeError("Keys can't be pickled")


class KeyMismatchError(Exception):
    """The account's public key isn't the one that belongs to its private key."""


def unlock_keyset(enc_key: AesKey, keyset: Mapping[str, Any]) -> UnlockedKeyset:
    return unlock_keyset_with_sym_key(decrypt_bytes(enc_key, keyset["encSymKey"], "OPW-SYM-KEY"), keyset)


def unlock_keyset_with_sym_key(sym_raw: bytes, keyset: Mapping[str, Any]) -> UnlockedKeyset:
    sym = AesKey(sym_raw)
    seed = decrypt_bytes(sym, keyset["encPrivateKey"], "OPW-PRIVATE-KEY")
    private = _xwing.PrivateKey.from_seed(seed)
    # the public key others wrap to must be the one that belongs to our private key, whatever the server says
    if private.public != _xwing.public_key_bytes(keyset["publicKey"]):
        raise KeyMismatchError("The account's public key doesn't match its private key")
    return UnlockedKeyset(sym, private, dict(keyset["publicKey"]))


# ───────────────────────────── vault and group keys ─────────────────────────────


def wrap_vault_key(vault_key: AesKey, public_jwk: Mapping[str, Any]) -> str:
    return _xwing.wrap(vault_key.raw, _xwing.public_key_bytes(dict(public_jwk)), "key")


def unwrap_vault_key(wrapped: str, private: _xwing.PrivateKey) -> AesKey:
    try:
        return AesKey(_xwing.unwrap(wrapped, private, "key"))
    except ValueError as e:
        raise DecryptionError("Couldn't open a vault key") from e


def group_aad(group_id: str) -> str:
    return f"group:{group_id}"


def vault_aad(vault_id: str) -> str:
    return f"vault:{vault_id}"


def open_shared_private_key(holder_key: AesKey, enc_private_key: EncBlob, aad: str) -> _xwing.PrivateKey:
    return _xwing.PrivateKey.from_seed(decrypt_bytes(holder_key, enc_private_key, aad))


class KeyRing:
    """Unwrapped vault and group keys of one unlocked account (session.ts KeyRing)."""

    def __init__(self, keys: UnlockedKeyset) -> None:
        self.keys: UnlockedKeyset | None = keys
        self.vault_keys: dict[str, AesKey] = {}
        self.group_private_keys: dict[str, _xwing.PrivateKey] = {}

    def _private_key(self) -> _xwing.PrivateKey:
        if self.keys is None:
            raise DecryptionError("These keys were forgotten")
        return self.keys.private_key

    def forget(self) -> None:
        """Drops every key (Python can't wipe memory, but nothing here refers to them any more)."""
        self.keys = None
        self.vault_keys.clear()
        self.group_private_keys.clear()

    def __repr__(self) -> str:
        return f"KeyRing(vaults={len(self.vault_keys)})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("Keys can't be pickled")

    def group_private_key(self, via: Mapping[str, Any]) -> _xwing.PrivateKey:
        gid = via["groupId"]
        hit = self.group_private_keys.get(gid)
        if hit is not None:
            return hit
        group_key = unwrap_vault_key(via["encGroupKey"], self._private_key())
        try:
            pk = open_shared_private_key(group_key, via["groupEncPrivateKey"], group_aad(gid))
        except ValueError as e:
            raise DecryptionError("Couldn't open a group key") from e
        self.group_private_keys[gid] = pk
        return pk

    def vault_key(self, rec: Mapping[str, Any]) -> AesKey:
        hit = self.vault_keys.get(rec["id"])
        if hit is not None:
            return hit
        via = rec.get("via")
        unwrap_with = self.group_private_key(via) if via else self._private_key()
        key = unwrap_vault_key(rec["encVaultKey"], unwrap_with)
        self.vault_keys[rec["id"]] = key
        return key
