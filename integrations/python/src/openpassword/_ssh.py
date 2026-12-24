"""SSH private keys as packages/core/src/ssh.ts reads them: their public half, and the same key in another format."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat, load_der_private_key

from ._encoding import b64, from_b64

SSH_KEY_FORMATS = ("openssh", "pkcs8")

_MAGIC = b"openssh-key-v1\0"
_OPENSSH = re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----")
_PEM = re.compile(r"-----BEGIN (?:(RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----")
_PEM_BODY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----([\s\S]+?)-----END")
_CURVES: dict[str, type[ec.EllipticCurve]] = {"nistp256": ec.SECP256R1, "nistp384": ec.SECP384R1, "nistp521": ec.SECP521R1}

_NOT_A_KEY = "This isn't an SSH key OpenPassword can convert (Ed25519, RSA or ECDSA)."
_LOCKED = "This SSH key is protected with a passphrase, so its format can't be changed."


@dataclass(frozen=True)
class SshKeyInfo:
    key_type: str
    public_key: str
    fingerprint: str
    encrypted: bool


class _Reader:
    def __init__(self, b: bytes) -> None:
        self.b = b
        self.o = 0

    def u32(self) -> int:
        if self.o + 4 > len(self.b):
            raise ValueError("truncated")
        v = int.from_bytes(self.b[self.o : self.o + 4], "big")
        self.o += 4
        return v

    def bytes(self) -> bytes:
        n = self.u32()
        v = self.b[self.o : self.o + n]
        self.o += n
        return v

    def int(self) -> int:
        return int.from_bytes(self.bytes(), "big")

    def str(self) -> str:
        return self.bytes().decode("utf-8", errors="replace")


def _string(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _mpint(n: int) -> bytes:
    return _string(n.to_bytes(n.bit_length() // 8 + 1, "big") if n else b"")


def _info(blob: bytes, encrypted: bool) -> SshKeyInfo:
    r = _Reader(blob)
    typ = r.str()
    key_type = typ
    if typ == "ssh-ed25519":
        key_type = "Ed25519"
    elif typ == "ssh-rsa":
        r.bytes()  # e
        key_type = f"RSA {r.int().bit_length()}-bit"
    elif typ == "ssh-dss":
        key_type = f"DSA {r.int().bit_length()}-bit"
    elif typ.startswith("ecdsa-sha2-"):
        key_type = "ECDSA " + typ.replace("ecdsa-sha2-nistp", "P-", 1)
    return SshKeyInfo(key_type, f"{typ} {b64(blob)}", "SHA256:" + b64(hashlib.sha256(blob).digest()).rstrip("="), encrypted)


def _container(body: str) -> tuple[str, bytes, bytes]:
    """The cipher name, public key and (maybe encrypted) private part of an OpenSSH key."""
    data = from_b64(body)
    if data[: len(_MAGIC)] != _MAGIC:
        raise ValueError("not an OpenSSH key")
    r = _Reader(data[len(_MAGIC) :])
    cipher = r.str()
    r.str()  # kdf
    r.bytes()  # kdf options
    r.u32()  # number of keys
    return cipher, r.bytes(), r.bytes()


def _parse_pem(text: str) -> Any:
    m = _PEM_BODY.search(text)
    if not m:
        raise ValueError("not a PEM key")
    return load_der_private_key(from_b64(m[1]), None)


def _parse_openssh(secret: bytes) -> Any:
    r = _Reader(secret)
    if r.u32() != r.u32():
        raise ValueError("damaged key")
    typ = r.str()
    if typ == "ssh-ed25519":
        r.bytes()  # public key
        return ed25519.Ed25519PrivateKey.from_private_bytes(r.bytes()[:32])
    if typ == "ssh-rsa":
        n, e, d, qi, p, q = (r.int() for _ in range(6))
        return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), qi, rsa.RSAPublicNumbers(e, n)).private_key()
    curve = _CURVES.get(typ.removeprefix("ecdsa-sha2-"))
    if curve is None:
        raise ValueError("unknown key type")
    r.bytes()  # curve name
    r.bytes()  # public key
    return ec.derive_private_key(r.int(), curve())


def _ec_point(key: ec.EllipticCurvePrivateKey) -> tuple[bytes, bytes]:
    name = next((n for n, c in _CURVES.items() if isinstance(key.curve, c)), None)
    if name is None:
        raise ValueError("unknown curve")
    return name.encode(), key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _public_blob(key: Any) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return _string(b"ssh-ed25519") + _string(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    if isinstance(key, rsa.RSAPrivateKey):
        pub = key.public_key().public_numbers()
        return _string(b"ssh-rsa") + _mpint(pub.e) + _mpint(pub.n)
    if isinstance(key, dsa.DSAPrivateKey):
        y = key.public_key().public_numbers()
        return _string(b"ssh-dss") + b"".join(map(_mpint, (y.parameter_numbers.p, y.parameter_numbers.q, y.parameter_numbers.g, y.y)))
    if isinstance(key, ec.EllipticCurvePrivateKey):
        name, point = _ec_point(key)
        return _string(b"ecdsa-sha2-" + name) + _string(name) + _string(point)
    raise ValueError("unknown key type")


def inspect_ssh_key(text: str) -> SshKeyInfo | None:
    m = _OPENSSH.search(text)
    if m:
        try:
            cipher, blob, _ = _container(m[1])
            return _info(blob, cipher != "none")
        except (ValueError, IndexError):
            return None
    pem = _PEM.search(text)
    if not pem:
        return None
    encrypted = pem[1] == "ENCRYPTED" or "Proc-Type: 4,ENCRYPTED" in text
    if not encrypted:
        try:
            key = _parse_pem(text)
            # a DSA key in PKCS#8 is only named, like the other apps do
            if not (isinstance(key, dsa.DSAPrivateKey) and pem[1] != "DSA"):
                return _info(_public_blob(key), False)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            pass  # a key type or curve that isn't known here
    return SshKeyInfo(pem[1] if pem[1] and pem[1] != "ENCRYPTED" else "PKCS#8", "", "", encrypted)


def convert_ssh_key(text: str, fmt: str) -> str:
    """A private key as "openssh" or "pkcs8", unchanged when it's in that format already. ValueError when it can't be."""
    m = _OPENSSH.search(text)
    if fmt == "openssh" if m else fmt == "pkcs8" and "-----BEGIN PRIVATE KEY-----" in text:
        return text
    info = inspect_ssh_key(text)
    if info and info.encrypted:
        raise ValueError(_LOCKED)
    try:
        key = _parse_openssh(_container(m[1])[2]) if m else _parse_pem(text)
        blob = _public_blob(key)
        if isinstance(key, dsa.DSAPrivateKey):
            raise ValueError("DSA")
    except (ValueError, TypeError, IndexError, UnsupportedAlgorithm):
        raise ValueError(_NOT_A_KEY) from None
    if fmt == "pkcs8":
        return str(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode())
    if isinstance(key, ed25519.Ed25519PrivateKey):
        pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        secret = _string(b"ssh-ed25519") + _string(pub) + _string(seed + pub)
    elif isinstance(key, rsa.RSAPrivateKey):
        n = key.private_numbers()
        secret = _string(b"ssh-rsa") + b"".join(map(_mpint, (n.public_numbers.n, n.public_numbers.e, n.d, n.iqmp, n.p, n.q)))
    else:
        name, point = _ec_point(key)
        secret = _string(b"ecdsa-sha2-" + name) + _string(name) + _string(point) + _mpint(key.private_numbers().private_value)
    # the check number comes from the public key (ssh.ts), so the same key always gives the same text
    check = hashlib.sha256(blob).digest()[:4]
    priv = check + check + secret + _string(b"")
    priv += bytes(range(1, -len(priv) % 8 + 1))
    none = _string(b"none")
    body = b64(_MAGIC + none + none + _string(b"") + (1).to_bytes(4, "big") + _string(blob) + _string(priv))
    lines = "\n".join(body[i : i + 70] for i in range(0, len(body), 70))
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{lines}\n-----END OPENSSH PRIVATE KEY-----\n"
