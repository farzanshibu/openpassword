"""The public half of an OpenSSH private key, as packages/core/src/ssh.ts inspectSshKey reads it."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from ._encoding import b64, from_b64

_MAGIC = b"openssh-key-v1\0"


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

    def str(self) -> str:
        return self.bytes().decode("utf-8", errors="replace")


def inspect_ssh_key(text: str) -> SshKeyInfo | None:
    m = re.search(r"-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----", text)
    if not m:
        if re.search(r"BEGIN (RSA|EC|DSA)? ?PRIVATE KEY", text):
            t = re.search(r"BEGIN (RSA|EC|DSA)", text)
            return SshKeyInfo(t[1] if t else "PKCS#8", "", "", "ENCRYPTED" in text)
        return None
    try:
        data = from_b64(m[1])
        if data[: len(_MAGIC)] != _MAGIC:
            return None
        r = _Reader(data[len(_MAGIC) :])
        cipher = r.str()
        r.str()  # kdf
        r.bytes()  # kdf options
        r.u32()  # number of keys
        pub = r.bytes()
        pr = _Reader(pub)
        typ = pr.str()
        key_type = typ
        if typ == "ssh-ed25519":
            key_type = "Ed25519"
        elif typ == "ssh-rsa":
            pr.bytes()  # e
            n = pr.bytes()
            bits = (len(n) - 1 if n[:1] == b"\0" else len(n)) * 8
            key_type = f"RSA {bits}-bit"
        elif typ.startswith("ecdsa-sha2-"):
            key_type = "ECDSA " + typ.replace("ecdsa-sha2-nistp", "P-", 1)
        return SshKeyInfo(key_type, f"{typ} {b64(pub)}", "SHA256:" + b64(hashlib.sha256(pub).digest()).rstrip("="), cipher != "none")
    except (ValueError, IndexError):
        return None
