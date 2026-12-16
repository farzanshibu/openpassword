"""Byte and text encodings exactly as packages/core/src/encoding.ts does them."""

from __future__ import annotations

import base64
import binascii

# What JavaScript's String.prototype.trim() removes: WhiteSpace and LineTerminator (ECMA-262), not Python's isspace()
_JS_SPACE = "\t\n\v\f\r                  　﻿"


def js_trim(s: str) -> str:
    return s.strip(_JS_SPACE)


def b64(data: bytes) -> str:
    """Standard base64 with padding (toB64)."""
    return base64.b64encode(data).decode("ascii")


def b64url(data: bytes) -> str:
    """base64url without padding (toB64Url)."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def from_b64(s: str) -> bytes:
    """fromB64: standard or url-safe alphabet, whitespace ignored, padding optional (like atob)."""
    t = "".join(s.replace("-", "+").replace("_", "/").split())
    t = t.rstrip("=") if len(t) % 4 == 0 else t
    if len(t) % 4 == 1:
        raise ValueError("Invalid base64")
    try:
        return base64.b64decode(t + "=" * (-len(t) % 4), validate=True)
    except binascii.Error as e:
        raise ValueError("Invalid base64") from e


def utf8(s: str) -> bytes:
    return s.encode("utf-8")


def from_utf8(b: bytes) -> str:
    """TextDecoder: invalid sequences become U+FFFD."""
    return b.decode("utf-8", errors="replace")


_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def from_base32(text: str) -> bytes:
    """RFC 4648 base32 (TOTP secrets), ignoring spaces, dashes and padding (fromBase32)."""
    s = "".join(ch for ch in text.upper() if ch not in _JS_SPACE and ch not in "=-")
    bits = 0
    value = 0
    out = bytearray()
    for ch in s:
        idx = _B32.find(ch)
        if idx == -1:
            raise ValueError(f'Invalid base32 character "{ch}"')
        value = ((value << 5) | idx) & 0xFFFFFFFF
        bits += 5
        if bits >= 8:
            out.append((value >> (bits - 8)) & 0xFF)
            bits -= 8
    return bytes(out)
