"""TOTP (RFC 6238) as packages/core/src/totp.ts reads and computes it."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, urlsplit

from ._encoding import _JS_SPACE, from_base32, js_trim

_STEAM = "23456789BCDFGHJKMNPQRTVWXY"
_HASHES = {"SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256, "SHA-512": hashlib.sha512}


@dataclass(frozen=True)
class OtpParams:
    secret: str
    algorithm: str  # "SHA-1" | "SHA-256" | "SHA-512"
    digits: int
    period: int
    issuer: str | None = None
    account: str | None = None
    steam: bool = False  # Steam Guard: five characters of Steam's own alphabet

    def __repr__(self) -> str:
        return f"OtpParams(algorithm={self.algorithm!r}, digits={self.digits}, period={self.period})"


def decode_uri_component(s: str) -> str:
    """JavaScript's decodeURIComponent: ValueError for a stray "%" or bytes that aren't UTF-8."""
    out: list[str] = []
    i = 0
    while i < len(s):
        if s[i] != "%":
            j = s.find("%", i)
            j = len(s) if j == -1 else j
            out.append(s[i:j])
            i = j
            continue
        raw = bytearray()
        while i < len(s) and s[i] == "%":
            h = s[i + 1 : i + 3]
            if len(h) != 2 or not all(c in "0123456789abcdefABCDEF" for c in h):
                raise ValueError("Invalid percent-encoding")
            raw.append(int(h, 16))
            i += 3
        try:
            out.append(raw.decode("utf-8"))
        except UnicodeDecodeError as e:
            raise ValueError("Invalid percent-encoding") from e
    return "".join(out)


def search_param(query: str, name: str) -> str | None:
    """URLSearchParams(query).get(name): the first value, or None."""
    for k, v in parse_qsl(query, keep_blank_values=True):
        if k == name:
            return v
    return None


def _js_number(s: str | None) -> float:
    """Number(s) for what a query string can hold (NaN for anything else)."""
    t = js_trim(s or "")
    if not t:
        return 0.0
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", t):
            return float(int(t, 16))
        if re.fullmatch(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?", t):
            return float(t)
    except ValueError:
        pass
    return float("nan")


def _int_or(value: float, default: int) -> int:
    # `Number(x) || default`; fractions are cut (a fractional digit count or period isn't meaningful anyway)
    if value != value or value == 0:
        return default
    return int(value)


def parse_otp(text: str) -> OtpParams | None:
    """An otpauth://totp/… URI or a bare base32 secret; None for anything else."""
    raw = js_trim(text)
    if not raw:
        return None
    if raw.lower().startswith("steam://"):
        rest = raw[len("steam://") :]
        p = None if "://" in rest else parse_otp(rest.removesuffix("/"))
        return replace(p, digits=5, issuer="Steam", steam=True) if p else None
    if raw.lower().startswith("otpauth://"):
        try:
            u = urlsplit(raw)
            host = u.netloc.rpartition("@")[2]
            if host.lower() != "totp":
                return None
            secret = search_param(u.query, "secret")
            if not secret:
                return None
            alg = (search_param(u.query, "algorithm") or "SHA1").upper().replace("-", "", 1)
            label = decode_uri_component(re.sub(r"^/", "", u.path))
            if ":" in label:
                parts = label.split(":")
                label_issuer, account = parts[0], parts[1]
            else:
                label_issuer, account = None, label
            from_base32(secret)  # validate
            issuer = search_param(u.query, "issuer") or label_issuer or None
            steam = (search_param(u.query, "encoder") or "").lower() == "steam" or (issuer or "").lower() == "steam"
            return OtpParams(
                secret="".join(ch for ch in secret.upper() if ch not in _JS_SPACE),
                algorithm="SHA-256" if alg == "SHA256" else "SHA-512" if alg == "SHA512" else "SHA-1",
                digits=5 if steam else _int_or(_js_number(search_param(u.query, "digits")), 6),
                period=_int_or(_js_number(search_param(u.query, "period")), 30),
                issuer=issuer,
                account=js_trim(account) or None if account is not None else None,
                steam=steam,
            )
        except ValueError:
            return None
    try:
        secret = "".join(ch for ch in raw.upper() if ch not in _JS_SPACE and ch != "-")
        if len(from_base32(secret)) < 5:
            return None
        return OtpParams(secret=secret, algorithm="SHA-1", digits=6, period=30)
    except ValueError:
        return None


def totp(params: OtpParams, now_ms: int | None = None) -> tuple[str, int]:
    """(code, seconds remaining) at ``now_ms`` (default: now)."""
    now = int(time.time() * 1000) if now_ms is None else now_ms
    counter = now // 1000 // params.period
    mac = hmac.new(from_base32(params.secret), counter.to_bytes(8, "big"), _HASHES[params.algorithm]).digest()
    off = mac[-1] & 0x0F
    binary = ((mac[off] & 0x7F) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3]
    remaining = params.period - (now // 1000) % params.period
    if params.steam:
        steam = ""
        for _ in range(5):
            binary, i = divmod(binary, len(_STEAM))
            steam += _STEAM[i]
        return steam, remaining
    code = str(binary % 10**params.digits).rjust(params.digits, "0")
    return code, remaining
